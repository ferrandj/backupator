//! Test helpers: random folder trees, exact tree comparison, a backend with injectable failures, and a fake pCloud
//! server that speaks the same HTTP API as the real one.
#![allow(dead_code)]

use anyhow::Result;
use backupator::backend::{Backend, local::LocalBackend};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

// ------------------------------------------------------------------------------------------- deterministic random

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1)
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n + 8);
        while v.len() < n {
            v.extend_from_slice(&self.next().to_le_bytes());
        }
        v.truncate(n);
        v
    }
    /// Data that compresses (text-like) or not, at random.
    pub fn content(&mut self, n: usize) -> Vec<u8> {
        match self.below(3) {
            0 => self.bytes(n),
            1 => {
                let words = ["backup ", "restore ", "encrypted ", "quantum ", "NAS ", "photo ", "\n"];
                let mut v = Vec::with_capacity(n);
                while v.len() < n {
                    v.extend_from_slice(words[self.below(words.len() as u64) as usize].as_bytes());
                }
                v.truncate(n);
                v
            }
            _ => {
                // mostly repetitive with a few random islands
                let mut v = vec![b'z'; n];
                for _ in 0..(n / 5000).max(1) {
                    let i = self.below(n.max(1) as u64) as usize;
                    if i < n {
                        v[i] = self.next() as u8;
                    }
                }
                v
            }
        }
    }
}

pub fn write(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, data).unwrap();
}

/// A tree with every kind of edge case a NAS folder can hold.
pub fn edge_case_tree(root: &Path, rng: &mut Rng) {
    fs::create_dir_all(root).unwrap();
    write(root, "empty.txt", b"");
    write(root, "one-byte", b"x");
    write(root, "docs/readme.md", b"# Hello\n");
    write(root, "docs/notes/2026/january.txt", &rng.content(10_000));
    write(root, "Photos été 2025/IMG_0001 (copie).jpg", &rng.bytes(300_000));
    write(root, "unicode/日本語/файл ✓.txt", "contenu accentué €".as_bytes());
    write(root, "spaces and 'quotes' \"double\"/a b.txt", b"spaces");
    write(root, "deep/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/leaf", b"deep");
    // exactly the chunker's minimum, maximum, and around them
    write(root, "sizes/256k", &rng.bytes(256 * 1024));
    write(root, "sizes/256k-1", &rng.bytes(256 * 1024 - 1));
    write(root, "sizes/4m", &rng.bytes(4 * 1024 * 1024));
    write(root, "sizes/4m+1", &rng.bytes(4 * 1024 * 1024 + 1));
    // a big file of many chunks, partly compressible
    let mut big = rng.content(3 * 1024 * 1024);
    big.extend(rng.bytes(6 * 1024 * 1024));
    big.extend(vec![0u8; 2 * 1024 * 1024]);
    write(root, "big/video.mkv", &big);
    // duplicates (deduplicated in the repository)
    write(root, "dup/a.bin", &big[..5 * 1024 * 1024]);
    write(root, "dup/b.bin", &big[..5 * 1024 * 1024]);
    // a file name that is not valid UTF-8
    let raw = root.join(OsStr::from_bytes(b"latin1-\xe9t\xe9.txt"));
    fs::write(&raw, b"latin-1 name").unwrap();
    // empty folders
    fs::create_dir_all(root.join("empty-dir/nested-empty")).unwrap();
    // links: relative, absolute, dangling, to a folder
    std::os::unix::fs::symlink("docs/readme.md", root.join("link-to-readme")).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", root.join("absolute-link")).unwrap();
    std::os::unix::fs::symlink("does/not/exist", root.join("dangling-link")).unwrap();
    std::os::unix::fs::symlink("docs", root.join("link-to-dir")).unwrap();
    // permissions
    write(root, "perms/script.sh", b"#!/bin/sh\necho hi\n");
    fs::set_permissions(root.join("perms/script.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    write(root, "perms/private", b"secret");
    fs::set_permissions(root.join("perms/private"), fs::Permissions::from_mode(0o600)).unwrap();
    write(root, "perms/readonly", b"ro");
    fs::set_permissions(root.join("perms/readonly"), fs::Permissions::from_mode(0o444)).unwrap();
    fs::create_dir_all(root.join("perms/sticky")).unwrap();
    fs::set_permissions(root.join("perms/sticky"), fs::Permissions::from_mode(0o1777)).unwrap();
    // many small files
    for i in 0..150 {
        write(root, &format!("many/file-{i:04}.txt"), format!("small file {i} {}", rng.next()).as_bytes());
    }
    // a specific old modification time
    set_mtime(&root.join("docs/readme.md"), 946_684_800, 123_456_789);
}

pub fn set_mtime(p: &Path, secs: i64, nsec: i64) {
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    let t = libc::timespec { tv_sec: secs as _, tv_nsec: nsec as _ };
    let r = unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), [t, t].as_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
    assert_eq!(r, 0);
}

#[derive(Debug, PartialEq)]
pub enum Node {
    File { content_hash: String, size: u64, mode: u32, mtime: (i64, i64) },
    Dir { mode: u32, mtime: (i64, i64) },
    Link { target: Vec<u8>, mtime: (i64, i64) },
}

/// Everything about a tree that a restore must reproduce exactly.
pub fn describe(root: &Path) -> BTreeMap<Vec<u8>, Node> {
    let mut out = BTreeMap::new();
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<Vec<u8>, Node>) {
        for e in fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            if e.file_name() == ".backupator-restore" {
                continue;
            }
            let p = e.path();
            let rel = p.strip_prefix(root).unwrap().as_os_str().as_bytes().to_vec();
            let m = fs::symlink_metadata(&p).unwrap();
            let mt = (m.mtime(), m.mtime_nsec());
            if m.file_type().is_symlink() {
                out.insert(rel, Node::Link { target: fs::read_link(&p).unwrap().as_os_str().as_bytes().to_vec(), mtime: mt });
            } else if m.is_dir() {
                walk(root, &p, out);
                // read the folder's metadata after its content (walking does not change it)
                let m = fs::symlink_metadata(&p).unwrap();
                out.insert(rel, Node::Dir { mode: m.mode() & 0o7777, mtime: (m.mtime(), m.mtime_nsec()) });
            } else {
                let data = fs::read(&p).unwrap();
                out.insert(
                    rel,
                    Node::File { content_hash: blake3::hash(&data).to_hex().to_string(), size: data.len() as u64, mode: m.mode() & 0o7777, mtime: mt },
                );
            }
        }
    }
    walk(root, root, &mut out);
    out
}

/// Panics with a readable difference when two trees are not identical.
pub fn assert_same_tree(expected: &Path, actual: &Path) {
    let a = describe(expected);
    let b = describe(actual);
    if a != b {
        let mut diff = Vec::new();
        for (k, v) in &a {
            match b.get(k) {
                None => diff.push(format!("missing: {}", String::from_utf8_lossy(k))),
                Some(w) if w != v => diff.push(format!("differs: {} expected {v:?} got {w:?}", String::from_utf8_lossy(k))),
                _ => {}
            }
        }
        for k in b.keys() {
            if !a.contains_key(k) {
                diff.push(format!("unexpected: {}", String::from_utf8_lossy(k)));
            }
        }
        panic!("restored tree differs from the original:\n{}", diff.join("\n"));
    }
}

// ------------------------------------------------------------------------------------------- faulty backend

/// A folder backend that can be told to fail after a number of operations, or to damage what it returns.
pub struct Faulty {
    pub inner: LocalBackend,
    pub root: PathBuf,
    pub puts: AtomicU64,
    pub gets: AtomicU64,
    pub put_bytes: AtomicU64,
    pub get_bytes: AtomicU64,
    /// Fail every put once this many puts succeeded (-1 = never).
    pub fail_puts_after: AtomicI64,
    pub fail_gets_after: AtomicI64,
    pub corrupt_gets: AtomicBool,
}

impl Faulty {
    pub fn new(root: &Path) -> Arc<Self> {
        Arc::new(Self {
            inner: LocalBackend::new(root),
            root: root.to_path_buf(),
            puts: AtomicU64::new(0),
            gets: AtomicU64::new(0),
            put_bytes: AtomicU64::new(0),
            get_bytes: AtomicU64::new(0),
            fail_puts_after: AtomicI64::new(-1),
            fail_gets_after: AtomicI64::new(-1),
            corrupt_gets: AtomicBool::new(false),
        })
    }
    pub fn heal(&self) {
        self.fail_puts_after.store(-1, Ordering::SeqCst);
        self.fail_gets_after.store(-1, Ordering::SeqCst);
        self.corrupt_gets.store(false, Ordering::SeqCst);
    }
    pub fn reset_counters(&self) {
        for c in [&self.puts, &self.gets, &self.put_bytes, &self.get_bytes] {
            c.store(0, Ordering::SeqCst);
        }
    }
}

impl Backend for Faulty {
    fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        let lim = self.fail_puts_after.load(Ordering::SeqCst);
        if lim >= 0 && self.puts.load(Ordering::SeqCst) as i64 >= lim {
            anyhow::bail!("injected network failure on upload of {path}");
        }
        self.inner.put(path, data)?;
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.put_bytes.fetch_add(data.len() as u64, Ordering::SeqCst);
        Ok(())
    }
    fn get(&self, path: &str) -> Result<Vec<u8>> {
        let lim = self.fail_gets_after.load(Ordering::SeqCst);
        if lim >= 0 && self.gets.load(Ordering::SeqCst) as i64 >= lim {
            anyhow::bail!("injected network failure on download of {path}");
        }
        let mut d = self.inner.get(path)?;
        self.gets.fetch_add(1, Ordering::SeqCst);
        self.get_bytes.fetch_add(d.len() as u64, Ordering::SeqCst);
        if self.corrupt_gets.load(Ordering::SeqCst) && d.len() > 2000 {
            let i = d.len() / 2;
            d[i] ^= 0x40;
        }
        Ok(d)
    }
    fn list(&self, dir: &str) -> Result<Vec<String>> {
        self.inner.list(dir)
    }
    fn stat(&self, path: &str) -> Result<Option<u64>> {
        self.inner.stat(path)
    }
    fn delete(&self, path: &str) -> Result<()> {
        self.inner.delete(path)
    }
    fn describe(&self) -> String {
        "faulty test backend".into()
    }
}

// ------------------------------------------------------------------------------------------- fake pCloud

pub mod fake_pcloud {
    use axum::{
        Router,
        body::Bytes,
        extract::{Path as AxPath, Query, State},
        http::{HeaderMap, StatusCode},
        response::{IntoResponse, Response},
        routing::{get, post},
    };
    use serde_json::{Value, json};
    use sha1::Sha1;
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    pub const USER: &str = "User@Example.com";
    pub const PASSWORD: &str = "p4ssw0rd!";
    pub const TOKEN: &str = "fake-auth-token";
    /// An account with two-factor authentication (code by SMS).
    pub const TFA_USER: &str = "tfa@example.com";
    pub const TFA_CODE: &str = "123456";
    pub const TFA_RECOVERY: &str = "rec0very9";
    const TFA_LOGIN_TOKEN: &str = "tfa-login-token";

    #[derive(Default)]
    pub struct Fake {
        pub files: Mutex<BTreeMap<String, Vec<u8>>>,
        pub dirs: Mutex<BTreeSet<String>>,
        pub port: AtomicU32,
        /// The next N uploads answer HTTP 500 (nothing stored).
        pub fail_uploads: AtomicU32,
        /// The next N uploads store only part of the data (as a broken transfer would) but say "ok".
        pub truncate_uploads: AtomicU32,
        /// The next N API calls answer a pCloud internal error (result 5000).
        pub api_errors: AtomicU32,
        /// The next N downloads answer HTTP 503.
        pub fail_downloads: AtomicU32,
        /// The next N downloads are damaged in transit.
        pub corrupt_downloads: AtomicU32,
        pub uploads: AtomicU64,
        pub downloads: AtomicU64,
        pub digest_counter: AtomicU64,
        pub digests: Mutex<HashMap<String, ()>>,
        pub logins: AtomicU64,
        pub password_in_url: AtomicU64,
        pub sms_sent: AtomicU64,
        pub notifications_sent: AtomicU64,
    }

    fn take(c: &AtomicU32) -> bool {
        // compare-exchange loop (fetch_update is deprecated on recent Rust, try_update missing on older)
        let mut v = c.load(Ordering::SeqCst);
        while v > 0 {
            match c.compare_exchange(v, v - 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return true,
                Err(now) => v = now,
            }
        }
        false
    }

    fn err(code: i64, msg: &str) -> Response {
        axum::Json(json!({"result": code, "error": msg})).into_response()
    }

    fn ok(v: Value) -> Response {
        let mut v = v;
        v["result"] = json!(0);
        axum::Json(v).into_response()
    }

    fn authed(q: &HashMap<String, String>) -> bool {
        q.get("auth").map(|a| a == TOKEN).unwrap_or(false)
    }

    fn norm(p: &str) -> String {
        let parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
        format!("/{}", parts.join("/"))
    }

    fn parent(p: &str) -> String {
        match p.rsplit_once('/') {
            Some(("", _)) | None => "/".into(),
            Some((d, _)) => d.into(),
        }
    }

    async fn api(State(f): State<Arc<Fake>>, AxPath(method): AxPath<String>, Query(q): Query<HashMap<String, String>>) -> Response {
        if method == "getdigest" {
            let d = format!("digest{}", f.digest_counter.fetch_add(1, Ordering::SeqCst));
            f.digests.lock().unwrap().insert(d.clone(), ());
            return ok(json!({"digest": d}));
        }
        if method == "userinfo" && q.contains_key("getauth") {
            // like the real pCloud (checked in December 2026): the documented digest login answers 1000 for every
            // account, and a password must never be put in a URL by our client
            if q.contains_key("password") {
                f.password_in_url.fetch_add(1, Ordering::SeqCst);
            }
            return err(1000, "Log in required.");
        }
        if !authed(&q) {
            return err(1000, "Log in required.");
        }
        if take(&f.api_errors) {
            return err(5000, "Internal error. Try again later.");
        }
        let path = norm(q.get("path").map(String::as_str).unwrap_or("/"));
        match method.as_str() {
            "userinfo" => ok(json!({"email": USER, "quota": 10u64 << 30, "usedquota": 0})),
            "createfolderifnotexists" => {
                let mut dirs = f.dirs.lock().unwrap();
                let par = parent(&path);
                if par != "/" && !dirs.contains(&par) {
                    return err(2002, "A component of parent directory does not exist.");
                }
                dirs.insert(path.clone());
                ok(json!({"metadata": {"name": path, "isfolder": true}}))
            }
            "listfolder" => {
                let dirs = f.dirs.lock().unwrap();
                if path != "/" && !dirs.contains(&path) {
                    return err(2005, "Directory does not exist.");
                }
                let mut contents = Vec::new();
                for d in dirs.iter().filter(|d| parent(d) == path) {
                    contents.push(json!({"name": d.rsplit('/').next().unwrap(), "isfolder": true}));
                }
                for (p, data) in f.files.lock().unwrap().iter().filter(|(p, _)| parent(p) == path) {
                    contents.push(json!({"name": p.rsplit('/').next().unwrap(), "isfolder": false, "size": data.len()}));
                }
                ok(json!({"metadata": {"name": path, "isfolder": true, "contents": contents}}))
            }
            "stat" => match f.files.lock().unwrap().get(&path) {
                Some(d) => ok(json!({"metadata": {"name": path, "size": d.len(), "isfolder": false}})),
                None => err(2009, "File not found."),
            },
            "deletefile" => match f.files.lock().unwrap().remove(&path) {
                Some(_) => ok(json!({"metadata": {"name": path, "isdeleted": true}})),
                None => err(2009, "File not found."),
            },
            "getfilelink" => {
                if !f.files.lock().unwrap().contains_key(&path) {
                    return err(2009, "File not found.");
                }
                let port = f.port.load(Ordering::SeqCst);
                ok(json!({"hosts": [format!("127.0.0.1:{port}")], "path": format!("/dl{path}")}))
            }
            _ => err(2001, "Invalid method"),
        }
    }

    async fn userinfo_get(st: State<Arc<Fake>>, q: Query<HashMap<String, String>>) -> Response {
        api(st, AxPath("userinfo".to_string()), q).await
    }

    /// `POST userinfo` with a form body: the login that works on the real pCloud.
    async fn login_post(State(f): State<Arc<Fake>>, axum::extract::Form(q): axum::extract::Form<HashMap<String, String>>) -> Response {
        f.logins.fetch_add(1, Ordering::SeqCst);
        if !q.contains_key("getauth") {
            return err(1000, "Log in required.");
        }
        match (q.get("username"), q.get("password")) {
            (Some(u), Some(p)) if u.to_lowercase() == USER.to_lowercase() && p == PASSWORD => ok(json!({"auth": TOKEN, "email": USER})),
            // like the real pCloud: userinfo only says a code is needed, without the token to send it with
            (Some(u), Some(p)) if u == TFA_USER && p == PASSWORD => err(1022, "Please provide 'code'."),
            (Some(_), Some(_)) => err(2000, "Log in failed."),
            _ => err(1000, "Log in required."),
        }
    }

    /// `POST login` (what pCloud's web app uses): for a two-factor account, 2297 with the login token.
    async fn login_method(State(f): State<Arc<Fake>>, axum::extract::Form(q): axum::extract::Form<HashMap<String, String>>) -> Response {
        f.logins.fetch_add(1, Ordering::SeqCst);
        match (q.get("username").map(String::as_str), q.get("password").map(String::as_str)) {
            (Some(TFA_USER), Some(PASSWORD)) => {
                axum::Json(json!({"result": 2297, "error": "Two-factor authentication required.", "token": TFA_LOGIN_TOKEN, "tfatype": 1, "hasdevices": false}))
                    .into_response()
            }
            (Some(u), Some(p)) if u.to_lowercase() == USER.to_lowercase() && p == PASSWORD => ok(json!({"auth": TOKEN, "email": USER})),
            _ => err(2000, "Log in failed."),
        }
    }

    async fn tfa(State(f): State<Arc<Fake>>, AxPath(method): AxPath<String>, axum::extract::Form(q): axum::extract::Form<HashMap<String, String>>) -> Response {
        if q.get("token").map(String::as_str) != Some(TFA_LOGIN_TOKEN) {
            return err(2064, "Session expired.");
        }
        let code = q.get("code").map(String::as_str);
        match method.as_str() {
            "tfa_login" if code == Some(TFA_CODE) => ok(json!({"auth": TOKEN, "email": TFA_USER})),
            "tfa_loginwithrecoverycode" if code == Some(TFA_RECOVERY) => ok(json!({"auth": TOKEN, "email": TFA_USER})),
            "tfa_login" | "tfa_loginwithrecoverycode" => err(2012, "Invalid 'code' provided."),
            "tfa_sendcodeviasms" => {
                f.sms_sent.fetch_add(1, Ordering::SeqCst);
                ok(json!({"phonedata": {"countrycode": 33, "msisdn": "6*****78"}}))
            }
            "tfa_sendcodeviasysnotification" => {
                f.notifications_sent.fetch_add(1, Ordering::SeqCst);
                ok(json!({"devices": []}))
            }
            _ => err(2001, "Invalid method"),
        }
    }

    /// The file part of a multipart/form-data body (the only upload format the real pCloud answers).
    fn multipart_file(headers: &HeaderMap, body: &[u8]) -> Option<(String, Vec<u8>)> {
        let ct = headers.get("content-type")?.to_str().ok()?;
        let boundary = ct.strip_prefix("multipart/form-data; boundary=")?;
        let start = format!("--{boundary}\r\n");
        let end = format!("\r\n--{boundary}--\r\n");
        let inner = body.strip_prefix(start.as_bytes())?.strip_suffix(end.as_bytes())?;
        let sep = inner.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = std::str::from_utf8(&inner[..sep]).ok()?;
        let filename = head.split("filename=\"").nth(1)?.split('"').next()?.to_string();
        head.contains("name=\"file\"").then(|| (filename, inner[sep + 4..].to_vec()))
    }

    async fn upload(State(f): State<Arc<Fake>>, Query(q): Query<HashMap<String, String>>, headers: HeaderMap, body: Bytes) -> Response {
        let Some((part_name, part)) = multipart_file(&headers, &body) else {
            return err(2001, "test server: expected a multipart/form-data upload");
        };
        if !authed(&q) {
            return err(1000, "Log in required.");
        }
        if q.get("nopartial").map(String::as_str) != Some("1") {
            return err(2001, "test server requires nopartial=1");
        }
        if take(&f.fail_uploads) {
            return (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response();
        }
        let dir = norm(q.get("path").map(String::as_str).unwrap_or("/"));
        if dir != "/" && !f.dirs.lock().unwrap().contains(&dir) {
            return err(2005, "Directory does not exist.");
        }
        let name = q.get("filename").cloned().unwrap_or(part_name);
        let full = if dir == "/" { format!("/{name}") } else { format!("{dir}/{name}") };
        let mut data = part;
        if take(&f.truncate_uploads) {
            data.truncate(data.len() / 2);
        }
        let sha1 = hex::encode(Sha1::digest(&data));
        let sha256 = hex::encode(Sha256::digest(&data));
        let size = data.len();
        f.files.lock().unwrap().insert(full.clone(), data);
        f.uploads.fetch_add(1, Ordering::SeqCst);
        ok(json!({"metadata": [{"name": name, "size": size, "path": full}], "checksums": [{"sha1": sha1, "sha256": sha256}], "fileids": [1]}))
    }

    async fn download(State(f): State<Arc<Fake>>, AxPath(path): AxPath<String>, _h: HeaderMap) -> Response {
        if take(&f.fail_downloads) {
            return (StatusCode::SERVICE_UNAVAILABLE, "busy").into_response();
        }
        let path = norm(&path);
        let Some(mut d) = f.files.lock().unwrap().get(&path).cloned() else {
            return (StatusCode::NOT_FOUND, "gone").into_response();
        };
        if take(&f.corrupt_downloads) && d.len() > 100 {
            let i = d.len() - 50;
            d[i] ^= 1;
        }
        f.downloads.fetch_add(1, Ordering::SeqCst);
        d.into_response()
    }

    /// Start the fake server on a random port; returns its state and API base URL.
    pub fn start() -> (Arc<Fake>, String) {
        let fake = Arc::new(Fake::default());
        let (tx, rx) = std::sync::mpsc::channel();
        let f2 = fake.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
            rt.block_on(async move {
                let app = Router::new()
                    .route("/uploadfile", post(upload))
                    .route("/dl/{*path}", get(download))
                    .route("/userinfo", get(userinfo_get).post(login_post))
                    .route("/login", post(login_method))
                    .route("/{method}", get(api).post(tfa))
                    .layer(axum::extract::DefaultBodyLimit::max(256 << 20))
                    .with_state(f2.clone());
                let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = l.local_addr().unwrap().port();
                f2.port.store(port as u32, Ordering::SeqCst);
                tx.send(port).unwrap();
                axum::serve(l, app).await.unwrap();
            });
        });
        let port = rx.recv().unwrap();
        (fake, format!("http://127.0.0.1:{port}"))
    }
}
