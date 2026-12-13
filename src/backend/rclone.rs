//! Proton Drive (beta) through rclone, which runs next to Backupator as `rclone rcd` (its HTTP remote control).
//!
//! Proton has no public API for third parties yet; rclone's `protondrive` backend is the most used client. Choices:
//! - **One rclone process per account**, shared by everything that uses the account. rclone's Proton backend keeps
//!   the session in package-level variables and writes refreshed tokens back to its config file: two processes (or
//!   two accounts in one process) could overwrite each other's session.
//! - The remote control listens on 127.0.0.1 with a random user and password, passed in the environment (not on the
//!   command line, which other processes can read).
//! - **No password is kept.** The login uses the password (and 2FA code, mailbox password) once; they are then erased
//!   from the config and the session is tried again without them. Only Proton's session tokens stay, in a 0600 file.
//! - Every call has a time limit. Proton answers too many logins with "retry in an hour", and rclone then waits
//!   silently: past the limit the process is stopped (and started again at the next call).
//! - Every upload is downloaded again and compared, and always replaces what is there (`NoCheckDest`: rclone would
//!   otherwise skip a damaged copy that has the same size and date).
use super::{Backend, NotFound, Permanent};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// Name of the rclone remote in each account's config file.
pub const REMOTE: &str = "proton";
/// Time limit of one transfer or listing call.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Time limit of a login.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(90);

/// The rclone program (BACKUPATOR_RCLONE overrides it, for tests).
fn program() -> String {
    std::env::var("BACKUPATOR_RCLONE").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "rclone".into())
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("system random generator");
    hex::encode(b)
}

/// A running `rclone rcd` for one config file.
pub struct Rcd {
    config: PathBuf,
    cache: PathBuf,
    state: Mutex<Option<Running>>,
}

struct Running {
    child: Child,
    base: String,
    user: String,
    pass: String,
}

impl Drop for Rcd {
    fn drop(&mut self) {
        self.stop();
    }
}

static DAEMONS: Mutex<Option<HashMap<PathBuf, Weak<Rcd>>>> = Mutex::new(None);

impl Rcd {
    /// The process for this config file, shared while anything uses it.
    pub fn shared(config: &Path, cache: &Path) -> Arc<Rcd> {
        let mut g = DAEMONS.lock().unwrap();
        let map = g.get_or_insert_with(HashMap::new);
        map.retain(|_, w| w.strong_count() > 0);
        if let Some(r) = map.get(config).and_then(Weak::upgrade) {
            return r;
        }
        let r = Arc::new(Rcd { config: config.to_path_buf(), cache: cache.to_path_buf(), state: Mutex::new(None) });
        map.insert(config.to_path_buf(), Arc::downgrade(&r));
        r
    }

    /// Stop the process of a config file if one runs (an account being removed).
    pub fn stop_for(config: &Path) {
        let r = DAEMONS.lock().unwrap().as_ref().and_then(|m| m.get(config)).and_then(Weak::upgrade);
        if let Some(r) = r {
            r.stop();
        }
    }

    /// Process id of rclone while it runs (tests stop it abruptly).
    pub fn pid(&self) -> Option<u32> {
        self.state.lock().unwrap().as_ref().map(|r| r.child.id())
    }

    pub fn stop(&self) {
        if let Some(mut r) = self.state.lock().unwrap().take() {
            let _ = r.child.kill();
            let _ = r.child.wait();
        }
    }

    /// Address and credentials of the running process, starting it if needed.
    fn ensure(&self) -> Result<(String, String, String)> {
        let mut g = self.state.lock().unwrap();
        if let Some(r) = g.as_mut() {
            if matches!(r.child.try_wait(), Ok(None)) {
                return Ok((r.base.clone(), r.user.clone(), r.pass.clone()));
            }
            *g = None;
        }
        let r = self.start()?;
        let out = (r.base.clone(), r.user.clone(), r.pass.clone());
        *g = Some(r);
        Ok(out)
    }

    fn start(&self) -> Result<Running> {
        if let Some(dir) = self.config.parent() {
            std::fs::create_dir_all(dir)?;
            set_mode(dir, 0o700);
        }
        if !self.config.exists() {
            std::fs::write(&self.config, b"")?;
        }
        set_mode(&self.config, 0o600);
        std::fs::create_dir_all(&self.cache)?;
        let (user, pass) = ("backupator".to_string(), random_hex(24));
        let mut cmd = Command::new(program());
        cmd.arg("rcd")
            .arg("--config")
            .arg(&self.config)
            .arg("--cache-dir")
            .arg(&self.cache)
            .args(["--rc-addr", "127.0.0.1:0", "--log-level", "NOTICE"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // nothing from the container's environment may change rclone's behaviour; the remote control's credentials
        // go in the environment, which (unlike the command line) other processes cannot read
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("RCLONE_") {
                cmd.env_remove(k);
            }
        }
        cmd.env("RCLONE_RC_USER", &user).env("RCLONE_RC_PASS", &pass);
        // No PR_SET_PDEATHSIG: it fires when the *thread* that started rclone ends (a pool thread), which would stop
        // rclone in the middle of another thread's transfer. In the container Backupator is process 1: if it stops,
        // everything stops.
        let mut child = cmd.spawn().map_err(|e| anyhow!(Permanent(format!("cannot start rclone ({e}): is it installed?"))))?;
        let stderr = child.stderr.take().context("rclone: no output")?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut tx = Some(tx);
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if let Some(port) = line.split("Serving remote control on http://127.0.0.1:").nth(1) {
                    if let Some(tx) = tx.take() {
                        let _ = tx.send(port.trim_end_matches('/').trim().to_string());
                    }
                } else if !line.trim().is_empty() {
                    crate::log::info(&format!("rclone: {}", line.trim()));
                }
            }
        });
        match rx.recv_timeout(Duration::from_secs(20)) {
            Ok(port) => Ok(Running { child, base: format!("http://127.0.0.1:{port}"), user, pass }),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                bail!("rclone did not start");
            }
        }
    }

    /// Call an rc method. Past `timeout` the process is stopped (it is started again at the next call).
    pub fn call(&self, method: &str, body: Value, timeout: Duration) -> Result<Value> {
        let (base, user, pass) = self.ensure()?;
        let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(timeout)).http_status_as_error(false).build().into();
        let auth = format!("Basic {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("{user}:{pass}")));
        let resp = match agent
            .post(&format!("{base}/{method}"))
            .header("Authorization", &auth)
            .header("Content-Type", "application/json")
            .send(&serde_json::to_vec(&body)?[..])
        {
            Ok(r) => r,
            Err(ureq::Error::Timeout(_)) => {
                self.stop();
                bail!("Proton Drive did not answer within {} s (rclone was restarted)", timeout.as_secs());
            }
            Err(e) => {
                self.stop();
                bail!("rclone stopped answering ({e}); it will be started again");
            }
        };
        let status = resp.status().as_u16();
        let text = resp.into_body().read_to_string().unwrap_or_default();
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if status < 400 {
            return Ok(v);
        }
        let msg = v.get("error").and_then(Value::as_str).unwrap_or("unknown error").to_string();
        Err(classify(status, &msg))
    }
}

fn set_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
}

/// rclone's error, as a missing object, a permanent problem (explained) or a transient one.
pub fn classify(status: u16, msg: &str) -> anyhow::Error {
    let low = msg.to_lowercase();
    if status == 404 || low.contains("object not found") || low.contains("directory not found") {
        return anyhow!(NotFound(msg.to_string()));
    }
    // match status codes as rclone and Proton write them: object names are hexadecimal and can contain "401" or "429"
    if low.contains("status=429") || low.contains("429 too many") || low.contains("too many requests") {
        return anyhow!("Proton is limiting connections right now (too many requests): it will be tried again later");
    }
    if low.contains("couldn't initialize a new proton drive instance")
        || low.contains("couldn't decrypt")
        || low.contains("status=401")
        || low.contains("401 unauthorized")
    {
        return anyhow!(Permanent(format!("{}: connect Proton Drive again from the Providers tab", explain(msg))));
    }
    anyhow!("rclone: {msg}")
}

/// A login error in plain words.
pub fn explain(msg: &str) -> String {
    let low = msg.to_lowercase();
    if low.contains("status=429") || low.contains("429 post") || low.contains("too many requests") {
        "Proton is limiting logins right now (too many attempts): try again in an hour".into()
    } else if low.contains("2fa") || low.contains("two-factor") || low.contains("totp") {
        "Proton asks for the two-factor code (or it was wrong or expired): enter the current code".into()
    } else if low.contains("8002") || low.contains("incorrect login credentials") || low.contains("password is incorrect") {
        "Proton refused the e-mail or the password".into()
    } else if low.contains("mailbox") || low.contains("keyring") || low.contains("unlock") {
        "Proton could not unlock the account keys: if it uses two passwords, enter the mailbox password".into()
    } else if low.contains("9001") || low.contains("human verification") || low.contains("captcha") {
        "Proton wants a human verification (captcha) for this login: log in once at proton.me from the same network, then try again".into()
    } else {
        format!("Proton Drive: {msg}")
    }
}

// ------------------------------------------------------------------------------------------------ connection

/// Storage of the account, from rclone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub used: u64,
    pub total: u64,
}

fn usage(rcd: &Rcd, fs: &str, timeout: Duration) -> Result<Usage> {
    match rcd.call("operations/about", json!({ "fs": fs }), timeout) {
        Ok(v) => Ok(Usage { used: v.get("used").and_then(Value::as_u64).unwrap_or(0), total: v.get("total").and_then(Value::as_u64).unwrap_or(0) }),
        // a backend without quotas still has to list its root
        Err(e) if format!("{e:#}").contains("doesn't support about") => {
            rcd.call("operations/list", json!({ "fs": fs, "remote": "" }), timeout)?;
            Ok(Usage::default())
        }
        Err(e) => Err(e),
    }
}

/// Create the remote `proton` in a new config file and log in once; the given secrets are then erased from the file
/// and the session must work without them, or the account is refused. `kind` is `protondrive` (tests use `local`).
pub fn connect(config: &Path, cache: &Path, kind: &str, params: &[(&str, &str)], secrets: &[&str]) -> Result<Usage> {
    if config.exists() {
        std::fs::remove_file(config)?;
    }
    let rcd = Rcd::shared(config, cache);
    let result = (|| {
        let parameters: serde_json::Map<String, Value> = params.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.to_string(), json!(v))).collect();
        rcd.call(
            "config/create",
            json!({ "name": REMOTE, "type": kind, "parameters": parameters, "opt": { "obscure": true, "nonInteractive": true } }),
            LOGIN_TIMEOUT,
        )?;
        let fs = format!("{REMOTE}:");
        usage(&rcd, &fs, LOGIN_TIMEOUT).map_err(|e| anyhow!(Permanent(explain(&format!("{e:#}")))))?;
        // the session is saved: forget the password (and the one-time code), then prove it still works
        let erase: serde_json::Map<String, Value> = secrets.iter().map(|k| (k.to_string(), json!(""))).collect();
        rcd.call("config/update", json!({ "name": REMOTE, "parameters": erase, "opt": { "nonInteractive": true } }), LOGIN_TIMEOUT)?;
        rcd.call("fscache/clear", json!({}), LOGIN_TIMEOUT)?;
        let u = usage(&rcd, &fs, LOGIN_TIMEOUT)
            .map_err(|e| anyhow!(Permanent(format!("Proton Drive did not keep the session without the password ({e:#}); nothing was saved"))))?;
        let text = std::fs::read_to_string(config).unwrap_or_default();
        for (k, v) in params {
            if secrets.contains(k) && !v.is_empty() {
                // rclone stores passwords obscured, not in clear: look for the key with a value
                let kept = text.lines().any(|l| l.split_once('=').is_some_and(|(a, b)| a.trim() == *k && !b.trim().is_empty()));
                if kept {
                    bail!("rclone kept the {k} in its configuration; nothing was saved");
                }
            }
        }
        Ok(u)
    })();
    if result.is_err() {
        rcd.stop();
        let _ = std::fs::remove_file(config);
    }
    result
}

/// Log in to Proton Drive: e-mail, password, optional 2FA code and mailbox password (accounts with two passwords).
pub fn connect_proton(config: &Path, cache: &Path, username: &str, password: &str, code: &str, mailbox_password: &str) -> Result<Usage> {
    if username.trim().is_empty() || password.is_empty() {
        bail!(Permanent("enter the e-mail and the password of the Proton account".into()));
    }
    let code: String = code.chars().filter(char::is_ascii_digit).collect();
    connect(
        config,
        cache,
        "protondrive",
        &[
            ("username", username.trim()),
            ("password", password),
            ("2fa", &code),
            ("mailbox_password", mailbox_password),
            // an interrupted upload leaves a draft that would block the next attempt
            ("replace_existing_draft", "true"),
        ],
        &["password", "2fa", "mailbox_password"],
    )
}

// ------------------------------------------------------------------------------------------------ backend

/// A folder of an rclone remote (Proton Drive in the app).
pub struct Rclone {
    rcd: Arc<Rcd>,
    fs: String,
    root: String,
    label: String,
    tmp: PathBuf,
    timeout: Duration,
}

impl Rclone {
    /// `fs` is the remote (`proton:`), `root` the folder in it, `tmp` a local folder for transfers.
    pub fn new(rcd: Arc<Rcd>, fs: &str, root: &str, label: &str, tmp: &Path) -> Result<Self> {
        let root = root.trim().trim_matches('/').to_string();
        if root.split('/').any(|p| p.is_empty() || p == "." || p == "..") {
            bail!(Permanent(format!("invalid folder {root:?}")));
        }
        std::fs::create_dir_all(tmp)?;
        Ok(Self { rcd, fs: fs.to_string(), root, label: label.to_string(), tmp: tmp.to_path_buf(), timeout: CALL_TIMEOUT })
    }

    /// Time limit of each call (tests shorten it).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn remote(&self, path: &str) -> String {
        if path.is_empty() { self.root.clone() } else { format!("{}/{}", self.root, path.trim_matches('/')) }
    }

    fn tmp_file(&self) -> PathBuf {
        self.tmp.join(format!(".bkp-{}", random_hex(12)))
    }

    /// Copy an object into a local file and read it.
    fn download(&self, path: &str) -> Result<Vec<u8>> {
        let local = self.tmp_file();
        let name = local.file_name().unwrap().to_string_lossy().to_string();
        let r = self.rcd.call(
            "operations/copyfile",
            json!({ "srcFs": self.fs, "srcRemote": self.remote(path), "dstFs": self.tmp.to_string_lossy(), "dstRemote": name, "_config": { "NoCheckDest": true } }),
            self.timeout,
        );
        let data = r.and_then(|_| std::fs::read(&local).context("rclone did not write the downloaded file"));
        let _ = std::fs::remove_file(&local);
        data
    }
}

impl Rclone {
    /// A client to browse the remote from its root (no backup folder).
    pub fn browser(rcd: Arc<Rcd>, fs: &str, label: &str, tmp: &Path) -> Self {
        Self { rcd, fs: fs.to_string(), root: String::new(), label: label.to_string(), tmp: tmp.to_path_buf(), timeout: CALL_TIMEOUT }
    }
}

impl super::Folders for Rclone {
    fn browse(&self, path: &str) -> Result<super::FolderListing> {
        let p = super::folder_path(path)?;
        let remote = if self.root.is_empty() {
            p
        } else if p.is_empty() {
            self.root.clone()
        } else {
            format!("{}/{p}", self.root)
        };
        let v = match self.rcd.call(
            "operations/list",
            json!({ "fs": self.fs, "remote": remote, "opt": { "noModTime": true, "noMimeType": true } }),
            self.timeout,
        ) {
            Ok(v) => v,
            Err(e) if super::is_not_found(&e) => return Ok(super::FolderListing::default()),
            Err(e) => return Err(e),
        };
        let mut out = super::FolderListing { exists: true, ..Default::default() };
        for i in v.get("list").and_then(Value::as_array).into_iter().flatten() {
            let Some(name) = i.get("Name").and_then(Value::as_str) else { continue };
            if i.get("IsDir").and_then(Value::as_bool).unwrap_or(false) { out.dirs.push(name.to_string()) } else { out.files.push(name.to_string()) }
        }
        out.dirs.sort();
        out.files.sort();
        Ok(out)
    }

    fn create_folder(&self, path: &str) -> Result<()> {
        let p = super::folder_path(path)?;
        if p.is_empty() {
            return Ok(());
        }
        let remote = if self.root.is_empty() { p } else { format!("{}/{p}", self.root) };
        self.rcd.call("operations/mkdir", json!({ "fs": self.fs, "remote": remote }), self.timeout).map(|_| ())
    }
}

impl Backend for Rclone {
    fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        let local = self.tmp_file();
        let name = local.file_name().unwrap().to_string_lossy().to_string();
        std::fs::write(&local, data)?;
        let r = self.rcd.call(
            "operations/copyfile",
            json!({ "srcFs": self.tmp.to_string_lossy(), "srcRemote": name, "dstFs": self.fs, "dstRemote": self.remote(path), "_config": { "NoCheckDest": true } }),
            self.timeout,
        );
        let _ = std::fs::remove_file(&local);
        r?;
        // read it back: the Proton client is unofficial, so trust only what comes back
        let back = self.download(path).with_context(|| format!("cannot read back {path} after the upload"))?;
        if Sha256::digest(&back) != Sha256::digest(data) {
            let _ = self.delete(path);
            bail!("the copy of {path} on {} differs from what was sent: it was removed and will be sent again", self.label);
        }
        Ok(())
    }

    fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.download(path)
    }

    fn list(&self, dir: &str) -> Result<Vec<String>> {
        let v = match self.rcd.call(
            "operations/list",
            json!({ "fs": self.fs, "remote": self.remote(dir), "opt": { "filesOnly": true, "noModTime": true, "noMimeType": true } }),
            self.timeout,
        ) {
            Ok(v) => v,
            Err(e) if super::is_not_found(&e) => return Ok(vec![]),
            Err(e) => return Err(e),
        };
        let mut out: Vec<String> = v
            .get("list")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|i| i.get("Name").and_then(Value::as_str)).filter(|n| !n.starts_with('.')).map(String::from).collect())
            .unwrap_or_default();
        out.sort();
        out.dedup();
        Ok(out)
    }

    fn stat(&self, path: &str) -> Result<Option<u64>> {
        let v = match self.rcd.call("operations/stat", json!({ "fs": self.fs, "remote": self.remote(path) }), self.timeout) {
            Ok(v) => v,
            Err(e) if super::is_not_found(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        match v.get("item") {
            Some(i) if i.is_object() && !i.get("IsDir").and_then(Value::as_bool).unwrap_or(false) => Ok(i.get("Size").and_then(Value::as_u64)),
            _ => Ok(None),
        }
    }

    fn delete(&self, path: &str) -> Result<()> {
        match self.rcd.call("operations/deletefile", json!({ "fs": self.fs, "remote": self.remote(path) }), self.timeout) {
            Ok(_) => Ok(()),
            Err(e) if super::is_not_found(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn describe(&self) -> String {
        format!("{} /{}", self.label, self.root)
    }
}
