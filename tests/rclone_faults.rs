//! The rclone backend against a fake rclone (an rc server in the test) that damages uploads, fails or hangs: what
//! real Proton Drive trouble looks like to Backupator. A separate test binary: it points BACKUPATOR_RCLONE at a script.
mod common;

use axum::Router;
use axum::extract::{Json, Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use backupator::backend::rclone::{Rcd, Rclone};
use backupator::backend::{Backend, Retry, is_not_found};
use backupator::backup::{BackupOptions, backup};
use backupator::check::check;
use backupator::crypto::MasterKey;
use backupator::progress::Monitor;
use backupator::repo::Repo;
use backupator::restore::{RestoreOptions, restore};
use common::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

#[derive(Default)]
struct Fake {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    /// The next N uploads are stored damaged.
    corrupt_uploads: AtomicU64,
    /// The next N calls fail with a server error.
    fail_calls: AtomicU64,
    /// The next N calls never answer.
    hang_calls: AtomicU64,
    uploads: AtomicU64,
}

fn err(status: u16, msg: &str) -> Response {
    (StatusCode::from_u16(status).unwrap(), axum::Json(json!({ "error": msg, "status": status }))).into_response()
}

async fn rc(State(f): State<Arc<Fake>>, AxPath(method): AxPath<String>, Json(b): Json<Value>) -> Response {
    if f.hang_calls.load(Ordering::SeqCst) > 0 {
        f.hang_calls.fetch_sub(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
    if f.fail_calls.load(Ordering::SeqCst) > 0 {
        f.fail_calls.fetch_sub(1, Ordering::SeqCst);
        return err(500, "proton drive: 503 Service Unavailable");
    }
    let s = |k: &str| b.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let key = |fs: &str, remote: &str| format!("{}/{}", fs.trim_start_matches("proton:"), remote);
    match method.as_str() {
        "rc/noop" => axum::Json(json!({})).into_response(),
        "operations/copyfile" if s("dstFs").starts_with("proton:") => {
            let data = std::fs::read(std::path::Path::new(&s("srcFs")).join(s("srcRemote"))).unwrap();
            let mut data = data;
            if f.corrupt_uploads.load(Ordering::SeqCst) > 0 && !data.is_empty() {
                f.corrupt_uploads.fetch_sub(1, Ordering::SeqCst);
                let i = data.len() / 2;
                data[i] ^= 1;
            }
            f.uploads.fetch_add(1, Ordering::SeqCst);
            f.files.lock().unwrap().insert(key(&s("dstFs"), &s("dstRemote")), data);
            axum::Json(json!({})).into_response()
        }
        "operations/copyfile" => match f.files.lock().unwrap().get(&key(&s("srcFs"), &s("srcRemote"))) {
            Some(d) => {
                std::fs::write(std::path::Path::new(&s("dstFs")).join(s("dstRemote")), d).unwrap();
                axum::Json(json!({})).into_response()
            }
            None => err(404, "object not found"),
        },
        "operations/stat" => {
            let files = f.files.lock().unwrap();
            let item = files.get(&key(&s("fs"), &s("remote"))).map(|d| json!({ "Size": d.len(), "IsDir": false }));
            axum::Json(json!({ "item": item })).into_response()
        }
        "operations/list" => {
            let prefix = format!("{}/", key(&s("fs"), &s("remote")));
            let files = f.files.lock().unwrap();
            let list: Vec<Value> =
                files.keys().filter_map(|k| k.strip_prefix(&prefix)).filter(|rest| !rest.contains('/')).map(|n| json!({ "Name": n, "IsDir": false })).collect();
            if list.is_empty() { err(404, "error in ListJSON: directory not found") } else { axum::Json(json!({ "list": list })).into_response() }
        }
        "operations/deletefile" => match f.files.lock().unwrap().remove(&key(&s("fs"), &s("remote"))) {
            Some(_) => axum::Json(json!({})).into_response(),
            None => err(404, "object not found"),
        },
        _ => err(404, "couldn't find method"),
    }
}

/// One fake server for this test binary; BACKUPATOR_RCLONE points at a script that announces its port.
fn fake() -> Arc<Fake> {
    static INIT: Once = Once::new();
    static FAKE: Mutex<Option<Arc<Fake>>> = Mutex::new(None);
    INIT.call_once(|| {
        let f = Arc::new(Fake::default());
        let (tx, rx) = std::sync::mpsc::channel();
        let f2 = f.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
            rt.block_on(async move {
                let app = Router::new().route("/{*method}", post(rc)).with_state(f2);
                let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(l.local_addr().unwrap().port()).unwrap();
                axum::serve(l, app).await.unwrap();
            });
        });
        let port = rx.recv().unwrap();
        let dir = std::env::temp_dir().join(format!("bkp-fake-rclone-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("rclone");
        std::fs::write(&script, format!("#!/bin/sh\necho \"NOTICE: Serving remote control on http://127.0.0.1:{port}/\" >&2\nexec sleep 3600\n")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        unsafe { std::env::set_var("BACKUPATOR_RCLONE", &script) };
        *FAKE.lock().unwrap() = Some(f);
    });
    FAKE.lock().unwrap().clone().unwrap()
}

fn backend(t: &std::path::Path, root: &str) -> Rclone {
    let rcd = Rcd::shared(&t.join("acct.conf"), &t.join("cache"));
    Rclone::new(rcd, "proton:", root, "Proton Drive", &t.join("tmp")).unwrap()
}

/// The tests share one fake: run them one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn a_damaged_upload_is_detected_removed_and_sent_again() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let f = fake();
    let t = tempfile::tempdir().unwrap();
    let b = backend(t.path(), "Damaged");
    let data = Rng::new(1).bytes(50_000);
    f.corrupt_uploads.store(1, Ordering::SeqCst);
    let e = b.put("data/x", &data).unwrap_err();
    assert!(format!("{e:#}").contains("differs from what was sent"), "{e:#}");
    assert_eq!(b.stat("data/x").unwrap(), None, "the damaged copy is removed");
    // through the retry layer the upload succeeds, and what is stored is exactly what was sent
    f.corrupt_uploads.store(2, Ordering::SeqCst);
    Retry::with(backend(t.path(), "Damaged"), 5, Duration::from_millis(5)).put("data/x", &data).unwrap();
    assert_eq!(b.get("data/x").unwrap(), data);
    assert_eq!(f.files.lock().unwrap().get("/Damaged/data/x").unwrap(), &data);
}

#[test]
fn a_call_that_hangs_is_cut_and_rclone_restarted() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let f = fake();
    let t = tempfile::tempdir().unwrap();
    let b = backend(t.path(), "Hang").with_timeout(Duration::from_millis(800));
    b.put("x", b"1").unwrap();
    let rcd = Rcd::shared(&t.path().join("acct.conf"), &t.path().join("cache"));
    let pid = rcd.pid().unwrap();
    f.hang_calls.store(1, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let e = b.get("x").unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(format!("{e:#}").contains("did not answer"), "{e:#}");
    assert_eq!(rcd.pid(), None, "the stuck process was stopped");
    assert_eq!(b.get("x").unwrap(), b"1", "a new process answers");
    assert_ne!(rcd.pid().unwrap(), pid);
    // server errors are transient: the retry layer gets through
    f.fail_calls.store(2, Ordering::SeqCst);
    assert_eq!(Retry::with(backend(t.path(), "Hang"), 4, Duration::from_millis(5)).get("x").unwrap(), b"1");
    assert!(is_not_found(&b.get("missing").unwrap_err()));
}

#[test]
fn backup_and_restore_with_damaged_uploads_and_failures() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let f = fake();
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(31));
    write(&src, "big.bin", &Rng::new(32).bytes(2_000_000));
    let key = MasterKey::generate();
    let mk = |root: &str| -> Arc<dyn Backend> { Arc::new(Retry::with(backend(t.path(), root), 8, Duration::from_millis(5))) };
    let repo = Repo::open_or_init(mk("Backupator/NAS"), key.clone(), Some(&t.path().join("cache-repo"))).unwrap();
    f.corrupt_uploads.store(4, Ordering::SeqCst);
    f.fail_calls.store(3, Ordering::SeqCst);
    let opts = BackupOptions { job: "nas".into(), pack_size: 300_000, upload_threads: 3, ..Default::default() };
    backup(&repo, &src, &opts, &Monitor::new()).unwrap();
    assert_eq!(f.corrupt_uploads.load(Ordering::SeqCst), 0, "all the damage was injected");
    let repo2 = Repo::open(mk("Backupator/NAS"), key, None).unwrap();
    let snaps = repo2.list_snapshots().unwrap();
    let target = t.path().join("restored");
    restore(&repo2, &snaps[0], &target, &RestoreOptions::default(), &Monitor::new()).unwrap();
    assert_same_tree(&src, &target);
    let c = check(&repo2, true, &Monitor::new()).unwrap();
    assert!(c.ok(), "{:?}", c.errors);
}
