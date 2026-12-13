//! The rclone-based backend (Proton Drive in the app) against a real `rclone rcd`, with a local remote standing in
//! for Proton: the same remote-control calls, the same process handling, the same connection steps (login, secrets
//! erased, session checked without them). Needs `rclone` on the PATH (or BACKUPATOR_RCLONE).
mod common;

use backupator::backend::rclone::{self, REMOTE, Rcd, Rclone};
use backupator::backend::{Backend, Retry, is_not_found, self_test};
use backupator::backup::{BackupOptions, backup};
use backupator::check::check;
use backupator::crypto::MasterKey;
use backupator::progress::Monitor;
use backupator::repo::Repo;
use backupator::restore::{RestoreOptions, restore};
use common::*;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// A config with one local remote named like the Proton one, its store folder, and the backend on it.
struct Setup {
    _t: tempfile::TempDir,
    config: std::path::PathBuf,
    cache: std::path::PathBuf,
    store: std::path::PathBuf,
    tmp: std::path::PathBuf,
}

fn setup() -> Setup {
    let t = tempfile::tempdir().unwrap();
    let config = t.path().join("data/proton/acct.conf");
    let cache = t.path().join("data/cache/rclone");
    let store = t.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(&config, format!("[{REMOTE}]\ntype = local\n")).unwrap();
    let tmp = t.path().join("data/cache/rclone-tmp");
    Setup { config, cache, store, tmp, _t: t }
}

impl Setup {
    fn rcd(&self) -> Arc<Rcd> {
        Rcd::shared(&self.config, &self.cache)
    }
    fn backend(&self, root: &str) -> Rclone {
        Rclone::new(self.rcd(), &format!("{REMOTE}:{}", self.store.display()), root, "Proton Drive", &self.tmp).unwrap()
    }
    fn file(&self, rel: &str) -> std::path::PathBuf {
        self.store.join(rel)
    }
}

#[test]
fn basic_operations_and_self_test() {
    let s = setup();
    let b = s.backend("/Backupator/NAS/");
    assert_eq!(b.describe(), "Proton Drive /Backupator/NAS");
    assert!(b.list("").unwrap().is_empty(), "a missing folder lists as empty");
    assert_eq!(b.stat("data/ab/x").unwrap(), None);
    assert!(is_not_found(&b.get("data/ab/x").unwrap_err()));
    b.delete("data/ab/x").unwrap();
    let blob = Rng::new(3).bytes(3_000_000);
    b.put("data/ab/x", &blob).unwrap();
    b.put("data/ab/.hidden", b"h").unwrap();
    b.put("data/ab/y", b"").unwrap();
    assert_eq!(std::fs::read(s.file("Backupator/NAS/data/ab/x")).unwrap(), blob);
    assert_eq!(b.get("data/ab/x").unwrap(), blob);
    assert_eq!(b.stat("data/ab/x").unwrap(), Some(blob.len() as u64));
    assert_eq!(b.stat("data/ab").unwrap(), None, "a folder is not an object");
    assert_eq!(b.list("data/ab").unwrap(), vec!["x", "y"]);
    assert!(b.list("data").unwrap().is_empty(), "folders are not listed as objects");
    b.delete("data/ab/x").unwrap();
    assert_eq!(b.stat("data/ab/x").unwrap(), None);
    self_test(&b).unwrap();
    assert!(Rclone::new(s.rcd(), "proton:", "a/../b", "x", &s.tmp).is_err());
    assert!(Rclone::new(s.rcd(), "proton:", "/", "x", &s.tmp).is_err());
    // no transfer file is left behind
    assert_eq!(std::fs::read_dir(&s.tmp).unwrap().count(), 0);
}

#[test]
fn uploading_again_replaces_a_damaged_copy() {
    let s = setup();
    let b = s.backend("B");
    let data = Rng::new(5).bytes(100_000);
    b.put("data/p1", &data).unwrap();
    let f = s.file("B/data/p1");
    let mtime = std::fs::metadata(&f).unwrap().modified().unwrap();
    let mut bad = data.clone();
    bad[500] ^= 1;
    std::fs::write(&f, &bad).unwrap();
    std::fs::File::options().write(true).open(&f).unwrap().set_modified(mtime).unwrap();
    b.put("data/p1", &data).unwrap();
    assert_eq!(std::fs::read(&f).unwrap(), data);
}

#[test]
fn one_process_per_account_restarted_when_it_dies() {
    let s = setup();
    let (a, b) = (s.rcd(), s.rcd());
    assert!(Arc::ptr_eq(&a, &b), "two users of one account share the process");
    let other = Rcd::shared(&s.config.with_file_name("other.conf"), &s.cache);
    assert!(!Arc::ptr_eq(&a, &other));
    let be = s.backend("R");
    be.put("x", b"1").unwrap();
    let pid = a.pid().unwrap();
    unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    std::thread::sleep(Duration::from_millis(200));
    // the first call notices it is gone; the retry layer tries again with a new process
    let r = Retry::with(s.backend("R"), 4, Duration::from_millis(10));
    assert_eq!(r.get("x").unwrap(), b"1");
    assert_ne!(a.pid().unwrap(), pid);
    // the credentials of the remote control are not on the command line
    let cmdline = std::fs::read(format!("/proc/{}/cmdline", a.pid().unwrap())).unwrap();
    let cmdline = String::from_utf8_lossy(&cmdline).replace('\0', " ");
    assert!(cmdline.contains("--rc-addr 127.0.0.1:0") && !cmdline.contains("rc-pass"), "{cmdline}");
    a.stop();
    assert_eq!(a.pid(), None);
    // config and its folder are private
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&s.config).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(s.config.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
}

#[test]
fn the_remote_control_refuses_calls_without_its_credentials() {
    let s = setup();
    let rcd = s.rcd();
    rcd.call("rc/noop", serde_json::json!({}), Duration::from_secs(10)).unwrap();
    let pid = rcd.pid().unwrap();
    // find the port rclone listens on, from /proc, and call it without credentials
    let inode_ports = std::fs::read_to_string("/proc/net/tcp").unwrap();
    let fds: Vec<String> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .filter_map(|e| std::fs::read_link(e.unwrap().path()).ok())
        .map(|p| p.to_string_lossy().to_string())
        .filter_map(|p| p.strip_prefix("socket:[").map(|x| x.trim_end_matches(']').to_string()))
        .collect();
    let port = inode_ports
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .find(|f| f[3] == "0A" && fds.contains(&f[9].to_string()) && f[1].starts_with("0100007F"))
        .map(|f| u16::from_str_radix(f[1].split(':').nth(1).unwrap(), 16).unwrap())
        .expect("rclone listens on 127.0.0.1");
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let r = agent.post(&format!("http://127.0.0.1:{port}/config/dump")).send(&b"{}"[..]).unwrap();
    assert_eq!(r.status().as_u16(), 401);
}

#[test]
fn connecting_erases_the_password_and_keeps_only_a_working_session() {
    let s = setup();
    std::fs::remove_file(&s.config).unwrap();
    let u =
        rclone::connect(&s.config, &s.cache, "local", &[("password", "hunter2-secret"), ("2fa", "123456"), ("links", "false")], &["password", "2fa"]).unwrap();
    assert!(u.total > 0);
    let text = std::fs::read_to_string(&s.config).unwrap();
    assert!(!text.contains("hunter2") && !text.contains("123456"), "{text}");
    assert!(text.contains("type = local"), "{text}");
    // the account works from the saved config
    let b = s.backend("C");
    b.put("x", b"ok").unwrap();
    assert_eq!(b.get("x").unwrap(), b"ok");

    // a failed connection leaves nothing behind
    let bad = s.config.with_file_name("bad.conf");
    let e = rclone::connect(&bad, &s.cache, "no-such-backend", &[("password", "pw")], &["password"]).unwrap_err();
    assert!(!bad.exists(), "{e:#}");
    assert!(rclone::connect_proton(&bad, &s.cache, "", "pw", "", "").is_err());
    assert!(rclone::connect_proton(&bad, &s.cache, "me@proton.me", "", "", "").is_err());
}

#[test]
fn login_errors_in_plain_words() {
    assert!(rclone::explain("429 POST https://drive-api.proton.me/auth/v4: too many requests").contains("try again in an hour"));
    assert!(rclone::explain("Incorrect login credentials. Please try again. (Code=8002, Status=422)").contains("e-mail or the password"));
    assert!(rclone::explain("2FA code required").contains("two-factor"));
    assert!(rclone::explain("Human verification required (Code=9001)").contains("captcha"));
}

fn run_backup(repo: &Repo, src: &Path, threads: usize) -> backupator::repo::Snapshot {
    let opts = BackupOptions { job: "nas".into(), pack_size: 400_000, upload_threads: threads, ..Default::default() };
    backup(repo, src, &opts, &Monitor::new()).unwrap()
}

#[test]
fn backup_and_restore_through_rclone_with_the_process_killed_midway() {
    let s = setup();
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(23));
    write(&src, "big.bin", &Rng::new(24).bytes(8_000_000));
    let key = MasterKey::generate();
    let backend: Arc<dyn Backend> = Arc::new(Retry::with(s.backend("Backupator/NAS"), 6, Duration::from_millis(20)));
    let repo = Repo::open_or_init(backend, key.clone(), Some(&t.path().join("cache"))).unwrap();
    // kill rclone again and again while the backup runs
    let rcd = s.rcd();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let killer = {
        let (rcd, done) = (rcd.clone(), done.clone());
        std::thread::spawn(move || {
            let mut kills = 0;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(150));
                if let Some(pid) = rcd.pid() {
                    unsafe { libc::kill(pid as i32, libc::SIGKILL) };
                    kills += 1;
                }
            }
            kills
        })
    };
    run_backup(&repo, &src, 3);
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    let kills = killer.join().unwrap();
    assert!(kills >= 2, "rclone was killed {kills} times during the backup");
    let again = run_backup(&repo, &src, 3);
    assert_eq!(again.stats.packs, 0, "incremental: nothing new");

    // restore elsewhere, with a new client and no cache
    let backend2: Arc<dyn Backend> = Arc::new(Retry::with(s.backend("/Backupator/NAS"), 6, Duration::from_millis(20)));
    let repo2 = Repo::open(backend2, key, None).unwrap();
    let snaps = repo2.list_snapshots().unwrap();
    assert_eq!(snaps.len(), 2);
    let target = t.path().join("restored");
    restore(&repo2, &snaps[0], &target, &RestoreOptions::default(), &Monitor::new()).unwrap();
    assert_same_tree(&src, &target);
    let c = check(&repo2, true, &Monitor::new()).unwrap();
    assert!(c.ok(), "{:?}", c.errors);

    // damage at the destination is found by the deep check
    let pack =
        walk_files(&s.file("Backupator/NAS")).into_iter().find(|p| p.to_string_lossy().contains("/packs/") || p.to_string_lossy().contains("/data/")).unwrap();
    let mut bytes = std::fs::read(&pack).unwrap();
    let i = bytes.len() / 2;
    bytes[i] ^= 0x20;
    std::fs::write(&pack, bytes).unwrap();
    let c = check(&repo2, true, &Monitor::new()).unwrap();
    assert!(!c.ok(), "a damaged pack must be reported");
}

fn walk_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() { out.extend(walk_files(&p)) } else { out.push(p) }
    }
    out.sort();
    out
}

#[test]
fn rclone_outlives_the_thread_that_started_it() {
    let s = setup();
    let rcd = s.rcd();
    let r2 = rcd.clone();
    std::thread::spawn(move || r2.call("rc/noop", serde_json::json!({}), Duration::from_secs(10)).unwrap()).join().unwrap();
    let pid = rcd.pid().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    rcd.call("rc/noop", serde_json::json!({}), Duration::from_secs(10)).unwrap();
    assert_eq!(rcd.pid(), Some(pid), "the same process still answers");
}

#[test]
fn errors_are_sorted_without_being_fooled_by_object_names() {
    use backupator::backend::is_permanent;
    // a transient failure on an object whose name contains 401 or 429 stays transient (it is retried)
    let e = rclone::classify(500, "failed to copy packs/40/401abc429def: connection reset by peer");
    assert!(!is_permanent(&e) && !is_not_found(&e), "{e:#}");
    assert!(!format!("{e:#}").contains("connect Proton Drive again"));
    let e = rclone::classify(500, "couldn't initialize a new proton drive instance: 401 Unauthorized");
    assert!(is_permanent(&e) && format!("{e:#}").contains("connect Proton Drive again"), "{e:#}");
    let e = rclone::classify(500, "POST https://drive-api.proton.me/x: too many requests (Code=2011, Status=429)");
    assert!(!is_permanent(&e) && format!("{e:#}").contains("limiting"), "{e:#}");
    assert!(is_not_found(&rclone::classify(404, "object not found")));
    assert!(rclone::explain("Human verification (Code=9001)").contains("captcha"));
    assert!(!rclone::explain("failed on packs/40/401abc").contains("hour"));
}

#[test]
fn browse_and_create_folders() {
    use backupator::backend::Folders;
    let s = setup();
    let fs = format!("{REMOTE}:{}", s.store.display());
    let b = Rclone::browser(s.rcd(), &fs, "Proton Drive", &s.tmp);
    assert!(b.browse("").unwrap().exists);
    assert!(!b.browse("Backupator/Photos").unwrap().exists);
    b.create_folder("/Backupator/Photos/").unwrap();
    b.create_folder("Backupator/Photos").unwrap();
    b.create_folder("Backupator/Docs").unwrap();
    assert!(s.file("Backupator/Photos").is_dir());
    assert_eq!(b.browse("Backupator").unwrap().dirs, vec!["Docs", "Photos"]);
    let repo_backend: Arc<dyn Backend> = Arc::new(s.backend("Backupator/Photos"));
    Repo::open_or_init(repo_backend, MasterKey::generate(), None).unwrap();
    assert!(b.browse("Backupator/Photos").unwrap().has_backup());
    assert!(!b.browse("Backupator").unwrap().has_backup());
    assert!(b.browse("Backupator/..").is_err());
}
