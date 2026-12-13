//! The pCloud client against a fake pCloud server speaking the same HTTP API, with failures injected.

mod common;

use backupator::backend::pcloud::{self, Credentials, PCloud, TokenKind};
use backupator::backend::{Backend, Retry, is_not_found, is_permanent, self_test};
use backupator::backup::{BackupOptions, backup};
use backupator::check::check;
use backupator::crypto::MasterKey;
use backupator::progress::Monitor;
use backupator::repo::Repo;
use backupator::restore::{RestoreOptions, restore};
use common::fake_pcloud::{self, PASSWORD, TOKEN, USER};
use common::*;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

fn creds(api: &str) -> Credentials {
    Credentials { api: api.to_string(), token: TOKEN.into(), kind: TokenKind::Auth }
}

#[test]
fn login_with_password_over_post_never_in_the_url() {
    let (f, api) = fake_pcloud::start();
    let c = pcloud::login(Some(&api), USER, PASSWORD).unwrap();
    assert_eq!(c.token, TOKEN);
    // e-mail is case-insensitive for pCloud
    assert!(pcloud::login(Some(&api), &USER.to_uppercase(), PASSWORD).is_ok());
    let e = pcloud::login(Some(&api), USER, "wrong").unwrap_err();
    assert!(is_permanent(&e), "{e:#}");
    assert!(format!("{e:#}").contains("wrong e-mail or password"), "{e:#}");
    assert_eq!(f.logins.load(Ordering::SeqCst), 3, "the login is a POST");
    assert_eq!(f.password_in_url.load(Ordering::SeqCst), 0, "the password must never be put in a URL");
    let (email, _, quota) = pcloud::account_info(&c).unwrap();
    assert_eq!(email, USER);
    assert!(quota > 0);
    let bad = Credentials { token: "nope".into(), ..c };
    assert!(is_permanent(&pcloud::account_info(&bad).unwrap_err()));
}

#[test]
fn basic_operations_and_self_test() {
    let (f, api) = fake_pcloud::start();
    let b = PCloud::new(creds(&api), "/Backupator/Test").unwrap();
    assert!(b.list("packs/ab").unwrap().is_empty(), "missing folder lists as empty");
    b.put("packs/ab/abcdef", b"hello").unwrap();
    assert!(f.dirs.lock().unwrap().contains("/Backupator/Test/packs/ab"), "parent folders are created");
    assert_eq!(b.get("packs/ab/abcdef").unwrap(), b"hello");
    assert_eq!(b.list("packs/ab").unwrap(), vec!["abcdef".to_string()]);
    assert_eq!(b.stat("packs/ab/abcdef").unwrap(), Some(5));
    assert_eq!(b.stat("packs/ab/nothing").unwrap(), None);
    assert!(is_not_found(&b.get("packs/ab/nothing").unwrap_err()));
    b.delete("packs/ab/abcdef").unwrap();
    b.delete("packs/ab/abcdef").unwrap();
    self_test(&b).unwrap();
    assert!(b.describe().contains("/Backupator/Test"));
}

#[test]
fn damaged_upload_is_detected() {
    let (f, api) = fake_pcloud::start();
    let b = PCloud::new(creds(&api), "/r").unwrap();
    f.truncate_uploads.store(1, Ordering::SeqCst);
    let e = b.put("x/y", &vec![7u8; 10_000]).unwrap_err();
    assert!(format!("{e:#}").contains("stored"), "{e:#}");
    f.fail_uploads.store(1, Ordering::SeqCst);
    assert!(b.put("x/y", b"data").is_err());
    b.put("x/y", b"data").unwrap();
    assert_eq!(b.get("x/y").unwrap(), b"data");
}

#[test]
fn backup_and_restore_through_pcloud_with_network_trouble() {
    let (f, api) = fake_pcloud::start();
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(77));
    let key = MasterKey::generate();
    let backend: Arc<dyn Backend> = Arc::new(Retry::with(PCloud::new(creds(&api), "/Backupator/NAS").unwrap(), 6, Duration::from_millis(5)));
    let repo = Repo::open_or_init(backend.clone(), key.clone(), Some(&t.path().join("cache"))).unwrap();

    // HTTP 500s, broken transfers and pCloud internal errors during the backup
    f.fail_uploads.store(3, Ordering::SeqCst);
    f.truncate_uploads.store(2, Ordering::SeqCst);
    f.api_errors.store(2, Ordering::SeqCst);
    let opts = BackupOptions { job: "nas".into(), pack_size: 500_000, upload_threads: 3, ..Default::default() };
    let s1 = backup(&repo, &src, &opts, &Monitor::new()).unwrap();
    assert!(s1.warnings.is_empty());
    // second run: incremental, nothing new
    let before = f.uploads.load(Ordering::SeqCst);
    let s2 = backup(&repo, &src, &opts, &Monitor::new()).unwrap();
    assert_eq!(s2.stats.packs, 0);
    assert!(f.uploads.load(Ordering::SeqCst) - before <= 3, "only index/tree/snapshot objects");

    // restore "elsewhere": new client from a password login, no cache; downloads fail or arrive damaged
    let c = pcloud::login(Some(&api), USER, PASSWORD).unwrap();
    let backend2: Arc<dyn Backend> = Arc::new(Retry::with(PCloud::new(c, "Backupator/NAS/").unwrap(), 6, Duration::from_millis(5)));
    let repo2 = Repo::open(backend2, key, None).unwrap();
    f.fail_downloads.store(3, Ordering::SeqCst);
    f.corrupt_downloads.store(2, Ordering::SeqCst);
    let target = t.path().join("restored");
    let snaps = repo2.list_snapshots().unwrap();
    assert_eq!(snaps.len(), 2);
    restore(&repo2, &snaps[0], &target, &RestoreOptions::default(), &Monitor::new()).unwrap();
    assert_same_tree(&src, &target);
    let c = check(&repo2, true, &Monitor::new()).unwrap();
    assert!(c.ok(), "{:?}", c.errors);
    // everything stored at pCloud is opaque
    for path in f.files.lock().unwrap().keys() {
        assert!(!path.contains("docs") && !path.contains("Photos"), "{path}");
    }
}

#[test]
fn restore_interrupted_by_pcloud_outage_resumes() {
    let (f, api) = fake_pcloud::start();
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(78));
    let key = MasterKey::generate();
    let backend: Arc<dyn Backend> = Arc::new(PCloud::new(creds(&api), "/b").unwrap());
    let repo = Repo::open_or_init(backend.clone(), key.clone(), None).unwrap();
    backup(&repo, &src, &BackupOptions { pack_size: 500_000, ..Default::default() }, &Monitor::new()).unwrap();
    let snap = repo.find_snapshot("latest").unwrap();
    let target = t.path().join("r");
    // no retry layer here: the outage stops the restore
    f.fail_downloads.store(1000, Ordering::SeqCst);
    let ok_before = f.downloads.load(Ordering::SeqCst);
    let _ = ok_before;
    f.fail_downloads.store(0, Ordering::SeqCst);
    // let a few packs through, then the outage
    let mon = Monitor::new();
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let f = f.clone();
        let flag = flag.clone();
        std::thread::spawn(move || {
            while f.downloads.load(Ordering::SeqCst) < 5 && !flag.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            f.fail_downloads.store(100_000, Ordering::SeqCst);
        });
    }
    let r = restore(&repo, &snap, &target, &RestoreOptions::default(), &mon);
    flag.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(20));
    f.fail_downloads.store(0, Ordering::SeqCst);
    if r.is_err() {
        restore(&repo, &snap, &target, &RestoreOptions::default(), &Monitor::new()).unwrap();
    }
    assert_same_tree(&src, &target);
}

#[test]
fn two_factor_login_with_a_code_a_recovery_code_or_an_sms() {
    let (f, api) = fake_pcloud::start();
    // the simple login explains instead of failing obscurely
    let e = pcloud::login(Some(&api), fake_pcloud::TFA_USER, fake_pcloud::PASSWORD).unwrap_err().to_string();
    assert!(e.contains("two-factor"), "{e}");
    let ch = match pcloud::login_start(Some(&api), fake_pcloud::TFA_USER, fake_pcloud::PASSWORD).unwrap() {
        pcloud::Login::NeedsCode(c) => c,
        pcloud::Login::Done(_) => panic!("a code must be asked"),
    };
    assert_eq!(ch.method, pcloud::TfaMethod::Sent);
    assert!(!ch.has_devices);
    // wrong code: clear message, the same challenge can be used again
    let e = pcloud::tfa_login(&ch, "000000", false).unwrap_err().to_string();
    assert!(e.contains("incorrect security code"), "{e}");
    // SMS
    let phone = pcloud::tfa_send_code(&ch, true).unwrap();
    assert_eq!(phone.as_deref(), Some("+33 6*****78"));
    assert_eq!(f.sms_sent.load(Ordering::SeqCst), 1);
    // spaces typed by the user are ignored
    let c = pcloud::tfa_login(&ch, "123 456", false).unwrap();
    assert_eq!(c.token, fake_pcloud::TOKEN);
    assert_eq!(pcloud::account_info(&c).unwrap().0, fake_pcloud::USER);
    // recovery code
    let c = pcloud::tfa_login(&ch, fake_pcloud::TFA_RECOVERY, true).unwrap();
    assert_eq!(c.token, fake_pcloud::TOKEN);
    // an expired challenge
    let mut old = ch.clone();
    old.token = "expired".into();
    let e = pcloud::tfa_login(&old, fake_pcloud::TFA_CODE, false).unwrap_err().to_string();
    assert!(e.contains("expired"), "{e}");
    // accounts without 2FA still log in directly with login_start
    assert!(matches!(pcloud::login_start(Some(&api), fake_pcloud::USER, fake_pcloud::PASSWORD).unwrap(), pcloud::Login::Done(_)));
}

#[test]
fn browse_and_create_folders() {
    use backupator::backend::Folders;
    let (_f, api) = fake_pcloud::start();
    let p = PCloud::new(creds(&api), "/").unwrap();
    let root = p.browse("").unwrap();
    assert!(root.exists && !root.has_backup());
    assert_eq!(p.browse("/Backupator/Photos").unwrap(), Default::default(), "missing folder: exists = false");
    p.create_folder("/Backupator/Photos/").unwrap();
    p.create_folder("Backupator/Photos").unwrap();
    p.create_folder("Backupator/Docs").unwrap();
    assert_eq!(p.browse("").unwrap().dirs, vec!["Backupator"]);
    assert_eq!(p.browse("Backupator").unwrap().dirs, vec!["Docs", "Photos"]);
    assert!(p.browse("Backupator/Photos").unwrap().exists);
    // a backup there is recognised
    let b: Arc<dyn Backend> = Arc::new(PCloud::new(creds(&api), "/Backupator/Photos").unwrap());
    Repo::open_or_init(b, MasterKey::generate(), None).unwrap();
    assert!(p.browse("/Backupator/Photos").unwrap().has_backup());
    assert!(!p.browse("/Backupator").unwrap().has_backup());
    assert!(p.browse("Backupator/../etc").is_err());
    assert!(p.create_folder("a/./b").is_err());
}
