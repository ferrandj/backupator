//! Google Drive client against a fake Google Drive (same HTTP API as the real one): device login, token refresh,
//! folder resolution, uploads checked by checksum, duplicates, paging, faults, and a full backup ↔ restore.
mod common;

use backupator::backend::gdrive::{self, Credentials, DevicePoll, GDrive};
use backupator::backend::{Backend, Retry, is_not_found, is_permanent, self_test};
use backupator::backup::{BackupOptions, backup};
use backupator::check::check;
use backupator::crypto::MasterKey;
use backupator::progress::Monitor;
use backupator::repo::Repo;
use backupator::restore::{RestoreOptions, restore};
use common::fake_gdrive::{self, CLIENT_ID, CLIENT_SECRET, EMAIL, REFRESH, USER_CODE};
use common::*;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

fn creds(api: &str) -> Credentials {
    Credentials { api: api.into(), client_id: CLIENT_ID.into(), client_secret: CLIENT_SECRET.into(), refresh_token: REFRESH.into() }
}

#[test]
fn device_login_waits_for_approval_then_gives_a_refresh_token() {
    let (f, api) = fake_gdrive::start();
    let e = gdrive::device_start(&api, "unknown", CLIENT_SECRET).unwrap_err();
    assert!(is_permanent(&e) && format!("{e:#}").contains("client ID"), "{e:#}");
    assert!(format!("{:#}", gdrive::device_start(&api, " ", "").unwrap_err()).contains("client ID"));
    let d = gdrive::device_start(&api, CLIENT_ID, CLIENT_SECRET).unwrap();
    assert_eq!(d.user_code, USER_CODE);
    assert!(d.verification_url.contains("google.com/device"));
    assert!(matches!(gdrive::device_poll(&d).unwrap(), DevicePoll::Waiting));
    f.approved.store(true, Ordering::SeqCst);
    let c = match gdrive::device_poll(&d).unwrap() {
        DevicePoll::Done(c) => c,
        DevicePoll::Waiting => panic!("approved"),
    };
    assert_eq!(c.refresh_token, REFRESH);
    let (email, _, limit) = gdrive::account_info(&c).unwrap();
    assert_eq!(email, EMAIL);
    assert!(limit > 0);
    // a wrong secret and a refusal are explained
    let mut bad = d.clone();
    bad.client_secret = "nope".into();
    assert!(format!("{:#}", gdrive::device_poll(&bad).unwrap_err()).contains("secret"));
    f.denied.store(true, Ordering::SeqCst);
    assert!(format!("{:#}", gdrive::device_poll(&d).unwrap_err()).contains("refused"));
}

#[test]
fn basic_operations_self_test_and_paging() {
    let (f, api) = fake_gdrive::start();
    let b = GDrive::new(creds(&api), "/Backupator/Test/").unwrap();
    assert!(b.list("packs/ab").unwrap().is_empty(), "missing folder lists as empty");
    assert_eq!(b.stat("packs/ab/x").unwrap(), None);
    assert!(is_not_found(&b.get("packs/ab/x").unwrap_err()));
    b.put("packs/ab/abcdef", b"hello").unwrap();
    let id = f.nodes.lock().unwrap().iter().find(|(_, n)| n.name == "abcdef").map(|(id, _)| id.clone()).unwrap();
    assert_eq!(f.path_of(&id), "/Backupator/Test/packs/ab/abcdef", "parent folders are created");
    assert_eq!(b.get("packs/ab/abcdef").unwrap(), b"hello");
    assert_eq!(b.list("packs/ab").unwrap(), vec!["abcdef".to_string()]);
    assert_eq!(b.stat("packs/ab/abcdef").unwrap(), Some(5));
    b.delete("packs/ab/abcdef").unwrap();
    b.delete("packs/ab/abcdef").unwrap();
    assert_eq!(b.stat("packs/ab/abcdef").unwrap(), None);
    self_test(&b).unwrap();
    // more files than one page of results (the fake returns 7 per page)
    for i in 0..30 {
        b.put(&format!("index/f{i:02}"), &[i as u8]).unwrap();
    }
    let fresh = GDrive::new(creds(&api), "Backupator/Test").unwrap();
    assert_eq!(fresh.list("index").unwrap().len(), 30);
    assert_eq!(fresh.get("index/f29").unwrap(), vec![29u8]);
    // the folders were created once, not once per file
    let folders = f.nodes.lock().unwrap().values().filter(|n| n.folder).count();
    assert_eq!(folders, 6, "Backupator, Test, packs, ab, tmp, index");
    assert!(b.describe().contains("Google Drive /Backupator/Test"));
}

#[test]
fn expired_access_is_renewed_and_a_revoked_one_is_explained() {
    let (f, api) = fake_gdrive::start();
    let b = GDrive::new(creds(&api), "r").unwrap();
    b.put("a", b"1").unwrap();
    let before = f.refreshes.load(Ordering::SeqCst);
    f.expire_access();
    assert_eq!(b.get("a").unwrap(), b"1");
    assert_eq!(f.refreshes.load(Ordering::SeqCst), before + 1, "renewed once after the 401");
    f.revoked.store(true, Ordering::SeqCst);
    f.expire_access();
    let e = b.get("a").unwrap_err();
    assert!(is_permanent(&e), "{e:#}");
    assert!(format!("{e:#}").contains("connect Google Drive again"), "{e:#}");
}

#[test]
fn damaged_and_duplicated_uploads() {
    let (f, api) = fake_gdrive::start();
    let b = GDrive::new(creds(&api), "r").unwrap();
    f.corrupt_uploads.store(1, Ordering::SeqCst);
    let e = b.put("x/y", &vec![7u8; 10_000]).unwrap_err();
    assert!(format!("{e:#}").contains("checksum"), "{e:#}");
    assert_eq!(f.file_count(), 0, "the damaged copy is removed");
    f.fail_uploads.store(1, Ordering::SeqCst);
    assert!(!is_permanent(&b.put("x/y", b"data").unwrap_err()), "a 503 is retried");
    // a retried upload that had in fact succeeded leaves two copies: one name, deleting removes both
    f.duplicate_uploads.store(1, Ordering::SeqCst);
    b.put("x/y", b"data").unwrap();
    assert_eq!(f.file_count(), 2);
    assert_eq!(GDrive::new(creds(&api), "r").unwrap().list("x").unwrap(), vec!["y".to_string()]);
    assert_eq!(b.get("x/y").unwrap(), b"data");
    b.delete("x/y").unwrap();
    assert_eq!(f.file_count(), 0);
    // a damaged upload stored twice (the retry of an upload that had in fact gone through): the retry that succeeds
    // removes every damaged copy, so a reader can never pick one
    f.corrupt_uploads.store(1, Ordering::SeqCst);
    f.duplicate_uploads.store(1, Ordering::SeqCst);
    assert!(b.put("x/z", &vec![9u8; 5000]).is_err());
    assert_eq!(f.file_count(), 1, "one damaged copy left behind");
    b.put("x/z", &vec![9u8; 5000]).unwrap();
    assert_eq!(f.file_count(), 1);
    assert_eq!(GDrive::new(creds(&api), "r").unwrap().get("x/z").unwrap(), vec![9u8; 5000]);
    b.delete("x/z").unwrap();
    // rate limiting is temporary, not permanent
    f.rate_limited.store(1, Ordering::SeqCst);
    let e = GDrive::new(creds(&api), "r").unwrap().list("x").unwrap_err();
    assert!(!is_permanent(&e), "{e:#}");
}

#[test]
fn backup_and_restore_through_google_drive_with_trouble() {
    let (f, api) = fake_gdrive::start();
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(91));
    let key = MasterKey::generate();
    let backend: Arc<dyn Backend> = Arc::new(Retry::with(GDrive::new(creds(&api), "/Backupator/NAS").unwrap(), 6, Duration::from_millis(5)));
    let repo = Repo::open_or_init(backend, key.clone(), Some(&t.path().join("cache"))).unwrap();
    f.fail_uploads.store(3, Ordering::SeqCst);
    f.corrupt_uploads.store(2, Ordering::SeqCst);
    f.duplicate_uploads.store(2, Ordering::SeqCst);
    f.rate_limited.store(2, Ordering::SeqCst);
    let opts = BackupOptions { job: "nas".into(), pack_size: 500_000, upload_threads: 3, ..Default::default() };
    backup(&repo, &src, &opts, &Monitor::new()).unwrap();
    f.expire_access();
    let before = f.uploads.load(Ordering::SeqCst);
    let s2 = backup(&repo, &src, &opts, &Monitor::new()).unwrap();
    assert_eq!(s2.stats.packs, 0, "incremental");
    assert!(f.uploads.load(Ordering::SeqCst) - before <= 3);

    // restore elsewhere: a new client, no cache, downloads failing or damaged
    let backend2: Arc<dyn Backend> = Arc::new(Retry::with(GDrive::new(creds(&api), "Backupator/NAS").unwrap(), 6, Duration::from_millis(5)));
    let repo2 = Repo::open(backend2, key, None).unwrap();
    f.fail_downloads.store(3, Ordering::SeqCst);
    f.corrupt_downloads.store(2, Ordering::SeqCst);
    let snaps = repo2.list_snapshots().unwrap();
    assert_eq!(snaps.len(), 2);
    let target = t.path().join("restored");
    restore(&repo2, &snaps[0], &target, &RestoreOptions::default(), &Monitor::new()).unwrap();
    assert_same_tree(&src, &target);
    let c = check(&repo2, true, &Monitor::new()).unwrap();
    assert!(c.ok(), "{:?}", c.errors);
    // nothing readable at Google
    for n in f.nodes.lock().unwrap().values() {
        assert!(!n.name.contains("docs") && !n.name.contains("Photos"), "{}", n.name);
    }
}

/// The command line, as on a fresh machine: back up with a stored refresh token, restore after a login approved on
/// Google's page (the code is shown on the terminal).
#[test]
fn command_line_backup_and_restore_with_the_device_login() {
    let (f, api) = fake_gdrive::start();
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(17));
    let bin = env!("CARGO_BIN_EXE_backupator");
    let key = t.path().join("key.txt");
    let run = |args: &[&str], refresh: bool| {
        let mut c = std::process::Command::new(bin);
        c.args(args).env("GDRIVE_API", &api).env("GDRIVE_CLIENT_ID", CLIENT_ID).env("GDRIVE_CLIENT_SECRET", CLIENT_SECRET).env_remove("GDRIVE_REFRESH_TOKEN");
        if refresh {
            c.env("GDRIVE_REFRESH_TOKEN", REFRESH);
        }
        let out = c.output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(out.status.success(), "{args:?}: {err}");
        err
    };
    run(&["keygen", "--out", key.to_str().unwrap()], false);
    let k = key.to_str().unwrap();
    run(&["backup", "--key", k, "--gdrive", "/Backupator/CLI", "--source", src.to_str().unwrap()], true);
    f.approved.store(true, Ordering::SeqCst);
    let target = t.path().join("restored");
    let err = run(&["restore", "--key", k, "--gdrive", "/Backupator/CLI", "--to", target.to_str().unwrap()], false);
    assert!(err.contains(USER_CODE) && err.contains("google.com/device"), "{err}");
    assert!(!err.contains(REFRESH) && !err.contains(CLIENT_SECRET), "no secret on the terminal");
    assert_same_tree(&src, &target);
}

#[test]
fn browse_and_create_folders() {
    use backupator::backend::Folders;
    let (_f, api) = fake_gdrive::start();
    let g = GDrive::browser(creds(&api));
    assert!(g.browse("").unwrap().exists);
    assert!(!g.browse("Backupator/Photos").unwrap().exists);
    g.create_folder("/Backupator/Photos").unwrap();
    g.create_folder("Backupator/Photos").unwrap();
    g.create_folder("Backupator/Docs").unwrap();
    assert_eq!(GDrive::browser(creds(&api)).browse("").unwrap().dirs, vec!["Backupator"], "no duplicate folder");
    assert_eq!(GDrive::browser(creds(&api)).browse("Backupator").unwrap().dirs, vec!["Docs", "Photos"]);
    let b: Arc<dyn Backend> = Arc::new(GDrive::new(creds(&api), "Backupator/Photos").unwrap());
    Repo::open_or_init(b, MasterKey::generate(), None).unwrap();
    let fresh = GDrive::browser(creds(&api));
    assert!(fresh.browse("Backupator/Photos").unwrap().has_backup());
    assert!(!fresh.browse("Backupator").unwrap().has_backup());
    assert!(fresh.browse("../x").is_err());
}
