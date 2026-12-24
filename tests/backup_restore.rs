//! P1: what goes in a backup comes back out, byte for byte, whatever happens in between.

mod common;

use backupator::backend::Backend;
use backupator::backup::{BackupOptions, backup};
use backupator::check::check;
use backupator::crypto::MasterKey;
use backupator::keyfile;
use backupator::progress::{Monitor, is_cancelled};
use backupator::repo::Repo;
use backupator::restore::{RestoreOptions, STATE_DIR, restore};
use common::*;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

fn opts(job: &str) -> BackupOptions {
    // small packs: many objects, so that interruptions can happen at many different places
    BackupOptions { job: job.into(), compression: 3, excludes: vec![], never: None, upload_threads: 2, pack_size: 400_000, index_every: 4 }
}

fn ropts() -> RestoreOptions {
    RestoreOptions { pack_cache_bytes: 1 << 30, ..Default::default() }
}

fn open(b: &Arc<Faulty>, key: &MasterKey, cache: &Path) -> Repo {
    Repo::open_or_init(b.clone(), key.clone(), Some(cache)).unwrap()
}

/// "Another machine": key re-imported from its text form, no local cache at all.
fn elsewhere(b: &Arc<Faulty>, key: &MasterKey) -> Repo {
    let text = keyfile::export_plain(key, Some("test"));
    Repo::open(b.clone(), keyfile::import(&text, None).unwrap(), None).unwrap()
}

fn copy_tree(from: &Path, to: &Path) {
    let st = std::process::Command::new("cp").arg("-a").arg(from).arg(to).status().unwrap();
    assert!(st.success());
}

#[test]
fn full_roundtrip_of_every_edge_case_restored_elsewhere() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(1));
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let repo = open(&b, &key, &t.path().join("cache"));
    let snap = backup(&repo, &src, &opts("photos"), &Monitor::new()).unwrap();
    assert!(snap.warnings.is_empty(), "{:?}", snap.warnings);
    assert!(snap.stats.files > 150);
    assert!(snap.stats.symlinks == 4);

    let other = elsewhere(&b, &key);
    let target = t.path().join("restored");
    let rep = restore(&other, &other.find_snapshot("latest").unwrap(), &target, &ropts(), &Monitor::new()).unwrap();
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
    assert_same_tree(&src, &target);
    assert!(!target.join(STATE_DIR).exists(), "restore state must be cleaned up");

    let c = check(&other, true, &Monitor::new()).unwrap();
    assert!(c.ok(), "{:?}", c.errors);
    assert!(c.packs_read > 0);
}

#[test]
fn nothing_readable_at_the_destination() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    let secret = b"CONFIDENTIAL-MARKER-7f3a9c CONFIDENTIAL-MARKER-7f3a9c";
    write(&src, "secret-file-name-marker.txt", secret);
    write(&src, "big.txt", &secret.repeat(50_000));
    let b = Faulty::new(&t.path().join("dest"));
    let repo = open(&b, &MasterKey::generate(), &t.path().join("cache"));
    backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    let mut stack = vec![t.path().join("dest")];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            assert!(!p.to_string_lossy().contains("marker"), "file name leaked: {}", p.display());
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().unwrap() != "config" {
                let data = fs::read(&p).unwrap();
                assert!(!data.windows(16).any(|w| w == &secret[..16]), "plaintext leaked in {}", p.display());
                assert!(!data.windows(12).any(|w| w == b"secret-file-"), "file name leaked in {}", p.display());
            }
        }
    }
    // compressed then encrypted: 2.6 MB of repetitive text takes very little room
    let stored: u64 = b.put_bytes.load(Ordering::SeqCst);
    assert!(stored < 200_000, "stored {stored} bytes");
}

#[test]
fn incremental_backups_upload_only_what_changed_and_every_version_restores() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(2));
    let v1 = t.path().join("v1");
    copy_tree(&src, &v1);
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let repo = open(&b, &key, &t.path().join("cache"));
    let s1 = backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    let full = b.put_bytes.load(Ordering::SeqCst);

    // nothing changed: nothing read, nothing uploaded but the snapshot itself
    b.reset_counters();
    let s2 = backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    assert_eq!(s2.stats.files_unchanged, s2.stats.files);
    assert_eq!(s2.stats.bytes_read, 0);
    assert_eq!(s2.stats.packs, 0);
    assert!(b.put_bytes.load(Ordering::SeqCst) < 50_000, "unchanged backup uploaded {}", b.put_bytes.load(Ordering::SeqCst));

    // a few changes
    let mut big = fs::read(src.join("big/video.mkv")).unwrap();
    big.extend_from_slice(b"appended at the end");
    big[5_000_000] ^= 0xff;
    fs::write(src.join("big/video.mkv"), &big).unwrap();
    fs::rename(src.join("sizes/4m"), src.join("sizes/4m-renamed")).unwrap();
    fs::remove_file(src.join("many/file-0007.txt")).unwrap();
    fs::remove_dir_all(src.join("deep")).unwrap();
    write(&src, "new/added.txt", b"brand new");
    fs::set_permissions(src.join("perms/private"), std::os::unix::fs::PermissionsExt::from_mode(0o640)).unwrap();
    std::os::unix::fs::symlink("new/added.txt", src.join("new-link")).unwrap();
    let v3 = t.path().join("v3");
    copy_tree(&src, &v3);

    b.reset_counters();
    let s3 = backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    let inc = b.put_bytes.load(Ordering::SeqCst);
    // only the changed regions of the big file (a few chunks) and the new file are new
    assert!(inc < full / 3, "incremental upload {inc} vs full {full}");
    assert!(s3.stats.files_unchanged > 150);
    assert!(s3.stats.new_bytes < 12 * 1024 * 1024, "new bytes {}", s3.stats.new_bytes);
    // the renamed file is read again but nothing new is stored for it (deduplication)
    assert!(s3.stats.new_bytes < (4 << 20) + 9 * 1024 * 1024);

    let other = elsewhere(&b, &key);
    for (s, expected) in [(&s1, &v1), (&s2, &v1), (&s3, &v3)] {
        let target = t.path().join(format!("restore-{}", s.name));
        let snap = other.load_snapshot(&s.name).unwrap();
        restore(&other, &snap, &target, &ropts(), &Monitor::new()).unwrap();
        assert_same_tree(expected, &target);
    }
}

#[test]
fn duplicates_are_stored_once() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    let data = Rng::new(3).bytes(3_000_000);
    for i in 0..5 {
        write(&src, &format!("copy{i}/same.bin"), &data);
    }
    let b = Faulty::new(&t.path().join("dest"));
    let repo = open(&b, &MasterKey::generate(), &t.path().join("cache"));
    let s = backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    assert_eq!(s.stats.bytes, 15_000_000);
    assert_eq!(s.stats.new_bytes, 3_000_000);
    assert!(b.put_bytes.load(Ordering::SeqCst) < 3_200_000);
}

#[test]
fn interrupted_backup_resumes_without_uploading_again() {
    for fail_after in [0i64, 1, 3, 8, 15] {
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src");
        edge_case_tree(&src, &mut Rng::new(4));
        let b = Faulty::new(&t.path().join("dest"));
        let key = MasterKey::generate();
        let cache = t.path().join("cache");
        let repo = open(&b, &key, &cache);

        // reference: how much a backup of this tree uploads
        let ref_b = Faulty::new(&t.path().join("ref"));
        let ref_repo = open(&ref_b, &key, &t.path().join("refcache"));
        backup(&ref_repo, &src, &opts("j"), &Monitor::new()).unwrap();
        let full = ref_b.put_bytes.load(Ordering::SeqCst);

        b.reset_counters();
        b.fail_puts_after.store(fail_after, Ordering::SeqCst);
        let err = backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap_err();
        assert!(format!("{err:#}").contains("injected"), "{err:#}");
        assert!(b.inner.list("snapshots").unwrap().is_empty(), "an interrupted backup must not leave a snapshot");
        let first = b.put_bytes.load(Ordering::SeqCst);

        b.heal();
        let s = backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
        let total = b.put_bytes.load(Ordering::SeqCst);
        // what the first attempt uploaded is reused, not uploaded twice (small slack for index/snapshot objects)
        assert!(total <= full + 100_000, "fail_after={fail_after}: uploaded {total} in total (first attempt {first}), a clean backup uploads {full}");
        assert!(s.warnings.is_empty());

        let target = t.path().join("restored");
        let other = elsewhere(&b, &key);
        restore(&other, &other.find_snapshot("latest").unwrap(), &target, &ropts(), &Monitor::new()).unwrap();
        assert_same_tree(&src, &target);
        assert!(check(&other, true, &Monitor::new()).unwrap().ok());
    }
}

/// A backup that stopped half way continues where it was: the files it had completely saved are not read again,
/// files changed in the meantime are, and the result restores exactly.
#[test]
fn interrupted_backup_continues_where_it_stopped() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    let mut rng = Rng::new(21);
    for i in 0..40 {
        write(&src, &format!("dir{}/file{i:02}.bin", i % 4), &rng.bytes(300_000));
    }
    let total: u64 = 40 * 300_000;
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let cache = t.path().join("cache");
    let repo = open(&b, &key, &cache);

    // stops after a dozen uploads (network gone)
    b.fail_puts_after.store(12, Ordering::SeqCst);
    let mon = Monitor::new();
    assert!(backup(&repo, &src, &opts("j"), &mon).is_err());
    let kept = mon.snapshot().kept_files;
    assert!(kept > 3 && kept < 40, "kept {kept}");

    // meanwhile one of the saved files changes, one is added, one is deleted
    std::thread::sleep(std::time::Duration::from_millis(20));
    write(&src, "dir0/file00.bin", b"changed after the interruption");
    write(&src, "dir1/new.txt", b"new");
    fs::remove_file(src.join("dir3/file39.bin")).unwrap();

    b.heal();
    let mon = Monitor::new();
    let s = backup(&repo, &src, &opts("j"), &mon).unwrap();
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
    assert!(s.stats.files_resumed >= kept - 1, "resumed {} of {kept}", s.stats.files_resumed);
    assert!(s.stats.bytes_read < total - (kept - 1) * 300_000 + 1000, "read {} again", s.stats.bytes_read);
    assert_eq!(mon.snapshot().resumed_files, s.stats.files_resumed);

    let target = t.path().join("restored");
    let other = elsewhere(&b, &key);
    restore(&other, &other.find_snapshot("latest").unwrap(), &target, &ropts(), &Monitor::new()).unwrap();
    assert_same_tree(&src, &target);
    assert!(check(&other, true, &Monitor::new()).unwrap().ok());

    // the checkpoint is gone once the backup is complete: the next run is a normal incremental one
    assert!(!fs::read_dir(cache.join(&repo.config.repo_id).join("resume")).unwrap().any(|_| true));
    let s = backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    assert_eq!(s.stats.files_resumed, 0);
    assert_eq!(s.stats.bytes_read, 0);
}

/// Cancelled (or the app stopping) while the pack being filled is not full yet: that pack is sent before stopping,
/// so every file read so far is kept, not only those of the packs already sent.
#[test]
fn cancelled_backup_keeps_every_file_already_read() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    let mut rng = Rng::new(25);
    for i in 0..30 {
        write(&src, &format!("f{i:02}.bin"), &rng.bytes(300_000));
    }
    let b = Faulty::new(&t.path().join("dest"));
    let repo = open(&b, &MasterKey::generate(), &t.path().join("cache"));
    // big packs: the files read before the stop are all still in the pack being filled
    let o = BackupOptions { pack_size: 64 << 20, compression: 19, ..opts("j") };
    let mon = Arc::new(Monitor::new());
    let watcher = {
        let mon = mon.clone();
        std::thread::spawn(move || {
            while mon.snapshot().files_done < 8 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            mon.cancel();
        })
    };
    let e = backup(&repo, &src, &o, &mon).unwrap_err();
    watcher.join().unwrap();
    assert!(is_cancelled(&e));
    let kept = mon.snapshot().kept_files;
    assert!(kept >= 8, "kept {kept}");
    let s = backup(&repo, &src, &o, &Monitor::new()).unwrap();
    assert_eq!(s.stats.files_resumed, kept);
    let target = t.path().join("restored");
    restore(&repo, &s, &target, &ropts(), &Monitor::new()).unwrap();
    assert_same_tree(&src, &target);
}

/// Interrupted again and again (the container restarted during each attempt): every attempt adds to the previous
/// ones, and the final snapshot is exact.
#[test]
fn backup_interrupted_many_times_gets_there_and_restores_exactly() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(22));
    let mut rng = Rng::new(23);
    for i in 0..24 {
        write(&src, &format!("bulk/{i:02}.bin"), &rng.bytes(250_000));
    }
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let cache = t.path().join("cache");
    let mut attempts = 0;
    loop {
        attempts += 1;
        assert!(attempts < 60, "never finished");
        // a fresh process each time: the repository is opened again, only the local cache survives
        let repo = open(&b, &key, &cache);
        b.reset_counters();
        b.fail_puts_after.store(4, Ordering::SeqCst);
        if backup(&repo, &src, &opts("j"), &Monitor::new()).is_ok() {
            break;
        }
    }
    assert!(attempts > 3);
    let other = elsewhere(&b, &key);
    let snaps = other.list_snapshots().unwrap();
    assert_eq!(snaps.len(), 1);
    let target = t.path().join("restored");
    restore(&other, &snaps[0], &target, &ropts(), &Monitor::new()).unwrap();
    assert_same_tree(&src, &target);
    assert!(check(&other, true, &Monitor::new()).unwrap().ok());
}

/// A damaged, foreign or stale checkpoint is never trusted blindly.
#[test]
fn bad_checkpoints_are_ignored_and_never_give_a_wrong_file() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    let mut rng = Rng::new(24);
    for i in 0..20 {
        write(&src, &format!("f{i:02}.bin"), &rng.bytes(300_000));
    }
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let cache = t.path().join("cache");
    let repo = open(&b, &key, &cache);
    b.fail_puts_after.store(8, Ordering::SeqCst);
    assert!(backup(&repo, &src, &opts("j"), &Monitor::new()).is_err());
    b.heal();
    let dir = cache.join(&repo.config.repo_id).join("resume");
    let cp = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
    let good = fs::read(&cp).unwrap();

    // another job does not use it
    let s = backup(&repo, &src, &opts("other"), &Monitor::new()).unwrap();
    assert_eq!(s.stats.files_resumed, 0);

    // damaged: ignored, everything read again
    let mut bad = good.clone();
    let i = bad.len() - 10;
    bad[i] ^= 1;
    fs::write(&cp, &bad).unwrap();
    let s = backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    assert_eq!(s.stats.files_resumed, 0);

    // written with another key: ignored
    let other_key = MasterKey::generate();
    let b2 = Faulty::new(&t.path().join("dest2"));
    let repo2 = open(&b2, &other_key, &t.path().join("cache2"));
    b2.fail_puts_after.store(8, Ordering::SeqCst);
    assert!(backup(&repo2, &src, &opts("k"), &Monitor::new()).is_err());
    let foreign = fs::read_dir(t.path().join("cache2").join(&repo2.config.repo_id).join("resume")).unwrap().next().unwrap().unwrap().path();
    fs::create_dir_all(&dir).unwrap();
    fs::copy(&foreign, dir.join(foreign.file_name().unwrap())).unwrap();
    let s = backup(&repo, &src, &opts("k"), &Monitor::new()).unwrap();
    assert_eq!(s.stats.files_resumed, 0);

    // stale: the packs it lists are gone from the destination (destination emptied and reused): files read again
    let t2 = tempfile::tempdir().unwrap();
    let b3 = Faulty::new(&t2.path().join("dest"));
    let cache3 = t2.path().join("cache");
    let repo3 = open(&b3, &key, &cache3);
    b3.fail_puts_after.store(8, Ordering::SeqCst);
    assert!(backup(&repo3, &src, &opts("j"), &Monitor::new()).is_err());
    b3.heal();
    fs::remove_dir_all(t2.path().join("dest/packs")).unwrap();
    let _ = fs::remove_dir_all(t2.path().join("dest/index"));
    let _ = fs::remove_file(cache3.join(&repo3.config.repo_id).join("index.cbor"));
    let s = backup(&repo3, &src, &opts("j"), &Monitor::new()).unwrap();
    assert_eq!(s.stats.files_resumed, 0);
    let target = t2.path().join("restored");
    restore(&repo3, &s, &target, &ropts(), &Monitor::new()).unwrap();
    assert_same_tree(&src, &target);
    assert!(check(&repo3, true, &Monitor::new()).unwrap().ok());
}

#[test]
fn interrupted_backup_with_local_cache_lost_still_correct() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(5));
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let cache = t.path().join("cache");
    let repo = open(&b, &key, &cache);
    b.fail_puts_after.store(10, Ordering::SeqCst);
    assert!(backup(&repo, &src, &opts("j"), &Monitor::new()).is_err());
    b.heal();
    fs::remove_dir_all(&cache).unwrap(); // the NAS lost its cache (new container, wiped volume…)
    let repo = open(&b, &key, &cache);
    backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    let target = t.path().join("restored");
    restore(&repo, &repo.find_snapshot("latest").unwrap(), &target, &ropts(), &Monitor::new()).unwrap();
    assert_same_tree(&src, &target);
}

#[test]
fn cancelled_backup_leaves_no_snapshot_and_next_one_works() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(6));
    let b = Faulty::new(&t.path().join("dest"));
    let repo = open(&b, &MasterKey::generate(), &t.path().join("cache"));
    let mon = Monitor::new();
    mon.cancel();
    let e = backup(&repo, &src, &opts("j"), &mon).unwrap_err();
    assert!(is_cancelled(&e));
    assert!(repo.list_snapshots().unwrap().is_empty());
    backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    assert_eq!(repo.list_snapshots().unwrap().len(), 1);
}

/// Interrupt the restore after every possible number of downloads, resume, and check the result each time.
#[test]
fn restore_interrupted_anywhere_resumes_to_an_identical_tree() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(7));
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let repo = open(&b, &key, &t.path().join("cache"));
    backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();

    // how many downloads a full restore needs
    let other = elsewhere(&b, &key);
    let snap = other.find_snapshot("latest").unwrap();
    b.reset_counters();
    restore(&other, &snap, &t.path().join("reference"), &ropts(), &Monitor::new()).unwrap();
    let needed = b.gets.load(Ordering::SeqCst) as i64;
    let full_bytes = b.get_bytes.load(Ordering::SeqCst);
    assert!(needed > 10, "{needed}");

    let step = 1;
    let mut k = 0;
    while k < needed {
        let target = t.path().join(format!("r{k}"));
        b.reset_counters();
        b.fail_gets_after.store(k, Ordering::SeqCst);
        let r = restore(&other, &snap, &target, &ropts(), &Monitor::new());
        assert!(r.is_err(), "k={k}: restore should have been interrupted");
        // a second interruption a bit further
        b.reset_counters();
        b.fail_gets_after.store(k / 2 + 2, Ordering::SeqCst);
        let second = restore(&other, &snap, &target, &ropts(), &Monitor::new());
        // then let it finish (unless the second attempt already did)
        b.heal();
        if second.is_err() {
            restore(&other, &snap, &target, &ropts(), &Monitor::new()).unwrap();
        }
        assert_same_tree(&src, &target);
        assert!(!target.join(STATE_DIR).exists());
        k += step;
    }
    let _ = full_bytes;
}

#[test]
fn resumed_restore_does_not_download_again_what_it_already_has() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(8));
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let repo = open(&b, &key, &t.path().join("cache"));
    backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    let other = elsewhere(&b, &key);
    let snap = other.find_snapshot("latest").unwrap();

    b.reset_counters();
    restore(&other, &snap, &t.path().join("ref"), &ropts(), &Monitor::new()).unwrap();
    let full = b.get_bytes.load(Ordering::SeqCst);

    // without any pack cache: only the files themselves (and the .bkp-part prefix) are kept
    let no_cache = RestoreOptions { pack_cache_bytes: 0, ..Default::default() };
    b.reset_counters();
    restore(&other, &snap, &t.path().join("ref-nc"), &no_cache, &Monitor::new()).unwrap();
    let full_no_cache = b.get_bytes.load(Ordering::SeqCst);
    let target = t.path().join("r");
    b.reset_counters();
    b.fail_gets_after.store(9, Ordering::SeqCst);
    assert!(restore(&other, &snap, &target, &no_cache, &Monitor::new()).is_err());
    let first = b.get_bytes.load(Ordering::SeqCst);
    b.heal();
    b.reset_counters();
    restore(&other, &snap, &target, &no_cache, &Monitor::new()).unwrap();
    let second = b.get_bytes.load(Ordering::SeqCst);
    assert_same_tree(&src, &target);
    assert!(first > 0 && second < full_no_cache, "second attempt downloaded {second}, a full restore without cache {full_no_cache}");

    // with the pack cache: the two attempts together download about what one restore does
    let target = t.path().join("r2");
    b.reset_counters();
    b.fail_gets_after.store(9, Ordering::SeqCst);
    assert!(restore(&other, &snap, &target, &ropts(), &Monitor::new()).is_err());
    b.heal();
    restore(&other, &snap, &target, &ropts(), &Monitor::new()).unwrap();
    let both = b.get_bytes.load(Ordering::SeqCst);
    assert!(both <= full + 100_000, "two attempts downloaded {both}, one restore {full}");
    assert_same_tree(&src, &target);
}

#[test]
fn big_file_restore_continues_inside_the_file_and_survives_a_damaged_part() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    let mut rng = Rng::new(9);
    let mut big = rng.bytes(12 * 1024 * 1024);
    big.extend(rng.content(4 * 1024 * 1024));
    write(&src, "huge.bin", &big);
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let repo = open(&b, &key, &t.path().join("cache"));
    backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    let other = elsewhere(&b, &key);
    let snap = other.find_snapshot("latest").unwrap();
    let no_cache = RestoreOptions { pack_cache_bytes: 0, ..Default::default() };

    b.reset_counters();
    restore(&other, &snap, &t.path().join("ref"), &no_cache, &Monitor::new()).unwrap();
    let full = b.get_bytes.load(Ordering::SeqCst);

    // interrupted again and again, each attempt continuing the previous one, about one pack at a time
    // (a chunk is at most 4 MB, so the file cannot complete in one step from 10 MB)
    let target = t.path().join("r");
    let part = target.join(".huge.bin.bkp-part");
    let (mut written, mut budget) = (0, 1);
    while written < 10 * 1024 * 1024 {
        b.heal();
        b.reset_counters();
        b.fail_gets_after.store(budget, Ordering::SeqCst);
        assert!(restore(&other, &snap, &target, &no_cache, &Monitor::new()).is_err(), "budget {budget} was enough to finish");
        assert!(!target.join("huge.bin").exists(), "an incomplete file must never carry its final name");
        let now = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
        assert!(now >= written, "an interruption lost already written data");
        if now == written {
            budget += 1; // not even one pack this time: allow one more download
        }
        written = now;
        assert!(written < big.len() as u64);
        if written > 0 {
            assert_eq!(&fs::read(&part).unwrap()[..], &big[..written as usize]);
        }
    }

    // damage the middle of what was already written: everything after the damage is redone, nothing before it
    let mut p = fs::read(&part).unwrap();
    let mid = p.len() / 2;
    p[mid] ^= 1;
    fs::write(&part, &p).unwrap();

    b.heal();
    b.reset_counters();
    restore(&other, &snap, &target, &no_cache, &Monitor::new()).unwrap();
    assert_eq!(fs::read(target.join("huge.bin")).unwrap(), big);
    let again = b.get_bytes.load(Ordering::SeqCst);
    assert!(again < full, "downloaded {again} bytes to finish, as much as a full restore ({full})");
    assert!(!part.exists());
}

#[test]
fn resume_restores_a_file_deleted_in_the_meantime() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(10));
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let repo = open(&b, &key, &t.path().join("cache"));
    backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    let snap = repo.find_snapshot("latest").unwrap();
    let target = t.path().join("r");
    b.reset_counters();
    b.fail_gets_after.store(8, Ordering::SeqCst);
    assert!(restore(&repo, &snap, &target, &ropts(), &Monitor::new()).is_err());
    let _ = fs::remove_file(target.join("docs/readme.md"));
    let _ = fs::remove_file(target.join("empty.txt"));
    // a restored file damaged with the same size: the journal trusts it, so damage a size instead
    if let Ok(d) = fs::read(target.join("one-byte")) {
        fs::write(target.join("one-byte"), [d, b"more".to_vec()].concat()).unwrap();
    }
    b.heal();
    restore(&repo, &snap, &target, &ropts(), &Monitor::new()).unwrap();
    assert_same_tree(&src, &target);
}

#[test]
fn corrupted_destination_is_detected_and_never_yields_a_wrong_file() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(11));
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let repo = open(&b, &key, &t.path().join("cache"));
    backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();

    // damage one byte of one pack, at rest
    let packs_dir = t.path().join("dest/packs");
    let sub = fs::read_dir(&packs_dir).unwrap().next().unwrap().unwrap().path();
    let pack = fs::read_dir(&sub).unwrap().next().unwrap().unwrap().path();
    let mut d = fs::read(&pack).unwrap();
    let i = d.len() / 3;
    d[i] ^= 0x10;
    fs::write(&pack, &d).unwrap();

    let other = elsewhere(&b, &key);
    let c = check(&other, true, &Monitor::new()).unwrap();
    assert!(!c.ok(), "deep check must report the damaged pack");
    let target = t.path().join("r");
    let e = restore(&other, &other.find_snapshot("latest").unwrap(), &target, &ropts(), &Monitor::new()).unwrap_err();
    assert!(format!("{e:#}").contains("corrupted"), "{e:#}");
    // every file that carries its final name is exactly right
    for (rel, node) in describe(&target) {
        if let Node::File { content_hash, .. } = node {
            let name = String::from_utf8_lossy(&rel).to_string();
            if name.contains(".bkp-part") {
                continue;
            }
            let orig = fs::read(src.join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&rel))).unwrap();
            assert_eq!(blake3::hash(&orig).to_hex().to_string(), content_hash, "{name}");
        }
    }
}

#[test]
fn damage_in_transit_is_retried_or_refused() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    write(&src, "a.bin", &Rng::new(12).bytes(2_000_000));
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let repo = open(&b, &key, &t.path().join("cache"));
    backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    let snap = repo.find_snapshot("latest").unwrap();
    b.corrupt_gets.store(true, Ordering::SeqCst); // every download damaged
    let target = t.path().join("r");
    assert!(restore(&repo, &snap, &target, &ropts(), &Monitor::new()).is_err());
    assert!(!target.join("a.bin").exists());
    b.heal();
    restore(&repo, &snap, &target, &ropts(), &Monitor::new()).unwrap();
    assert_same_tree(&src, &target);
}

#[test]
fn wrong_key_cannot_restore() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    write(&src, "a.txt", b"hello");
    let b = Faulty::new(&t.path().join("dest"));
    let repo = open(&b, &MasterKey::generate(), &t.path().join("cache"));
    backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    let e = Repo::open(b.clone(), MasterKey::generate(), None).unwrap_err();
    assert!(e.to_string().contains("wrong key"), "{e}");
}

#[test]
fn restore_part_of_a_snapshot() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(13));
    let b = Faulty::new(&t.path().join("dest"));
    let repo = open(&b, &MasterKey::generate(), &t.path().join("cache"));
    backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    let snap = repo.find_snapshot("latest").unwrap();
    let target = t.path().join("r");
    let o = RestoreOptions { include: vec!["docs/notes".into(), "/perms/".into()], ..ropts() };
    restore(&repo, &snap, &target, &o, &Monitor::new()).unwrap();
    assert_eq!(fs::read(target.join("docs/notes/2026/january.txt")).unwrap(), fs::read(src.join("docs/notes/2026/january.txt")).unwrap());
    assert!(target.join("perms/script.sh").exists());
    assert!(!target.join("docs/readme.md").exists());
    assert!(!target.join("big").exists());
    let o = RestoreOptions { include: vec!["nothing/here".into()], ..ropts() };
    assert!(restore(&repo, &snap, &t.path().join("r2"), &o, &Monitor::new()).is_err());
}

#[test]
fn non_empty_target_needs_overwrite_and_then_matches_exactly() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(14));
    let b = Faulty::new(&t.path().join("dest"));
    let repo = open(&b, &MasterKey::generate(), &t.path().join("cache"));
    backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    let snap = repo.find_snapshot("latest").unwrap();
    let target = t.path().join("r");
    copy_tree(&src, &target);
    // the target is an older, damaged version of the folder
    fs::write(target.join("docs/readme.md"), b"old").unwrap();
    fs::write(target.join("one-byte"), b"y").unwrap();
    fs::remove_file(target.join("link-to-readme")).unwrap();
    std::os::unix::fs::symlink("elsewhere", target.join("link-to-readme")).unwrap();
    fs::remove_dir_all(target.join("many")).unwrap();
    let e = restore(&repo, &snap, &target, &ropts(), &Monitor::new()).unwrap_err();
    assert!(e.to_string().contains("not empty"), "{e}");
    assert_eq!(fs::read(target.join("docs/readme.md")).unwrap(), b"old", "nothing replaced without overwrite");
    let o = RestoreOptions { overwrite: true, ..ropts() };
    restore(&repo, &snap, &target, &o, &Monitor::new()).unwrap();
    assert_same_tree(&src, &target);
}

#[test]
fn restoring_again_is_harmless_and_downloads_nothing() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(16));
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let repo = open(&b, &key, &t.path().join("cache"));
    backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    let snap = repo.find_snapshot("latest").unwrap();
    let target = t.path().join("r");
    restore(&repo, &snap, &target, &ropts(), &Monitor::new()).unwrap();
    // some files lost since, the rest intact: running the restore again only brings back what is missing
    fs::remove_file(target.join("big/video.mkv")).unwrap();
    fs::remove_dir_all(target.join("many")).unwrap();
    b.reset_counters();
    let r = restore(&repo, &snap, &target, &ropts(), &Monitor::new()).unwrap();
    assert!(r.already_there > 10);
    assert_same_tree(&src, &target);
    b.reset_counters();
    let r = restore(&repo, &snap, &target, &ropts(), &Monitor::new()).unwrap();
    assert_eq!(r.downloaded_bytes, 0);
    assert_eq!(r.already_there, r.files);
    assert_same_tree(&src, &target);
}

#[test]
fn two_jobs_share_one_destination() {
    let t = tempfile::tempdir().unwrap();
    let a = t.path().join("a");
    let c = t.path().join("c");
    edge_case_tree(&a, &mut Rng::new(15));
    write(&c, "only-in-c.txt", b"c");
    copy_tree(&a.join("big"), &c.join("big")); // shared content: deduplicated across jobs
    let b = Faulty::new(&t.path().join("dest"));
    let key = MasterKey::generate();
    let repo = open(&b, &key, &t.path().join("cache"));
    backup(&repo, &a, &opts("A"), &Monitor::new()).unwrap();
    let sc = backup(&repo, &c, &opts("C"), &Monitor::new()).unwrap();
    assert!(sc.stats.new_bytes < 100, "shared data must not be stored twice ({})", sc.stats.new_bytes);
    let sa2 = backup(&repo, &a, &opts("A"), &Monitor::new()).unwrap();
    assert_eq!(sa2.stats.files_unchanged, sa2.stats.files, "the parent of job A is A's last snapshot, not C's");
    let snaps = repo.list_snapshots().unwrap();
    assert_eq!(snaps.len(), 3);
    for s in snaps {
        let target = t.path().join(format!("r-{}", s.name));
        restore(&repo, &s, &target, &ropts(), &Monitor::new()).unwrap();
        assert_same_tree(if s.job == "A" { &a } else { &c }, &target);
    }
}

#[test]
fn excluded_paths_are_not_saved() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    write(&src, "keep/a.txt", b"a");
    write(&src, "@eaDir/thumb.jpg", b"t");
    write(&src, "keep/@eaDir/thumb.jpg", b"t");
    write(&src, "keep/x.tmp", b"t");
    let b = Faulty::new(&t.path().join("dest"));
    let repo = open(&b, &MasterKey::generate(), &t.path().join("cache"));
    let mut o = opts("j");
    o.excludes = vec!["@eaDir".into(), "*.tmp".into()];
    backup(&repo, &src, &o, &Monitor::new()).unwrap();
    let target = t.path().join("r");
    restore(&repo, &repo.find_snapshot("latest").unwrap(), &target, &ropts(), &Monitor::new()).unwrap();
    assert!(target.join("keep/a.txt").exists());
    assert!(!target.join("@eaDir").exists());
    assert!(!target.join("keep/@eaDir").exists());
    assert!(!target.join("keep/x.tmp").exists());
}

#[test]
fn unreadable_file_is_reported_not_fatal() {
    if unsafe { libc::geteuid() } == 0 {
        return; // root reads everything
    }
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    write(&src, "ok.txt", b"ok");
    write(&src, "locked.txt", b"no");
    fs::set_permissions(src.join("locked.txt"), std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let b = Faulty::new(&t.path().join("dest"));
    let repo = open(&b, &MasterKey::generate(), &t.path().join("cache"));
    let s = backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
    assert_eq!(s.stats.skipped, 1);
    assert!(s.warnings.iter().any(|w| w.contains("locked.txt")));
}

/// Many rounds of random changes; every version must come back exactly.
#[test]
fn randomized_history_every_snapshot_restores_exactly() {
    for seed in [101u64, 202, 303] {
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src");
        let mut rng = Rng::new(seed);
        fs::create_dir_all(&src).unwrap();
        let b = Faulty::new(&t.path().join("dest"));
        let key = MasterKey::generate();
        let repo = open(&b, &key, &t.path().join("cache"));
        let mut versions = Vec::new();
        let mut files: Vec<String> = Vec::new();
        for round in 0..7 {
            let ops = 5 + rng.below(25);
            for _ in 0..ops {
                match rng.below(9) {
                    0..=2 => {
                        let name = format!("d{}/f{}-{}.bin", rng.below(4), round, rng.next() % 1000);
                        let size = [0usize, 1, 100, 5_000, 300_000, 1_500_000][rng.below(6) as usize];
                        let c = rng.content(size);
                        write(&src, &name, &c);
                        files.push(name);
                    }
                    3 if !files.is_empty() => {
                        // modify in place, keeping the size
                        let f = &files[rng.below(files.len() as u64) as usize];
                        let p = src.join(f);
                        if let Ok(mut d) = fs::read(&p)
                            && !d.is_empty()
                        {
                            let i = rng.below(d.len() as u64) as usize;
                            d[i] = d[i].wrapping_add(1);
                            fs::write(&p, &d).unwrap();
                        }
                    }
                    4 if !files.is_empty() => {
                        let i = rng.below(files.len() as u64) as usize;
                        let f = files.remove(i);
                        let _ = fs::remove_file(src.join(f));
                    }
                    5 if !files.is_empty() => {
                        let i = rng.below(files.len() as u64) as usize;
                        let new = format!("moved/{}-{}", round, rng.next() % 10_000);
                        fs::create_dir_all(src.join("moved")).unwrap();
                        if fs::rename(src.join(&files[i]), src.join(&new)).is_ok() {
                            files[i] = new;
                        }
                    }
                    6 if !files.is_empty() => {
                        // grow or shrink
                        let f = &files[rng.below(files.len() as u64) as usize];
                        let p = src.join(f);
                        if let Ok(mut d) = fs::read(&p) {
                            if rng.below(2) == 0 {
                                let n = rng.below(700_000) as usize;
                                d.extend(rng.content(n));
                            } else {
                                d.truncate(d.len() / 2);
                            }
                            fs::write(&p, &d).unwrap();
                        }
                    }
                    7 => {
                        let l = src.join(format!("link{}", rng.below(5)));
                        let _ = fs::remove_file(&l);
                        std::os::unix::fs::symlink(format!("target-{}", rng.next() % 100), &l).unwrap();
                    }
                    _ if !files.is_empty() => {
                        let f = &files[rng.below(files.len() as u64) as usize];
                        let mode = [0o600, 0o644, 0o755, 0o640][rng.below(4) as usize];
                        let _ = fs::set_permissions(src.join(f), std::os::unix::fs::PermissionsExt::from_mode(mode));
                    }
                    _ => {}
                }
            }
            // a change that keeps size and mtime, but not ctime, is still detected
            let snap = backup(&repo, &src, &opts("j"), &Monitor::new()).unwrap();
            let copy = t.path().join(format!("v{round}"));
            copy_tree(&src, &copy);
            versions.push((snap.name, copy));
        }
        let other = elsewhere(&b, &key);
        for (i, (name, copy)) in versions.iter().enumerate() {
            let snap = other.load_snapshot(name).unwrap();
            let target = t.path().join(format!("r{i}"));
            // every other version is restored with an interruption in the middle
            if i % 2 == 1 {
                b.reset_counters();
                b.fail_gets_after.store(2 + rng.below(8) as i64, Ordering::SeqCst);
                let interrupted = restore(&other, &snap, &target, &ropts(), &Monitor::new()).is_err();
                b.heal();
                if !interrupted {
                    assert_same_tree(copy, &target);
                    continue;
                }
            }
            restore(&other, &snap, &target, &ropts(), &Monitor::new()).unwrap();
            assert_same_tree(copy, &target);
        }
        assert!(check(&other, true, &Monitor::new()).unwrap().ok());
    }
}
