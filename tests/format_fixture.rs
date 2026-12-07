//! Backups made today must restore with every future version. `tests/fixtures/repo-v1` is a real repository
//! written by format version 1 (and its key); this test restores it and compares with the recorded manifest.
//!
//! To regenerate (only when deliberately introducing a NEW format version, never to "fix" this test):
//! `BACKUPATOR_WRITE_FIXTURE=1 cargo test --test format_fixture`

mod common;

use backupator::backend::local::LocalBackend;
use backupator::backup::{BackupOptions, backup};
use backupator::crypto::MasterKey;
use backupator::keyfile;
use backupator::progress::Monitor;
use backupator::repo::Repo;
use backupator::restore::{RestoreOptions, restore};
use common::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/repo-v1")
}

fn source(root: &Path) {
    let mut rng = Rng::new(2026);
    write(root, "readme.txt", b"Backupator format v1 fixture\n");
    write(root, "empty", b"");
    write(root, "docs/résumé.txt", "accents é à ü".as_bytes());
    let mut text = Vec::new();
    while text.len() < 2_500_000 {
        text.extend_from_slice(format!("line {} {}\n", text.len(), rng.next() % 1000).as_bytes());
    }
    write(root, "big/log.txt", &text); // several chunks, compressible
    write(root, "random.bin", &rng.bytes(20_000));
    fs::create_dir_all(root.join("empty-dir")).unwrap();
    std::os::unix::fs::symlink("readme.txt", root.join("link")).unwrap();
}

fn manifest(root: &Path) -> BTreeMap<String, String> {
    describe(root)
        .into_iter()
        .map(|(k, v)| {
            let v = match v {
                Node::File { content_hash, size, mode, .. } => format!("file {size} {mode:o} {content_hash}"),
                Node::Dir { .. } => "dir".to_string(),
                Node::Link { target, .. } => format!("link {}", String::from_utf8_lossy(&target)),
            };
            (String::from_utf8_lossy(&k).into_owned(), v)
        })
        .collect()
}

#[test]
fn version_1_repository_still_restores() {
    let dir = fixture_dir();
    if std::env::var("BACKUPATOR_WRITE_FIXTURE").is_ok() {
        let _ = fs::remove_dir_all(&dir);
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src");
        source(&src);
        let key = MasterKey::generate();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("key.txt"), keyfile::export_plain(&key, Some("fixture"))).unwrap();
        let repo = Repo::open_or_init(Arc::new(LocalBackend::new(dir.join("repo"))), key, None).unwrap();
        backup(&repo, &src, &BackupOptions { job: "fixture".into(), pack_size: 300_000, ..Default::default() }, &Monitor::new()).unwrap();
        fs::write(dir.join("manifest.json"), serde_json::to_string_pretty(&manifest(&src)).unwrap()).unwrap();
    }
    let key = keyfile::import(&fs::read_to_string(dir.join("key.txt")).unwrap(), None).unwrap();
    let expected: BTreeMap<String, String> = serde_json::from_slice(&fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    let repo = Repo::open(Arc::new(LocalBackend::new(dir.join("repo"))), key, None).unwrap();
    let snap = repo.find_snapshot("latest").unwrap();
    let t = tempfile::tempdir().unwrap();
    let target = t.path().join("r");
    restore(&repo, &snap, &target, &RestoreOptions::default(), &Monitor::new()).unwrap();
    assert_eq!(manifest(&target), expected);
}
