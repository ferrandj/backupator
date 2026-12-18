//! A backup never has to start over: it is tried again on its own after a failure, and a stop of the app (container
//! update, NAS restart) only pauses it. Each new attempt continues where the previous one stopped.

mod common;

use backupator::app::runner::Runner;
use backupator::app::store::{Destination, Job, Store};
use common::*;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn store_with_job(data: &Path, src: &Path, dest: &Path, compression: i32) -> (Arc<Store>, String) {
    let store = Arc::new(Store::open(data).unwrap());
    let key = store.add_key(&backupator::crypto::MasterKey::generate(), "k").unwrap();
    let job = Job {
        id: backupator::app::store::new_id(),
        name: "Docs".into(),
        source: src.display().to_string(),
        destination: Destination::Local { path: dest.display().to_string() },
        key_id: key.id,
        schedule: String::new(),
        enabled: true,
        compression,
        excludes: vec![],
        draft: false,
    };
    store
        .update(|s| {
            s.jobs.push(job.clone());
            Ok(())
        })
        .unwrap();
    (store, job.id)
}

fn wait_for(what: &str, limit: Duration, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn statuses(r: &Runner) -> Vec<String> {
    r.history().iter().rev().map(|h| format!("{}:{}", h.trigger, h.status)).collect()
}

#[test]
fn failed_backup_is_tried_again_and_succeeds() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    write(&src, "a.txt", b"hello");
    let dest = t.path().join("dest");
    let (store, job) = store_with_job(&t.path().join("data"), &src, &dest, 3);
    let runner = Runner::new(store.clone());
    runner.set_retry_delays(vec![Duration::from_millis(300), Duration::from_millis(300)]);
    runner.start();

    // the folder is not there for now (like a disk not mounted yet)
    std::fs::rename(&src, t.path().join("away")).unwrap();
    runner.enqueue(&job, backupator::app::runner::TaskKind::Backup, "manual").unwrap();
    wait_for("the first failure", Duration::from_secs(20), || !runner.history().is_empty());
    let first = &runner.history()[0];
    assert_eq!(first.status, "retry", "{first:?}");
    assert!(first.message.contains("Nouvel essai automatique"), "{}", first.message);
    assert_eq!(runner.pending().len(), 1);
    assert!(t.path().join("data/resume.json").exists(), "survives a restart");

    // it is back before the next attempt
    std::fs::rename(t.path().join("away"), &src).unwrap();
    wait_for("the retry", Duration::from_secs(20), || runner.history().iter().any(|h| h.status == "success"));
    runner.wait_idle();
    assert_eq!(statuses(&runner), ["manual:retry", "retry:success"]);
    assert!(runner.pending().is_empty());
    assert!(!t.path().join("data/resume.json").exists());
}

#[test]
fn attempts_stop_after_the_last_one_and_can_be_called_off() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    write(&src, "a.txt", b"hello");
    let dest = t.path().join("dest");
    let (store, job) = store_with_job(&t.path().join("data"), &src, &dest, 3);
    std::fs::remove_dir_all(&src).unwrap();
    let runner = Runner::new(store.clone());
    runner.set_retry_delays(vec![Duration::from_millis(100), Duration::from_millis(100)]);
    runner.start();
    runner.enqueue(&job, backupator::app::runner::TaskKind::Backup, "manual").unwrap();
    wait_for("the last attempt", Duration::from_secs(30), || runner.history().iter().any(|h| h.status == "failed"));
    runner.wait_idle();
    assert_eq!(statuses(&runner), ["manual:retry", "retry:retry", "retry:failed"]);
    assert!(runner.history()[0].message.contains("Échec après 3 essais"), "{}", runner.history()[0].message);
    assert!(runner.pending().is_empty());

    // called off by the user: no further attempt
    runner.set_retry_delays(vec![Duration::from_millis(400)]);
    runner.enqueue(&job, backupator::app::runner::TaskKind::Backup, "manual").unwrap();
    wait_for("the failure", Duration::from_secs(20), || runner.history().len() == 4);
    assert_eq!(runner.pending().len(), 1);
    assert!(runner.cancel_retry(&job));
    std::thread::sleep(Duration::from_millis(800));
    runner.wait_idle();
    assert_eq!(runner.history().len(), 4, "{:?}", statuses(&runner));
    assert!(!t.path().join("data/resume.json").exists());
}

/// The app is stopped in the middle of a backup (container update): the backup stops cleanly, is not reported as
/// failed, and continues by itself, where it was, when the app starts again.
#[test]
fn update_of_the_container_pauses_the_backup_and_it_continues_after() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    let mut rng = Rng::new(31);
    for i in 0..48 {
        write(&src, &format!("f{i:02}.bin"), &rng.bytes(1_500_000));
    }
    let dest = t.path().join("dest");
    let data = t.path().join("data");
    // slow compression: the backup lasts long enough to be stopped half way
    let (store, job) = store_with_job(&data, &src, &dest, 19);
    let runner = Runner::new(store.clone());
    runner.start();
    runner.enqueue(&job, backupator::app::runner::TaskKind::Backup, "schedule").unwrap();
    wait_for("some progress", Duration::from_secs(60), || runner.current().map(|c| c.progress.files_done >= 20).unwrap_or(false));
    runner.shutdown(Duration::from_secs(60));
    assert!(runner.current().is_none(), "stopped cleanly");
    let rec = runner.history()[0].clone();
    assert_eq!(rec.status, "interrupted", "{rec:?}");
    assert!(rec.message.contains("reprend toute seule"), "{}", rec.message);
    assert!(std::fs::read_to_string(data.join("resume.json")).unwrap().contains(&job));
    assert!(std::fs::read_dir(dest.join("snapshots")).map(|mut d| d.next().is_none()).unwrap_or(true), "no half snapshot");
    drop(runner);
    drop(store);

    // the new container starts: the backup continues by itself
    let store = Arc::new(Store::open(&data).unwrap());
    let runner = Runner::new(store.clone());
    runner.start();
    wait_for("the resumed backup", Duration::from_secs(120), || runner.history().iter().any(|h| h.trigger == "resume" && h.status != "interrupted"));
    runner.wait_idle();
    let rec = runner.history()[0].clone();
    assert_eq!(rec.status, "success", "{rec:?}");
    assert!(rec.details["files_resumed"].as_u64().unwrap() >= 10, "{}", rec.details);
    assert!(!data.join("resume.json").exists());

    // and it restores exactly
    let s = store.get();
    let j = s.jobs.iter().find(|j| j.id == job).unwrap();
    let repo = store.repo(j, false).unwrap();
    let target = t.path().join("restored");
    backupator::restore::restore(&repo, &repo.find_snapshot("latest").unwrap(), &target, &Default::default(), &backupator::progress::Monitor::new()).unwrap();
    assert_same_tree(&src, &target);
}

/// A hard stop (the process is killed, no time to stop cleanly): the backup that was running still continues at the
/// next start. A task that keeps making the app stop is not started again forever.
#[test]
fn hard_stop_still_resumes_but_not_forever() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("src");
    write(&src, "a.txt", b"hello");
    let data = t.path().join("data");
    let (store, job) = store_with_job(&data, &src, &t.path().join("dest"), 3);
    let running = |attempt: u32| {
        format!(r#"{{"{job}:backup": {{"job_id": "{job}", "job_name": "Docs", "kind": {{"type": "backup"}}, "attempt": {attempt}, "at": null}}}}"#)
    };
    std::fs::write(data.join("resume.json"), running(0)).unwrap();
    let runner = Runner::new(store.clone());
    runner.start();
    wait_for("the resumed backup", Duration::from_secs(20), || !runner.history().is_empty());
    runner.wait_idle();
    assert_eq!(statuses(&runner), ["resume:success"]);
    assert!(!data.join("resume.json").exists());

    std::fs::write(data.join("resume.json"), running(6)).unwrap();
    let r2 = Runner::new(store.clone());
    assert!(r2.pending().is_empty(), "given up after too many restarts in a row");
}
