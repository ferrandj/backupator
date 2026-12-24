//! Runs backups, restores and checks one at a time (a NAS has limited CPU, disk and bandwidth), keeps their history.
//!
//! Nothing is lost when a task is interrupted:
//! - a backup that fails is tried again automatically, later (5 min, 30 min, 2 h, 4 h), and every attempt continues
//!   where the previous one stopped (see the checkpoint in `backup`);
//! - when the app stops (container update, NAS restart), the running task stops cleanly, and it is started again
//!   automatically, where it was, when the app is back. Even after a hard stop: `resume.json` lists what was running.

use super::store::Store;
use crate::backup::{BackupOptions, backup};
use crate::check::check;
use crate::progress::{Monitor, Progress, is_cancelled};
use crate::restore::{RestoreOptions, restore};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum TaskKind {
    Backup,
    Restore { snapshot: String, target: String, include: Vec<String>, overwrite: bool },
    Check { deep: bool },
}

impl TaskKind {
    fn label(&self) -> &'static str {
        match self {
            TaskKind::Backup => "backup",
            TaskKind::Restore { .. } => "restore",
            TaskKind::Check { .. } => "check",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Task {
    pub id: u64,
    pub job_id: String,
    pub job_name: String,
    pub kind: TaskKind,
    pub trigger: String,
    pub queued: String,
    /// Automatic attempts that came before this one (0: first attempt).
    #[serde(skip_serializing_if = "is_zero")]
    pub attempt: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// A task to start again on its own: after a failure (at a set time), or because the app stopped while it ran.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pending {
    pub job_id: String,
    pub job_name: String,
    pub kind: TaskKind,
    /// Attempts already made.
    pub attempt: u32,
    /// When to start it again (RFC 3339). None: it is running now (so if the app stops, it resumes at the restart).
    pub at: Option<String>,
    /// Why it is waiting (last error), shown in the UI.
    #[serde(default)]
    pub reason: String,
}

/// Delays before the automatic attempts that follow a failed backup.
pub const RETRY_DELAYS: [Duration; 4] =
    [Duration::from_secs(5 * 60), Duration::from_secs(30 * 60), Duration::from_secs(2 * 3600), Duration::from_secs(4 * 3600)];
/// Restarts in a row during the same task before giving up (a task that makes the app crash must not loop forever).
const MAX_RESTARTS: u32 = 6;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunRecord {
    pub id: u64,
    pub job_id: String,
    pub job_name: String,
    pub kind: String,
    pub trigger: String,
    pub started: String,
    pub finished: String,
    /// success, warning, failed, cancelled
    pub status: String,
    pub message: String,
    #[serde(default)]
    pub snapshot: Option<String>,
    #[serde(default)]
    pub details: serde_json::Value,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Current {
    pub task: Task,
    pub started: String,
    pub progress: Progress,
}

pub struct Runner {
    store: Arc<Store>,
    queue: Mutex<VecDeque<Task>>,
    current: Mutex<Option<(Task, Arc<Monitor>, String)>>,
    history: Mutex<Vec<RunRecord>>,
    wake: Condvar,
    next_id: AtomicU64,
    notifier: Mutex<Arc<super::push::Notifier>>,
    /// Keyed by job id + kind of task.
    pending: Mutex<BTreeMap<String, Pending>>,
    retry_delays: Mutex<Vec<Duration>>,
    stopping: AtomicBool,
}

fn pending_key(job_id: &str, kind: &TaskKind) -> String {
    format!("{job_id}:{}", kind.label())
}

fn later(d: Duration) -> String {
    (chrono::Local::now() + chrono::Duration::from_std(d).unwrap_or_default()).to_rfc3339()
}

fn due(at: &Option<String>) -> bool {
    match at {
        None => false,
        Some(at) => chrono::DateTime::parse_from_rfc3339(at).map(|t| t <= chrono::Local::now()).unwrap_or(true),
    }
}

fn hhmm(at: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(at).map(|t| t.with_timezone(&chrono::Local).format("%H:%M").to_string()).unwrap_or_default()
}

const HISTORY_MAX: usize = 500;

pub fn fmt_bytes(n: u64) -> String {
    let units = ["o", "Ko", "Mo", "Go", "To"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} o")
    } else if v < 10.0 {
        format!("{v:.1} {}", units[i]).replace('.', ",")
    } else {
        format!("{v:.0} {}", units[i])
    }
}

/// "0 fichier", "1 fichier", "2 fichiers" (French: singular below 2).
pub fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n < 2 { one } else { many })
}

impl Runner {
    pub fn new(store: Arc<Store>) -> Arc<Self> {
        let history: Vec<RunRecord> = std::fs::read(store.dir.join("history.json")).ok().and_then(|r| serde_json::from_slice(&r).ok()).unwrap_or_default();
        let next = history.iter().map(|r| r.id).max().unwrap_or(0) + 1;
        // what was running or waiting when the app stopped
        let mut pending: BTreeMap<String, Pending> =
            std::fs::read(store.dir.join("resume.json")).ok().and_then(|r| serde_json::from_slice(&r).ok()).unwrap_or_default();
        pending.retain(|_, p| {
            if p.at.is_some() {
                return true;
            }
            p.attempt += 1;
            if p.attempt > MAX_RESTARTS {
                crate::log::warn(&format!("\"{}\" was interrupted {} times in a row, not started again automatically", p.job_name, p.attempt));
                return false;
            }
            crate::log::info(&format!("{} of \"{}\" was interrupted by a stop of the app: it continues now", p.kind.label(), p.job_name));
            p.at = Some(chrono::Local::now().to_rfc3339());
            p.reason = "interrompue par un arrêt de l’application".into();
            true
        });
        let me = Arc::new(Self {
            queue: Mutex::new(VecDeque::new()),
            current: Mutex::new(None),
            history: Mutex::new(history),
            wake: Condvar::new(),
            next_id: AtomicU64::new(next),
            notifier: Mutex::new(super::push::Notifier::new(store.clone())),
            pending: Mutex::new(pending),
            retry_delays: Mutex::new(RETRY_DELAYS.to_vec()),
            stopping: AtomicBool::new(false),
            store,
        });
        me.save_pending(&me.pending.lock().unwrap());
        me
    }

    /// Changes the delays between automatic attempts (tests).
    pub fn set_retry_delays(&self, d: Vec<Duration>) {
        *self.retry_delays.lock().unwrap() = d;
    }

    fn save_pending(&self, p: &BTreeMap<String, Pending>) {
        let path = self.store.dir.join("resume.json");
        let r = if p.is_empty() {
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            }
        } else {
            crate::backend::local::write_atomic(&path, &serde_json::to_vec_pretty(p).unwrap_or_default())
        };
        if let Err(e) = r {
            crate::log::warn(&format!("cannot save the list of tasks to resume: {e:#}"));
        }
    }

    /// Tasks that will start again on their own (after a failure, or interrupted by a stop of the app).
    pub fn pending(&self) -> Vec<Pending> {
        self.pending.lock().unwrap().values().filter(|p| p.at.is_some()).cloned().collect()
    }

    /// Forget the automatic attempt planned for this job (the user will start it when they want).
    pub fn cancel_retry(&self, job_id: &str) -> bool {
        let mut p = self.pending.lock().unwrap();
        let before = p.len();
        p.retain(|_, v| !(v.job_id == job_id && v.at.is_some()));
        let changed = p.len() != before;
        if changed {
            self.save_pending(&p);
        }
        changed
    }

    /// The app is stopping (container update…): the running task stops cleanly and resumes at the next start.
    /// Waits at most `grace` for it to have recorded where it was.
    pub fn shutdown(&self, grace: Duration) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Some((t, m, _)) = self.current.lock().unwrap().as_ref() {
            crate::log::info(&format!("stopping: {} of \"{}\" is interrupted, it continues at the next start", t.kind.label(), t.job_name));
            m.cancel();
        }
        self.wake.notify_all();
        let start = std::time::Instant::now();
        while self.current.lock().unwrap().is_some() && start.elapsed() < grace {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Who is told when a task ends (phones and browsers that subscribed).
    pub fn notifier(&self) -> Arc<super::push::Notifier> {
        self.notifier.lock().unwrap().clone()
    }

    /// Replaces the notifier (tests use one that talks to a local fake push service).
    pub fn set_notifier(&self, n: Arc<super::push::Notifier>) {
        *self.notifier.lock().unwrap() = n;
    }

    pub fn start(self: &Arc<Self>) {
        let me = self.clone();
        std::thread::Builder::new().name("runner".into()).spawn(move || me.worker()).expect("runner thread");
    }

    /// Queue a task. A job is never queued twice for the same kind of work.
    pub fn enqueue(&self, job_id: &str, kind: TaskKind, trigger: &str) -> Result<u64> {
        self.enqueue_attempt(job_id, kind, trigger, 0)
    }

    fn enqueue_attempt(&self, job_id: &str, kind: TaskKind, trigger: &str, attempt: u32) -> Result<u64> {
        let job = self.store.job(job_id)?;
        if job.draft && kind == TaskKind::Backup {
            bail!("\"{}\" is still being prepared: complete it and start it first", job.name);
        }
        let mut q = self.queue.lock().unwrap();
        let busy = q.iter().any(|t| t.job_id == job_id && t.kind.label() == kind.label())
            || self.current.lock().unwrap().as_ref().map(|(t, ..)| t.job_id == job_id && t.kind.label() == kind.label()).unwrap_or(false);
        if busy && kind == TaskKind::Backup {
            bail!("a backup of \"{}\" is already queued or running", job.name);
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        q.push_back(Task { id, job_id: job_id.into(), job_name: job.name, kind, trigger: trigger.into(), queued: chrono::Local::now().to_rfc3339(), attempt });
        self.wake.notify_all();
        Ok(id)
    }

    /// Cancel a queued or running task.
    pub fn cancel(&self, id: u64) -> bool {
        let mut q = self.queue.lock().unwrap();
        if let Some(pos) = q.iter().position(|t| t.id == id) {
            let t = q.remove(pos).unwrap();
            drop(q);
            // removed by the user: not started again automatically either
            {
                let mut p = self.pending.lock().unwrap();
                if p.remove(&pending_key(&t.job_id, &t.kind)).is_some() {
                    self.save_pending(&p);
                }
            }
            let now = chrono::Local::now().to_rfc3339();
            self.record(RunRecord {
                id: t.id,
                job_id: t.job_id,
                job_name: t.job_name,
                kind: t.kind.label().into(),
                trigger: t.trigger,
                started: now.clone(),
                finished: now,
                status: "cancelled".into(),
                message: "annulé avant de commencer".into(),
                snapshot: None,
                details: serde_json::Value::Null,
                warnings: vec![],
            });
            return true;
        }
        if let Some((t, m, _)) = self.current.lock().unwrap().as_ref()
            && t.id == id
        {
            m.cancel();
            return true;
        }
        false
    }

    pub fn queue(&self) -> Vec<Task> {
        self.queue.lock().unwrap().iter().cloned().collect()
    }

    pub fn current(&self) -> Option<Current> {
        self.current.lock().unwrap().as_ref().map(|(t, m, s)| Current { task: t.clone(), started: s.clone(), progress: m.snapshot() })
    }

    pub fn history(&self) -> Vec<RunRecord> {
        self.history.lock().unwrap().clone()
    }

    /// Wait until nothing is queued or running (tests and CLI).
    pub fn wait_idle(&self) {
        loop {
            if self.queue.lock().unwrap().is_empty() && self.current.lock().unwrap().is_none() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Queue the automatic attempts whose time has come.
    fn queue_due(&self) {
        let due: Vec<Pending> = self.pending.lock().unwrap().values().filter(|p| due(&p.at)).cloned().collect();
        for p in due {
            let trigger = if p.reason.starts_with("interrompue") { "resume" } else { "retry" };
            match self.enqueue_attempt(&p.job_id, p.kind.clone(), trigger, p.attempt) {
                Ok(_) => {
                    // queued: until it starts, it is no longer "waiting"
                    if let Some(v) = self.pending.lock().unwrap().get_mut(&pending_key(&p.job_id, &p.kind)) {
                        v.at = None;
                    }
                }
                Err(e) => {
                    let busy = format!("{e:#}").contains("already queued");
                    if !busy {
                        // job deleted, or being prepared again: nothing to resume
                        crate::log::warn(&format!("\"{}\" not started again: {e:#}", p.job_name));
                        let mut pend = self.pending.lock().unwrap();
                        pend.remove(&pending_key(&p.job_id, &p.kind));
                        self.save_pending(&pend);
                    }
                }
            }
        }
    }

    fn next_wake(&self) -> Duration {
        let now = chrono::Local::now();
        self.pending
            .lock()
            .unwrap()
            .values()
            .filter_map(|p| p.at.as_ref().and_then(|a| chrono::DateTime::parse_from_rfc3339(a).ok()))
            .map(|t| (t.with_timezone(&chrono::Local) - now).to_std().unwrap_or(Duration::ZERO))
            .min()
            .unwrap_or(Duration::from_secs(30))
            .clamp(Duration::from_millis(10), Duration::from_secs(30))
    }

    fn worker(self: Arc<Self>) {
        loop {
            if !self.stopping.load(Ordering::SeqCst) {
                self.queue_due();
            }
            let task = {
                let mut q = self.queue.lock().unwrap();
                loop {
                    if self.stopping.load(Ordering::SeqCst) {
                        drop(q);
                        std::thread::sleep(Duration::from_millis(100));
                        q = self.queue.lock().unwrap();
                        continue;
                    }
                    if let Some(t) = q.pop_front() {
                        // becomes "current" before the queue lock is released: never invisible to wait_idle
                        let mon = Arc::new(Monitor::new());
                        *self.current.lock().unwrap() = Some((t.clone(), mon, chrono::Local::now().to_rfc3339()));
                        break t;
                    }
                    let wait = self.next_wake();
                    q = self.wake.wait_timeout(q, wait).unwrap().0;
                    drop(q);
                    self.queue_due();
                    q = self.queue.lock().unwrap();
                }
            };
            let (mon, started) = {
                let c = self.current.lock().unwrap();
                let (_, m, s) = c.as_ref().unwrap();
                (m.clone(), s.clone())
            };
            crate::log::info(&format!("{} of \"{}\" started ({})", task.kind.label(), task.job_name, task.trigger));
            let key = pending_key(&task.job_id, &task.kind);
            {
                // running: if the app stops now, it is resumed at the next start
                let mut p = self.pending.lock().unwrap();
                let attempt = if task.trigger == "resume" || task.trigger == "retry" { task.attempt } else { 0 };
                p.insert(
                    key.clone(),
                    Pending { job_id: task.job_id.clone(), job_name: task.job_name.clone(), kind: task.kind.clone(), attempt, at: None, reason: String::new() },
                );
                self.save_pending(&p);
            }
            let mut rec = self.run(&task, &mon, started);
            self.after_run(&task, &key, &mut rec, &mon);
            crate::log::info(&format!("{} of \"{}\": {} {}", task.kind.label(), task.job_name, rec.status, rec.message));
            self.record(rec);
            *self.current.lock().unwrap() = None;
        }
    }

    /// Decide what happens next: done, tried again later, or resumed at the next start of the app.
    fn after_run(&self, task: &Task, key: &str, rec: &mut RunRecord, mon: &Monitor) {
        let mut p = self.pending.lock().unwrap();
        let progress = mon.snapshot();
        let kept = if task.kind == TaskKind::Backup && progress.kept_files > 0 {
            format!(" {} ({}) déjà enregistrés sont conservés.", plural(progress.kept_files, "fichier", "fichiers"), fmt_bytes(progress.kept_bytes))
        } else {
            String::new()
        };
        if rec.status == "cancelled" && self.stopping.load(Ordering::SeqCst) {
            // stopped by the app stopping, not by the user: resumes at the next start
            rec.status = "interrupted".into();
            rec.message =
                format!("interrompue par l’arrêt de l’application (mise à jour ?) : elle reprend toute seule au redémarrage, là où elle en était.{kept}");
            // stays in the list with at = None: the next start resumes it
            return;
        }
        let attempt = p.get(key).map(|v| v.attempt).unwrap_or(0);
        let delays = self.retry_delays.lock().unwrap().clone();
        match rec.status.as_str() {
            "failed" if task.kind == TaskKind::Backup && (attempt as usize) < delays.len() => {
                let at = later(delays[attempt as usize]);
                rec.status = "retry".into();
                let reason = rec.message.clone();
                rec.message = format!(
                    "{reason} — Nouvel essai automatique à {} (essai {}/{}), il reprendra là où elle s’est arrêtée.{kept}",
                    hhmm(&at),
                    attempt + 2,
                    delays.len() + 1
                );
                rec.details =
                    serde_json::json!({ "retry_at": at, "attempt": attempt + 1, "kept_files": progress.kept_files, "kept_bytes": progress.kept_bytes });
                p.insert(
                    key.into(),
                    Pending {
                        job_id: task.job_id.clone(),
                        job_name: task.job_name.clone(),
                        kind: task.kind.clone(),
                        attempt: attempt + 1,
                        at: Some(at),
                        reason,
                    },
                );
            }
            "failed" if task.kind == TaskKind::Backup => {
                rec.message = format!(
                    "{} — Échec après {} essais.{kept} « Reprendre » (ou la prochaine sauvegarde planifiée) continue là où elle s’est arrêtée.",
                    rec.message,
                    attempt + 1
                );
                p.remove(key);
            }
            "cancelled" if task.kind == TaskKind::Backup => {
                rec.message = format!("annulée.{kept} « Reprendre » continue là où elle s’est arrêtée.");
                p.remove(key);
            }
            _ => {
                p.remove(key);
            }
        }
        self.save_pending(&p);
    }

    fn record(&self, rec: RunRecord) {
        let notifier = self.notifier();
        notifier.run_finished(&rec);
        let mut h = self.history.lock().unwrap();
        h.insert(0, rec);
        h.truncate(HISTORY_MAX);
        let _ = crate::backend::local::write_atomic(&self.store.dir.join("history.json"), &serde_json::to_vec(&*h).unwrap_or_default());
    }

    fn run(&self, task: &Task, mon: &Monitor, started: String) -> RunRecord {
        let mut rec = RunRecord {
            id: task.id,
            job_id: task.job_id.clone(),
            job_name: task.job_name.clone(),
            kind: task.kind.label().into(),
            trigger: task.trigger.clone(),
            started,
            finished: String::new(),
            status: "success".into(),
            message: String::new(),
            snapshot: None,
            details: serde_json::Value::Null,
            warnings: vec![],
        };
        let res = (|| -> Result<()> {
            let job = self.store.job(&task.job_id)?;
            match &task.kind {
                TaskKind::Backup => {
                    ensure!(!job.draft, "\"{}\" is still being prepared: complete it and start it first", job.name);
                    let repo = self.store.repo(&job, true)?;
                    let opts = BackupOptions {
                        job: job.name.clone(),
                        compression: job.compression,
                        excludes: job.excludes.clone(),
                        never: Some(self.store.keys_dir()),
                        ..Default::default()
                    };
                    let s = backup(&repo, std::path::Path::new(&job.source), &opts, mon)?;
                    rec.snapshot = Some(s.name.clone());
                    rec.message = format!(
                        "{} ({}), {}, {} de nouvelles données, {} envoyés",
                        plural(s.stats.files, "fichier", "fichiers"),
                        fmt_bytes(s.stats.bytes),
                        plural(s.stats.files_changed, "modifié", "modifiés"),
                        fmt_bytes(s.stats.new_bytes),
                        fmt_bytes(s.stats.uploaded_bytes)
                    );
                    rec.details = serde_json::to_value(&s.stats)?;
                    rec.warnings = s.warnings.iter().take(200).cloned().collect();
                }
                TaskKind::Restore { snapshot, target, include, overwrite } => {
                    let repo = self.store.repo(&job, false)?;
                    let snap = repo.find_snapshot(snapshot)?;
                    let opts = RestoreOptions { include: include.clone(), overwrite: *overwrite, ..Default::default() };
                    let r = restore(&repo, &snap, &PathBuf::from(target), &opts, mon)?;
                    rec.snapshot = Some(snap.name);
                    rec.message = format!("{} ({}) dans {target}", plural(r.files, "fichier restauré", "fichiers restaurés"), fmt_bytes(r.bytes));
                    rec.details = serde_json::to_value(&r)?;
                    rec.warnings = r.warnings.iter().take(200).cloned().collect();
                }
                TaskKind::Check { deep } => {
                    let repo = self.store.repo(&job, false)?;
                    let r = check(&repo, *deep, mon)?;
                    rec.message = if r.ok() {
                        format!("{} sauvegardes, {} paquets vérifiés", r.snapshots, r.packs)
                    } else {
                        format!("{} problème(s) trouvé(s)", r.errors.len())
                    };
                    if !r.ok() {
                        rec.status = "failed".into();
                    }
                    rec.warnings = r.errors.iter().take(200).cloned().collect();
                    rec.details = serde_json::to_value(&r)?;
                }
            }
            Ok(())
        })();
        if let Err(e) = res {
            if is_cancelled(&e) {
                rec.status = "cancelled".into();
                rec.message = "annulé".into();
            } else {
                rec.status = "failed".into();
                rec.message = format!("{e:#}");
            }
        } else if rec.status == "success" && !rec.warnings.is_empty() {
            rec.status = "warning".into();
        }
        rec.finished = chrono::Local::now().to_rfc3339();
        rec
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn bytes_are_readable() {
        assert_eq!(super::fmt_bytes(0), "0 o");
        assert_eq!(super::fmt_bytes(1536), "1,5 Ko");
        assert_eq!(super::fmt_bytes(3_000_000), "2,9 Mo");
        assert_eq!(super::fmt_bytes(50 << 30), "50 Go");
        assert_eq!(super::plural(1, "fichier", "fichiers"), "1 fichier");
        assert_eq!(super::plural(3, "fichier", "fichiers"), "3 fichiers");
    }
}
