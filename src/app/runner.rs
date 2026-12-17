//! Runs backups, restores and checks one at a time (a NAS has limited CPU, disk and bandwidth), keeps their history.

use super::store::Store;
use crate::backup::{BackupOptions, backup};
use crate::check::check;
use crate::progress::{Monitor, Progress, is_cancelled};
use crate::restore::{RestoreOptions, restore};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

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
}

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
        Arc::new(Self {
            queue: Mutex::new(VecDeque::new()),
            current: Mutex::new(None),
            history: Mutex::new(history),
            wake: Condvar::new(),
            next_id: AtomicU64::new(next),
            notifier: Mutex::new(super::push::Notifier::new(store.clone())),
            store,
        })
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
        q.push_back(Task { id, job_id: job_id.into(), job_name: job.name, kind, trigger: trigger.into(), queued: chrono::Local::now().to_rfc3339() });
        self.wake.notify_all();
        Ok(id)
    }

    /// Cancel a queued or running task.
    pub fn cancel(&self, id: u64) -> bool {
        let mut q = self.queue.lock().unwrap();
        if let Some(pos) = q.iter().position(|t| t.id == id) {
            let t = q.remove(pos).unwrap();
            drop(q);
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

    fn worker(self: Arc<Self>) {
        loop {
            let task = {
                let mut q = self.queue.lock().unwrap();
                loop {
                    if let Some(t) = q.pop_front() {
                        // becomes "current" before the queue lock is released: never invisible to wait_idle
                        let mon = Arc::new(Monitor::new());
                        *self.current.lock().unwrap() = Some((t.clone(), mon, chrono::Local::now().to_rfc3339()));
                        break t;
                    }
                    q = self.wake.wait(q).unwrap();
                }
            };
            let (mon, started) = {
                let c = self.current.lock().unwrap();
                let (_, m, s) = c.as_ref().unwrap();
                (m.clone(), s.clone())
            };
            crate::log::info(&format!("{} of \"{}\" started ({})", task.kind.label(), task.job_name, task.trigger));
            let rec = self.run(&task, &mon, started);
            crate::log::info(&format!("{} of \"{}\": {} {}", task.kind.label(), task.job_name, rec.status, rec.message));
            self.record(rec);
            *self.current.lock().unwrap() = None;
        }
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
                    let opts = BackupOptions { job: job.name.clone(), compression: job.compression, excludes: job.excludes.clone(), ..Default::default() };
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
