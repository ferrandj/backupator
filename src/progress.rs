//! Live progress of a backup or restore, shared with the web UI, and cancellation.

use serde::Serialize;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Debug, Default, Serialize)]
pub struct Progress {
    pub phase: String,
    pub files_total: u64,
    pub bytes_total: u64,
    pub files_done: u64,
    pub bytes_done: u64,
    /// Bytes sent to (backup) or received from (restore) the destination.
    pub transferred: u64,
    pub current: String,
    /// Files whose saving is already complete and recorded for a resume (backup), and their size.
    pub kept_files: u64,
    pub kept_bytes: u64,
    /// Files that were not read again because an interrupted backup had already saved them.
    pub resumed_files: u64,
}

#[derive(Default)]
pub struct Monitor {
    progress: Mutex<Progress>,
    cancel: AtomicBool,
}

impl Monitor {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn update(&self, f: impl FnOnce(&mut Progress)) {
        f(&mut self.progress.lock().unwrap());
    }
    pub fn snapshot(&self) -> Progress {
        self.progress.lock().unwrap().clone()
    }
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
    pub fn check(&self) -> anyhow::Result<()> {
        if self.is_cancelled() {
            anyhow::bail!(Cancelled);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cancelled")
    }
}
impl std::error::Error for Cancelled {}

pub fn is_cancelled(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<Cancelled>().is_some())
}
