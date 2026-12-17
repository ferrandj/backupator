//! Backupator: encrypted (post-quantum), deduplicated, incremental backups of folders to pCloud.

pub mod app;
pub mod backend;
pub mod backup;
pub mod check;
pub mod crypto;
pub mod keyfile;
pub mod log;
pub mod progress;
pub mod repo;
pub mod restore;
pub mod webpush;
