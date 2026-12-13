//! Where encrypted objects are stored. A backend only ever sees opaque, encrypted, content-addressed files.
//!
//! Paths are relative to the repository root and use `/` (e.g. `packs/ab/ab12…`).

pub mod gdrive;
pub mod local;
pub mod pcloud;
pub mod rclone;

use anyhow::Result;
use std::sync::Arc;
use std::time::Duration;

/// Error returned when an object does not exist (check with [`is_not_found`]).
#[derive(Debug)]
pub struct NotFound(pub String);

impl std::fmt::Display for NotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "not found: {}", self.0)
    }
}
impl std::error::Error for NotFound {}

pub fn is_not_found(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<NotFound>().is_some())
}

/// An error that retrying will not fix (bad credentials, refused by the provider, …).
#[derive(Debug)]
pub struct Permanent(pub String);

impl std::fmt::Display for Permanent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Permanent {}

pub fn is_permanent(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<Permanent>().is_some() || c.downcast_ref::<NotFound>().is_some())
}

pub trait Backend: Send + Sync {
    /// Store a whole object. Must be atomic: after an interruption the object is either complete or absent.
    fn put(&self, path: &str, data: &[u8]) -> Result<()>;
    /// Read a whole object ([`NotFound`] when missing).
    fn get(&self, path: &str) -> Result<Vec<u8>>;
    /// Names of the objects (files) directly in a folder. A missing folder is an empty list.
    fn list(&self, dir: &str) -> Result<Vec<String>>;
    /// Size of an object, `None` when it does not exist.
    fn stat(&self, path: &str) -> Result<Option<u64>>;
    fn delete(&self, path: &str) -> Result<()>;
    /// Human readable location, for logs and the UI.
    fn describe(&self) -> String;
}

/// What a folder of a storage holds, to choose where a backup goes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FolderListing {
    /// False when the folder does not exist (yet): it is created by the first backup.
    pub exists: bool,
    pub dirs: Vec<String>,
    pub files: Vec<String>,
}

impl FolderListing {
    /// A Backupator backup lives here (its `config` object is at the top of the folder).
    pub fn has_backup(&self) -> bool {
        self.files.iter().any(|f| f == "config")
    }
}

/// Browsing a storage account from its root (paths like `Backupator/Photos`; `""` is the root).
pub trait Folders: Send + Sync {
    fn browse(&self, path: &str) -> Result<FolderListing>;
    /// Create a folder and its parents; nothing happens if it exists.
    fn create_folder(&self, path: &str) -> Result<()>;
}

/// A folder path from the root of a storage, checked: no `.` or `..`, no control characters, sane length.
pub fn folder_path(p: &str) -> Result<String> {
    let parts: Vec<&str> = p.split('/').map(str::trim).filter(|s| !s.is_empty()).collect();
    for part in &parts {
        if *part == "." || *part == ".." || part.chars().any(char::is_control) || part.len() > 255 {
            anyhow::bail!(Permanent(format!("invalid folder name {part:?}")));
        }
    }
    anyhow::ensure!(parts.len() <= 32, "folder too deep");
    Ok(parts.join("/"))
}

impl<T: Backend + ?Sized> Backend for Arc<T> {
    fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        (**self).put(path, data)
    }
    fn get(&self, path: &str) -> Result<Vec<u8>> {
        (**self).get(path)
    }
    fn list(&self, dir: &str) -> Result<Vec<String>> {
        (**self).list(dir)
    }
    fn stat(&self, path: &str) -> Result<Option<u64>> {
        (**self).stat(path)
    }
    fn delete(&self, path: &str) -> Result<()> {
        (**self).delete(path)
    }
    fn describe(&self) -> String {
        (**self).describe()
    }
}

/// Retries transient failures (network drops, timeouts, provider hiccups) with exponential backoff.
/// Every operation is idempotent (objects are content-addressed), so retrying is always safe.
pub struct Retry<B> {
    inner: B,
    attempts: u32,
    base_delay: Duration,
}

impl<B: Backend> Retry<B> {
    pub fn new(inner: B) -> Self {
        Self { inner, attempts: 6, base_delay: Duration::from_secs(2) }
    }
    pub fn with(inner: B, attempts: u32, base_delay: Duration) -> Self {
        Self { inner, attempts: attempts.max(1), base_delay }
    }
    fn run<T>(&self, what: &str, mut f: impl FnMut() -> Result<T>) -> Result<T> {
        let mut delay = self.base_delay;
        let mut n = 1;
        loop {
            match f() {
                Ok(v) => return Ok(v),
                Err(e) if n >= self.attempts || is_permanent(&e) => return Err(e),
                Err(e) => {
                    crate::log::warn(&format!("{what} failed (attempt {n}/{}), retrying in {:?}: {e:#}", self.attempts, delay));
                    std::thread::sleep(delay);
                    delay = (delay * 2).min(Duration::from_secs(120));
                    n += 1;
                }
            }
        }
    }
}

impl<B: Backend> Backend for Retry<B> {
    fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        self.run(&format!("upload {path}"), || self.inner.put(path, data))
    }
    fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.run(&format!("download {path}"), || self.inner.get(path))
    }
    fn list(&self, dir: &str) -> Result<Vec<String>> {
        self.run(&format!("list {dir}"), || self.inner.list(dir))
    }
    fn stat(&self, path: &str) -> Result<Option<u64>> {
        self.run(&format!("stat {path}"), || self.inner.stat(path))
    }
    fn delete(&self, path: &str) -> Result<()> {
        self.run(&format!("delete {path}"), || self.inner.delete(path))
    }
    fn describe(&self) -> String {
        self.inner.describe()
    }
}

/// Write → read back → list → delete round trip, to validate a destination before the first backup.
pub fn self_test(b: &dyn Backend) -> Result<()> {
    use anyhow::ensure;
    let name = format!("selftest-{}", hex::encode(crate::crypto::random_bytes::<6>()));
    let path = format!("tmp/{name}");
    let data: Vec<u8> = (0..70_000u32).map(|i| (i * 7 % 251) as u8).collect();
    b.put(&path, &data)?;
    let back = b.get(&path)?;
    ensure!(back == data, "the destination returned different data than what was written");
    ensure!(b.list("tmp")?.contains(&name), "the written file is not listed");
    ensure!(b.stat(&path)? == Some(data.len() as u64), "wrong size reported");
    b.delete(&path)?;
    ensure!(b.stat(&path)?.is_none(), "the file could not be deleted");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct Flaky {
        fails: AtomicU32,
        permanent: bool,
    }
    impl Backend for Flaky {
        fn put(&self, _: &str, _: &[u8]) -> Result<()> {
            if self.fails.load(Ordering::SeqCst) > 0 {
                self.fails.fetch_sub(1, Ordering::SeqCst);
                if self.permanent {
                    return Err(Permanent("bad password".into()).into());
                }
                anyhow::bail!("connection reset");
            }
            Ok(())
        }
        fn get(&self, p: &str) -> Result<Vec<u8>> {
            Err(NotFound(p.into()).into())
        }
        fn list(&self, _: &str) -> Result<Vec<String>> {
            Ok(vec![])
        }
        fn stat(&self, _: &str) -> Result<Option<u64>> {
            Ok(None)
        }
        fn delete(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn describe(&self) -> String {
            "flaky".into()
        }
    }

    #[test]
    fn retries_transient_errors_only() {
        let r = Retry::with(Flaky { fails: AtomicU32::new(3), permanent: false }, 5, Duration::from_millis(1));
        r.put("x", b"y").unwrap();
        let r = Retry::with(Flaky { fails: AtomicU32::new(9), permanent: false }, 3, Duration::from_millis(1));
        assert!(r.put("x", b"y").is_err());
        let r = Retry::with(Flaky { fails: AtomicU32::new(1), permanent: true }, 5, Duration::from_millis(1));
        assert!(r.put("x", b"y").is_err());
        assert_eq!(r.inner.fails.load(Ordering::SeqCst), 0, "a permanent error must not be retried");
        let e = r.get("p").unwrap_err();
        assert!(is_not_found(&e));
    }
}
