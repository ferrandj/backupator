//! A folder (USB disk, another NAS share, or the tests). Writes are atomic: temp file, fsync, rename, fsync folder.

use super::{Backend, NotFound};
use anyhow::{Context, Result, ensure};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct LocalBackend {
    root: PathBuf,
}

impl LocalBackend {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(&self, rel: &str) -> Result<PathBuf> {
        ensure!(!rel.is_empty() && !rel.starts_with('/') && rel.split('/').all(|c| !c.is_empty() && c != "." && c != ".."), "invalid object path {rel:?}");
        Ok(self.root.join(rel))
    }
}

pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("no parent folder")?;
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let tmp = dir.join(format!(".{}.tmp-{}", path.file_name().unwrap().to_string_lossy(), hex::encode(crate::crypto::random_bytes::<4>())));
    let res = (|| -> Result<()> {
        let mut f = fs::File::create(&tmp).with_context(|| format!("cannot write {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

impl Backend for LocalBackend {
    fn put(&self, rel: &str, data: &[u8]) -> Result<()> {
        write_atomic(&self.path(rel)?, data)
    }

    fn get(&self, rel: &str) -> Result<Vec<u8>> {
        let p = self.path(rel)?;
        match fs::read(&p) {
            Ok(d) => Ok(d),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(NotFound(rel.into()).into()),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", p.display())),
        }
    }

    fn list(&self, dir: &str) -> Result<Vec<String>> {
        let p = if dir.is_empty() { self.root.clone() } else { self.path(dir)? };
        let rd = match fs::read_dir(&p) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e).with_context(|| format!("cannot list {}", p.display())),
        };
        let mut out = Vec::new();
        for e in rd {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if e.file_type()?.is_file() && !name.starts_with('.') {
                out.push(name);
            }
        }
        out.sort();
        Ok(out)
    }

    fn stat(&self, rel: &str) -> Result<Option<u64>> {
        match fs::metadata(self.path(rel)?) {
            Ok(m) => Ok(Some(m.len())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn delete(&self, rel: &str) -> Result<()> {
        match fs::remove_file(self.path(rel)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    fn describe(&self) -> String {
        format!("folder {}", self.root.display())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{is_not_found, self_test};

    #[test]
    fn basic_operations() {
        let d = tempfile::tempdir().unwrap();
        let b = LocalBackend::new(d.path().join("repo"));
        assert!(b.list("packs").unwrap().is_empty());
        b.put("packs/ab/abc", b"hello").unwrap();
        assert_eq!(b.get("packs/ab/abc").unwrap(), b"hello");
        assert_eq!(b.list("packs/ab").unwrap(), vec!["abc".to_string()]);
        assert_eq!(b.stat("packs/ab/abc").unwrap(), Some(5));
        assert!(is_not_found(&b.get("packs/ab/zzz").unwrap_err()));
        b.put("packs/ab/abc", b"again").unwrap();
        assert_eq!(b.get("packs/ab/abc").unwrap(), b"again");
        b.delete("packs/ab/abc").unwrap();
        b.delete("packs/ab/abc").unwrap();
        assert_eq!(b.stat("packs/ab/abc").unwrap(), None);
        self_test(&b).unwrap();
    }

    #[test]
    fn rejects_escaping_paths() {
        let d = tempfile::tempdir().unwrap();
        let b = LocalBackend::new(d.path());
        for p in ["../x", "/etc/passwd", "a/../../b", "", "a//b", "./a"] {
            assert!(b.put(p, b"x").is_err(), "{p}");
        }
    }

    #[test]
    fn temp_files_are_never_listed() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("index")).unwrap();
        fs::write(d.path().join("index/.x.tmp-1"), b"partial").unwrap();
        let b = LocalBackend::new(d.path());
        assert!(b.list("index").unwrap().is_empty());
    }
}
