//! Restore a snapshot into a folder, on any machine, with only the key and access to the destination.
//!
//! Interrupting a restore (crash, reboot, cancel, network loss) is harmless; running it again resumes:
//! * a file is written to a hidden `.<name>.bkp-part` file, then checked (BLAKE3 of the whole content) and renamed:
//!   a file with its final name is always complete and correct;
//! * on resume, the part already written is re-read and kept chunk by chunk as long as every chunk matches its id,
//!   so even a huge file continues where it stopped;
//! * files already restored are recognised (journal, or same size and same content hash) and not downloaded again;
//! * downloaded packs are kept in a bounded local cache inside the target until the restore is complete.

use crate::backend::local::write_atomic;
use crate::progress::Monitor;
use crate::repo::{ChunkId, Entry, EntryKind, Index, Loc, PackReader, Repo, Snapshot};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const STATE_DIR: &str = ".backupator-restore";

#[derive(Clone, Debug)]
pub struct RestoreOptions {
    /// Only these paths (and what is below them), relative to the saved folder. Empty = everything.
    pub include: Vec<String>,
    /// Allow restoring into a non-empty folder; existing files that differ are replaced.
    pub overwrite: bool,
    /// Give files back their owner (only possible when running as root).
    pub restore_owner: bool,
    /// Disk space the downloaded-pack cache may use.
    pub pack_cache_bytes: u64,
}

impl Default for RestoreOptions {
    fn default() -> Self {
        Self { include: vec![], overwrite: false, restore_owner: true, pack_cache_bytes: 1 << 30 }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct RestoreReport {
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub bytes: u64,
    /// Files that were already there and correct (resumed restore, or same content).
    pub already_there: u64,
    pub downloaded_bytes: u64,
    pub warnings: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct State {
    repo_id: String,
    snapshot: String,
}

/// Paths from a snapshot are only ever used relative to the target, and never contain `..`.
fn safe_rel(p: &[u8]) -> Result<PathBuf> {
    ensure!(!p.is_empty() && p[0] != b'/' && !p.contains(&0), "unsafe path in snapshot");
    for c in p.split(|&b| b == b'/') {
        ensure!(!c.is_empty() && c != b"." && c != b"..", "unsafe path in snapshot: {}", String::from_utf8_lossy(p));
    }
    Ok(PathBuf::from(OsStr::from_bytes(p)))
}

fn included(path: &[u8], include: &[Vec<u8>]) -> bool {
    include.is_empty()
        || include.iter().any(|i| {
            // the path is inside an included folder, or is a parent folder of one
            (path.starts_with(i) && (path.len() == i.len() || path[i.len()] == b'/')) || (i.starts_with(path) && i.len() > path.len() && i[path.len()] == b'/')
        })
}

/// Make sure every parent of `rel` inside `target` is a real folder (never follow a link out of the target).
fn ensure_parents(target: &Path, rel: &Path, overwrite: bool) -> Result<()> {
    let mut cur = target.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    for c in &comps[..comps.len().saturating_sub(1)] {
        cur.push(c);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.is_dir() => {}
            Ok(_) if overwrite => {
                fs::remove_file(&cur)?;
                fs::create_dir(&cur)?;
            }
            Ok(_) => bail!("{} exists and is not a folder", cur.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&cur)?,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn cpath(p: &Path) -> Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| anyhow!("path with NUL byte"))
}

fn set_times(p: &Path, e: &Entry) -> Result<()> {
    let c = cpath(p)?;
    let t = libc::timespec { tv_sec: e.mtime as _, tv_nsec: e.mtime_ns as _ };
    let times = [t, t];
    let r = unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
    if r != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

fn set_owner(p: &Path, e: &Entry) -> Result<()> {
    std::os::unix::fs::lchown(p, Some(e.uid), Some(e.gid))?;
    Ok(())
}

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Downloaded packs: a few kept decrypted-ready in memory, more on disk (bounded), all verified.
struct PackCache<'a> {
    repo: &'a Repo,
    dir: PathBuf,
    limit: u64,
    disk: VecDeque<(String, u64)>,
    disk_total: u64,
    mem: VecDeque<PackReader>,
    downloaded: u64,
}

impl<'a> PackCache<'a> {
    fn new(repo: &'a Repo, dir: PathBuf, limit: u64) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        let mut disk = VecDeque::new();
        let mut disk_total = 0;
        for e in fs::read_dir(&dir)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
                let n = e.metadata()?.len();
                disk_total += n;
                disk.push_back((name, n));
            } else {
                let _ = fs::remove_file(e.path());
            }
        }
        Ok(Self { repo, dir, limit, disk, disk_total, mem: VecDeque::new(), downloaded: 0 })
    }

    fn get(&mut self, id: &str, mon: &Monitor) -> Result<&PackReader> {
        if let Some(pos) = self.mem.iter().position(|p| p.id == id) {
            let p = self.mem.remove(pos).unwrap();
            self.mem.push_front(p);
            return Ok(&self.mem[0]);
        }
        let path = self.dir.join(id);
        let reader = match fs::read(&path).ok().and_then(|d| PackReader::open(&self.repo.key, id, d).ok()) {
            Some(r) => r,
            None => {
                let _ = fs::remove_file(&path);
                self.disk.retain(|(n, _)| n != id);
                mon.check()?;
                let data = self.repo.download_pack(id)?;
                self.downloaded += data.len() as u64;
                mon.update(|p| p.transferred += data.len() as u64);
                if self.limit > 0 {
                    if write_atomic(&path, &data).is_ok() {
                        self.disk.push_back((id.to_string(), data.len() as u64));
                        self.disk_total += data.len() as u64;
                    }
                    while self.disk_total > self.limit && self.disk.len() > 1 {
                        let (old, n) = self.disk.pop_front().unwrap();
                        let _ = fs::remove_file(self.dir.join(&old));
                        self.disk_total -= n;
                    }
                }
                PackReader::open(&self.repo.key, id, data)?
            }
        };
        self.mem.push_front(reader);
        self.mem.truncate(4);
        Ok(&self.mem[0])
    }

    fn chunk(&mut self, idx: &Index, id: &ChunkId, mon: &Monitor) -> Result<Vec<u8>> {
        let loc: Loc = idx.get(id).ok_or_else(|| anyhow!("chunk {} is missing from the repository", hex::encode(&id[..8])))?;
        let pack = idx.pack_id(&loc).to_string();
        let repo: &'a Repo = self.repo;
        let reader = self.get(&pack, mon)?;
        reader.chunk(&repo.key, id, &loc)
    }
}

fn journal_load(path: &Path) -> HashSet<Vec<u8>> {
    let mut set = HashSet::new();
    if let Ok(raw) = fs::read(path) {
        let mut i = 0;
        while i + 4 <= raw.len() {
            let n = u32::from_le_bytes(raw[i..i + 4].try_into().unwrap()) as usize;
            if i + 4 + n > raw.len() {
                break;
            }
            set.insert(raw[i + 4..i + 4 + n].to_vec());
            i += 4 + n;
        }
    }
    set
}

struct Journal {
    f: fs::File,
}

impl Journal {
    fn add(&mut self, path: &[u8]) -> Result<()> {
        let mut rec = (path.len() as u32).to_le_bytes().to_vec();
        rec.extend_from_slice(path);
        self.f.write_all(&rec)?;
        Ok(())
    }
}

fn hash_file(p: &Path) -> Result<[u8; 32]> {
    let mut f = fs::File::open(p)?;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(*h.finalize().as_bytes())
}

fn part_path(dest: &Path) -> PathBuf {
    let name = dest.file_name().unwrap().as_bytes();
    let mut n = b".".to_vec();
    n.extend_from_slice(name);
    n.extend_from_slice(b".bkp-part");
    dest.with_file_name(OsStr::from_bytes(&n))
}

/// Write one file through its `.bkp-part` file, resuming what is already there.
fn restore_file(dest: &Path, e: &Entry, idx: &Index, cache: &mut PackCache, mon: &Monitor) -> Result<()> {
    let part = part_path(dest);
    if fs::symlink_metadata(&part).map(|m| !m.is_file()).unwrap_or(false) {
        bail!("{} exists and is not a file", part.display());
    }
    let mut f = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&part)?;
    let mut hasher = blake3::Hasher::new();
    let ids: Vec<ChunkId> = e.chunk_ids().collect();
    // keep the prefix that is already correct
    let mut keep = 0usize;
    let mut offset = 0u64;
    let existing = f.metadata()?.len();
    if existing > 0 {
        let mut buf = Vec::new();
        for id in &ids {
            let Some(loc) = idx.get(id) else { break };
            let n = loc.raw_len as u64;
            if offset + n > existing {
                break;
            }
            buf.resize(n as usize, 0);
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(&mut buf)?;
            if &cache.repo.key.chunk_id(&buf) != id {
                break;
            }
            hasher.update(&buf);
            offset += n;
            keep += 1;
        }
        mon.update(|p| p.bytes_done += offset);
    }
    f.set_len(offset)?;
    f.seek(SeekFrom::Start(offset))?;
    for (i, id) in ids.iter().enumerate().skip(keep) {
        mon.check()?;
        let data = cache.chunk(idx, id, mon)?;
        hasher.update(&data);
        f.write_all(&data)?;
        offset += data.len() as u64;
        mon.update(|p| p.bytes_done += data.len() as u64);
        // make progress durable regularly, so that a power cut does not lose much
        if i % 64 == 63 {
            f.sync_data()?;
        }
    }
    f.sync_all()?;
    drop(f);
    if offset != e.size || hasher.finalize().as_bytes()[..] != e.hash[..] {
        let _ = fs::remove_file(&part);
        bail!("restored content of {} does not match the backup (expected {} bytes)", e.path_str(), e.size);
    }
    fs::set_permissions(&part, fs::Permissions::from_mode(e.mode))?;
    set_times(&part, e)?;
    if let Ok(m) = fs::symlink_metadata(dest)
        && m.is_dir()
    {
        let _ = fs::remove_file(&part);
        bail!("{} is a folder, cannot replace it with a file", dest.display());
    }
    fs::rename(&part, dest)?;
    Ok(())
}

pub fn restore(repo: &Repo, snap: &Snapshot, target: &Path, opts: &RestoreOptions, mon: &Monitor) -> Result<RestoreReport> {
    mon.update(|p| p.phase = "prepare".into());
    let tree = repo.load_tree(snap)?;
    let include: Vec<Vec<u8>> = opts.include.iter().map(|i| i.trim().trim_matches('/').as_bytes().to_vec()).filter(|i| !i.is_empty()).collect();
    let mut report = RestoreReport::default();
    let entries: Vec<&Entry> = tree.entries.iter().filter(|e| included(&e.path, &include)).collect();
    if !include.is_empty() && entries.is_empty() {
        bail!("nothing in snapshot {} matches {:?}", snap.name, opts.include);
    }

    // ----- state / safety checks
    fs::create_dir_all(target).with_context(|| format!("cannot create {}", target.display()))?;
    let target = fs::canonicalize(target)?;
    let state_dir = target.join(STATE_DIR);
    let state_file = state_dir.join("state.json");
    let resuming = match fs::read(&state_file) {
        Ok(raw) => {
            let st: State = serde_json::from_slice(&raw).context("restore state unreadable")?;
            if st.snapshot != snap.name || st.repo_id != repo.config.repo_id {
                if !opts.overwrite {
                    bail!(
                        "{} holds an unfinished restore of another snapshot ({}); finish it, choose another folder, or allow overwriting",
                        target.display(),
                        st.snapshot
                    );
                }
                fs::remove_dir_all(&state_dir)?;
                false
            } else {
                true
            }
        }
        Err(_) => false,
    };
    // files already in place and identical to the backup (verified by content hash)
    let mut verified: HashSet<Vec<u8>> = HashSet::new();
    if !resuming {
        let non_empty = fs::read_dir(&target)?.any(|e| e.map(|e| e.file_name() != STATE_DIR).unwrap_or(true));
        if non_empty && !opts.overwrite {
            // Running the same restore again (finished, or interrupted before it saved its state) is fine;
            // replacing a file that differs from the backup needs an explicit "overwrite".
            mon.update(|p| p.phase = "compare".into());
            let mut conflicts = Vec::new();
            for e in &entries {
                mon.check()?;
                let Ok(rel) = safe_rel(&e.path) else { continue };
                let Ok(m) = fs::symlink_metadata(target.join(&rel)) else { continue };
                let same = match e.kind {
                    EntryKind::Dir => m.is_dir(),
                    EntryKind::Symlink => {
                        m.file_type().is_symlink() && fs::read_link(target.join(&rel)).map(|t| t.as_os_str().as_bytes() == &e.target[..]).unwrap_or(false)
                    }
                    EntryKind::File => m.is_file() && m.len() == e.size && hash_file(&target.join(&rel)).map(|h| h[..] == e.hash[..]).unwrap_or(false),
                };
                if same {
                    if e.kind == EntryKind::File {
                        verified.insert(e.path.clone());
                    }
                } else {
                    conflicts.push(e.path_str());
                    if conflicts.len() >= 5 {
                        break;
                    }
                }
            }
            if !conflicts.is_empty() {
                bail!(
                    "{} is not empty and holds files that differ from the backup ({}): choose an empty folder, or allow overwriting",
                    target.display(),
                    conflicts.join(", ")
                );
            }
        }
        fs::create_dir_all(&state_dir)?;
        write_atomic(&state_file, &serde_json::to_vec(&State { repo_id: repo.config.repo_id.clone(), snapshot: snap.name.clone() })?)?;
    } else {
        crate::log::info(&format!("resuming the restore of {} into {}", snap.name, target.display()));
    }
    let journal_path = state_dir.join("done");
    let mut done = journal_load(&journal_path);
    done.extend(verified);
    let mut journal = Journal { f: fs::OpenOptions::new().create(true).append(true).open(&journal_path)? };

    mon.update(|p| {
        p.phase = "index".into();
        p.files_total = entries.iter().filter(|e| e.kind == EntryKind::File).count() as u64;
        p.bytes_total = entries.iter().filter(|e| e.kind == EntryKind::File).map(|e| e.size).sum();
    });
    let idx = repo.load_index()?;
    let mut cache = PackCache::new(repo, state_dir.join("packs"), opts.pack_cache_bytes)?;
    let owner = opts.restore_owner && is_root();

    mon.update(|p| p.phase = "restore".into());
    // folders first (entries are sorted: a folder comes before its content)
    for e in entries.iter().filter(|e| e.kind == EntryKind::Dir) {
        let rel = match safe_rel(&e.path) {
            Ok(r) => r,
            Err(err) => {
                report.warnings.push(format!("{err}"));
                continue;
            }
        };
        let dest = target.join(&rel);
        let r = (|| -> Result<()> {
            ensure_parents(&target, &rel, opts.overwrite)?;
            match fs::symlink_metadata(&dest) {
                Ok(m) if m.is_dir() => {}
                Ok(_) if opts.overwrite => {
                    fs::remove_file(&dest)?;
                    fs::create_dir(&dest)?;
                }
                Ok(_) => bail!("{} exists and is not a folder", dest.display()),
                Err(_) => fs::create_dir(&dest)?,
            }
            Ok(())
        })();
        match r {
            Ok(()) => report.dirs += 1,
            Err(err) => report.warnings.push(format!("{}: {err:#}", e.path_str())),
        }
    }

    for e in entries.iter().filter(|e| e.kind != EntryKind::Dir) {
        mon.check()?;
        let rel = match safe_rel(&e.path) {
            Ok(r) => r,
            Err(err) => {
                report.warnings.push(format!("{err}"));
                continue;
            }
        };
        let dest = target.join(&rel);
        if let Err(err) = ensure_parents(&target, &rel, opts.overwrite) {
            report.warnings.push(format!("{}: {err:#}", e.path_str()));
            continue;
        }
        match e.kind {
            EntryKind::File => {
                mon.update(|p| p.current = e.path_str());
                let existing = fs::symlink_metadata(&dest).ok();
                let same_size = existing.as_ref().map(|m| m.is_file() && m.len() == e.size).unwrap_or(false);
                let already = same_size && (done.contains(&e.path) || hash_file(&dest).map(|h| h[..] == e.hash[..]).unwrap_or(false));
                if already {
                    let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(e.mode));
                    let _ = set_times(&dest, e);
                    report.already_there += 1;
                    mon.update(|p| {
                        p.files_done += 1;
                        p.bytes_done += e.size;
                    });
                } else {
                    if existing.is_some() && !opts.overwrite && !resuming {
                        report.warnings.push(format!("{} exists, not replaced", e.path_str()));
                        continue;
                    }
                    // a real error (missing data, wrong key, disk full…) stops the restore: it can be resumed
                    restore_file(&dest, e, &idx, &mut cache, mon).with_context(|| format!("restore of {}", e.path_str()))?;
                    mon.update(|p| p.files_done += 1);
                }
                if owner {
                    let _ = set_owner(&dest, e);
                    // chown clears set-uid bits: put the mode back
                    let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(e.mode));
                }
                journal.add(&e.path)?;
                report.files += 1;
                report.bytes += e.size;
            }
            EntryKind::Symlink => {
                let tgt = OsStr::from_bytes(&e.target);
                match fs::symlink_metadata(&dest) {
                    Ok(m) if m.file_type().is_symlink() && fs::read_link(&dest).map(|t| t.as_os_str() == tgt).unwrap_or(false) => {}
                    Ok(m) if m.is_dir() => {
                        report.warnings.push(format!("{} is a folder, link not restored", e.path_str()));
                        continue;
                    }
                    Ok(_) => {
                        fs::remove_file(&dest)?;
                        std::os::unix::fs::symlink(tgt, &dest)?;
                    }
                    Err(_) => std::os::unix::fs::symlink(tgt, &dest)?,
                }
                if owner {
                    let _ = set_owner(&dest, e);
                }
                let _ = set_times(&dest, e);
                report.symlinks += 1;
            }
            EntryKind::Dir => unreachable!(),
        }
    }
    journal.f.sync_all()?;

    // folder metadata last (writing inside a folder changes its mtime), deepest first
    mon.update(|p| p.phase = "finish".into());
    for e in entries.iter().rev().filter(|e| e.kind == EntryKind::Dir) {
        let Ok(rel) = safe_rel(&e.path) else { continue };
        let dest = target.join(rel);
        if owner {
            let _ = set_owner(&dest, e);
        }
        if let Err(err) = fs::set_permissions(&dest, fs::Permissions::from_mode(e.mode)) {
            report.warnings.push(format!("{}: {err}", e.path_str()));
        }
        let _ = set_times(&dest, e);
    }
    report.downloaded_bytes = cache.downloaded;
    drop(cache);
    fs::remove_dir_all(&state_dir).ok();
    mon.update(|p| p.phase = "done".into());
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_paths_are_refused() {
        for p in [&b"../etc/passwd"[..], b"/etc/passwd", b"a/../../b", b"a//b", b"./a", b"", b"a/\0b", b"a/."] {
            assert!(safe_rel(p).is_err(), "{}", String::from_utf8_lossy(p));
        }
        assert!(safe_rel(b"a/b c/\xff.txt").is_ok());
    }

    #[test]
    fn include_filter() {
        let inc = vec![b"photos/2024".to_vec()];
        assert!(included(b"photos", &inc), "parent folder must be kept");
        assert!(included(b"photos/2024", &inc));
        assert!(included(b"photos/2024/a.jpg", &inc));
        assert!(!included(b"photos/2024-old/a.jpg", &inc));
        assert!(!included(b"photos/2023/a.jpg", &inc));
        assert!(!included(b"docs", &inc));
        assert!(included(b"anything", &[]));
    }

    #[test]
    fn part_file_name() {
        assert_eq!(part_path(Path::new("/t/a/b.txt")), Path::new("/t/a/.b.txt.bkp-part"));
    }
}
