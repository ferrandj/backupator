//! Incremental, deduplicated backup of one folder.
//!
//! 1. The folder is scanned (metadata only) to know how much there is to do.
//! 2. A file whose size, modification time and change time are the same as in the previous snapshot of the same job
//!    is not read again: its chunk list is reused. Other files are cut into content-defined chunks; only chunks the
//!    repository does not hold yet are compressed, encrypted, packed and uploaded (so a renamed, copied or partly
//!    modified file costs little or nothing).
//! 3. Packs are uploaded in parallel while reading continues. Each uploaded pack is journaled locally at once, so an
//!    interrupted backup does not upload it again next time.
//! 4. The index, then the file list (tree), then the snapshot summary are written. A snapshot therefore only exists
//!    once everything it refers to is safely stored.
//! 5. While it runs (every minute or so) and when it stops early (error, cancellation, the container stopping), the
//!    backup records locally, encrypted, the files it has completely saved: a checkpoint. The next run of the same job
//!    starts from it and does not read those files again if they did not change. A checkpoint only ever lists files
//!    whose every chunk is in a pack known to be at the destination, and it is checked again when it is used: a file
//!    is only skipped when all its chunks are found in the index. It is deleted once the snapshot is written.

use crate::backend::local::write_atomic;
use crate::crypto::{ObjectKind, open_object, seal_object};
use crate::progress::Monitor;
use crate::repo::{
    CHUNK_AVG, CHUNK_MAX, CHUNK_MIN, ChunkId, Entry, EntryKind, Index, IndexPack, PACK_TARGET, PackBuilder, Repo, Snapshot, SnapshotStats, Tree, snapshot_name,
};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct BackupOptions {
    /// Name of the job: the previous snapshot of the same job is the base of the incremental backup.
    pub job: String,
    /// zstd level, 0 = no compression.
    pub compression: i32,
    /// Glob patterns (relative to the source folder) of what not to save, e.g. `**/*.tmp`, `@eaDir`, `cache/**`.
    pub excludes: Vec<String>,
    /// A folder that is never saved, recognised whatever the path it is reached by (the app's own keys).
    pub never: Option<PathBuf>,
    pub upload_threads: usize,
    pub pack_size: usize,
    /// Write an index object every that many packs (bounds what is lost if the local cache also disappears).
    pub index_every: usize,
}

impl Default for BackupOptions {
    fn default() -> Self {
        Self { job: "default".into(), compression: 6, excludes: vec![], never: None, upload_threads: 3, pack_size: PACK_TARGET, index_every: 128 }
    }
}

struct Item {
    rel: Vec<u8>,
    abs: PathBuf,
    meta: fs::Metadata,
}

fn build_excludes(patterns: &[String]) -> Result<globset::GlobSet> {
    let mut b = globset::GlobSetBuilder::new();
    for p in patterns.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
        let p = p.trim_start_matches('/').trim_end_matches('/');
        b.add(globset::GlobBuilder::new(p).literal_separator(true).build().with_context(|| format!("invalid exclude pattern {p:?}"))?);
        // a pattern naming a folder (or a file name anywhere) also matches below it
        if !p.contains('/') {
            b.add(globset::GlobBuilder::new(&format!("**/{p}")).literal_separator(true).build()?);
        }
    }
    Ok(b.build()?)
}

/// Every file, folder and link below `root`, sorted, without following links. Unreadable folders become warnings.
fn scan(
    root: &Path,
    excludes: &globset::GlobSet,
    never: Option<(u64, u64)>,
    warnings: &mut Vec<String>,
    skipped: &mut u64,
    mon: &Monitor,
) -> Result<Vec<Item>> {
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, Vec<u8>)> = vec![(root.to_path_buf(), Vec::new())];
    while let Some((dir, rel)) = stack.pop() {
        mon.check()?;
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                warnings.push(format!("cannot read folder {}: {e}", dir.display()));
                *skipped += 1;
                continue;
            }
        };
        let mut children: Vec<(Vec<u8>, PathBuf)> = Vec::new();
        for e in rd {
            match e {
                Ok(e) => children.push((e.file_name().as_bytes().to_vec(), e.path())),
                Err(e) => warnings.push(format!("cannot read an entry of {}: {e}", dir.display())),
            }
        }
        children.sort();
        let mut subdirs = Vec::new();
        for (name, abs) in children {
            let mut r = rel.clone();
            if !r.is_empty() {
                r.push(b'/');
            }
            r.extend_from_slice(&name);
            if excludes.is_match(Path::new(std::ffi::OsStr::from_bytes(&r))) {
                continue;
            }
            let meta = match fs::symlink_metadata(&abs) {
                Ok(m) => m,
                Err(e) => {
                    warnings.push(format!("cannot read {}: {e}", abs.display()));
                    *skipped += 1;
                    continue;
                }
            };
            let ft = meta.file_type();
            if ft.is_dir() && never == Some((meta.dev(), meta.ino())) {
                crate::log::info(&format!("{} holds Backupator's own keys: not saved", abs.display()));
                continue;
            }
            if ft.is_dir() {
                subdirs.push((abs.clone(), r.clone()));
            } else if !ft.is_file() && !ft.is_symlink() {
                warnings.push(format!("skipped special file (socket, pipe or device): {}", abs.display()));
                *skipped += 1;
                continue;
            }
            out.push(Item { rel: r, abs, meta });
        }
        // depth-first, in name order
        for s in subdirs.into_iter().rev() {
            stack.push(s);
        }
    }
    // folders come before their content; order by path bytes with '/' sorting first keeps that guarantee
    out.sort_by(|a, b| path_order(&a.rel, &b.rel));
    Ok(out)
}

/// Order paths so that a folder comes right before its content.
pub fn path_order(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let ka = a.iter().map(|&c| if c == b'/' { 0u8 } else { c });
    let kb = b.iter().map(|&c| if c == b'/' { 0u8 } else { c });
    ka.cmp(kb)
}

fn base_entry(it: &Item, kind: EntryKind) -> Entry {
    let m = &it.meta;
    Entry {
        path: it.rel.clone(),
        kind,
        mode: m.mode() & 0o7777,
        mtime: m.mtime(),
        mtime_ns: m.mtime_nsec() as u32,
        ctime: m.ctime(),
        ctime_ns: m.ctime_nsec() as u32,
        uid: m.uid(),
        gid: m.gid(),
        size: if kind == EntryKind::File { m.len() } else { 0 },
        hash: vec![],
        chunks: vec![],
        target: vec![],
    }
}

// ---- journal of uploaded packs not yet listed in an index object (survives crashes)

fn journal_path(repo: &Repo) -> Option<PathBuf> {
    repo.cache_dir().map(|d| d.join("pending-packs"))
}

fn journal_read(path: &Path) -> Vec<IndexPack> {
    let Ok(raw) = fs::read(path) else { return vec![] };
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= raw.len() {
        let n = u32::from_le_bytes(raw[i..i + 4].try_into().unwrap()) as usize;
        if i + 4 + n > raw.len() {
            break; // torn last record (crash while appending): ignore it
        }
        match ciborium::from_reader::<IndexPack, _>(&raw[i + 4..i + 4 + n]) {
            Ok(p) => out.push(p),
            Err(_) => break,
        }
        i += 4 + n;
    }
    out
}

fn journal_append(path: &Path, p: &IndexPack) -> Result<()> {
    if let Some(d) = path.parent() {
        fs::create_dir_all(d)?;
    }
    let mut rec = Vec::new();
    ciborium::into_writer(p, &mut rec).map_err(|e| anyhow!("{e}"))?;
    let mut f = fs::OpenOptions::new().create(true).append(true).open(path)?;
    let mut buf = (rec.len() as u32).to_le_bytes().to_vec();
    buf.extend_from_slice(&rec);
    f.write_all(&buf)?;
    f.sync_data()?;
    Ok(())
}

// ---- checkpoint of an interrupted backup (local, encrypted with the repository key)

/// How often a running backup records what it has completely saved.
const CHECKPOINT_EVERY: Duration = Duration::from_secs(60);

#[derive(serde::Serialize, serde::Deserialize)]
struct Checkpoint {
    version: u32,
    repo_id: String,
    job: String,
    source: String,
    saved: String,
    /// Files completely saved (content in packs that are at the destination).
    files: Vec<Entry>,
}

fn checkpoint_path(repo: &Repo, job: &str) -> Option<PathBuf> {
    repo.cache_dir().map(|d| d.join("resume").join(&blake3::hash(job.as_bytes()).to_hex()[..32]))
}

/// What an interrupted run of `job` had saved, by path. Anything unreadable is ignored (the files are just read again).
fn checkpoint_read(repo: &Repo, job: &str, source: &Path) -> HashMap<Vec<u8>, Entry> {
    let Some(path) = checkpoint_path(repo, job) else { return HashMap::new() };
    let Ok(raw) = fs::read(&path) else { return HashMap::new() };
    let cp = open_object(&repo.key, ObjectKind::Checkpoint, &raw, 4 << 30)
        .and_then(|plain| ciborium::from_reader::<Checkpoint, _>(&plain[..]).map_err(|e| anyhow!("{e}")));
    match cp {
        Ok(cp) if cp.version == 1 && cp.repo_id == repo.config.repo_id && cp.job == job && cp.source == source.display().to_string() => {
            cp.files.into_iter().filter(|e| e.kind == EntryKind::File && e.hash.len() == 32).map(|e| (e.path.clone(), e)).collect()
        }
        Ok(_) => HashMap::new(),
        Err(e) => {
            crate::log::warn(&format!("the checkpoint of \"{job}\" is unreadable, ignored: {e:#}"));
            HashMap::new()
        }
    }
}

/// Record the files of `entries` that are completely saved: every chunk in the index (uploaded), not just queued.
/// Files identical to the previous snapshot are left out (the next run finds them there anyway).
fn checkpoint_write(repo: &Repo, job: &str, source: &Path, entries: &[Entry], idx: &Index, parent: &HashMap<Vec<u8>, Entry>, mon: &Monitor) {
    let Some(path) = checkpoint_path(repo, job) else { return };
    let mut kept_bytes = 0;
    let mut kept = 0;
    let files: Vec<Entry> = entries
        .iter()
        .filter(|e| e.kind == EntryKind::File && e.hash.len() == 32 && e.chunk_ids().all(|c| idx.contains(&c)))
        .inspect(|e| {
            kept += 1;
            kept_bytes += e.size;
        })
        .filter(|e| parent.get(&e.path) != Some(*e))
        .cloned()
        .collect();
    let cp = Checkpoint {
        version: 1,
        repo_id: repo.config.repo_id.clone(),
        job: job.into(),
        source: source.display().to_string(),
        saved: chrono::Utc::now().to_rfc3339(),
        files,
    };
    let mut plain = Vec::new();
    if let Err(e) = ciborium::into_writer(&cp, &mut plain) {
        crate::log::warn(&format!("cannot write the checkpoint: {e}"));
        return;
    }
    match write_atomic(&path, &seal_object(&repo.key, ObjectKind::Checkpoint, &plain, 3)) {
        Ok(()) => mon.update(|p| {
            p.kept_files = kept;
            p.kept_bytes = kept_bytes;
        }),
        Err(e) => crate::log::warn(&format!("cannot write the checkpoint: {e:#}")),
    }
}

fn checkpoint_remove(repo: &Repo, job: &str) {
    if let Some(p) = checkpoint_path(repo, job) {
        let _ = fs::remove_file(p);
    }
}

/// Is there an interrupted backup of `job` to resume? (what the UI shows)
pub fn has_checkpoint(repo: &Repo, job: &str) -> bool {
    checkpoint_path(repo, job).map(|p| p.exists()).unwrap_or(false)
}

struct Packer<'a> {
    repo: &'a Repo,
    opts: &'a BackupOptions,
    builder: Option<PackBuilder>,
    in_flight: HashSet<ChunkId>,
    tx: Option<mpsc::SyncSender<(String, Vec<u8>, IndexPack)>>,
    done_rx: mpsc::Receiver<Result<IndexPack>>,
    sent: usize,
    received: usize,
    unindexed: Vec<IndexPack>,
    journal: Option<PathBuf>,
    error: Option<anyhow::Error>,
    stats_packs: u64,
    uploaded: u64,
}

impl Packer<'_> {
    fn has(&self, idx: &Index, id: &ChunkId) -> bool {
        idx.contains(id) || self.in_flight.contains(id)
    }

    fn add(&mut self, idx: &mut Index, id: ChunkId, data: &[u8], mon: &Monitor) -> Result<()> {
        let b = self.builder.get_or_insert_with(|| PackBuilder::new(&self.repo.key, self.opts.compression));
        b.add(id, data);
        self.in_flight.insert(id);
        if b.len() >= self.opts.pack_size {
            self.flush(idx, mon)?;
        }
        Ok(())
    }

    fn flush(&mut self, idx: &mut Index, mon: &Monitor) -> Result<()> {
        if let Some(b) = self.builder.take()
            && !b.is_empty()
        {
            let (id, data, ip) = b.finish();
            self.sent += 1;
            // blocks while all upload threads are busy: memory stays bounded
            self.tx.as_ref().unwrap().send((id, data, ip)).map_err(|_| anyhow!("upload threads stopped"))?;
        }
        self.collect(idx, false, mon)
    }

    /// Take in the packs whose upload finished (all of them when `wait`).
    fn collect(&mut self, idx: &mut Index, wait: bool, mon: &Monitor) -> Result<()> {
        loop {
            let r = if wait && self.received < self.sent {
                match self.done_rx.recv() {
                    Ok(r) => r,
                    Err(_) => break,
                }
            } else {
                match self.done_rx.try_recv() {
                    Ok(r) => r,
                    Err(_) => break,
                }
            };
            self.received += 1;
            match r {
                Ok(ip) => {
                    if let Some(j) = &self.journal
                        && let Err(e) = journal_append(j, &ip)
                    {
                        crate::log::warn(&format!("cannot write the upload journal: {e:#}"));
                    }
                    for (cid, ..) in ip.chunks() {
                        self.in_flight.remove(&cid);
                    }
                    self.uploaded += ip.size;
                    self.stats_packs += 1;
                    mon.update(|p| p.transferred += ip.size);
                    idx.add_pack(ip.clone());
                    self.unindexed.push(ip);
                }
                Err(e) => {
                    if self.error.is_none() {
                        self.error = Some(e);
                    }
                }
            }
        }
        if let Some(e) = self.error.take() {
            return Err(e);
        }
        if self.unindexed.len() >= self.opts.index_every {
            self.write_index(idx)?;
        }
        Ok(())
    }

    fn write_index(&mut self, idx: &mut Index) -> Result<()> {
        if self.unindexed.is_empty() {
            return Ok(());
        }
        let name = self.repo.write_index(std::mem::take(&mut self.unindexed))?;
        idx.files.insert(name);
        self.repo.save_index_cache(idx);
        if let Some(j) = &self.journal {
            let _ = fs::remove_file(j);
        }
        Ok(())
    }
}

fn hostname() -> String {
    std::env::var("BACKUPATOR_HOSTNAME")
        .ok()
        .or_else(|| fs::read_to_string("/etc/hostname").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

/// Back up `source` into `repo`. Returns the new snapshot.
pub fn backup(repo: &Repo, source: &Path, opts: &BackupOptions, mon: &Monitor) -> Result<Snapshot> {
    let started = Instant::now();
    let start_time = chrono::Utc::now();
    let meta = fs::metadata(source).with_context(|| format!("source folder {} is not readable", source.display()))?;
    if !meta.is_dir() {
        bail!("{} is not a folder", source.display());
    }
    let excludes = build_excludes(&opts.excludes)?;
    let never = match &opts.never {
        Some(p) => Some(fs::metadata(p).map(|m| (m.dev(), m.ino())).with_context(|| format!("cannot read {}", p.display()))?),
        None => None,
    };
    if never == Some((meta.dev(), meta.ino())) {
        bail!("{} holds Backupator's own keys: it cannot be backed up", source.display());
    }
    let mut warnings = Vec::new();
    let mut stats = SnapshotStats::default();

    mon.update(|p| p.phase = "scan".into());
    let items = scan(source, &excludes, never, &mut warnings, &mut stats.skipped, mon)?;
    let total_bytes: u64 = items.iter().filter(|i| i.meta.is_file()).map(|i| i.meta.len()).sum();
    let total_files = items.iter().filter(|i| i.meta.is_file()).count() as u64;
    mon.update(|p| {
        p.files_total = total_files;
        p.bytes_total = total_bytes;
    });

    mon.update(|p| p.phase = "index".into());
    let mut idx = repo.load_index()?;
    let journal = journal_path(repo);
    // packs uploaded by an interrupted run: reuse them if they really are at the destination
    let mut recovered = Vec::new();
    if let Some(j) = &journal {
        for p in journal_read(j) {
            if !idx.has_pack(&p.id) && repo.backend.stat(&crate::repo::pack_path(&p.id))? == Some(p.size) {
                idx.add_pack(p.clone());
                recovered.push(p);
            }
        }
        if !recovered.is_empty() {
            crate::log::info(&format!("{} pack(s) uploaded by an interrupted backup are reused", recovered.len()));
        }
    }

    // previous snapshot of the same job = base of the incremental backup
    let parent: HashMap<Vec<u8>, Entry> = match repo.list_snapshots()?.into_iter().rfind(|s| s.job == opts.job) {
        Some(s) => match repo.load_tree(&s) {
            Ok(t) => t.entries.into_iter().map(|e| (e.path.clone(), e)).collect(),
            Err(e) => {
                warnings.push(format!("previous snapshot {} unreadable, every file is read again: {e:#}", s.name));
                HashMap::new()
            }
        },
        None => HashMap::new(),
    };
    // files an interrupted run of this job had already saved
    let resume = checkpoint_read(repo, &opts.job, source);
    if !resume.is_empty() {
        crate::log::info(&format!("\"{}\": resuming an interrupted backup, {} file(s) already saved", opts.job, resume.len()));
    }

    let seed = repo.key.cdc_seed();
    let threads = opts.upload_threads.max(1);
    let (tx, rx) = mpsc::sync_channel::<(String, Vec<u8>, IndexPack)>(1);
    let (done_tx, done_rx) = mpsc::channel::<Result<IndexPack>>();
    let rx = std::sync::Mutex::new(rx);

    let result: Result<Vec<Entry>> = std::thread::scope(|scope| {
        for _ in 0..threads {
            let rx = &rx;
            let done_tx = done_tx.clone();
            scope.spawn(move || {
                loop {
                    let job = rx.lock().unwrap().recv();
                    let Ok((id, data, ip)) = job else { break };
                    let r = repo.upload_pack(&id, &data).map(|_| ip).with_context(|| format!("upload of pack {id}"));
                    if done_tx.send(r).is_err() {
                        break;
                    }
                }
            });
        }
        drop(done_tx);

        let mut packer = Packer {
            repo,
            opts,
            builder: None,
            in_flight: HashSet::new(),
            tx: Some(tx),
            done_rx,
            sent: 0,
            received: 0,
            unindexed: recovered,
            journal: journal.clone(),
            error: None,
            stats_packs: 0,
            uploaded: 0,
        };

        let mut entries: Vec<Entry> = Vec::with_capacity(items.len());
        let mut last_checkpoint = Instant::now();
        let run = (|| -> Result<()> {
            mon.update(|p| p.phase = "backup".into());
            for it in &items {
                if last_checkpoint.elapsed() >= CHECKPOINT_EVERY {
                    packer.collect(&mut idx, false, mon)?;
                    checkpoint_write(repo, &opts.job, source, &entries, &idx, &parent, mon);
                    last_checkpoint = Instant::now();
                }
                mon.check()?;
                let ft = it.meta.file_type();
                if ft.is_dir() {
                    stats.dirs += 1;
                    entries.push(base_entry(it, EntryKind::Dir));
                    continue;
                }
                if ft.is_symlink() {
                    match fs::read_link(&it.abs) {
                        Ok(t) => {
                            let mut e = base_entry(it, EntryKind::Symlink);
                            e.target = t.as_os_str().as_bytes().to_vec();
                            stats.symlinks += 1;
                            entries.push(e);
                        }
                        Err(e) => {
                            warnings.push(format!("cannot read link {}: {e}", it.abs.display()));
                            stats.skipped += 1;
                        }
                    }
                    continue;
                }
                // regular file
                let mut e = base_entry(it, EntryKind::File);
                mon.update(|p| p.current = it.abs.display().to_string());
                let same = |prev: &Entry| {
                    prev.kind == EntryKind::File
                        && prev.size == e.size
                        && prev.mtime == e.mtime
                        && prev.mtime_ns == e.mtime_ns
                        && prev.ctime == e.ctime
                        && prev.ctime_ns == e.ctime_ns
                        && prev.hash.len() == 32
                        && prev.chunk_ids().all(|c| packer.has(&idx, &c))
                };
                let from_parent = parent.get(&it.rel).filter(|p| same(p));
                let from_resume = if from_parent.is_none() { resume.get(&it.rel).filter(|p| same(p)) } else { None };
                if let Some(prev) = from_parent.or(from_resume) {
                    e.hash = prev.hash.clone();
                    e.chunks = prev.chunks.clone();
                    stats.files += 1;
                    if from_resume.is_some() {
                        stats.files_resumed += 1;
                        stats.files_changed += 1;
                        mon.update(|p| p.resumed_files += 1);
                    } else {
                        stats.files_unchanged += 1;
                    }
                    stats.bytes += e.size;
                    mon.update(|p| {
                        p.files_done += 1;
                        p.bytes_done += e.size;
                    });
                    entries.push(e);
                    continue;
                }
                match read_file(it, &mut e, &mut idx, &mut packer, seed, mon)? {
                    Ok((read, new_chunks, new_bytes)) => {
                        stats.files += 1;
                        stats.files_changed += 1;
                        stats.bytes += e.size;
                        stats.bytes_read += read;
                        stats.new_chunks += new_chunks;
                        stats.new_bytes += new_bytes;
                        // changed while it was being read? the snapshot holds what was read, but say so
                        if let Ok(m2) = fs::symlink_metadata(&it.abs)
                            && (m2.len() != read || m2.mtime() != e.mtime || m2.mtime_nsec() as u32 != e.mtime_ns)
                        {
                            warnings.push(format!("{} changed while it was being saved", it.abs.display()));
                            e.ctime = 0; // never matches: read again next time
                            e.ctime_ns = 0;
                        }
                        e.size = read;
                        entries.push(e);
                    }
                    Err(err) => {
                        warnings.push(format!("cannot read {}: {err:#}", it.abs.display()));
                        stats.skipped += 1;
                    }
                }
                mon.update(|p| p.files_done += 1);
            }
            packer.flush(&mut idx, mon)?;
            mon.update(|p| p.phase = "upload".into());
            packer.tx = None; // upload threads stop when the queue is empty
            packer.collect(&mut idx, true, mon)?;
            Ok(())
        })();
        if let Err(e) = &run
            && crate::progress::is_cancelled(e)
            && packer.error.is_none()
        {
            // stopped on purpose (cancelled, app stopping): send the pack being filled too, so that every file read so
            // far is kept for the next run (a failed upload is not retried here: the network is probably gone)
            let _ = packer.flush(&mut idx, mon);
        }
        packer.tx = None;
        // keep what was uploaded, even on failure: the next run will not upload it again
        let _ = packer.collect(&mut idx, true, mon);
        let flushed = packer.write_index(&mut idx);
        stats.packs = packer.stats_packs;
        stats.uploaded_bytes = packer.uploaded;
        if run.is_err() || flushed.is_err() {
            // stopped early: remember what is completely saved, the next run continues from there
            checkpoint_write(repo, &opts.job, source, &entries, &idx, &parent, mon);
        }
        run?;
        flushed?;
        Ok(entries)
    });
    let entries = result?;

    mon.update(|p| p.phase = "snapshot".into());
    stats.duration_secs = started.elapsed().as_secs_f64();
    let snap = Snapshot {
        version: 1,
        name: snapshot_name(start_time),
        time: start_time.to_rfc3339(),
        hostname: hostname(),
        source: source.display().to_string(),
        job: opts.job.clone(),
        tree_hash: String::new(),
        stats,
        warnings,
    };
    let snap = repo.write_snapshot(snap, &Tree { version: 1, entries })?;
    checkpoint_remove(repo, &opts.job);
    mon.update(|p| p.phase = "done".into());
    Ok(snap)
}

/// Read one file: chunks, hashes, and queues the chunks the repository does not have.
/// The outer error stops the backup (upload failure, cancellation); the inner one only skips this file.
fn read_file(it: &Item, e: &mut Entry, idx: &mut Index, packer: &mut Packer, seed: u64, mon: &Monitor) -> Result<Result<(u64, u64, u64)>> {
    let f = match fs::File::open(&it.abs) {
        Ok(f) => f,
        Err(err) => return Ok(Err(err.into())),
    };
    let mut hasher = blake3::Hasher::new();
    let mut read = 0u64;
    let mut new_chunks = 0;
    let mut new_bytes = 0;
    let reader = CountingReader { inner: f, mon };
    let cdc = fastcdc::v2020::StreamCDC::with_level_and_seed(reader, CHUNK_MIN, CHUNK_AVG, CHUNK_MAX, fastcdc::v2020::Normalization::Level1, seed);
    for chunk in cdc {
        mon.check()?;
        let chunk = match chunk {
            Ok(c) => c,
            Err(fastcdc::v2020::Error::IoError(io)) => return Ok(Err(io.into())),
            Err(other) => return Ok(Err(anyhow!("{other:?}"))),
        };
        let data = chunk.data;
        hasher.update(&data);
        read += data.len() as u64;
        let id = packer.repo.key.chunk_id(&data);
        e.chunks.extend_from_slice(&id);
        if !packer.has(idx, &id) {
            new_chunks += 1;
            new_bytes += data.len() as u64;
            packer.add(idx, id, &data, mon)?;
        }
    }
    e.hash = hasher.finalize().as_bytes().to_vec();
    Ok(Ok((read, new_chunks, new_bytes)))
}

struct CountingReader<'a, R> {
    inner: R,
    mon: &'a Monitor,
}

impl<R: Read> Read for CountingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.mon.update(|p| p.bytes_done += n as u64);
        Ok(n)
    }
}

/// Write a small text file atomically (re-exported for the server).
pub fn save(path: &Path, data: &[u8]) -> Result<()> {
    write_atomic(path, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_sort_before_their_content() {
        let mut v: Vec<&[u8]> = vec![b"a/b", b"a.txt", b"a", b"a/b/c", b"a-b", b"b"];
        v.sort_by(|a, b| path_order(a, b));
        assert_eq!(v, vec![&b"a"[..], b"a/b", b"a/b/c", b"a-b", b"a.txt", b"b"]);
    }

    #[test]
    fn exclude_patterns() {
        let g = build_excludes(&["@eaDir".into(), "*.tmp".into(), "cache/**".into(), "/node_modules/".into()]).unwrap();
        for p in ["@eaDir", "photos/@eaDir", "x.tmp", "a/b/x.tmp", "cache/a", "node_modules", "a/node_modules"] {
            assert!(g.is_match(p), "{p}");
        }
        for p in ["photos/a.jpg", "tmp", "cachefile", "a/cache/x"] {
            assert!(!g.is_match(p), "{p}");
        }
        assert!(build_excludes(&["a[".into()]).is_err());
    }
}
