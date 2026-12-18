//! Repository format (what is stored at the destination). Everything except `config` is encrypted.
//!
//! ```text
//! config                       plain JSON: format, version, repository id, key id (to report a wrong key clearly)
//! keycheck                     encrypted repository id: proves the key really opens this repository
//! packs/<ab>/<pack id>         encrypted chunks (≈16 MiB per pack), pack id = BLAKE3 of the whole file
//! index/<id>                   encrypted list "chunk id -> pack, offset, length" (one per backup run, or more)
//! trees/<snapshot name>        encrypted list of the files of one snapshot (paths, metadata, chunk lists)
//! snapshots/<snapshot name>    encrypted summary of one snapshot; written LAST, so it only exists when complete
//! ```
//!
//! Every object is immutable and content-addressed (or uniquely named): nothing is ever modified in place, an
//! interrupted backup leaves only unreferenced extra data behind, and several machines can safely use the same
//! repository.

use crate::backend::{Backend, is_not_found, local::write_atomic};
use crate::crypto::{HEADER_LEN, MasterKey, ObjectKey, ObjectKind, open_object, seal_object};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const REPO_FORMAT: &str = "backupator";
pub const REPO_VERSION: u32 = 1;

/// Content-defined chunking parameters (bytes). Part of the format: changing them only costs deduplication.
pub const CHUNK_MIN: usize = 256 * 1024;
pub const CHUNK_AVG: usize = 1024 * 1024;
pub const CHUNK_MAX: usize = 4 * 1024 * 1024;
/// A pack is closed once it reaches this size.
pub const PACK_TARGET: usize = 16 * 1024 * 1024;
/// Upper bound accepted when decrypting metadata objects (trees of millions of files).
const MAX_META: usize = 4 << 30;

pub type ChunkId = [u8; 32];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RepoConfig {
    pub format: String,
    pub version: u32,
    pub repo_id: String,
    pub key_id: String,
    pub created: String,
    pub encryption: String,
}

fn cbor<T: Serialize>(v: &T) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).expect("CBOR serialisation");
    out
}

fn uncbor<T: for<'de> Deserialize<'de>>(b: &[u8]) -> Result<T> {
    ciborium::from_reader(b).map_err(|e| anyhow!("invalid metadata: {e}"))
}

// ---------------------------------------------------------------------------------------------------------------
// Snapshots

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
}

/// One file, folder or symbolic link of a snapshot. Paths are raw bytes (any file name a Linux disk can hold).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    #[serde(with = "serde_bytes")]
    pub path: Vec<u8>,
    pub kind: EntryKind,
    pub mode: u32,
    pub mtime: i64,
    pub mtime_ns: u32,
    /// Change time: a file whose size, mtime and ctime are unchanged is not read again.
    #[serde(default)]
    pub ctime: i64,
    #[serde(default)]
    pub ctime_ns: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    /// BLAKE3 of the whole content (files): checked after every restore.
    #[serde(with = "serde_bytes")]
    pub hash: Vec<u8>,
    /// Chunk ids, 32 bytes each, in order.
    #[serde(with = "serde_bytes")]
    pub chunks: Vec<u8>,
    /// Symbolic link target.
    #[serde(with = "serde_bytes")]
    pub target: Vec<u8>,
}

impl Entry {
    pub fn chunk_ids(&self) -> impl Iterator<Item = ChunkId> + '_ {
        self.chunks.as_chunks::<32>().0.iter().copied()
    }
    pub fn path_str(&self) -> String {
        String::from_utf8_lossy(&self.path).into_owned()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Tree {
    pub version: u32,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct SnapshotStats {
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    /// Total size of the files in this snapshot.
    pub bytes: u64,
    /// Files read again because they changed (or were new) since the previous snapshot.
    pub files_changed: u64,
    pub files_unchanged: u64,
    pub bytes_read: u64,
    /// New data stored by this run (after deduplication, before compression).
    pub new_chunks: u64,
    pub new_bytes: u64,
    /// What was actually uploaded (compressed + encrypted).
    pub uploaded_bytes: u64,
    pub packs: u64,
    pub skipped: u64,
    /// Files not read again because an interrupted run of the same job had already saved them.
    #[serde(default)]
    pub files_resumed: u64,
    pub duration_secs: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Snapshot {
    pub version: u32,
    /// Name of the snapshot (also its file name).
    pub name: String,
    /// RFC 3339 time at which the backup started.
    pub time: String,
    pub hostname: String,
    /// The folder that was saved.
    pub source: String,
    /// Name of the backup job.
    pub job: String,
    /// BLAKE3 of the encrypted tree object: binds the summary to its tree.
    pub tree_hash: String,
    pub stats: SnapshotStats,
    pub warnings: Vec<String>,
}

pub fn snapshot_name(time: chrono::DateTime<chrono::Utc>) -> String {
    format!("{}-{}", time.format("%Y%m%dT%H%M%SZ"), hex::encode(crate::crypto::random_bytes::<4>()))
}

// ---------------------------------------------------------------------------------------------------------------
// Index

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Loc {
    pub pack: u32,
    pub offset: u64,
    pub len: u32,
    pub raw_len: u32,
}

/// One pack as listed in an index object. `entries` is packed: 48 bytes per chunk
/// (id 32 | offset u64 LE | sealed length u32 LE | plain length u32 LE).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct IndexPack {
    pub id: String,
    pub size: u64,
    #[serde(with = "serde_bytes")]
    pub entries: Vec<u8>,
}

impl IndexPack {
    pub fn new(id: String, size: u64, chunks: &[(ChunkId, u64, u32, u32)]) -> Self {
        let mut entries = Vec::with_capacity(chunks.len() * 48);
        for (cid, off, len, raw) in chunks {
            entries.extend_from_slice(cid);
            entries.extend_from_slice(&off.to_le_bytes());
            entries.extend_from_slice(&len.to_le_bytes());
            entries.extend_from_slice(&raw.to_le_bytes());
        }
        Self { id, size, entries }
    }
    pub fn chunks(&self) -> impl Iterator<Item = (ChunkId, u64, u32, u32)> + '_ {
        self.entries.as_chunks::<48>().0.iter().map(|e| {
            (
                e[..32].try_into().unwrap(),
                u64::from_le_bytes(e[32..40].try_into().unwrap()),
                u32::from_le_bytes(e[40..44].try_into().unwrap()),
                u32::from_le_bytes(e[44..48].try_into().unwrap()),
            )
        })
    }
}

#[derive(Serialize, Deserialize)]
struct IndexFile {
    version: u32,
    packs: Vec<IndexPack>,
}

#[derive(Serialize, Deserialize, Default)]
struct IndexCache {
    repo_id: String,
    files: Vec<String>,
    packs: Vec<IndexPack>,
}

/// Every chunk known to the repository.
#[derive(Default)]
pub struct Index {
    pub packs: Vec<IndexPack>,
    pack_pos: HashMap<String, u32>,
    chunks: HashMap<ChunkId, Loc>,
    /// Names of the index objects merged in.
    pub files: BTreeSet<String>,
}

impl Index {
    pub fn add_pack(&mut self, p: IndexPack) {
        if self.pack_pos.contains_key(&p.id) {
            return;
        }
        let n = self.packs.len() as u32;
        for (cid, offset, len, raw_len) in p.chunks() {
            self.chunks.entry(cid).or_insert(Loc { pack: n, offset, len, raw_len });
        }
        self.pack_pos.insert(p.id.clone(), n);
        self.packs.push(p);
    }
    pub fn get(&self, id: &ChunkId) -> Option<Loc> {
        self.chunks.get(id).copied()
    }
    pub fn contains(&self, id: &ChunkId) -> bool {
        self.chunks.contains_key(id)
    }
    pub fn has_pack(&self, id: &str) -> bool {
        self.pack_pos.contains_key(id)
    }
    pub fn pack_id(&self, loc: &Loc) -> &str {
        &self.packs[loc.pack as usize].id
    }
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }
}

pub fn pack_path(id: &str) -> String {
    format!("packs/{}/{id}", &id[..2])
}

// ---------------------------------------------------------------------------------------------------------------
// Packs

/// Builds one pack in memory: header | sealed chunks … | sealed table | table length u32 | "BKPE".
pub struct PackBuilder {
    key: ObjectKey,
    data: Vec<u8>,
    chunks: Vec<(ChunkId, u64, u32, u32)>,
    level: i32,
}

const PACK_TRAILER: &[u8; 4] = b"BKPE";

fn chunk_label(id: &ChunkId) -> Vec<u8> {
    let mut l = b"chunk".to_vec();
    l.extend_from_slice(id);
    l
}

impl PackBuilder {
    pub fn new(key: &MasterKey, level: i32) -> Self {
        let (header, ok) = key.new_object(ObjectKind::Pack);
        let mut data = Vec::with_capacity(PACK_TARGET + CHUNK_MAX + 4096);
        data.extend_from_slice(&header);
        Self { key: ok, data, chunks: Vec::new(), level }
    }
    pub fn add(&mut self, id: ChunkId, plain: &[u8]) {
        let sealed = self.key.seal(&chunk_label(&id), plain, self.level);
        self.chunks.push((id, self.data.len() as u64, sealed.len() as u32, plain.len() as u32));
        self.data.extend_from_slice(&sealed);
    }
    pub fn len(&self) -> usize {
        self.data.len()
    }
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }
    pub fn contains(&self, id: &ChunkId) -> bool {
        self.chunks.iter().any(|c| &c.0 == id)
    }
    /// Close the pack: returns its id, its bytes and its index entry.
    pub fn finish(mut self) -> (String, Vec<u8>, IndexPack) {
        let table = IndexPack::new(String::new(), 0, &self.chunks);
        let sealed = self.key.seal(b"pack-table", &table.entries, self.level);
        self.data.extend_from_slice(&sealed);
        self.data.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        self.data.extend_from_slice(PACK_TRAILER);
        let id = blake3::hash(&self.data).to_hex().to_string();
        let ip = IndexPack::new(id.clone(), self.data.len() as u64, &self.chunks);
        (id, self.data, ip)
    }
}

/// A downloaded pack, checked against its id before anything is read from it.
pub struct PackReader {
    pub id: String,
    key: ObjectKey,
    data: Vec<u8>,
}

impl PackReader {
    pub fn open(master: &MasterKey, id: &str, data: Vec<u8>) -> Result<Self> {
        ensure!(blake3::hash(&data).to_hex().as_str() == id, "pack {id} is corrupted (content does not match its id)");
        let key = master.open_object(&data, ObjectKind::Pack)?;
        Ok(Self { id: id.to_string(), key, data })
    }

    pub fn size(&self) -> usize {
        self.data.len()
    }

    /// Decrypt one chunk and check it is really the chunk asked for.
    pub fn chunk(&self, master: &MasterKey, id: &ChunkId, loc: &Loc) -> Result<Vec<u8>> {
        let start = loc.offset as usize;
        let end = start.checked_add(loc.len as usize).context("bad chunk location")?;
        ensure!(start >= HEADER_LEN && end <= self.data.len(), "chunk location outside of its pack");
        let plain = self.key.open(&chunk_label(id), &self.data[start..end], loc.raw_len as usize)?;
        ensure!(plain.len() == loc.raw_len as usize, "chunk has an unexpected size");
        ensure!(&master.chunk_id(&plain) == id, "chunk content does not match its id");
        Ok(plain)
    }

    /// The pack's own table of contents (used by the deep check, independent of the index).
    pub fn table(&self) -> Result<Vec<(ChunkId, u64, u32, u32)>> {
        let n = self.data.len();
        ensure!(n >= HEADER_LEN + 8 && &self.data[n - 4..] == PACK_TRAILER, "pack trailer missing");
        let tlen = u32::from_le_bytes(self.data[n - 8..n - 4].try_into().unwrap()) as usize;
        ensure!(tlen + 8 + HEADER_LEN <= n, "pack table length invalid");
        let raw = self.key.open(b"pack-table", &self.data[n - 8 - tlen..n - 8], 64 << 20)?;
        ensure!(raw.len() % 48 == 0, "pack table malformed");
        Ok(IndexPack { id: String::new(), size: 0, entries: raw }.chunks().collect())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Repository

pub struct Repo {
    pub backend: Arc<dyn Backend>,
    pub key: MasterKey,
    pub config: RepoConfig,
    cache_dir: Option<PathBuf>,
}

impl std::fmt::Debug for Repo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Repo({} at {})", self.config.repo_id, self.backend.describe())
    }
}

impl Repo {
    /// Open the repository at this destination, creating it if the destination is empty.
    pub fn open_or_init(backend: Arc<dyn Backend>, key: MasterKey, cache_root: Option<&Path>) -> Result<Self> {
        match backend.get("config") {
            Ok(_) => Self::open(backend, key, cache_root),
            Err(e) if is_not_found(&e) => {
                let config = RepoConfig {
                    format: REPO_FORMAT.into(),
                    version: REPO_VERSION,
                    repo_id: hex::encode(crate::crypto::random_bytes::<16>()),
                    key_id: key.key_id().to_string(),
                    created: chrono::Utc::now().to_rfc3339(),
                    encryption: "ML-KEM-1024 + X25519 hybrid KEM, XChaCha20-Poly1305, zstd, BLAKE3".into(),
                };
                // keycheck first: a config without keycheck is never left behind
                backend.put("keycheck", &seal_object(&key, ObjectKind::KeyCheck, config.repo_id.as_bytes(), 0))?;
                backend.put("config", &serde_json::to_vec_pretty(&config)?)?;
                crate::log::info(&format!("new repository {} created at {}", config.repo_id, backend.describe()));
                Self::open(backend, key, cache_root)
            }
            Err(e) => Err(e),
        }
    }

    /// Open an existing repository (fails clearly if there is none, or if the key is not the right one).
    pub fn open(backend: Arc<dyn Backend>, key: MasterKey, cache_root: Option<&Path>) -> Result<Self> {
        let raw = backend.get("config").map_err(|e| if is_not_found(&e) { anyhow!("no backup found at {}", backend.describe()) } else { e })?;
        let config: RepoConfig = serde_json::from_slice(&raw).context("the repository configuration is unreadable")?;
        ensure!(config.format == REPO_FORMAT, "{} is not a Backupator repository", backend.describe());
        ensure!(config.version <= REPO_VERSION, "this repository was made by a newer version of Backupator (format {})", config.version);
        if config.key_id != key.key_id() {
            bail!("wrong key: this backup was encrypted with key {}, the key given is {}", config.key_id, key.key_id());
        }
        let cache_dir = cache_root.map(|r| r.join(&config.repo_id));
        let repo = Self { backend, key, config, cache_dir };
        let id = repo.fetch("keycheck", |kc| open_object(&repo.key, ObjectKind::KeyCheck, &kc, 1024)).context("the key does not open this repository")?;
        ensure!(id == repo.config.repo_id.as_bytes(), "keycheck does not match the repository");
        Ok(repo)
    }

    pub fn cache_dir(&self) -> Option<&Path> {
        self.cache_dir.as_deref()
    }

    // ----- index

    /// Load the index: the local cache plus any index object it does not know yet. The cache is only an
    /// optimisation: it is checked against the destination every time and rebuilt when it does not match.
    pub fn load_index(&self) -> Result<Index> {
        let remote: BTreeSet<String> = self.backend.list("index")?.into_iter().collect();
        let mut idx = Index::default();
        let cache_file = self.cache_dir.as_ref().map(|d| d.join("index.cbor"));
        if let Some(cf) = &cache_file
            && let Ok(raw) = std::fs::read(cf)
        {
            match uncbor::<IndexCache>(&raw) {
                Ok(c) if c.repo_id == self.config.repo_id && c.files.iter().all(|f| remote.contains(f)) => {
                    for p in c.packs {
                        idx.add_pack(p);
                    }
                    idx.files = c.files.into_iter().collect();
                }
                _ => crate::log::warn("local index cache does not match the destination, rebuilding it"),
            }
        }
        let missing: Vec<&String> = remote.iter().filter(|f| !idx.files.contains(*f)).collect();
        for f in &missing {
            let file: IndexFile = self
                .fetch(&format!("index/{f}"), |data| uncbor(&open_object(&self.key, ObjectKind::Index, &data, MAX_META)?))
                .with_context(|| format!("index {f}"))?;
            for p in file.packs {
                idx.add_pack(p);
            }
            idx.files.insert((*f).clone());
        }
        if !missing.is_empty() {
            self.save_index_cache(&idx);
        }
        Ok(idx)
    }

    pub fn save_index_cache(&self, idx: &Index) {
        if let Some(d) = &self.cache_dir {
            let c = IndexCache { repo_id: self.config.repo_id.clone(), files: idx.files.iter().cloned().collect(), packs: idx.packs.clone() };
            if let Err(e) = write_atomic(&d.join("index.cbor"), &cbor(&c)) {
                crate::log::warn(&format!("cannot write the index cache: {e:#}"));
            }
        }
    }

    /// Store an index object listing these packs. Returns its name.
    pub fn write_index(&self, packs: Vec<IndexPack>) -> Result<String> {
        let obj = seal_object(&self.key, ObjectKind::Index, &cbor(&IndexFile { version: 1, packs }), 3);
        let name = blake3::hash(&obj).to_hex()[..32].to_string();
        self.backend.put(&format!("index/{name}"), &obj)?;
        Ok(name)
    }

    // ----- packs

    pub fn upload_pack(&self, id: &str, data: &[u8]) -> Result<()> {
        self.backend.put(&pack_path(id), data)
    }

    /// Download an object and check it (decryption, hash…). A check failure may be damage in transit: the object
    /// is downloaded again (3 attempts) before it is reported as damaged at the destination.
    pub fn fetch<T>(&self, path: &str, check: impl Fn(Vec<u8>) -> Result<T>) -> Result<T> {
        let mut last = None;
        for attempt in 1..=3 {
            let data = self.backend.get(path)?;
            match check(data) {
                Ok(v) => return Ok(v),
                Err(e) => {
                    crate::log::warn(&format!("{path} arrived damaged (attempt {attempt}/3): {e:#}"));
                    last = Some(e);
                }
            }
        }
        Err(last.unwrap())
    }

    /// Download a pack and check it is intact.
    pub fn download_pack(&self, id: &str) -> Result<Vec<u8>> {
        self.fetch(&pack_path(id), |data| {
            ensure!(blake3::hash(&data).to_hex().as_str() == id, "pack {id} is corrupted at the destination");
            Ok(data)
        })
    }

    // ----- snapshots

    pub fn write_snapshot(&self, mut snap: Snapshot, tree: &Tree) -> Result<Snapshot> {
        let tobj = seal_object(&self.key, ObjectKind::Snapshot, &cbor(tree), 6);
        snap.tree_hash = blake3::hash(&tobj).to_hex().to_string();
        self.backend.put(&format!("trees/{}", snap.name), &tobj)?;
        let sobj = seal_object(&self.key, ObjectKind::Snapshot, &cbor(&snap), 3);
        self.backend.put(&format!("snapshots/{}", snap.name), &sobj)?;
        self.cache_summary(&snap);
        Ok(snap)
    }

    fn cache_summary(&self, s: &Snapshot) {
        if let Some(d) = &self.cache_dir {
            let _ = write_atomic(&d.join("snapshots").join(&s.name), &cbor(s));
        }
    }

    /// All complete snapshots, oldest first.
    pub fn list_snapshots(&self) -> Result<Vec<Snapshot>> {
        let mut out = Vec::new();
        for name in self.backend.list("snapshots")? {
            match self.load_snapshot(&name) {
                Ok(s) => out.push(s),
                // a damaged or foreign file must not hide the good snapshots
                Err(e) => crate::log::warn(&format!("snapshot {name} ignored: {e:#}")),
            }
        }
        out.sort_by(|a, b| a.time.cmp(&b.time).then(a.name.cmp(&b.name)));
        Ok(out)
    }

    pub fn load_snapshot(&self, name: &str) -> Result<Snapshot> {
        ensure!(!name.contains('/') && !name.is_empty(), "invalid snapshot name");
        if let Some(d) = &self.cache_dir
            && let Ok(raw) = std::fs::read(d.join("snapshots").join(name))
            && let Ok(s) = uncbor::<Snapshot>(&raw)
            && s.name == name
        {
            return Ok(s);
        }
        let s: Snapshot = self
            .fetch(&format!("snapshots/{name}"), |data| uncbor(&open_object(&self.key, ObjectKind::Snapshot, &data, MAX_META)?))
            .with_context(|| format!("snapshot {name}"))?;
        ensure!(s.name == name, "snapshot {name} has been renamed or swapped");
        self.cache_summary(&s);
        Ok(s)
    }

    /// `latest` or a snapshot name (or a unique prefix of one).
    pub fn find_snapshot(&self, which: &str) -> Result<Snapshot> {
        let all = self.list_snapshots()?;
        if which == "latest" || which.is_empty() {
            return all.into_iter().last().ok_or_else(|| anyhow!("there is no snapshot yet"));
        }
        let m: Vec<Snapshot> = all.into_iter().filter(|s| s.name.starts_with(which)).collect();
        match m.len() {
            0 => bail!("no snapshot named {which}"),
            1 => Ok(m.into_iter().next().unwrap()),
            _ => bail!("{which} matches several snapshots, give more characters"),
        }
    }

    pub fn load_tree(&self, snap: &Snapshot) -> Result<Tree> {
        self.fetch(&format!("trees/{}", snap.name), |data| {
            ensure!(blake3::hash(&data).to_hex().as_str() == snap.tree_hash, "the file list of snapshot {} is corrupted or was swapped", snap.name);
            uncbor(&open_object(&self.key, ObjectKind::Snapshot, &data, MAX_META)?)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::local::LocalBackend;

    fn repo(dir: &Path) -> Repo {
        let k = MasterKey::generate();
        Repo::open_or_init(Arc::new(LocalBackend::new(dir.join("dest"))), k, Some(&dir.join("cache"))).unwrap()
    }

    #[test]
    fn init_then_open_with_same_or_other_key() {
        let d = tempfile::tempdir().unwrap();
        let r = repo(d.path());
        let again = Repo::open(r.backend.clone(), r.key.clone(), None).unwrap();
        assert_eq!(again.config, r.config);
        let other = Repo::open(r.backend.clone(), MasterKey::generate(), None).unwrap_err().to_string();
        assert!(other.contains("wrong key"), "{other}");
        let open_or_init = Repo::open_or_init(r.backend.clone(), r.key.clone(), None).unwrap();
        assert_eq!(open_or_init.config.repo_id, r.config.repo_id, "an existing repository must never be re-initialised");
        let none = Repo::open(Arc::new(LocalBackend::new(d.path().join("empty"))), r.key.clone(), None).unwrap_err().to_string();
        assert!(none.contains("no backup found"), "{none}");
    }

    #[test]
    fn forged_config_with_right_key_id_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let r = repo(d.path());
        // an attacker replaces keycheck with one made with their own key
        let evil = MasterKey::generate();
        r.backend.put("keycheck", &seal_object(&evil, ObjectKind::KeyCheck, r.config.repo_id.as_bytes(), 0)).unwrap();
        assert!(Repo::open(r.backend.clone(), r.key.clone(), None).is_err());
    }

    #[test]
    fn packs_roundtrip_and_detect_corruption() {
        let d = tempfile::tempdir().unwrap();
        let r = repo(d.path());
        let mut pb = PackBuilder::new(&r.key, 3);
        let chunks: Vec<Vec<u8>> = vec![b"alpha".to_vec(), vec![1u8; 100_000], (0..50_000u32).map(|i| (i % 255) as u8).collect(), vec![]];
        let ids: Vec<ChunkId> = chunks.iter().map(|c| r.key.chunk_id(c)).collect();
        for (c, id) in chunks.iter().zip(&ids) {
            pb.add(*id, c);
        }
        let (pid, data, ip) = pb.finish();
        r.upload_pack(&pid, &data).unwrap();
        let mut idx = Index::default();
        idx.add_pack(ip);
        let back = r.download_pack(&pid).unwrap();
        let pr = PackReader::open(&r.key, &pid, back.clone()).unwrap();
        for (c, id) in chunks.iter().zip(&ids) {
            assert_eq!(&pr.chunk(&r.key, id, &idx.get(id).unwrap()).unwrap(), c);
        }
        assert_eq!(pr.table().unwrap().len(), chunks.len());
        // asking for chunk B at chunk A's location fails
        assert!(pr.chunk(&r.key, &ids[1], &idx.get(&ids[0]).unwrap()).is_err());
        // a corrupted pack is refused before decryption
        let mut bad = back.clone();
        bad[HEADER_LEN + 30] ^= 1;
        assert!(PackReader::open(&r.key, &pid, bad.clone()).is_err());
        r.backend.put(&pack_path(&pid), &bad).unwrap();
        assert!(r.download_pack(&pid).is_err());
    }

    #[test]
    fn index_objects_and_cache() {
        let d = tempfile::tempdir().unwrap();
        let r = repo(d.path());
        let mk = |n: u8| IndexPack::new(format!("{n:02x}pack"), 10, &[([n; 32], 1608, 50, 9)]);
        r.write_index(vec![mk(1), mk(2)]).unwrap();
        let i1 = r.load_index().unwrap();
        assert!(i1.contains(&[1; 32]) && i1.contains(&[2; 32]));
        assert_eq!(i1.get(&[2; 32]).unwrap().raw_len, 9);
        // new index from another machine is picked up although a cache exists
        r.write_index(vec![mk(3)]).unwrap();
        let i2 = r.load_index().unwrap();
        assert!(i2.contains(&[3; 32]));
        assert_eq!(i2.files.len(), 2);
        // cache lost: rebuilt from the destination
        std::fs::remove_dir_all(r.cache_dir().unwrap()).unwrap();
        assert_eq!(r.load_index().unwrap().chunk_count(), 3);
        // cache refers to an index object that no longer exists: discarded
        let name = r.backend.list("index").unwrap()[0].clone();
        r.backend.delete(&format!("index/{name}")).unwrap();
        let i3 = r.load_index().unwrap();
        assert_eq!(i3.files.len(), 1);
        // corrupted cache file: ignored
        std::fs::write(r.cache_dir().unwrap().join("index.cbor"), b"garbage").unwrap();
        assert_eq!(r.load_index().unwrap().files.len(), 1);
    }

    #[test]
    fn snapshots_roundtrip_and_tree_binding() {
        let d = tempfile::tempdir().unwrap();
        let r = repo(d.path());
        let entry = Entry {
            path: b"dir/\xff weird name.txt".to_vec(),
            kind: EntryKind::File,
            mode: 0o644,
            mtime: 1_700_000_000,
            mtime_ns: 5,
            ctime: 1_700_000_001,
            ctime_ns: 6,
            uid: 1000,
            gid: 100,
            size: 3,
            hash: vec![7; 32],
            chunks: vec![1; 64],
            target: vec![],
        };
        let tree = Tree { version: 1, entries: vec![entry.clone()] };
        let mk = |t: &str| Snapshot {
            version: 1,
            name: format!("{t}-aaaa"),
            time: t.into(),
            hostname: "nas".into(),
            source: "/src".into(),
            job: "photos".into(),
            tree_hash: String::new(),
            stats: SnapshotStats::default(),
            warnings: vec![],
        };
        let s1 = r.write_snapshot(mk("20260101T000000Z"), &tree).unwrap();
        let s2 = r.write_snapshot(mk("20260102T000000Z"), &Tree { version: 1, entries: vec![] }).unwrap();
        let all = r.list_snapshots().unwrap();
        assert_eq!(all.iter().map(|s| s.name.clone()).collect::<Vec<_>>(), vec![s1.name.clone(), s2.name.clone()]);
        assert_eq!(r.find_snapshot("latest").unwrap().name, s2.name);
        assert_eq!(r.find_snapshot("20260101").unwrap().name, s1.name);
        assert!(r.find_snapshot("2026").is_err());
        assert_eq!(r.load_tree(&s1).unwrap().entries[0], entry);
        // swapping trees between snapshots is detected
        let t2 = r.backend.get(&format!("trees/{}", s2.name)).unwrap();
        r.backend.put(&format!("trees/{}", s1.name), &t2).unwrap();
        assert!(r.load_tree(&s1).is_err());
        // without cache, summaries come from the destination
        let fresh = Repo::open(r.backend.clone(), r.key.clone(), None).unwrap();
        assert_eq!(fresh.list_snapshots().unwrap().len(), 2);
        // a snapshot file renamed by someone is refused
        let raw = r.backend.get(&format!("snapshots/{}", s1.name)).unwrap();
        r.backend.put("snapshots/20270101T000000Z-bbbb", &raw).unwrap();
        assert_eq!(fresh.list_snapshots().unwrap().len(), 2, "a swapped snapshot must be ignored");
        assert!(fresh.load_snapshot("20270101T000000Z-bbbb").is_err());
    }
}
