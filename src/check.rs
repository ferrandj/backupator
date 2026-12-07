//! Verify a repository: every snapshot readable, every chunk it needs indexed and present; optionally download
//! everything and decrypt every chunk (deep check).

use crate::progress::Monitor;
use crate::repo::{ChunkId, PackReader, Repo, pack_path};
use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};

#[derive(Clone, Debug, Default, Serialize)]
pub struct CheckReport {
    pub snapshots: u64,
    pub files: u64,
    pub chunks: u64,
    pub packs: u64,
    pub packs_read: u64,
    pub bytes_read: u64,
    pub errors: Vec<String>,
}

impl CheckReport {
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
}

pub fn check(repo: &Repo, deep: bool, mon: &Monitor) -> Result<CheckReport> {
    let mut r = CheckReport::default();
    mon.update(|p| p.phase = "index".into());
    let idx = repo.load_index()?;
    let mut needed: HashSet<ChunkId> = HashSet::new();
    mon.update(|p| p.phase = "snapshots".into());
    for s in repo.list_snapshots()? {
        mon.check()?;
        r.snapshots += 1;
        match repo.load_tree(&s) {
            Ok(t) => {
                for e in &t.entries {
                    r.files += 1;
                    for c in e.chunk_ids() {
                        if !idx.contains(&c) {
                            r.errors.push(format!("snapshot {}: {} needs a chunk that is not in the index", s.name, e.path_str()));
                            break;
                        }
                        needed.insert(c);
                    }
                }
            }
            Err(e) => r.errors.push(format!("snapshot {}: {e:#}", s.name)),
        }
    }
    r.chunks = needed.len() as u64;
    // packs that hold needed chunks, grouped by folder
    let mut packs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for c in &needed {
        let loc = idx.get(c).unwrap();
        let id = idx.pack_id(&loc).to_string();
        packs.entry(id[..2].to_string()).or_default().insert(id);
    }
    mon.update(|p| p.phase = "packs".into());
    for (prefix, ids) in &packs {
        mon.check()?;
        let present: HashSet<String> = repo.backend.list(&format!("packs/{prefix}"))?.into_iter().collect();
        for id in ids {
            r.packs += 1;
            if !present.contains(id) {
                r.errors.push(format!("pack {id} is missing at the destination"));
            }
        }
    }
    if deep {
        mon.update(|p| {
            p.phase = "read".into();
            p.files_total = r.packs;
        });
        for ids in packs.values() {
            for id in ids {
                mon.check()?;
                mon.update(|p| p.current = pack_path(id));
                match repo.download_pack(id).and_then(|d| {
                    r.bytes_read += d.len() as u64;
                    PackReader::open(&repo.key, id, d)
                }) {
                    Ok(pr) => {
                        r.packs_read += 1;
                        match pr.table() {
                            Ok(table) => {
                                for (cid, off, len, raw) in table {
                                    let loc = crate::repo::Loc { pack: 0, offset: off, len, raw_len: raw };
                                    if let Err(e) = pr.chunk(&repo.key, &cid, &loc) {
                                        r.errors.push(format!("pack {id}: chunk {}: {e:#}", hex::encode(&cid[..8])));
                                    }
                                }
                            }
                            Err(e) => r.errors.push(format!("pack {id}: {e:#}")),
                        }
                    }
                    Err(e) => r.errors.push(format!("pack {id}: {e:#}")),
                }
                mon.update(|p| p.files_done += 1);
            }
        }
    }
    mon.update(|p| p.phase = "done".into());
    Ok(r)
}
