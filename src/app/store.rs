//! Everything the app keeps in its data folder (`/data`):
//!
//! ```text
//! settings.json     provider accounts (tokens), backup jobs, key names    (0600)
//! keys/<id>.key     key files                                             (0600)
//! key-password      Argon2id hash of the password asked before a key is downloaded (0600); delete it to reset it
//! history.json      the last runs and their results
//! schedule.json     when each schedule was last looked at (catch-up after downtime)
//! vapid.key         the key that signs notifications sent to phones (Web Push)    (0600)
//! cache/            local cache of the repositories' indexes (rebuilt automatically if lost)
//! ```

use crate::backend::Folders;
use crate::backend::gdrive::{self, GDrive};
use crate::backend::local::{LocalBackend, write_atomic};
use crate::backend::pcloud::{Credentials, PCloud, TokenKind};
use crate::backend::rclone::{self, Rcd, Rclone};
use crate::backend::{Backend, Retry};
use crate::crypto::MasterKey;
use crate::keyfile;
use crate::repo::Repo;
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Where an account stores its data.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    #[default]
    Pcloud,
    Gdrive,
    /// Proton Drive, through rclone (beta).
    Proton,
}

impl Provider {
    pub fn label(self) -> &'static str {
        match self {
            Provider::Pcloud => "pCloud",
            Provider::Gdrive => "Google Drive",
            Provider::Proton => "Proton Drive",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Account {
    pub id: String,
    pub name: String,
    /// Absent in settings written before v1.5: pCloud.
    #[serde(default)]
    pub provider: Provider,
    /// API base URL.
    pub api: String,
    /// pCloud: session or OAuth token. Google Drive: refresh token.
    pub token: String,
    #[serde(default)]
    pub token_kind: TokenKind,
    #[serde(default)]
    pub email: String,
    pub added: String,
    /// Google Drive: the user's own OAuth client.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_secret: String,
}

impl Account {
    pub fn creds(&self) -> Credentials {
        Credentials { api: self.api.clone(), token: self.token.clone(), kind: self.token_kind.clone() }
    }
    pub fn gdrive_creds(&self) -> gdrive::Credentials {
        gdrive::Credentials {
            api: self.api.clone(),
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            refresh_token: self.token.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct KeyMeta {
    pub id: String,
    pub name: String,
    pub created: String,
    /// Set once the key has been downloaded at least once (the UI nags until then).
    #[serde(default)]
    pub exported: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Destination {
    // fields may be missing while a backup is being prepared: validation says what is left to choose
    Pcloud {
        #[serde(default)]
        account_id: String,
        #[serde(default)]
        folder: String,
    },
    Gdrive {
        #[serde(default)]
        account_id: String,
        #[serde(default)]
        folder: String,
    },
    Proton {
        #[serde(default)]
        account_id: String,
        #[serde(default)]
        folder: String,
    },
    Local {
        #[serde(default)]
        path: String,
    },
}

impl Destination {
    /// The provider account it uses, if any.
    pub fn account(&self) -> Option<(Provider, &str, &str)> {
        match self {
            Destination::Pcloud { account_id, folder } => Some((Provider::Pcloud, account_id, folder)),
            Destination::Gdrive { account_id, folder } => Some((Provider::Gdrive, account_id, folder)),
            Destination::Proton { account_id, folder } => Some((Provider::Proton, account_id, folder)),
            Destination::Local { .. } => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Job {
    pub id: String,
    pub name: String,
    /// Folder to save, as seen inside the container.
    pub source: String,
    pub destination: Destination,
    pub key_id: String,
    /// Cron expression (minute hour day month weekday), empty = only on demand.
    #[serde(default)]
    pub schedule: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "default_compression")]
    pub compression: i32,
    #[serde(default)]
    pub excludes: Vec<String>,
    /// Saved while being prepared: may be incomplete, never runs a backup and is not scheduled until it is started.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draft: bool,
}

fn yes() -> bool {
    true
}
fn default_compression() -> i32 {
    6
}

/// A token for the MCP endpoint. Only a hash is stored: the token itself is shown once, when it is created.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct McpToken {
    pub id: String,
    pub name: String,
    pub created: String,
    /// BLAKE3 of the token, hex.
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub hash: String,
}

/// Tokens look like `bkp_` + 64 hex characters (256 bits).
pub const MCP_TOKEN_PREFIX: &str = "bkp_";

pub fn mcp_token_hash(token: &str) -> String {
    blake3::hash(token.as_bytes()).to_hex().to_string()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    #[serde(default)]
    pub accounts: Vec<Account>,
    #[serde(default)]
    pub jobs: Vec<Job>,
    #[serde(default)]
    pub keys: Vec<KeyMeta>,
    #[serde(default)]
    pub mcp_tokens: Vec<McpToken>,
    #[serde(default)]
    pub push_devices: Vec<PushDevice>,
}

/// A phone or browser that receives notifications (Web Push subscription).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct PushDevice {
    pub id: String,
    pub name: String,
    pub created: String,
    /// Where the push service takes messages for this device (never shown back to the browser).
    pub endpoint: String,
    /// The device's public key and secret (base64url): messages are encrypted for it alone.
    pub p256dh: String,
    pub auth: String,
    #[serde(default = "yes")]
    pub on_success: bool,
    /// Failures and warnings.
    #[serde(default = "yes")]
    pub on_failure: bool,
    #[serde(default)]
    pub last_ok: String,
    #[serde(default)]
    pub last_error: String,
}

pub struct Store {
    pub dir: PathBuf,
    settings: Mutex<Settings>,
    password_attempt: Mutex<()>,
}

pub fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn new_id() -> String {
    hex::encode(crate::crypto::random_bytes::<6>())
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    write_atomic(path, data)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        // fail early and clearly when the data folder is not writable
        let not_writable = |e: std::io::Error| {
            anyhow!("the data folder {} is not writable ({e}): check the volume and its permissions (uid {})", dir.display(), unsafe { libc::geteuid() })
        };
        fs::create_dir_all(dir.join("keys")).map_err(not_writable)?;
        let probe = dir.join(".write-test");
        fs::write(&probe, b"ok").map_err(not_writable)?;
        let _ = fs::remove_file(probe);
        let path = dir.join("settings.json");
        let settings = match fs::read(&path) {
            Ok(raw) => serde_json::from_slice(&raw).with_context(|| format!("{} is damaged", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Settings::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self { dir: dir.to_path_buf(), settings: Mutex::new(settings), password_attempt: Mutex::new(()) })
    }

    pub fn get(&self) -> Settings {
        self.settings.lock().unwrap().clone()
    }

    /// Change the settings and save them atomically; nothing changes if `f` fails.
    pub fn update<T>(&self, f: impl FnOnce(&mut Settings) -> Result<T>) -> Result<T> {
        let mut g = self.settings.lock().unwrap();
        let mut copy = g.clone();
        let out = f(&mut copy)?;
        write_private(&self.dir.join("settings.json"), &serde_json::to_vec_pretty(&copy)?)?;
        *g = copy;
        Ok(out)
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.dir.join("cache")
    }

    /// rclone's configuration of a Proton Drive account: its session (never the password). Private (0600).
    pub fn proton_config(&self, account_id: &str) -> Result<PathBuf> {
        ensure!(!account_id.is_empty() && account_id.bytes().all(|b| b.is_ascii_alphanumeric()), "invalid account id");
        Ok(self.dir.join("proton").join(format!("{account_id}.conf")))
    }

    /// The rclone process of a Proton Drive account (shared by everything using the account).
    pub fn proton_rcd(&self, account_id: &str) -> Result<Arc<Rcd>> {
        Ok(Rcd::shared(&self.proton_config(account_id)?, &self.cache_dir().join("rclone")))
    }

    // ----- keys

    fn key_password_path(&self) -> PathBuf {
        self.dir.join("key-password")
    }

    /// Has the password that protects the download of the keys been chosen?
    pub fn has_key_password(&self) -> bool {
        // anything but "certainly absent" counts as set: a read error must never open the door
        !matches!(fs::symlink_metadata(self.key_password_path()), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    }

    /// Fails unless `password` is the download password. One attempt at a time, slowed down after a wrong one.
    pub fn check_key_password(&self, password: &str) -> Result<()> {
        let _one = self.password_attempt.try_lock().map_err(|_| anyhow!("another password is being checked, try again"))?;
        self.verify_key_password(password)
    }

    fn verify_key_password(&self, password: &str) -> Result<()> {
        ensure!(self.has_key_password(), "choose a download password first");
        let stored = fs::read_to_string(self.key_password_path()).context("cannot read the download password")?;
        if !keyfile::verify_password(password, &stored)? {
            crate::log::warn("wrong password for the download of a key");
            std::thread::sleep(std::time::Duration::from_secs(1));
            bail!("wrong download password");
        }
        Ok(())
    }

    /// Choose the download password, or change it (`current` is then required).
    pub fn set_key_password(&self, current: &str, new: &str) -> Result<()> {
        ensure!(new.chars().count() >= 10, "the download password must have at least 10 characters");
        let _one = self.password_attempt.try_lock().map_err(|_| anyhow!("another password is being checked, try again"))?;
        if self.has_key_password() {
            self.verify_key_password(current)?;
        }
        write_private(&self.key_password_path(), keyfile::hash_password(new, keyfile::DEFAULT_KDF)?.as_bytes())
    }

    /// The folder of the keys: never part of a backup (restoring it elsewhere would get around the download password).
    pub fn keys_dir(&self) -> PathBuf {
        self.dir.join("keys")
    }

    /// Is `path` this app's data folder or something in it, even through another mount of the same folder?
    pub fn is_own_data(&self, path: &Path) -> bool {
        let id = |p: &Path| fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
        let own = id(&self.dir);
        // resolves links and ".."; the last parts may not exist yet
        let known = path.ancestors().find_map(|p| fs::canonicalize(p).ok());
        own.is_some() && known.is_some_and(|k| k.ancestors().any(|p| id(p) == own))
    }

    fn key_path(&self, id: &str) -> Result<PathBuf> {
        ensure!(!id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit()), "invalid key id");
        Ok(self.dir.join("keys").join(format!("{id}.key")))
    }

    pub fn add_key(&self, key: &MasterKey, name: &str) -> Result<KeyMeta> {
        let name = if name.trim().is_empty() { "Clé".to_string() } else { name.trim().to_string() };
        let path = self.key_path(key.key_id())?;
        self.update(|s| {
            if let Some(k) = s.keys.iter().find(|k| k.id == key.key_id()) {
                return Ok(k.clone());
            }
            write_private(&path, keyfile::export_plain(key, Some(&name)).as_bytes())?;
            let m = KeyMeta { id: key.key_id().to_string(), name, created: chrono::Local::now().to_rfc3339(), exported: false };
            s.keys.push(m.clone());
            Ok(m)
        })
    }

    pub fn load_key(&self, id: &str) -> Result<MasterKey> {
        let text = fs::read_to_string(self.key_path(id)?).with_context(|| format!("key {id} is missing from the data folder"))?;
        let k = keyfile::import(&text, None)?;
        ensure!(k.key_id() == id, "key file {id} does not contain that key");
        Ok(k)
    }

    pub fn delete_key(&self, id: &str) -> Result<()> {
        self.update(|s| {
            if let Some(j) = s.jobs.iter().find(|j| j.key_id == id) {
                bail!("this key is used by the backup \"{}\"", j.name);
            }
            s.keys.retain(|k| k.id != id);
            Ok(())
        })?;
        let _ = fs::remove_file(self.key_path(id)?);
        Ok(())
    }

    // ----- MCP tokens

    /// Create a token; returns its description and the token itself (shown once, never stored).
    pub fn add_mcp_token(&self, name: &str) -> Result<(McpToken, String)> {
        let secret = format!("{MCP_TOKEN_PREFIX}{}", hex::encode(crate::crypto::random_bytes::<32>()));
        let name = if name.trim().is_empty() { "MCP".to_string() } else { name.trim().to_string() };
        let t = McpToken { id: new_id(), name, created: chrono::Local::now().to_rfc3339(), hash: mcp_token_hash(&secret) };
        self.update(|s| {
            s.mcp_tokens.push(t.clone());
            Ok(())
        })?;
        Ok((McpToken { hash: String::new(), ..t }, secret))
    }

    pub fn delete_mcp_token(&self, id: &str) -> Result<()> {
        self.update(|s| {
            let before = s.mcp_tokens.len();
            s.mcp_tokens.retain(|t| t.id != id);
            ensure!(s.mcp_tokens.len() < before, "MCP token not found");
            Ok(())
        })
    }

    /// The token matching `secret`, if any (compared through its hash, in constant time).
    pub fn find_mcp_token(&self, secret: &str) -> Option<McpToken> {
        if !secret.starts_with(MCP_TOKEN_PREFIX) {
            return None;
        }
        let h = mcp_token_hash(secret);
        let s = self.settings.lock().unwrap();
        s.mcp_tokens.iter().find(|t| constant_eq(t.hash.as_bytes(), h.as_bytes())).cloned()
    }

    // ----- repositories

    pub fn backend(&self, dest: &Destination) -> Result<Arc<dyn Backend>> {
        Ok(match dest {
            Destination::Pcloud { account_id, folder } => {
                let s = self.get();
                let a = s.accounts.iter().find(|a| &a.id == account_id && a.provider == Provider::Pcloud).ok_or_else(|| anyhow!("pCloud account not found"))?;
                Arc::new(Retry::new(PCloud::new(a.creds(), folder)?))
            }
            Destination::Gdrive { account_id, folder } => {
                let s = self.get();
                let a = s
                    .accounts
                    .iter()
                    .find(|a| &a.id == account_id && a.provider == Provider::Gdrive)
                    .ok_or_else(|| anyhow!("Google Drive account not found"))?;
                Arc::new(Retry::new(GDrive::new(a.gdrive_creds(), folder)?))
            }
            Destination::Proton { account_id, folder } => {
                let s = self.get();
                ensure!(s.accounts.iter().any(|a| &a.id == account_id && a.provider == Provider::Proton), "Proton Drive account not found");
                let config = self.proton_config(account_id)?;
                ensure!(config.exists(), "the Proton Drive session is missing: connect the account again");
                let fs = format!("{}:", rclone::REMOTE);
                Arc::new(Retry::new(Rclone::new(self.proton_rcd(account_id)?, &fs, folder, "Proton Drive", &self.cache_dir().join("rclone-tmp"))?))
            }
            Destination::Local { path } => {
                ensure!(Path::new(path).is_absolute(), "the destination folder must be an absolute path");
                Arc::new(Retry::new(LocalBackend::new(path)))
            }
        })
    }

    /// Browse an account's storage from its root, to choose or create the folder of a backup.
    pub fn folders(&self, account_id: &str) -> Result<Box<dyn Folders>> {
        let s = self.get();
        let a = s.accounts.iter().find(|a| a.id == account_id).ok_or_else(|| anyhow!("account not found"))?;
        Ok(match a.provider {
            Provider::Pcloud => Box::new(PCloud::new(a.creds(), "/")?),
            Provider::Gdrive => Box::new(GDrive::browser(a.gdrive_creds())),
            Provider::Proton => {
                let config = self.proton_config(&a.id)?;
                ensure!(config.exists(), "the Proton Drive session is missing: connect the account again");
                let fs = format!("{}:", rclone::REMOTE);
                Box::new(Rclone::browser(self.proton_rcd(&a.id)?, &fs, "Proton Drive", &self.cache_dir().join("rclone-tmp")))
            }
        })
    }

    /// The key that signs notifications (created the first time it is needed).
    pub fn vapid(&self) -> Result<crate::webpush::Vapid> {
        let path = self.dir.join("vapid.key");
        match fs::read(&path) {
            Ok(raw) => crate::webpush::Vapid::from_bytes(&raw).with_context(|| format!("{} is damaged", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let v = crate::webpush::Vapid::generate();
                write_private(&path, &v.to_bytes())?;
                Ok(v)
            }
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    pub fn job(&self, id: &str) -> Result<Job> {
        self.get().jobs.into_iter().find(|j| j.id == id).ok_or_else(|| anyhow!("backup job not found"))
    }

    /// Open the repository of a job (`create` = initialise an empty destination).
    pub fn repo(&self, job: &Job, create: bool) -> Result<Repo> {
        let backend = self.backend(&job.destination)?;
        let key = self.load_key(&job.key_id)?;
        let cache = self.cache_dir();
        if create { Repo::open_or_init(backend, key, Some(&cache)) } else { Repo::open(backend, key, Some(&cache)) }
    }

    /// What a backup being prepared must already respect: the rest is checked when it is started.
    pub fn validate_draft(&self, s: &Settings, j: &Job) -> Result<()> {
        ensure!(!j.name.trim().is_empty(), "give the backup a name");
        ensure!(!s.jobs.iter().any(|o| o.id != j.id && o.name.eq_ignore_ascii_case(j.name.trim())), "another backup already has that name");
        ensure!((0..=19).contains(&j.compression), "compression must be between 0 and 19");
        Ok(())
    }

    /// What is still missing before a backup being prepared can start, one word per part of the form
    /// (name, source, source_not_found, destination, key, schedule, excludes, compression, or other when only the full check fails).
    pub fn missing_parts(&self, s: &Settings, j: &Job) -> Vec<&'static str> {
        let mut out = vec![];
        if j.name.trim().is_empty() || s.jobs.iter().any(|o| o.id != j.id && o.name.eq_ignore_ascii_case(j.name.trim())) {
            out.push("name");
        }
        let src = Path::new(&j.source);
        if !src.is_absolute() {
            out.push("source");
        } else if !src.is_dir() {
            out.push("source_not_found");
        }
        let dest_ok = match &j.destination {
            Destination::Local { path } => Path::new(path).is_absolute() && !(src.is_absolute() && Path::new(path).starts_with(src)),
            d => {
                let (provider, account_id, folder) = d.account().unwrap();
                s.accounts.iter().any(|a| a.id == account_id && a.provider == provider) && !folder.trim().trim_matches('/').is_empty()
            }
        };
        if !dest_ok {
            out.push("destination");
        }
        if !s.keys.iter().any(|k| k.id == j.key_id) {
            out.push("key");
        }
        if !j.schedule.trim().is_empty() && crate::app::schedule::validate(&j.schedule).is_err() {
            out.push("schedule");
        }
        if j.excludes.iter().any(|p| globset::Glob::new(p.trim()).is_err()) {
            out.push("excludes");
        }
        if !(0..=19).contains(&j.compression) {
            out.push("compression");
        }
        if out.is_empty() && self.validate_job(s, j).is_err() {
            out.push("other");
        }
        out
    }

    /// Full check, for a backup that can run (or is about to be started).
    pub fn validate_job(&self, s: &Settings, j: &Job) -> Result<()> {
        ensure!(!j.name.trim().is_empty(), "give the backup a name");
        ensure!(!s.jobs.iter().any(|o| o.id != j.id && o.name.eq_ignore_ascii_case(j.name.trim())), "another backup already has that name");
        ensure!(Path::new(&j.source).is_absolute(), "the folder to save must be an absolute path (e.g. /sources/photos)");
        ensure!(Path::new(&j.source).is_dir(), "the folder {} does not exist in the container (is it mounted?)", j.source);
        ensure!(s.keys.iter().any(|k| k.id == j.key_id), "choose an encryption key");
        ensure!((0..=19).contains(&j.compression), "compression must be between 0 and 19");
        if !j.schedule.trim().is_empty() {
            crate::app::schedule::validate(&j.schedule)?;
        }
        match &j.destination {
            Destination::Pcloud { .. } | Destination::Gdrive { .. } | Destination::Proton { .. } => {
                let (provider, account_id, folder) = j.destination.account().unwrap();
                let name = provider.label();
                ensure!(s.accounts.iter().any(|a| a.id == account_id && a.provider == provider), "choose a {name} account");
                ensure!(!folder.trim().trim_matches('/').is_empty(), "choose a {name} folder (e.g. /Backupator/Photos)");
            }
            Destination::Local { path } => {
                ensure!(Path::new(path).is_absolute(), "the destination folder must be an absolute path");
                let src = Path::new(&j.source);
                ensure!(!Path::new(path).starts_with(src), "the destination cannot be inside the folder being saved");
            }
        }
        for p in &j.excludes {
            globset::Glob::new(p.trim()).with_context(|| format!("invalid exclusion {p:?}"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_persist_and_failed_updates_change_nothing() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let k = MasterKey::generate();
        let m = s.add_key(&k, "Maison").unwrap();
        assert_eq!(s.load_key(&m.id).unwrap().secret(), k.secret());
        let mode = fs::metadata(d.path().join("keys").join(format!("{}.key", m.id))).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "key files must be private");
        assert!(
            s.update(|st| -> Result<()> {
                st.keys.clear();
                bail!("no")
            })
            .is_err()
        );
        assert_eq!(s.get().keys.len(), 1);
        let again = Store::open(d.path()).unwrap();
        assert_eq!(again.get().keys[0].name, "Maison");
        assert!(s.load_key("zz").is_err());
        assert!(s.load_key("../x").is_err());
    }

    #[test]
    fn mcp_tokens_are_stored_hashed_and_revocable() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let (t, secret) = s.add_mcp_token("Claude").unwrap();
        assert!(secret.starts_with(MCP_TOKEN_PREFIX) && secret.len() == 4 + 64);
        assert!(t.hash.is_empty(), "the hash is not handed out");
        let saved = fs::read_to_string(d.path().join("settings.json")).unwrap();
        assert!(!saved.contains(&secret[4..]), "the token itself is never stored");
        assert_eq!(s.find_mcp_token(&secret).unwrap().id, t.id);
        assert!(s.find_mcp_token("bkp_nope").is_none());
        assert!(s.find_mcp_token(&secret[4..]).is_none());
        // survives a restart, then revoked
        let again = Store::open(d.path()).unwrap();
        assert!(again.find_mcp_token(&secret).is_some());
        again.delete_mcp_token(&t.id).unwrap();
        assert!(again.find_mcp_token(&secret).is_none());
        assert!(again.delete_mcp_token(&t.id).is_err());
    }

    #[test]
    fn job_validation() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(&d.path().join("data")).unwrap();
        let k = s.add_key(&MasterKey::generate(), "k").unwrap();
        let src = d.path().join("src");
        fs::create_dir_all(&src).unwrap();
        let mut j = Job {
            id: "1".into(),
            name: "Photos".into(),
            source: src.display().to_string(),
            destination: Destination::Local { path: d.path().join("dest").display().to_string() },
            key_id: k.id.clone(),
            schedule: "0 3 * * *".into(),
            enabled: true,
            compression: 6,
            excludes: vec!["*.tmp".into()],
            draft: false,
        };
        let st = s.get();
        s.validate_job(&st, &j).unwrap();
        j.schedule = "every day".into();
        assert!(s.validate_job(&st, &j).is_err());
        j.schedule = String::new();
        j.source = "/does/not/exist".into();
        assert!(s.validate_job(&st, &j).is_err());
        j.source = src.display().to_string();
        j.destination = Destination::Local { path: src.join("inside").display().to_string() };
        assert!(s.validate_job(&st, &j).is_err());
        j.destination = Destination::Pcloud { account_id: "nope".into(), folder: "/B".into() };
        assert!(s.validate_job(&st, &j).is_err());
        // a backup being prepared can be saved incomplete: no folder, no account, no key, unfinished schedule
        j.draft = true;
        j.source = String::new();
        j.key_id = String::new();
        j.schedule = "every".into();
        s.validate_draft(&st, &j).unwrap();
        j.name = " ".into();
        assert!(s.validate_draft(&st, &j).is_err(), "it still needs a name");
    }

    #[test]
    fn unwritable_data_folder_is_explained() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o555)).unwrap();
        let e = Store::open(d.path()).err().unwrap().to_string();
        assert!(e.contains("not writable"), "{e}");
    }
}
