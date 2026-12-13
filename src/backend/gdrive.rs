//! Google Drive (Drive API v3).
//!
//! * Access: OAuth 2 with the user's own Google Cloud client ("TVs and Limited Input devices") and the `drive.file`
//!   scope: Backupator only sees and touches the files it created, never the rest of the Drive. The login uses the
//!   device flow (the user types a short code on google.com/device), so it works from a NAS without a browser. Only
//!   the refresh token is stored.
//! * Drive identifies files by id, not by path: folders are resolved (and created) once and cached; file ids are
//!   learned from listings or looked up by name.
//! * Upload: a resumable session sent in one request, so a file is created complete or not at all; the size and the
//!   SHA-256 Drive computed are compared with ours. A retried upload can leave two identical copies of a
//!   content-addressed object: readers take either, listings deduplicate, deletion removes all.

use super::{Backend, NotFound, Permanent};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const API: &str = "https://www.googleapis.com";
const OAUTH: &str = "https://oauth2.googleapis.com";
pub const SCOPE: &str = "https://www.googleapis.com/auth/drive.file";
const FOLDER: &str = "application/vnd.google-apps.folder";

#[derive(Clone, Debug)]
pub struct Credentials {
    /// API base (`https://www.googleapis.com`; a local test server serves OAuth too).
    pub api: String,
    pub client_id: String,
    pub client_secret: String,
    pub refresh_token: String,
}

fn oauth_base(api: &str) -> &str {
    if api == API { OAUTH } else { api }
}

fn agent_for(api: &str) -> ureq::Agent {
    let mut cfg = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_per_read(Some(Duration::from_secs(180)))
        .timeout_per_write(Some(Duration::from_secs(180)))
        .user_agent("backupator");
    if !api.starts_with("https://") {
        cfg = cfg.https_only(false);
    }
    cfg.build().new_agent()
}

fn read_json(mut resp: ureq::http::Response<ureq::Body>, what: &str) -> Result<(u16, Value)> {
    let status = resp.status().as_u16();
    let body = resp.body_mut().with_config().limit(16 << 20).read_to_string()?;
    let v = if body.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&body).with_context(|| format!("Google returned an invalid answer for {what} (HTTP {status})"))?
    };
    Ok((status, v))
}

fn google_error(status: u16, v: &Value, what: &str) -> anyhow::Error {
    let msg = v
        .pointer("/error/message")
        .and_then(Value::as_str)
        .or_else(|| v.get("error_description").and_then(Value::as_str))
        .or_else(|| v.get("error").and_then(Value::as_str))
        .unwrap_or("")
        .to_string();
    let reason = v.pointer("/error/errors/0/reason").and_then(Value::as_str).unwrap_or("");
    match status {
        404 => NotFound(what.to_string()).into(),
        // quotas and rate limits pass with time: let Retry try again
        403 if reason.contains("RateLimit") || reason.contains("rateLimit") => anyhow!("Google Drive is limiting the request rate ({what})"),
        429 | 500..=599 => anyhow!("Google Drive error {status} for {what}: {msg}"),
        403 if reason == "storageQuotaExceeded" => Permanent("Google Drive: the storage is full".into()).into(),
        _ => Permanent(format!("Google Drive refused {what} (HTTP {status}): {msg}")).into(),
    }
}

// ------------------------------------------------------------------------------------------------ device login

/// A login waiting for the user to approve it on `verification_url` with `user_code`.
#[derive(Clone, Debug)]
pub struct DeviceLogin {
    pub api: String,
    pub client_id: String,
    pub client_secret: String,
    pub device_code: String,
    pub user_code: String,
    pub verification_url: String,
    pub interval: u64,
    pub expires: Instant,
}

/// Start a device login (Google "TVs and Limited Input devices" flow).
pub fn device_start(api: &str, client_id: &str, client_secret: &str) -> Result<DeviceLogin> {
    let (client_id, client_secret) = (client_id.trim(), client_secret.trim());
    if client_id.is_empty() || client_secret.is_empty() {
        bail!(Permanent("enter the client ID and client secret of your Google Cloud OAuth client".into()));
    }
    let agent = agent_for(api);
    let resp = agent
        .post(&format!("{}/device/code", oauth_base(api)))
        .send_form([("client_id", client_id), ("scope", SCOPE)])
        .context("Google login: network error")?;
    let (status, v) = read_json(resp, "the login")?;
    if status >= 400 {
        let e = v.get("error").and_then(Value::as_str).unwrap_or("");
        if e == "invalid_client" || e == "unauthorized_client" {
            bail!(Permanent("Google does not know this client: check the client ID, and that its type is \"TVs and Limited Input devices\"".into()));
        }
        if e == "invalid_scope" {
            bail!(Permanent("Google refused the Drive access for this client (invalid_scope)".into()));
        }
        return Err(google_error(status, &v, "the login"));
    }
    let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    Ok(DeviceLogin {
        api: api.to_string(),
        client_id: client_id.to_string(),
        client_secret: client_secret.to_string(),
        device_code: s("device_code").context("Google: no device code")?,
        user_code: s("user_code").context("Google: no user code")?,
        verification_url: s("verification_url").or_else(|| s("verification_uri")).unwrap_or_else(|| "https://www.google.com/device".into()),
        interval: v.get("interval").and_then(Value::as_u64).unwrap_or(5),
        expires: Instant::now() + Duration::from_secs(v.get("expires_in").and_then(Value::as_u64).unwrap_or(1800)),
    })
}

#[derive(Debug)]
pub enum DevicePoll {
    /// The user has not approved yet: ask again after the interval.
    Waiting,
    Done(Credentials),
}

/// Ask whether the user approved the device login.
pub fn device_poll(d: &DeviceLogin) -> Result<DevicePoll> {
    if Instant::now() > d.expires {
        bail!(Permanent("the Google code expired: start again".into()));
    }
    let agent = agent_for(&d.api);
    let resp = agent
        .post(&format!("{}/token", oauth_base(&d.api)))
        .send_form([
            ("client_id", d.client_id.as_str()),
            ("client_secret", d.client_secret.as_str()),
            ("device_code", d.device_code.as_str()),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ])
        .context("Google login: network error")?;
    let (status, v) = read_json(resp, "the login")?;
    if status < 400 {
        let refresh = v.get("refresh_token").and_then(Value::as_str).context("Google: no refresh token returned")?;
        return Ok(DevicePoll::Done(Credentials {
            api: d.api.clone(),
            client_id: d.client_id.clone(),
            client_secret: d.client_secret.clone(),
            refresh_token: refresh.to_string(),
        }));
    }
    match v.get("error").and_then(Value::as_str).unwrap_or("") {
        "authorization_pending" | "slow_down" => Ok(DevicePoll::Waiting),
        "access_denied" => bail!(Permanent("the access was refused on the Google page".into())),
        "expired_token" => bail!(Permanent("the Google code expired: start again".into())),
        "invalid_client" => bail!(Permanent("Google refused the client secret".into())),
        _ => Err(google_error(status, &v, "the login")),
    }
}

// ------------------------------------------------------------------------------------------------ backend

/// One copy of a file: id, size and SHA-256 as Google reports them.
type FileCopy = (String, Option<u64>, Option<String>);

pub struct GDrive {
    creds: Credentials,
    root: String,
    agent: ureq::Agent,
    access: Mutex<Option<(String, Instant)>>,
    /// folder path (relative to the drive root, without leading `/`) → id
    dirs: Mutex<HashMap<String, String>>,
    /// folder id → (file name → file ids), filled by listings and uploads
    files: Mutex<HashMap<String, HashMap<String, Vec<String>>>>,
}

fn clean(p: &str) -> String {
    p.split('/').filter(|s| !s.is_empty()).collect::<Vec<_>>().join("/")
}

fn q_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

impl GDrive {
    /// A client to browse the drive (no backup folder).
    pub fn browser(creds: Credentials) -> Self {
        let agent = agent_for(&creds.api);
        Self { creds, root: String::new(), agent, access: Mutex::new(None), dirs: Mutex::new(HashMap::new()), files: Mutex::new(HashMap::new()) }
    }

    pub fn new(creds: Credentials, root: &str) -> Result<Self> {
        let root = clean(root);
        if root.is_empty() {
            bail!("choose a Google Drive folder (e.g. Backupator/Photos)");
        }
        let agent = agent_for(&creds.api);
        Ok(Self { creds, root, agent, access: Mutex::new(None), dirs: Mutex::new(HashMap::new()), files: Mutex::new(HashMap::new()) })
    }

    fn token(&self, force: bool) -> Result<String> {
        let mut a = self.access.lock().unwrap();
        if !force
            && let Some((t, until)) = a.as_ref()
            && Instant::now() < *until
        {
            return Ok(t.clone());
        }
        let resp = self
            .agent
            .post(&format!("{}/token", oauth_base(&self.creds.api)))
            .send_form([
                ("client_id", self.creds.client_id.as_str()),
                ("client_secret", self.creds.client_secret.as_str()),
                ("refresh_token", self.creds.refresh_token.as_str()),
                ("grant_type", "refresh_token"),
            ])
            .context("Google Drive: network error")?;
        let (status, v) = read_json(resp, "the access token")?;
        if status >= 400 {
            if matches!(v.get("error").and_then(Value::as_str), Some("invalid_grant" | "invalid_client" | "unauthorized_client")) {
                bail!(Permanent(
                    "Google refused the stored access (revoked, or expired because the OAuth app is still in \"Testing\"): connect Google Drive again".into()
                ));
            }
            return Err(google_error(status, &v, "the access token"));
        }
        let t = v.get("access_token").and_then(Value::as_str).context("Google: no access token")?.to_string();
        let ttl = v.get("expires_in").and_then(Value::as_u64).unwrap_or(3600).saturating_sub(120).max(60);
        *a = Some((t.clone(), Instant::now() + Duration::from_secs(ttl)));
        Ok(t)
    }

    /// Run a request with a valid access token; on 401 refresh it once and try again.
    fn call(&self, what: &str, f: impl Fn(&str) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<ureq::http::Response<ureq::Body>> {
        let mut force = false;
        loop {
            let t = self.token(force)?;
            let resp = f(&format!("Bearer {t}")).with_context(|| format!("Google Drive {what}: network error"))?;
            if resp.status().as_u16() == 401 && !force {
                force = true;
                continue;
            }
            return Ok(resp);
        }
    }

    fn json(&self, what: &str, f: impl Fn(&str) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Value> {
        let (status, v) = read_json(self.call(what, f)?, what)?;
        if status >= 400 {
            return Err(google_error(status, &v, what));
        }
        Ok(v)
    }

    /// Every page of a files.list query.
    fn query(&self, q: &str, what: &str) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        let mut page = String::new();
        loop {
            let url = format!("{}/drive/v3/files", self.creds.api);
            let v = self.json(what, |auth| {
                let mut r = self
                    .agent
                    .get(&url)
                    .header("Authorization", auth)
                    .query("q", q)
                    .query("fields", "nextPageToken,files(id,name,size,mimeType,sha256Checksum)")
                    .query("pageSize", "1000")
                    .query("spaces", "drive");
                if !page.is_empty() {
                    r = r.query("pageToken", &page);
                }
                r.call()
            })?;
            if let Some(files) = v.get("files").and_then(Value::as_array) {
                out.extend(files.iter().cloned());
            }
            match v.get("nextPageToken").and_then(Value::as_str) {
                Some(t) if !t.is_empty() => page = t.to_string(),
                _ => return Ok(out),
            }
        }
    }

    /// Id of a folder (path relative to the drive root); created when `create` and missing.
    fn dir_id(&self, path: &str, create: bool) -> Result<Option<String>> {
        let path = clean(path);
        if path.is_empty() {
            return Ok(Some("root".into()));
        }
        if let Some(id) = self.dirs.lock().unwrap().get(&path) {
            return Ok(Some(id.clone()));
        }
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path.as_str()));
        let Some(pid) = self.dir_id(parent, create)? else { return Ok(None) };
        let q = format!("name = '{}' and '{}' in parents and mimeType = '{FOLDER}' and trashed = false", q_escape(name), q_escape(&pid));
        let found = self.query(&q, &format!("folder {path}"))?;
        // two folders with the same name (made by two runs at once): always use the oldest-listed one
        let id = match found.first().and_then(|f| f.get("id")).and_then(Value::as_str) {
            Some(id) => id.to_string(),
            None if create => {
                let url = format!("{}/drive/v3/files", self.creds.api);
                let meta = serde_json::json!({ "name": name, "mimeType": FOLDER, "parents": [pid] }).to_string();
                let v = self.json(&format!("creation of folder {path}"), |auth| {
                    self.agent.post(&url).header("Authorization", auth).header("Content-Type", "application/json").query("fields", "id").send(meta.as_bytes())
                })?;
                v.get("id").and_then(Value::as_str).context("Google Drive: no folder id")?.to_string()
            }
            None => return Ok(None),
        };
        self.dirs.lock().unwrap().insert(path, id.clone());
        Ok(Some(id))
    }

    fn full(&self, rel: &str) -> (String, String) {
        let full = format!("{}/{}", self.root, clean(rel));
        match full.rsplit_once('/') {
            Some((d, n)) => (d.to_string(), n.to_string()),
            None => (String::new(), full),
        }
    }

    /// The files called `name` in folder `dir_id` (more than one after a retried upload): id, size, SHA-256.
    fn file_ids(&self, dir_id: &str, name: &str) -> Result<Vec<FileCopy>> {
        let q = format!("name = '{}' and '{}' in parents and trashed = false and mimeType != '{FOLDER}'", q_escape(name), q_escape(dir_id));
        Ok(self
            .query(&q, name)?
            .iter()
            .filter_map(|f| {
                let id = f.get("id").and_then(Value::as_str)?.to_string();
                let size = f.get("size").and_then(|s| s.as_str().and_then(|s| s.parse().ok()).or_else(|| s.as_u64()));
                let sum = f.get("sha256Checksum").and_then(Value::as_str).map(str::to_ascii_lowercase);
                Some((id, size, sum))
            })
            .collect())
    }

    fn delete_id(&self, id: &str, rel: &str) -> Result<()> {
        let url = format!("{}/drive/v3/files/{id}", self.creds.api);
        let resp = self.call(rel, |auth| self.agent.delete(&url).header("Authorization", auth).call())?;
        let status = resp.status().as_u16();
        if status >= 400 && status != 404 {
            let (_, v) = read_json(resp, rel)?;
            return Err(google_error(status, &v, &format!("deletion of {rel}")));
        }
        Ok(())
    }

    fn cached_id(&self, dir_id: &str, name: &str) -> Option<String> {
        self.files.lock().unwrap().get(dir_id).and_then(|m| m.get(name)).and_then(|v| v.first().cloned())
    }

    fn download(&self, id: &str, rel: &str) -> Result<Vec<u8>> {
        let url = format!("{}/drive/v3/files/{id}", self.creds.api);
        let mut resp = self.call(rel, |auth| self.agent.get(&url).header("Authorization", auth).query("alt", "media").call())?;
        let status = resp.status().as_u16();
        if status >= 400 {
            let (_, v) = read_json(resp, rel)?;
            return Err(google_error(status, &v, rel));
        }
        Ok(resp.body_mut().with_config().limit(1 << 30).read_to_vec()?)
    }
}

/// With the `drive.file` permission Google only shows Backupator the folders and files it created itself.
impl super::Folders for GDrive {
    fn browse(&self, path: &str) -> Result<super::FolderListing> {
        let p = super::folder_path(path)?;
        let Some(id) = self.dir_id(&p, false)? else { return Ok(super::FolderListing::default()) };
        let mut out = super::FolderListing { exists: true, ..Default::default() };
        for f in self.query(&format!("'{}' in parents and trashed = false", q_escape(&id)), &format!("folder {p}"))? {
            let Some(name) = f.get("name").and_then(Value::as_str) else { continue };
            if f.get("mimeType").and_then(Value::as_str) == Some(FOLDER) { out.dirs.push(name.to_string()) } else { out.files.push(name.to_string()) }
        }
        out.dirs.sort();
        out.dirs.dedup();
        out.files.sort();
        out.files.dedup();
        Ok(out)
    }

    fn create_folder(&self, path: &str) -> Result<()> {
        self.dir_id(&super::folder_path(path)?, true).map(|_| ())
    }
}

impl Backend for GDrive {
    fn put(&self, rel: &str, data: &[u8]) -> Result<()> {
        let (dir, name) = self.full(rel);
        let pid = self.dir_id(&dir, true)?.context("folder")?;
        // resumable session sent in one request: the file appears only once all of it arrived
        let meta = serde_json::json!({ "name": name, "parents": [pid] }).to_string();
        let init_url = format!("{}/upload/drive/v3/files", self.creds.api);
        let resp = self.call(rel, |auth| {
            self.agent
                .post(&init_url)
                .header("Authorization", auth)
                .header("Content-Type", "application/json; charset=UTF-8")
                .header("X-Upload-Content-Type", "application/octet-stream")
                .header("X-Upload-Content-Length", &data.len().to_string())
                .query("uploadType", "resumable")
                .query("fields", "id,size,sha256Checksum")
                .send(meta.as_bytes())
        })?;
        let status = resp.status().as_u16();
        if status >= 400 {
            let (_, v) = read_json(resp, rel)?;
            return Err(google_error(status, &v, &format!("upload of {rel}")));
        }
        let session = resp.headers().get("location").and_then(|h| h.to_str().ok()).context("Google Drive: no upload session")?.to_string();
        let resp = self
            .agent
            .put(&session)
            .header("Content-Type", "application/octet-stream")
            .send(data)
            .with_context(|| format!("upload of {rel}: network error"))?;
        let (status, v) = read_json(resp, rel)?;
        if status >= 400 {
            return Err(google_error(status, &v, &format!("upload of {rel}")));
        }
        let size = v.get("size").and_then(|s| s.as_str().and_then(|s| s.parse::<u64>().ok()).or_else(|| s.as_u64()));
        if size.is_some_and(|s| s != data.len() as u64) {
            bail!("upload of {rel}: Google Drive stored {size:?} bytes instead of {}", data.len());
        }
        let ours = hex::encode(Sha256::digest(data));
        let new_id = v.get("id").and_then(Value::as_str).context("Google Drive: no file id")?.to_string();
        if let Some(sum) = v.get("sha256Checksum").and_then(Value::as_str)
            && !sum.eq_ignore_ascii_case(&ours)
        {
            // remove the damaged copy so that nobody reads it (if this fails, the next attempt removes it)
            let _ = self.delete_id(&new_id, rel);
            bail!("upload of {rel}: checksum mismatch, the data was damaged in transit");
        }
        // Other copies under the same name come from earlier attempts. Identical ones are harmless; a different one
        // (damaged and not removed, or partial) must go, or a reader could pick it. If this fails, the upload is
        // retried and the cleanup with it.
        let mut good = vec![new_id.clone()];
        for (id, size, sum) in self.file_ids(&pid, &name)? {
            if id == new_id {
                continue;
            }
            let same = match sum {
                Some(s) => s == ours,
                None => size == Some(data.len() as u64),
            };
            if same {
                good.push(id);
            } else {
                self.delete_id(&id, rel)?;
            }
        }
        self.files.lock().unwrap().entry(pid).or_default().insert(name, good);
        Ok(())
    }

    fn get(&self, rel: &str) -> Result<Vec<u8>> {
        let (dir, name) = self.full(rel);
        let pid = self.dir_id(&dir, false)?.ok_or_else(|| NotFound(rel.to_string()))?;
        if let Some(id) = self.cached_id(&pid, &name) {
            match self.download(&id, rel) {
                Err(e) if super::is_not_found(&e) => {
                    self.files.lock().unwrap().get_mut(&pid).map(|m| m.remove(&name));
                }
                r => return r,
            }
        }
        let ids = self.file_ids(&pid, &name)?;
        let (id, _, _) = ids.first().ok_or_else(|| NotFound(rel.to_string()))?;
        self.download(id, rel)
    }

    fn list(&self, rel_dir: &str) -> Result<Vec<String>> {
        let dir = format!("{}/{}", self.root, clean(rel_dir));
        let Some(id) = self.dir_id(&dir, false)? else { return Ok(Vec::new()) };
        let q = format!("'{}' in parents and trashed = false and mimeType != '{FOLDER}'", q_escape(&id));
        let mut names: HashMap<String, Vec<String>> = HashMap::new();
        for f in self.query(&q, &format!("listing of {rel_dir}"))? {
            if let (Some(n), Some(i)) = (f.get("name").and_then(Value::as_str), f.get("id").and_then(Value::as_str)) {
                names.entry(n.to_string()).or_default().push(i.to_string());
            }
        }
        let mut out: Vec<String> = names.keys().cloned().collect();
        out.sort();
        self.files.lock().unwrap().insert(id, names);
        Ok(out)
    }

    fn stat(&self, rel: &str) -> Result<Option<u64>> {
        let (dir, name) = self.full(rel);
        let Some(pid) = self.dir_id(&dir, false)? else { return Ok(None) };
        Ok(self.file_ids(&pid, &name)?.first().map(|(_, s, _)| s.unwrap_or(0)))
    }

    fn delete(&self, rel: &str) -> Result<()> {
        let (dir, name) = self.full(rel);
        let Some(pid) = self.dir_id(&dir, false)? else { return Ok(()) };
        for (id, _, _) in self.file_ids(&pid, &name)? {
            self.delete_id(&id, rel)?;
        }
        self.files.lock().unwrap().get_mut(&pid).map(|m| m.remove(&name));
        Ok(())
    }

    fn describe(&self) -> String {
        format!("Google Drive /{}", self.root)
    }
}

/// E-mail of the account and its storage (used, limit; limit 0 = unlimited), with a fresh login.
pub fn account_info(c: &Credentials) -> Result<(String, u64, u64)> {
    let g = GDrive::new(c.clone(), "x")?;
    let url = format!("{}/drive/v3/about", c.api);
    let v = g.json("account information", |auth| {
        g.agent.get(&url).header("Authorization", auth).query("fields", "user(emailAddress),storageQuota(limit,usage)").call()
    })?;
    let num = |p: &str| v.pointer(p).and_then(|s| s.as_str().and_then(|s| s.parse().ok()).or_else(|| s.as_u64())).unwrap_or(0);
    Ok((v.pointer("/user/emailAddress").and_then(Value::as_str).unwrap_or("").to_string(), num("/storageQuota/usage"), num("/storageQuota/limit")))
}
