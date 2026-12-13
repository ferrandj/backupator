//! pCloud (https://docs.pcloud.com) over its HTTP JSON API.
//!
//! * Login: `POST userinfo` with e-mail and password inside TLS (never in a URL); only the resulting auth token is
//!   stored, never the password. Two-factor accounts: `login` answers 2297 with a login token, then `tfa_login`
//!   (or `tfa_loginwithrecoverycode`) with that token and the code, as pCloud's web app does. OAuth tokens work too.
//! * Upload: `POST uploadfile` (multipart/form-data) with `nopartial=1` (an interrupted upload leaves nothing behind), then the size and the
//!   checksum pCloud computed are compared with ours: a corrupted upload is detected and redone.
//! * Download: `getfilelink` then a plain GET on one of the returned content hosts.
//! * Accounts live either in the US (`api.pcloud.com`) or in the EU (`eapi.pcloud.com`).

use super::{Backend, NotFound, Permanent};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

pub const API_US: &str = "https://api.pcloud.com";
pub const API_EU: &str = "https://eapi.pcloud.com";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TokenKind {
    /// Token returned by `userinfo?getauth=1` (login with e-mail and password).
    #[default]
    Auth,
    /// OAuth 2 access token.
    Oauth,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Credentials {
    /// API base URL, `https://eapi.pcloud.com` or `https://api.pcloud.com`.
    pub api: String,
    pub token: String,
    pub kind: TokenKind,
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

/// Error codes documented by pCloud.
fn map_error(code: i64, msg: &str, what: &str) -> anyhow::Error {
    match code {
        2002 | 2005 | 2009 => NotFound(what.to_string()).into(),
        1000 | 2000 | 2094 | 2095 | 2012 | 1022 => Permanent(format!("pCloud refused the login ({code} {msg}): log in again in the settings")).into(),
        2003 => Permanent(format!("pCloud: access denied ({msg})")).into(),
        2008 => Permanent("pCloud: the account is full (over quota)".to_string()).into(),
        4000 => Permanent("pCloud: too many login attempts, wait a while".to_string()).into(),
        1001..=1999 | 2001 | 2004 | 2006 | 2007 => Permanent(format!("pCloud error {code}: {msg}")).into(),
        _ => anyhow!("pCloud error {code}: {msg}"),
    }
}

fn parse(body: &str, what: &str) -> Result<Value> {
    let v: Value = serde_json::from_str(body).with_context(|| format!("pCloud returned an invalid answer for {what}"))?;
    let code = v.get("result").and_then(Value::as_i64).unwrap_or(-1);
    if code != 0 {
        let msg = v.get("error").and_then(Value::as_str).unwrap_or("unknown error");
        return Err(map_error(code, msg, what));
    }
    Ok(v)
}

fn get_json(agent: &ureq::Agent, api: &str, method: &str, params: &[(&str, &str)], what: &str) -> Result<Value> {
    let mut req = agent.get(&format!("{api}/{method}"));
    for (k, v) in params {
        req = req.query(*k, *v);
    }
    let mut resp = req.call().with_context(|| format!("pCloud {method}: network error"))?;
    let status = resp.status().as_u16();
    let body = resp.body_mut().with_config().limit(64 << 20).read_to_string()?;
    if status >= 400 {
        bail!("pCloud {method}: HTTP {status}");
    }
    parse(&body, what)
}

/// A login waiting for its second factor (two-factor authentication). `token` is pCloud's short-lived login token
/// (not an access token): it only lets the code be checked or sent again, and expires after a few minutes.
#[derive(Clone, Debug)]
pub struct TfaChallenge {
    pub api: String,
    pub token: String,
    pub method: TfaMethod,
    /// pCloud apps (phone, computer) logged into the account, which receive the code as a notification.
    pub has_devices: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TfaMethod {
    /// A code from an authenticator app (pCloud `tfatype` 2).
    App,
    /// A code sent by pCloud, as a notification on the logged-in devices or by SMS (`tfatype` 1).
    Sent,
}

pub enum Login {
    Done(Credentials),
    NeedsCode(TfaChallenge),
}

fn post_form(api: &str, method: &str, form: &[(&str, &str)]) -> Result<Value> {
    let agent = agent_for(api);
    let mut resp = agent.post(&format!("{api}/{method}")).send_form(form.iter().copied()).with_context(|| format!("pCloud {method}: network error"))?;
    let status = resp.status().as_u16();
    let body = resp.body_mut().with_config().limit(1 << 20).read_to_string()?;
    if status >= 400 {
        bail!("pCloud {method}: HTTP {status}");
    }
    serde_json::from_str(&body).with_context(|| format!("pCloud returned an invalid answer to {method}"))
}

fn code_of(v: &Value) -> (i64, String) {
    (v.get("result").and_then(Value::as_i64).unwrap_or(-1), v.get("error").and_then(Value::as_str).unwrap_or("unknown error").to_string())
}

fn challenge_from(api: &str, v: &Value) -> Option<TfaChallenge> {
    let token = v.get("token").and_then(Value::as_str).filter(|t| !t.is_empty())?;
    Some(TfaChallenge {
        api: api.to_string(),
        token: token.to_string(),
        method: if v.get("tfatype").and_then(Value::as_i64) == Some(2) { TfaMethod::App } else { TfaMethod::Sent },
        has_devices: v.get("hasdevices").and_then(Value::as_bool).unwrap_or(false),
    })
}

fn login_one(api: &str, username: &str, password: &str) -> Result<Login> {
    let v = post_form(api, "userinfo", &[("getauth", "1"), ("logout", "1"), ("username", username), ("password", password)])?;
    match code_of(&v) {
        (0, _) => {
            let token = v.get("auth").and_then(Value::as_str).context("pCloud: no auth token returned")?;
            return Ok(Login::Done(Credentials { api: api.to_string(), token: token.to_string(), kind: TokenKind::Auth }));
        }
        (2000, _) => bail!(Permanent("pCloud: wrong e-mail or password (or the account is in the other region)".into())),
        (4000, _) => bail!(Permanent("pCloud: too many login attempts from this address, wait a while".into())),
        // two-factor authentication: `userinfo` only says a code is needed ("1022 Please provide 'code'"); the
        // `login` method, as pCloud's own web app uses it, answers 2297 with the login token the code goes with
        (1022 | 2297, _) => {
            if let Some(c) = challenge_from(api, &v) {
                return Ok(Login::NeedsCode(c));
            }
        }
        (code, msg) => bail!(Permanent(format!("pCloud refused the login ({code} {msg})"))),
    }
    // The same fields as pCloud's web app: with two-factor authentication on, pCloud wants to know the device type
    // (os 4 = web) before it starts the code check, and answers 1149 "Please provide 'os'" without it.
    let fields =
        [("username", username), ("password", password), ("deviceid", "backupator"), ("logout", "1"), ("os", "4"), ("osversion", "0.0.0"), ("language", "en")];
    let v = post_form(api, "login", &fields)?;
    match code_of(&v) {
        (0, _) => {
            let token = v.get("auth").and_then(Value::as_str).context("pCloud: no auth token returned")?;
            Ok(Login::Done(Credentials { api: api.to_string(), token: token.to_string(), kind: TokenKind::Auth }))
        }
        (_, _) if challenge_from(api, &v).is_some() => Ok(Login::NeedsCode(challenge_from(api, &v).unwrap())),
        (code, msg) => bail!(Permanent(format!("pCloud asks for a two-factor code but did not start the check ({code} {msg})"))),
    }
}

/// Log in with e-mail and password. `api` = `None` tries the EU then the US region. Accounts with two-factor
/// authentication answer [`Login::NeedsCode`]: finish with [`tfa_login`].
///
/// The password is sent once, in the body of a POST inside TLS (never in a URL, never stored); only the token pCloud
/// returns is kept. pCloud's "digest" login is documented but answers "1000 Log in required" for every account, even
/// unknown ones, so it is not used.
pub fn login_start(api: Option<&str>, username: &str, password: &str) -> Result<Login> {
    let candidates: Vec<&str> = match api {
        Some(a) => vec![a],
        None => vec![API_EU, API_US],
    };
    let mut first_err = None;
    for api in candidates {
        match login_one(api, username, password) {
            Ok(l) => return Ok(l),
            // keep the first error: with automatic region, the EU answer is as meaningful as the US one
            Err(e) => first_err = first_err.or(Some(e)),
        }
    }
    Err(first_err.unwrap_or_else(|| anyhow!("login failed")))
}

/// [`login_start`] for accounts without two-factor authentication.
pub fn login(api: Option<&str>, username: &str, password: &str) -> Result<Credentials> {
    match login_start(api, username, password)? {
        Login::Done(c) => Ok(c),
        Login::NeedsCode(_) => {
            bail!(Permanent("this pCloud account uses two-factor authentication: connect it from the web app (it asks for the code)".into()))
        }
    }
}

fn tfa_error(code: i64, msg: &str) -> anyhow::Error {
    match code {
        2012 | 1022 => Permanent("pCloud: incorrect security code".into()).into(),
        2064 | 2000 | 1000 => Permanent("pCloud: the code request expired, log in again".into()).into(),
        4000 => Permanent("pCloud: too many attempts, wait a while".into()).into(),
        _ => Permanent(format!("pCloud refused the code ({code} {msg})")).into(),
    }
}

/// Finish a two-factor login with the 6-digit code (authenticator app, notification or SMS) or, with `recovery`, one
/// of the account's 8-character recovery codes.
pub fn tfa_login(c: &TfaChallenge, code: &str, recovery: bool) -> Result<Credentials> {
    let code: String = code.chars().filter(|ch| !ch.is_whitespace() && *ch != '-').collect();
    ensure_code(&code)?;
    let method = if recovery { "tfa_loginwithrecoverycode" } else { "tfa_login" };
    let v = post_form(&c.api, method, &[("token", c.token.as_str()), ("code", code.as_str()), ("trustdevice", "0")])?;
    match code_of(&v) {
        (0, _) => {
            let token = v.get("auth").and_then(Value::as_str).context("pCloud: no auth token returned")?;
            Ok(Credentials { api: c.api.clone(), token: token.to_string(), kind: TokenKind::Auth })
        }
        (code, msg) => Err(tfa_error(code, &msg)),
    }
}

fn ensure_code(code: &str) -> Result<()> {
    if code.is_empty() || code.len() > 16 || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!(Permanent("enter the security code".into()));
    }
    Ok(())
}

/// Ask pCloud to send the code again: by SMS (returns the masked phone number) or as a notification to the pCloud apps.
pub fn tfa_send_code(c: &TfaChallenge, sms: bool) -> Result<Option<String>> {
    let method = if sms { "tfa_sendcodeviasms" } else { "tfa_sendcodeviasysnotification" };
    let v = post_form(&c.api, method, &[("token", c.token.as_str())])?;
    match code_of(&v) {
        (0, _) => Ok(v.get("phonedata").map(|p| {
            format!(
                "+{} {}",
                p.get("countrycode").map(|x| x.to_string().trim_matches('"').to_string()).unwrap_or_default(),
                p.get("msisdn").and_then(Value::as_str).unwrap_or("")
            )
        })),
        (code, msg) => Err(tfa_error(code, &msg)),
    }
}

/// Account information (e-mail, quota), also a cheap way to validate a token.
pub fn account_info(c: &Credentials) -> Result<(String, u64, u64)> {
    let agent = agent_for(&c.api);
    let p = token_param(c);
    let v = get_json(&agent, &c.api, "userinfo", &[(p.0, p.1)], "userinfo")?;
    Ok((
        v.get("email").and_then(Value::as_str).unwrap_or("").to_string(),
        v.get("usedquota").and_then(Value::as_u64).unwrap_or(0),
        v.get("quota").and_then(Value::as_u64).unwrap_or(0),
    ))
}

fn token_param(c: &Credentials) -> (&'static str, &str) {
    match c.kind {
        TokenKind::Auth => ("auth", c.token.as_str()),
        TokenKind::Oauth => ("access_token", c.token.as_str()),
    }
}

pub struct PCloud {
    creds: Credentials,
    root: String,
    agent: ureq::Agent,
    known_dirs: Mutex<HashSet<String>>,
}

impl PCloud {
    /// `root` is the folder of the repository in pCloud, e.g. `/Backupator/Photos`.
    pub fn new(creds: Credentials, root: &str) -> Result<Self> {
        let root = normalize_root(root)?;
        let agent = agent_for(&creds.api);
        Ok(Self { creds, root, agent, known_dirs: Mutex::new(HashSet::new()) })
    }

    fn full(&self, rel: &str) -> String {
        if rel.is_empty() {
            self.root.clone()
        } else if self.root == "/" {
            format!("/{rel}")
        } else {
            format!("{}/{rel}", self.root)
        }
    }

    fn call(&self, method: &str, params: &[(&str, &str)], what: &str) -> Result<Value> {
        let mut p: Vec<(&str, &str)> = params.to_vec();
        p.push(token_param(&self.creds));
        get_json(&self.agent, &self.creds.api, method, &p, what)
    }

    fn ensure_dir(&self, full_dir: &str) -> Result<()> {
        if full_dir == "/" || self.known_dirs.lock().unwrap().contains(full_dir) {
            return Ok(());
        }
        let mut cur = String::new();
        for comp in full_dir.trim_start_matches('/').split('/') {
            cur.push('/');
            cur.push_str(comp);
            if self.known_dirs.lock().unwrap().contains(&cur) {
                continue;
            }
            self.call("createfolderifnotexists", &[("path", &cur)], &cur)?;
            self.known_dirs.lock().unwrap().insert(cur.clone());
        }
        Ok(())
    }

    fn scheme(&self) -> &str {
        if self.creds.api.starts_with("http://") { "http" } else { "https" }
    }
}

fn normalize_root(root: &str) -> Result<String> {
    let parts: Vec<&str> = root.split('/').filter(|p| !p.is_empty()).collect();
    if parts.iter().any(|p| *p == "." || *p == "..") {
        bail!("invalid pCloud folder {root:?}");
    }
    Ok(format!("/{}", parts.join("/")))
}

impl super::Folders for PCloud {
    fn browse(&self, path: &str) -> Result<super::FolderListing> {
        let full = format!("/{}", super::folder_path(path)?);
        let v = match self.call("listfolder", &[("path", &full)], &full) {
            Ok(v) => v,
            Err(e) if super::is_not_found(&e) => return Ok(super::FolderListing::default()),
            Err(e) => return Err(e),
        };
        let mut out = super::FolderListing { exists: true, ..Default::default() };
        for e in v.pointer("/metadata/contents").and_then(Value::as_array).into_iter().flatten() {
            let Some(name) = e.get("name").and_then(Value::as_str) else { continue };
            if e.get("isfolder").and_then(Value::as_bool).unwrap_or(false) { out.dirs.push(name.to_string()) } else { out.files.push(name.to_string()) }
        }
        out.dirs.sort();
        out.files.sort();
        Ok(out)
    }

    fn create_folder(&self, path: &str) -> Result<()> {
        let p = super::folder_path(path)?;
        if p.is_empty() {
            return Ok(());
        }
        self.ensure_dir(&format!("/{p}"))
    }
}

impl Backend for PCloud {
    fn put(&self, rel: &str, data: &[u8]) -> Result<()> {
        let full = self.full(rel);
        let (dir, name) = full.rsplit_once('/').context("bad path")?;
        let dir = if dir.is_empty() { "/" } else { dir };
        self.ensure_dir(dir)?;
        let tp = token_param(&self.creds);
        // POST multipart/form-data, as documented and used by pCloud's own clients (pCloud never answers a PUT upload)
        let boundary = format!("backupator-{}", hex::encode(crate::crypto::random_bytes::<12>()));
        let mut form = Vec::with_capacity(data.len() + 256);
        form.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n")
                .as_bytes(),
        );
        form.extend_from_slice(data);
        form.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let mut resp = self
            .agent
            .post(&format!("{}/uploadfile", self.creds.api))
            .query("path", dir)
            .query("filename", name)
            .query("nopartial", "1")
            .query(tp.0, tp.1)
            .header("Content-Type", &format!("multipart/form-data; boundary={boundary}"))
            .send(&form[..])
            .with_context(|| format!("upload of {rel}: network error"))?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().with_config().limit(16 << 20).read_to_string()?;
        if status >= 400 {
            bail!("upload of {rel}: HTTP {status}");
        }
        let v = parse(&body, rel)?;
        let size = v.pointer("/metadata/0/size").and_then(Value::as_u64);
        if size != Some(data.len() as u64) {
            bail!("upload of {rel}: pCloud stored {size:?} bytes instead of {}", data.len());
        }
        // pCloud returns the checksums it computed (sha1 in the US, sha256 in the EU): compare with ours.
        let cs = v.pointer("/checksums/0");
        let sha1 = cs.and_then(|c| c.get("sha1")).and_then(Value::as_str);
        let sha256 = cs.and_then(|c| c.get("sha256")).and_then(Value::as_str);
        if let Some(s) = sha256 {
            if !s.eq_ignore_ascii_case(&hex::encode(Sha256::digest(data))) {
                bail!("upload of {rel}: checksum mismatch, the data was damaged in transit");
            }
        } else if let Some(s) = sha1
            && !s.eq_ignore_ascii_case(&hex::encode(Sha1::digest(data)))
        {
            bail!("upload of {rel}: checksum mismatch, the data was damaged in transit");
        }
        Ok(())
    }

    fn get(&self, rel: &str) -> Result<Vec<u8>> {
        let full = self.full(rel);
        let v = self.call("getfilelink", &[("path", &full), ("forcedownload", "1")], rel)?;
        let path = v.get("path").and_then(Value::as_str).context("pCloud: no download path")?;
        let hosts: Vec<&str> = v.get("hosts").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
        if hosts.is_empty() {
            bail!("pCloud: no download host for {rel}");
        }
        let mut last = None;
        for h in hosts {
            let url = format!("{}://{h}{path}", self.scheme());
            match self.agent.get(&url).call() {
                Ok(mut r) if r.status().as_u16() == 200 => {
                    let expected = r.headers().get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
                    match r.body_mut().with_config().limit(1 << 34).read_to_vec() {
                        Ok(d) => {
                            if let Some(n) = expected
                                && d.len() as u64 != n
                            {
                                last = Some(anyhow!("download of {rel} was cut short"));
                                continue;
                            }
                            return Ok(d);
                        }
                        Err(e) => last = Some(anyhow!("download of {rel}: {e}")),
                    }
                }
                Ok(r) => last = Some(anyhow!("download of {rel}: HTTP {}", r.status().as_u16())),
                Err(e) => last = Some(anyhow!("download of {rel}: {e}")),
            }
        }
        Err(last.unwrap())
    }

    fn list(&self, dir: &str) -> Result<Vec<String>> {
        let full = self.full(dir);
        let v = match self.call("listfolder", &[("path", &full)], dir) {
            Ok(v) => v,
            Err(e) if super::is_not_found(&e) => return Ok(vec![]),
            Err(e) => return Err(e),
        };
        self.known_dirs.lock().unwrap().insert(full);
        let mut out: Vec<String> = v
            .pointer("/metadata/contents")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter(|e| !e.get("isfolder").and_then(Value::as_bool).unwrap_or(false))
                    .filter_map(|e| e.get("name").and_then(Value::as_str).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        out.sort();
        Ok(out)
    }

    fn stat(&self, rel: &str) -> Result<Option<u64>> {
        match self.call("stat", &[("path", &self.full(rel))], rel) {
            Ok(v) => Ok(v.pointer("/metadata/size").and_then(Value::as_u64)),
            Err(e) if super::is_not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn delete(&self, rel: &str) -> Result<()> {
        match self.call("deletefile", &[("path", &self.full(rel))], rel) {
            Ok(_) => Ok(()),
            Err(e) if super::is_not_found(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn describe(&self) -> String {
        if self.creds.api == API_EU {
            format!("pCloud (EU) {}", self.root)
        } else if self.creds.api == API_US {
            format!("pCloud (US) {}", self.root)
        } else {
            format!("pCloud {}", self.root)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_normalisation() {
        assert_eq!(normalize_root("Backupator/Photos/").unwrap(), "/Backupator/Photos");
        assert_eq!(normalize_root("//a//b").unwrap(), "/a/b");
        assert_eq!(normalize_root("/").unwrap(), "/");
        assert!(normalize_root("/a/../b").is_err());
    }

    #[test]
    fn error_codes() {
        assert!(super::super::is_not_found(&map_error(2009, "File not found.", "x")));
        assert!(super::super::is_permanent(&map_error(2000, "Log in failed.", "x")));
        assert!(super::super::is_permanent(&map_error(2008, "quota", "x")));
        assert!(!super::super::is_permanent(&map_error(5000, "Internal error", "x")));
    }
}
