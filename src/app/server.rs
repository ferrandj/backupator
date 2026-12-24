//! HTTP API and web interface.

use super::runner::{Runner, TaskKind};
use super::schedule;
use super::store::{Account, Destination, Job, Provider, PushDevice, Settings, Store, new_id};
use crate::backend::gdrive;
use crate::backend::pcloud::{self, API_EU, API_US, TokenKind};
use crate::backend::rclone;
use crate::crypto::MasterKey;
use crate::keyfile;
use crate::repo::{EntryKind, Tree};
use crate::webpush;
use anyhow::{anyhow, bail, ensure};
use axum::{
    Json, Router,
    extract::{Path as AxPath, Query, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

pub struct AppState {
    pub store: Arc<Store>,
    pub runner: Arc<Runner>,
    pub version: String,
    pub auth: Option<(String, String)>,
    tree_cache: Mutex<Option<(String, Arc<Tree>)>>,
    /// pCloud logins waiting for their two-factor code: id → (started, name of the account, challenge). Memory only.
    tfa: Mutex<HashMap<String, (std::time::Instant, String, pcloud::TfaChallenge)>>,
    /// Google Drive logins waiting for the user to enter the code on google.com/device: id → (name, login).
    gdrive_logins: Mutex<HashMap<String, (String, gdrive::DeviceLogin)>>,
}

impl AppState {
    pub fn new(store: Arc<Store>, runner: Arc<Runner>, version: String, auth: Option<(String, String)>) -> Arc<Self> {
        Arc::new(Self {
            store,
            runner,
            version,
            auth,
            tree_cache: Mutex::new(None),
            tfa: Mutex::new(HashMap::new()),
            gdrive_logins: Mutex::new(HashMap::new()),
        })
    }

    fn tfa_challenge(&self, id: &str) -> anyhow::Result<(String, pcloud::TfaChallenge)> {
        let mut m = self.tfa.lock().unwrap();
        m.retain(|_, (t, _, _)| t.elapsed() < std::time::Duration::from_secs(15 * 60));
        let (_, name, c) = m.get(id).ok_or_else(|| anyhow!("this login expired: start again with the e-mail and password"))?;
        Ok((name.clone(), c.clone()))
    }
}

type S = State<Arc<AppState>>;

pub struct ApiError(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        Self(e.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (StatusCode::BAD_REQUEST, Json(json!({ "error": format!("{:#}", self.0) }))).into_response()
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> anyhow::Result<T> + Send + 'static) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f).await.map_err(|e| anyhow!("internal error: {e}"))?.map_err(ApiError)
}

const INDEX_HTML: &str = include_str!("../../web/index.html");
const APP_JS: &str = include_str!("../../web/app.js");
const STYLE_CSS: &str = include_str!("../../web/style.css");
const ICON_SVG: &str = include_str!("../../web/icon.svg");
const PCLOUD_SVG: &str = include_str!("../../web/pcloud.svg");
const GDRIVE_SVG: &str = include_str!("../../web/gdrive.svg");
const PROTON_SVG: &str = include_str!("../../web/proton.svg");
const SW_JS: &str = include_str!("../../web/sw.js");
const MANIFEST: &str = include_str!("../../web/manifest.webmanifest");
const ICON_192: &[u8] = include_bytes!("../../web/icon-192.png");
const ICON_512: &[u8] = include_bytes!("../../web/icon-512.png");
const ICON_MASKABLE: &[u8] = include_bytes!("../../web/icon-maskable-512.png");
const BADGE: &[u8] = include_bytes!("../../web/badge.png");

fn asset(ct: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, ct), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

fn png(body: &'static [u8]) -> Response {
    ([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "max-age=86400")], body).into_response()
}

/// The JSON API used by the web interface (and, internally, by the MCP tools).
fn api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/status", get(status))
        .route("/api/settings", get(settings))
        .route("/api/history", get(history))
        .route("/api/browse", get(browse))
        .route("/api/accounts/pcloud", post(add_pcloud))
        .route("/api/accounts/pcloud/tfa", post(pcloud_tfa_code))
        .route("/api/accounts/pcloud/tfa/send", post(pcloud_tfa_send))
        .route("/api/accounts/gdrive", post(add_gdrive))
        .route("/api/accounts/gdrive/poll", post(gdrive_poll))
        .route("/api/accounts/proton", post(add_proton))
        .route("/api/accounts/{id}/folders", get(account_folders).post(create_account_folder))
        .route("/api/accounts/{id}", delete(delete_account))
        .route("/api/keys", post(generate_key))
        .route("/api/keys/import", post(import_key))
        .route("/api/keys/{id}", delete(delete_key))
        .route("/api/jobs", post(create_job))
        .route("/api/jobs/{id}", put(update_job).delete(delete_job))
        .route("/api/jobs/{id}/run", post(run_job))
        .route("/api/jobs/{id}/start", post(start_job))
        .route("/api/jobs/{id}/retry", delete(cancel_retry))
        .route("/api/jobs/{id}/check", post(check_job))
        .route("/api/jobs/{id}/restore", post(restore_job))
        .route("/api/jobs/{id}/snapshots", get(snapshots))
        .route("/api/jobs/{id}/snapshots/{name}/ls", get(ls))
        .route("/api/destinations/test", post(test_destination))
        .route("/api/tasks/{id}/cancel", post(cancel))
        .route("/api/mcp/tokens", post(create_mcp_token))
        .route("/api/mcp/tokens/{id}", delete(delete_mcp_token))
        .route("/api/push/devices", post(add_push_device))
        .route("/api/push/devices/{id}", put(update_push_device).delete(delete_push_device))
        .route("/api/push/test", post(test_push))
}

pub fn router(state: Arc<AppState>) -> Router {
    // the MCP endpoint has its own authentication (token) and calls the API routes internally, without the browser guard
    let mcp = super::mcp::routes(state.clone(), api_routes().with_state(state.clone()));
    Router::new()
        .route("/", get(|| async { asset("text/html; charset=utf-8", INDEX_HTML) }))
        .route("/app.js", get(|| async { asset("text/javascript; charset=utf-8", APP_JS) }))
        .route("/style.css", get(|| async { asset("text/css; charset=utf-8", STYLE_CSS) }))
        .route("/icon.svg", get(|| async { asset("image/svg+xml", ICON_SVG) }))
        .route("/pcloud.svg", get(|| async { asset("image/svg+xml", PCLOUD_SVG) }))
        .route("/gdrive.svg", get(|| async { asset("image/svg+xml", GDRIVE_SVG) }))
        .route("/proton.svg", get(|| async { asset("image/svg+xml", PROTON_SVG) }))
        // installable web app (Android): manifest, icons, and the service worker that shows notifications
        .route("/sw.js", get(|| async { asset("text/javascript; charset=utf-8", SW_JS) }))
        .route("/manifest.webmanifest", get(|| async { asset("application/manifest+json", MANIFEST) }))
        .route("/icon-192.png", get(|| async { png(ICON_192) }))
        .route("/icon-512.png", get(|| async { png(ICON_512) }))
        .route("/icon-maskable-512.png", get(|| async { png(ICON_MASKABLE) }))
        .route("/badge.png", get(|| async { png(BADGE) }))
        .merge(api_routes())
        // only for the web page, never reachable by the MCP tools: a key leaves the NAS only by a human's hand
        .route("/api/keys/{id}/export", post(export_key))
        .route("/api/key-password", post(set_key_password))
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state)
        .merge(mcp)
}

/// Optional password (Basic auth) and protection against cross-site requests; security headers.
async fn guard(State(st): S, req: Request, next: Next) -> Response {
    if let Some((u, p)) = &st.auth {
        let expected = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}")));
        let given = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
        if !constant_eq(given.as_bytes(), expected.as_bytes()) {
            return (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Basic realm=\"Backupator\", charset=\"UTF-8\"")], "authentication required")
                .into_response();
        }
    }
    if req.method() != axum::http::Method::GET && req.headers().get("x-backupator").is_none() {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "missing X-Backupator header"}))).into_response();
    }
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'"),
    );
    resp
}

use super::store::constant_eq;

// ------------------------------------------------------------------------------------------------ views

fn account_view(a: &Account) -> Value {
    let region = if a.api == API_EU {
        "eu"
    } else if a.api == API_US {
        "us"
    } else {
        "custom"
    };
    match a.provider {
        Provider::Pcloud => json!({ "id": a.id, "provider": "pcloud", "name": a.name, "email": a.email, "region": region, "added": a.added }),
        Provider::Gdrive => json!({ "id": a.id, "provider": "gdrive", "name": a.name, "email": a.email, "added": a.added }),
        Provider::Proton => json!({ "id": a.id, "provider": "proton", "name": a.name, "email": a.email, "added": a.added }),
    }
}

async fn status(State(st): S) -> ApiResult {
    Ok(Json(json!({
        "version": st.version,
        "now": chrono::Local::now().to_rfc3339(),
        "timezone": std::env::var("TZ").unwrap_or_else(|_| "UTC".into()),
        "current": st.runner.current(),
        "queue": st.runner.queue(),
        // tasks that start again on their own: after a failure, or interrupted by a stop of the app
        "pending": st.runner.pending(),
    })))
}

async fn settings(State(st): S) -> ApiResult {
    let s = st.store.get();
    let history = st.runner.history();
    let now = chrono::Local::now();
    let pending = st.runner.pending();
    let jobs: Vec<Value> = s
        .jobs
        .iter()
        .map(|j| {
            let last = history.iter().find(|r| r.job_id == j.id && r.kind == "backup");
            let last_ok = history.iter().find(|r| r.job_id == j.id && r.kind == "backup" && (r.status == "success" || r.status == "warning"));
            let next =
                if j.enabled && !j.draft && !j.schedule.trim().is_empty() { schedule::next_after(&j.schedule, &now).map(|d| d.to_rfc3339()) } else { None };
            // what still prevents a backup being prepared from starting
            let (missing, problem) =
                if j.draft { (st.store.missing_parts(&s, j), st.store.validate_job(&s, j).err().map(|e| format!("{e:#}"))) } else { (vec![], None) };
            json!({
                "job": j,
                "schedule_text": if j.schedule.trim().is_empty() { String::new() } else { schedule::describe(&j.schedule) },
                "next_run": next,
                "last": last,
                "last_success": last_ok.map(|r| r.finished.clone()),
                "missing": missing,
                "problem": problem,
                "retry": pending.iter().find(|p| p.job_id == j.id && p.kind == TaskKind::Backup),
            })
        })
        .collect();
    Ok(Json(json!({
        "accounts": s.accounts.iter().map(account_view).collect::<Vec<_>>(),
        "keys": s.keys,
        "key_password_set": st.store.has_key_password(),
        "jobs": jobs,
        "mcp_tokens": s.mcp_tokens.iter().map(|t| json!({"id": t.id, "name": t.name, "created": t.created})).collect::<Vec<_>>(),
        "push": {
            "key": st.runner.notifier().public_key().ok(),
            "devices": s.push_devices.iter().map(push_device_view).collect::<Vec<_>>(),
        },
    })))
}

/// A device as the page sees it: never its endpoint or keys.
fn push_device_view(d: &PushDevice) -> Value {
    let host = webpush::audience(&d.endpoint).unwrap_or_default();
    let service = if host.ends_with("googleapis.com") {
        "Google (Android, Chrome)"
    } else if host.contains("mozilla.com") {
        "Mozilla (Firefox)"
    } else if host.ends_with("apple.com") {
        "Apple (Safari)"
    } else if host.ends_with("windows.com") {
        "Microsoft (Edge)"
    } else {
        "autre"
    };
    json!({
        "id": d.id, "name": d.name, "created": d.created, "service": service,
        "on_success": d.on_success, "on_failure": d.on_failure, "last_ok": d.last_ok, "last_error": d.last_error,
    })
}

async fn history(State(st): S) -> ApiResult {
    Ok(Json(json!({ "runs": st.runner.history() })))
}

#[derive(Deserialize)]
struct BrowseQ {
    path: Option<String>,
}

/// Folders inside the container, to pick what to save and where to restore.
async fn browse(Query(q): Query<BrowseQ>) -> ApiResult {
    let path = q.path.filter(|p| !p.is_empty()).unwrap_or_else(|| "/".into());
    let out = blocking(move || {
        let p = Path::new(&path);
        ensure!(p.is_absolute(), "absolute path expected");
        let mut dirs = Vec::new();
        for e in std::fs::read_dir(p)? {
            let e = e?;
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                dirs.push(e.file_name().to_string_lossy().into_owned());
            }
        }
        dirs.sort();
        Ok(json!({ "path": p.display().to_string(), "parent": p.parent().map(|x| x.display().to_string()), "dirs": dirs }))
    })
    .await?;
    Ok(Json(out))
}

// ------------------------------------------------------------------------------------------------ accounts

#[derive(Deserialize)]
struct PcloudLogin {
    #[serde(default)]
    name: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    token: String,
}

fn save_pcloud_account(store: &Store, name: &str, creds: pcloud::Credentials) -> anyhow::Result<Value> {
    let (email, used, quota) = pcloud::account_info(&creds)?;
    let a = Account {
        id: new_id(),
        name: if name.trim().is_empty() { email.clone() } else { name.trim().to_string() },
        provider: Provider::Pcloud,
        api: creds.api,
        token: creds.token,
        token_kind: creds.kind,
        email,
        added: chrono::Local::now().to_rfc3339(),
        client_id: String::new(),
        client_secret: String::new(),
    };
    let view = account_view(&a);
    store.update(|s| {
        s.accounts.push(a);
        Ok(())
    })?;
    Ok(json!({ "account": view, "used": used, "quota": quota }))
}

async fn add_pcloud(State(st): S, Json(b): Json<PcloudLogin>) -> ApiResult {
    let store = st.store.clone();
    let st2 = st.clone();
    let v = blocking(move || {
        let api = match b.region.as_str() {
            "eu" => Some(API_EU.to_string()),
            "us" => Some(API_US.to_string()),
            "" | "auto" => None,
            other if other.starts_with("http://127.0.0.1") || other.starts_with("http://localhost") || other.starts_with("https://") => Some(other.to_string()),
            _ => bail!("unknown pCloud region"),
        };
        let creds = if !b.token.trim().is_empty() {
            let api = api.ok_or_else(|| anyhow!("choose the region of the account (EU or US) to use a token"))?;
            pcloud::Credentials { api, token: b.token.trim().to_string(), kind: TokenKind::Oauth }
        } else {
            ensure!(!b.username.trim().is_empty() && !b.password.is_empty(), "e-mail and password are required");
            match pcloud::login_start(api.as_deref(), b.username.trim(), &b.password)? {
                pcloud::Login::Done(c) => c,
                pcloud::Login::NeedsCode(c) => {
                    // a code sent by pCloud with no pCloud app to notify: it goes by SMS, ask for it now
                    let mut phone = None;
                    if c.method == pcloud::TfaMethod::Sent && !c.has_devices {
                        phone = pcloud::tfa_send_code(&c, true).ok().flatten();
                    }
                    let id = new_id();
                    let (method, devices) = (c.method, c.has_devices);
                    st2.tfa.lock().unwrap().insert(id.clone(), (std::time::Instant::now(), b.name.clone(), c));
                    return Ok(json!({ "tfa": { "challenge": id, "method": method, "has_devices": devices, "phone": phone } }));
                }
            }
        };
        save_pcloud_account(&store, &b.name, creds)
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct TfaCode {
    challenge: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    recovery: bool,
}

async fn pcloud_tfa_code(State(st): S, Json(b): Json<TfaCode>) -> ApiResult {
    let st2 = st.clone();
    let v = blocking(move || {
        let (name, c) = st2.tfa_challenge(&b.challenge)?;
        let creds = pcloud::tfa_login(&c, &b.code, b.recovery)?;
        st2.tfa.lock().unwrap().remove(&b.challenge);
        save_pcloud_account(&st2.store, &name, creds)
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct TfaSend {
    challenge: String,
    /// "sms" or "notification"
    via: String,
}

async fn pcloud_tfa_send(State(st): S, Json(b): Json<TfaSend>) -> ApiResult {
    let st2 = st.clone();
    let v = blocking(move || {
        let (_, c) = st2.tfa_challenge(&b.challenge)?;
        let sms = match b.via.as_str() {
            "sms" => true,
            "notification" => false,
            _ => bail!("via must be \"sms\" or \"notification\""),
        };
        let phone = pcloud::tfa_send_code(&c, sms)?;
        Ok(json!({ "sent": b.via, "phone": phone }))
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct GdriveStart {
    #[serde(default)]
    name: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_secret: String,
    /// Tests only: a local fake Google.
    #[serde(default)]
    api: String,
}

async fn add_gdrive(State(st): S, Json(b): Json<GdriveStart>) -> ApiResult {
    let st2 = st.clone();
    let v = blocking(move || {
        let api = match b.api.as_str() {
            "" => gdrive::API.to_string(),
            a if a.starts_with("http://127.0.0.1") || a.starts_with("http://localhost") => a.to_string(),
            _ => bail!("unknown Google API address"),
        };
        let d = gdrive::device_start(&api, &b.client_id, &b.client_secret)?;
        let id = new_id();
        let out = json!({ "login": { "id": id, "user_code": d.user_code, "verification_url": d.verification_url, "interval": d.interval } });
        let mut m = st2.gdrive_logins.lock().unwrap();
        m.retain(|_, (_, l)| std::time::Instant::now() < l.expires);
        m.insert(id, (b.name, d));
        Ok(out)
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct GdrivePoll {
    login: String,
}

async fn gdrive_poll(State(st): S, Json(b): Json<GdrivePoll>) -> ApiResult {
    let st2 = st.clone();
    let v = blocking(move || {
        let (name, d) = st2.gdrive_logins.lock().unwrap().get(&b.login).cloned().ok_or_else(|| anyhow!("this Google login expired: start again"))?;
        let creds = match gdrive::device_poll(&d) {
            Ok(gdrive::DevicePoll::Waiting) => return Ok(json!({ "waiting": true })),
            Ok(gdrive::DevicePoll::Done(c)) => c,
            Err(e) => {
                st2.gdrive_logins.lock().unwrap().remove(&b.login);
                return Err(e);
            }
        };
        st2.gdrive_logins.lock().unwrap().remove(&b.login);
        let (email, used, quota) = gdrive::account_info(&creds)?;
        let a = Account {
            id: new_id(),
            name: if name.trim().is_empty() { email.clone() } else { name.trim().to_string() },
            provider: Provider::Gdrive,
            api: creds.api,
            token: creds.refresh_token,
            token_kind: Default::default(),
            email,
            added: chrono::Local::now().to_rfc3339(),
            client_id: creds.client_id,
            client_secret: creds.client_secret,
        };
        let view = account_view(&a);
        st2.store.update(|s| {
            s.accounts.push(a);
            Ok(())
        })?;
        Ok(json!({ "account": view, "used": used, "quota": quota }))
    })
    .await?;
    Ok(Json(v))
}

async fn delete_account(State(st): S, AxPath(id): AxPath<String>) -> ApiResult {
    let removed = st.store.update(|s| {
        if let Some(j) = s.jobs.iter().find(|j| j.destination.account().is_some_and(|(_, a, _)| a == id)) {
            bail!("this account is used by the backup \"{}\"", j.name);
        }
        let removed = s.accounts.iter().find(|a| a.id == id).cloned();
        s.accounts.retain(|a| a.id != id);
        Ok(removed)
    })?;
    // a Proton Drive account: stop its rclone and erase its session
    if let Some(a) = removed.filter(|a| a.provider == Provider::Proton) {
        let config = st.store.proton_config(&a.id)?;
        rclone::Rcd::stop_for(&config);
        let _ = std::fs::remove_file(&config);
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct FolderQ {
    #[serde(default)]
    path: String,
}

/// A folder of an account's storage: its sub-folders, and whether a backup is already there.
fn folder_view(path: &str, l: &crate::backend::FolderListing) -> Value {
    let parent = path.rsplit_once('/').map(|(p, _)| format!("/{p}")).or_else(|| (!path.is_empty()).then(|| "/".to_string()));
    json!({ "path": format!("/{path}"), "parent": parent, "exists": l.exists, "dirs": l.dirs, "has_backup": l.has_backup() })
}

async fn account_folders(State(st): S, AxPath(id): AxPath<String>, Query(q): Query<FolderQ>) -> ApiResult {
    let v = blocking(move || {
        let path = crate::backend::folder_path(&q.path)?;
        let l = st.store.folders(&id)?.browse(&path)?;
        Ok(folder_view(&path, &l))
    })
    .await?;
    Ok(Json(v))
}

async fn create_account_folder(State(st): S, AxPath(id): AxPath<String>, Json(q): Json<FolderQ>) -> ApiResult {
    let v = blocking(move || {
        let path = crate::backend::folder_path(&q.path)?;
        ensure!(!path.is_empty(), "give the folder a name");
        let f = st.store.folders(&id)?;
        f.create_folder(&path)?;
        Ok(folder_view(&path, &f.browse(&path)?))
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct ProtonBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    /// Two-factor code, if the account has it.
    #[serde(default)]
    code: String,
    /// Accounts with two passwords.
    #[serde(default)]
    mailbox_password: String,
}

/// Connect Proton Drive (beta, through rclone): the password is used once to open a session, then forgotten.
async fn add_proton(State(st): S, Json(b): Json<ProtonBody>) -> ApiResult {
    let st2 = st.clone();
    let v = blocking(move || {
        let id = new_id();
        let config = st2.store.proton_config(&id)?;
        let usage = rclone::connect_proton(&config, &st2.store.cache_dir().join("rclone"), &b.username, &b.password, &b.code, &b.mailbox_password)?;
        let email = b.username.trim().to_string();
        let a = Account {
            id,
            name: if b.name.trim().is_empty() { email.clone() } else { b.name.trim().to_string() },
            provider: Provider::Proton,
            api: "rclone".into(),
            token: String::new(),
            token_kind: Default::default(),
            email,
            added: chrono::Local::now().to_rfc3339(),
            client_id: String::new(),
            client_secret: String::new(),
        };
        let view = account_view(&a);
        st2.store.update(|s| {
            s.accounts.push(a);
            Ok(())
        })?;
        Ok(json!({ "account": view, "used": usage.used, "quota": usage.total }))
    })
    .await?;
    Ok(Json(v))
}

// ------------------------------------------------------------------------------------------------ keys

#[derive(Deserialize)]
struct NameBody {
    #[serde(default)]
    name: String,
}

async fn generate_key(State(st): S, Json(b): Json<NameBody>) -> ApiResult {
    let m = st.store.add_key(&MasterKey::generate(), &b.name)?;
    Ok(Json(json!({ "key": m })))
}

#[derive(Deserialize)]
struct ImportBody {
    #[serde(default)]
    name: String,
    text: String,
    #[serde(default)]
    passphrase: String,
}

async fn import_key(State(st): S, Json(b): Json<ImportBody>) -> ApiResult {
    let store = st.store.clone();
    let m = blocking(move || {
        let k = keyfile::import(&b.text, Some(&b.passphrase))?;
        let name = if b.name.trim().is_empty() {
            b.text.lines().find_map(|l| l.strip_prefix("Name:")).map(|n| n.trim().to_string()).unwrap_or_default()
        } else {
            b.name
        };
        let m = store.add_key(&k, &name)?;
        // an imported key already exists somewhere else
        store.update(|s| {
            if let Some(x) = s.keys.iter_mut().find(|x| x.id == m.id) {
                x.exported = true;
            }
            Ok(())
        })?;
        Ok(m)
    })
    .await?;
    Ok(Json(json!({ "key": m })))
}

#[derive(Deserialize)]
struct KeyPasswordBody {
    #[serde(default)]
    current: String,
    new: String,
}

async fn set_key_password(State(st): S, Json(b): Json<KeyPasswordBody>) -> ApiResult {
    let store = st.store.clone();
    blocking(move || store.set_key_password(&b.current, &b.new)).await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct ExportBody {
    /// The download password (asked every time).
    #[serde(default)]
    password: String,
    /// Optional: protects the downloaded file itself.
    #[serde(default)]
    passphrase: String,
}

async fn export_key(State(st): S, AxPath(id): AxPath<String>, Json(b): Json<ExportBody>) -> ApiResult {
    let store = st.store.clone();
    let v = blocking(move || {
        store.check_key_password(&b.password)?;
        let k = store.load_key(&id)?;
        let name = store.get().keys.iter().find(|m| m.id == id).map(|m| m.name.clone()).unwrap_or_default();
        let text = if b.passphrase.is_empty() {
            keyfile::export_plain(&k, Some(&name))
        } else {
            keyfile::export_encrypted(&k, Some(&name), &b.passphrase, keyfile::DEFAULT_KDF)?
        };
        store.update(|s| {
            if let Some(m) = s.keys.iter_mut().find(|m| m.id == id) {
                m.exported = true;
            }
            Ok(())
        })?;
        let safe: String = name.chars().map(|c| if c.is_alphanumeric() || c == '-' { c } else { '-' }).collect();
        Ok(json!({ "filename": format!("backupator-key-{safe}-{}.txt", &id[..8.min(id.len())]), "text": text }))
    })
    .await?;
    Ok(Json(v))
}

async fn delete_key(State(st): S, AxPath(id): AxPath<String>) -> ApiResult {
    st.store.delete_key(&id)?;
    Ok(Json(json!({ "ok": true })))
}

// ------------------------------------------------------------------------------------------------ jobs

#[derive(Deserialize)]
struct JobBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    source: String,
    destination: Destination,
    #[serde(default)]
    key_id: String,
    #[serde(default)]
    schedule: String,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default = "six")]
    compression: i32,
    #[serde(default)]
    excludes: Vec<String>,
    /// Save it as being prepared: it may be incomplete and nothing runs until it is started.
    #[serde(default)]
    draft: bool,
}
fn yes() -> bool {
    true
}
fn six() -> i32 {
    6
}

impl JobBody {
    fn into_job(self, id: String) -> Job {
        let destination = match self.destination {
            Destination::Pcloud { account_id, folder } => {
                let f = folder.trim().trim_end_matches('/').to_string();
                Destination::Pcloud { account_id, folder: if f.starts_with('/') { f } else { format!("/{f}") } }
            }
            Destination::Gdrive { account_id, folder } => {
                let f = folder.trim().trim_end_matches('/').to_string();
                Destination::Gdrive { account_id, folder: if f.starts_with('/') { f } else { format!("/{f}") } }
            }
            Destination::Proton { account_id, folder } => {
                let f = folder.trim().trim_end_matches('/').to_string();
                Destination::Proton { account_id, folder: if f.starts_with('/') { f } else { format!("/{f}") } }
            }
            d => d,
        };
        Job {
            id,
            name: self.name.trim().to_string(),
            source: self.source.trim().to_string(),
            destination,
            key_id: self.key_id,
            schedule: self.schedule.trim().to_string(),
            enabled: self.enabled,
            compression: self.compression,
            excludes: self.excludes.into_iter().map(|e| e.trim().to_string()).filter(|e| !e.is_empty()).collect(),
            draft: self.draft,
        }
    }
}

/// Checks a job before it is saved, naming a backup being prepared that has no name yet.
fn vet_job(store: &Store, s: &Settings, j: &mut Job) -> anyhow::Result<()> {
    if j.draft {
        if j.name.is_empty() {
            let taken = |n: &str| s.jobs.iter().any(|o| o.id != j.id && o.name.eq_ignore_ascii_case(n));
            j.name = (1..).map(|i| if i == 1 { "Nouvelle sauvegarde".to_string() } else { format!("Nouvelle sauvegarde {i}") }).find(|n| !taken(n)).unwrap();
        }
        store.validate_draft(s, j)
    } else {
        store.validate_job(s, j)
    }
}

// Saving never starts a backup: a new one from the web page is saved as being prepared, and runs once started.
async fn create_job(State(st): S, Json(b): Json<JobBody>) -> ApiResult {
    let mut job = b.into_job(new_id());
    st.store.update(|s| {
        vet_job(&st.store, s, &mut job)?;
        s.jobs.push(job.clone());
        Ok(())
    })?;
    Ok(Json(json!({ "job": job })))
}

async fn update_job(State(st): S, AxPath(id): AxPath<String>, Json(b): Json<JobBody>) -> ApiResult {
    let mut job = b.into_job(id.clone());
    st.store.update(|s| {
        vet_job(&st.store, s, &mut job)?;
        let slot = s.jobs.iter_mut().find(|j| j.id == id).ok_or_else(|| anyhow!("backup job not found"))?;
        *slot = job.clone();
        Ok(())
    })?;
    Ok(Json(json!({ "job": job })))
}

/// Start a backup that was being prepared: everything is checked, its schedule becomes active and a first backup is queued.
async fn start_job(State(st): S, AxPath(id): AxPath<String>) -> ApiResult {
    st.store.update(|s| {
        let job = s.jobs.iter().find(|j| j.id == id).cloned().ok_or_else(|| anyhow!("backup job not found"))?;
        ensure!(job.draft, "\"{}\" is already started", job.name);
        st.store.validate_job(s, &Job { draft: false, ..job })?;
        s.jobs.iter_mut().find(|j| j.id == id).unwrap().draft = false;
        Ok(())
    })?;
    let task = st.runner.enqueue(&id, TaskKind::Backup, "start")?;
    Ok(Json(json!({ "task": task, "job": st.store.job(&id)? })))
}

async fn delete_job(State(st): S, AxPath(id): AxPath<String>) -> ApiResult {
    // only the job settings: the backups at the destination are never deleted from here
    st.store.update(|s| {
        s.jobs.retain(|j| j.id != id);
        Ok(())
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn cancel_retry(State(st): S, AxPath(id): AxPath<String>) -> ApiResult {
    st.store.job(&id)?;
    Ok(Json(json!({ "cancelled": st.runner.cancel_retry(&id) })))
}

async fn run_job(State(st): S, AxPath(id): AxPath<String>) -> ApiResult {
    let task = st.runner.enqueue(&id, TaskKind::Backup, "manual")?;
    Ok(Json(json!({ "task": task })))
}

#[derive(Deserialize)]
struct CheckBody {
    #[serde(default)]
    deep: bool,
}

async fn check_job(State(st): S, AxPath(id): AxPath<String>, Json(b): Json<CheckBody>) -> ApiResult {
    let task = st.runner.enqueue(&id, TaskKind::Check { deep: b.deep }, "manual")?;
    Ok(Json(json!({ "task": task })))
}

#[derive(Deserialize)]
struct RestoreBody {
    snapshot: String,
    target: String,
    #[serde(default)]
    include: Vec<String>,
    #[serde(default)]
    overwrite: bool,
}

async fn restore_job(State(st): S, AxPath(id): AxPath<String>, Json(b): Json<RestoreBody>) -> ApiResult {
    let target = b.target.trim().to_string();
    if !Path::new(&target).is_absolute() {
        return Err(anyhow!("the restore folder must be an absolute path (e.g. /restore/photos)").into());
    }
    if st.store.is_own_data(Path::new(&target)) {
        return Err(anyhow!("this folder holds Backupator's own settings and keys: restore somewhere else").into());
    }
    let job = st.store.job(&id)?;
    if Path::new(&target) == Path::new(&job.source) && !b.overwrite {
        return Err(anyhow!("restoring over the original folder replaces its files: tick \"overwrite\" to confirm").into());
    }
    let kind =
        TaskKind::Restore { snapshot: b.snapshot, target, include: b.include.into_iter().filter(|s| !s.trim().is_empty()).collect(), overwrite: b.overwrite };
    let task = st.runner.enqueue(&id, kind, "manual")?;
    Ok(Json(json!({ "task": task })))
}

async fn snapshots(State(st): S, AxPath(id): AxPath<String>) -> ApiResult {
    let store = st.store.clone();
    let v = blocking(move || {
        let job = store.job(&id)?;
        let repo = match store.repo(&job, false) {
            Ok(r) => r,
            Err(e) if e.to_string().contains("no backup found") => return Ok(json!({ "snapshots": [] })),
            Err(e) => return Err(e),
        };
        let mut list = repo.list_snapshots()?;
        list.reverse();
        Ok(json!({ "snapshots": list, "repo": repo.config, "where": repo.backend.describe() }))
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct LsQ {
    #[serde(default)]
    path: String,
}

/// Content of one folder of a snapshot (to pick what to restore).
async fn ls(State(st): S, AxPath((id, name)): AxPath<(String, String)>, Query(q): Query<LsQ>) -> ApiResult {
    let st2 = st.clone();
    let v = blocking(move || {
        // "latest" (or the beginning of a name) is resolved each time, then cached under the real name
        let exact = name != "latest";
        let cache_key = format!("{id}/{name}");
        let cached = st2.tree_cache.lock().unwrap().as_ref().filter(|(k, _)| exact && *k == cache_key).map(|(_, t)| t.clone());
        let (tree, name) = match cached {
            Some(t) => (t, name),
            None => {
                let job = st2.store.job(&id)?;
                let repo = st2.store.repo(&job, false)?;
                let snap = match repo.load_snapshot(&name) {
                    Ok(s) if exact => s,
                    _ => repo.find_snapshot(&name)?,
                };
                let t = Arc::new(repo.load_tree(&snap)?);
                *st2.tree_cache.lock().unwrap() = Some((format!("{id}/{}", snap.name), t.clone()));
                (t, snap.name)
            }
        };
        let dir = q.path.trim_matches('/').as_bytes().to_vec();
        let mut items = Vec::new();
        let mut sizes: HashMap<Vec<u8>, (u64, u64)> = HashMap::new();
        for e in &tree.entries {
            let parent: &[u8] = match e.path.iter().rposition(|&c| c == b'/') {
                Some(i) => &e.path[..i],
                None => b"",
            };
            if parent == dir.as_slice() {
                items.push(e);
            }
            // total size below each direct child folder
            if e.kind == EntryKind::File && (dir.is_empty() || e.path.starts_with(&dir) && e.path.get(dir.len()) == Some(&b'/')) {
                let rest = if dir.is_empty() { &e.path[..] } else { &e.path[dir.len() + 1..] };
                if let Some(i) = rest.iter().position(|&c| c == b'/') {
                    let s = sizes.entry(rest[..i].to_vec()).or_default();
                    s.0 += 1;
                    s.1 += e.size;
                }
            }
        }
        let list: Vec<Value> = items
            .iter()
            .map(|e| {
                let name = &e.path[e.path.iter().rposition(|&c| c == b'/').map(|i| i + 1).unwrap_or(0)..];
                let (files, bytes) = sizes.get(name).copied().unwrap_or((0, e.size));
                json!({
                    "name": String::from_utf8_lossy(name),
                    "path": e.path_str(),
                    "kind": e.kind,
                    "size": bytes,
                    "files": files,
                    "mtime": e.mtime,
                })
            })
            .collect();
        Ok(json!({ "snapshot": name, "path": String::from_utf8_lossy(&dir), "entries": list }))
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct TestDest {
    destination: Destination,
}

async fn test_destination(State(st): S, Json(b): Json<TestDest>) -> ApiResult {
    let store = st.store.clone();
    let v = blocking(move || {
        let backend = store.backend(&b.destination)?;
        crate::backend::self_test(backend.as_ref())?;
        let existing = backend.get("config").is_ok();
        Ok(json!({ "ok": true, "where": backend.describe(), "existing_backup": existing }))
    })
    .await?;
    Ok(Json(v))
}

async fn create_mcp_token(State(st): S, Json(b): Json<NameBody>) -> ApiResult {
    let (t, secret) = st.store.add_mcp_token(&b.name)?;
    Ok(Json(json!({ "token": {"id": t.id, "name": t.name, "created": t.created}, "secret": secret })))
}

async fn delete_mcp_token(State(st): S, AxPath(id): AxPath<String>) -> ApiResult {
    st.store.delete_mcp_token(&id)?;
    Ok(Json(json!({ "ok": true })))
}

async fn cancel(State(st): S, AxPath(id): AxPath<u64>) -> ApiResult {
    Ok(Json(json!({ "cancelled": st.runner.cancel(id) })))
}

/// Used by tests: decode a JSON error body.
pub fn error_message(body: &Value) -> Option<&str> {
    body.get("error").and_then(Value::as_str)
}

// ------------------------------------------------------------------------------------------------ notifications

#[derive(Deserialize)]
struct PushKeys {
    p256dh: String,
    auth: String,
}

#[derive(Deserialize)]
struct PushSubscribeBody {
    endpoint: String,
    keys: PushKeys,
    #[serde(default)]
    name: String,
}

/// A phone or browser subscribes (or refreshes its subscription).
async fn add_push_device(State(st): S, Json(b): Json<PushSubscribeBody>) -> ApiResult {
    let d = st.runner.notifier().subscribe(&b.endpoint, &b.keys.p256dh, &b.keys.auth, &b.name)?;
    Ok(Json(json!({ "device": push_device_view(&d) })))
}

#[derive(Deserialize)]
struct PushDeviceBody {
    name: Option<String>,
    on_success: Option<bool>,
    on_failure: Option<bool>,
}

async fn update_push_device(State(st): S, AxPath(id): AxPath<String>, Json(b): Json<PushDeviceBody>) -> ApiResult {
    let d = st.store.update(|s| {
        let d = s.push_devices.iter_mut().find(|d| d.id == id).ok_or_else(|| anyhow!("device not found"))?;
        if let Some(n) = &b.name {
            let n: String = n.trim().chars().filter(|c| !c.is_control()).take(60).collect();
            ensure!(!n.is_empty(), "give the device a name");
            d.name = n;
        }
        if let Some(v) = b.on_success {
            d.on_success = v;
        }
        if let Some(v) = b.on_failure {
            d.on_failure = v;
        }
        Ok(d.clone())
    })?;
    Ok(Json(json!({ "device": push_device_view(&d) })))
}

async fn delete_push_device(State(st): S, AxPath(id): AxPath<String>) -> ApiResult {
    st.store.update(|s| {
        s.push_devices.retain(|d| d.id != id);
        Ok(())
    })?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct PushTestBody {
    device_id: Option<String>,
}

/// Sends a test notification now and says, device by device, whether the push service took it.
async fn test_push(State(st): S, Json(b): Json<PushTestBody>) -> ApiResult {
    let notifier = st.runner.notifier();
    let results = blocking(move || notifier.send_test(b.device_id.as_deref())).await?;
    let out: Vec<Value> = results.into_iter().map(|(d, r)| json!({ "id": d.id, "name": d.name, "ok": r.is_ok(), "error": r.err() })).collect();
    Ok(Json(json!({ "results": out })))
}
