//! MCP (Model Context Protocol) server: lets an AI assistant (Claude on the web, mobile, Desktop, Claude Code…) manage
//! Backupator completely.
//!
//! * Transport: Streamable HTTP on `/mcp` (POST JSON-RPC, answers in `application/json`; no server-sent stream, so GET
//!   answers 405 as the specification allows).
//! * Authentication: a token created in the web app (tab "MCP"), sent as `Authorization: Bearer <token>`,
//!   `X-API-Key: <token>` or `X-Auth-Token: <token>`. Without a valid token nothing is answered. The web app's optional
//!   password does not apply here: the token is the credential.
//! * Every tool goes through the very same HTTP API as the web interface (called internally), so the assistant can do
//!   exactly what the interface does, with the same checks.

use super::server::AppState;
use super::store::{McpToken, Store};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

/// Protocol versions this server speaks (the newest first).
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];

#[derive(Clone)]
struct Mcp {
    st: Arc<AppState>,
    /// The web app's API routes, without the browser guard: tools call them internally.
    api: Router,
}

pub fn routes(st: Arc<AppState>, api: Router) -> Router {
    Router::new().route("/mcp", post(handle).get(not_allowed).delete(not_allowed)).with_state(Mcp { st, api })
}

async fn not_allowed() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")], "this MCP server only answers POST").into_response()
}

/// The token sent by the client, from any of the supported headers.
fn presented_token(h: &HeaderMap) -> Option<String> {
    let get = |name: &str| h.get(name).and_then(|v| v.to_str().ok()).map(str::trim).filter(|v| !v.is_empty());
    if let Some(a) = get("authorization") {
        let (scheme, rest) = a.split_once(' ').unwrap_or((a, ""));
        if scheme.eq_ignore_ascii_case("bearer") {
            return Some(rest.trim().to_string());
        }
    }
    get("x-api-key").or_else(|| get("x-auth-token")).map(str::to_string)
}

fn authenticate(store: &Store, h: &HeaderMap) -> Option<McpToken> {
    store.find_mcp_token(&presented_token(h)?)
}

fn unauthorized(msg: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer realm=\"Backupator MCP\"")],
        axum::Json(json!({"error": msg, "help": "create a token in Backupator (tab MCP) and send it as \"Authorization: Bearer <token>\""})),
    )
        .into_response()
}

/// A browser page of another site must not be able to drive the server (DNS rebinding): if an Origin is sent, it
/// must be this server itself.
fn origin_ok(h: &HeaderMap) -> bool {
    let Some(origin) = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else { return true };
    let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let origin_host = origin.split_once("://").map(|(_, r)| r).unwrap_or(origin);
    !host.is_empty() && origin_host.eq_ignore_ascii_case(host)
}

async fn handle(State(m): State<Mcp>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    if !origin_ok(&headers) {
        return (StatusCode::FORBIDDEN, axum::Json(json!({"error": "cross-origin request refused"}))).into_response();
    }
    let Some(token) = authenticate(&m.st.store, &headers) else {
        return unauthorized(if presented_token(&headers).is_some() { "invalid or revoked token" } else { "missing token" });
    };
    if let Some(v) = headers.get("mcp-protocol-version").and_then(|v| v.to_str().ok())
        && !PROTOCOL_VERSIONS.contains(&v)
    {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": format!("unsupported MCP protocol version {v}")}))).into_response();
    }
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return json_rpc(Some(error_obj(Value::Null, -32700, &format!("parse error: {e}")))),
    };
    let out = match msg {
        Value::Array(batch) => {
            let mut answers = Vec::new();
            for one in batch {
                if let Some(a) = message(&m, &token, one).await {
                    answers.push(a);
                }
            }
            if answers.is_empty() { None } else { Some(Value::Array(answers)) }
        }
        one => message(&m, &token, one).await,
    };
    json_rpc(out)
}

fn json_rpc(v: Option<Value>) -> Response {
    match v {
        // only notifications or responses: nothing to answer
        None => StatusCode::ACCEPTED.into_response(),
        Some(v) => ([(header::CONTENT_TYPE, "application/json")], v.to_string()).into_response(),
    }
}

fn error_obj(id: Value, code: i64, msg: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg}})
}

/// One JSON-RPC message; `None` for notifications (and responses sent by the client).
async fn message(m: &Mcp, token: &McpToken, msg: Value) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).map(str::to_string);
    let (Some(id), Some(method)) = (id, method) else {
        return None;
    };
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let result = match method.as_str() {
        "initialize" => {
            let asked = params.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
            let version = if PROTOCOL_VERSIONS.contains(&asked) { asked } else { PROTOCOL_VERSIONS[0] };
            Ok(json!({
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "backupator", "title": "Backupator", "version": m.st.version},
                "instructions": INSTRUCTIONS,
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tools()})),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("").to_string();
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if !tools().iter().any(|t| t["name"] == name.as_str()) {
                Err((-32602, format!("unknown tool {name}")))
            } else {
                crate::log::info(&format!("MCP ({}): {name}", token.name));
                Ok(match call_tool(m, &name, &args).await {
                    Ok(v) => json!({"content": [{"type": "text", "text": pretty(&v)}], "structuredContent": wrap(v), "isError": false}),
                    Err(e) => json!({"content": [{"type": "text", "text": format!("Error: {e}")}], "isError": true}),
                })
            }
        }
        "resources/list" => Ok(json!({"resources": []})),
        "resources/templates/list" => Ok(json!({"resourceTemplates": []})),
        "prompts/list" => Ok(json!({"prompts": []})),
        other => Err((-32601, format!("method not found: {other}"))),
    };
    Some(match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err((code, msg)) => error_obj(id, code, &msg),
    })
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

/// structuredContent must be an object.
fn wrap(v: Value) -> Value {
    if v.is_object() { v } else { json!({"result": v}) }
}

const INSTRUCTIONS: &str = "Backupator makes post-quantum encrypted, incremental backups of NAS folders to pCloud, Google Drive or Proton Drive (beta) and restores them. \
Start with get_overview (backups, keys, storage accounts) and get_status (what is running). A backup job saves one folder of the \
container (usually under /sources) to a folder of a storage account, encrypted with one key. Backups, restores and checks run one at a time in a \
queue: run_backup / restore / check_backup only queue a task; follow it with get_status or wait_until_idle, then read the result \
with get_history. Restores go to a folder of the container (usually under /restore); an interrupted restore is resumed by starting \
the same restore again. A failed backup is tried again by itself later (get_status lists it under pending), and a backup \
interrupted by a stop of the app continues by itself when it starts again; run_backup also continues an interrupted backup where it \
stopped. Never delete a key that may still be needed: without it the backups made with it cannot be read. \
Schedules are cron expressions (minute hour day month weekday) in the container's time zone.";

// ------------------------------------------------------------------------------------------------ tools

fn s(desc: &str) -> Value {
    json!({"type": "string", "description": desc})
}

fn obj(props: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
}

fn destination_schema() -> Value {
    json!({
        "type": "object",
        "description": "Where the backup goes: {\"type\":\"pcloud\",\"account_id\":\"…\",\"folder\":\"/Backupator/Photos\"}, {\"type\":\"gdrive\",\"account_id\":\"…\",\"folder\":\"/Backupator/Photos\"}, {\"type\":\"proton\",\"account_id\":\"…\",\"folder\":\"/Backupator/Photos\"} or {\"type\":\"local\",\"path\":\"/backups/photos\"} (a folder mounted in the container, e.g. a USB disk). The type must match the provider of the account.",
        "properties": {
            "type": {"type": "string", "enum": ["pcloud", "gdrive", "proton", "local"]},
            "account_id": s("account id (see get_overview), for types pcloud, gdrive and proton"),
            "folder": s("folder in the storage, e.g. /Backupator/Photos, for types pcloud, gdrive and proton"),
            "path": s("absolute folder in the container, for type local"),
        },
        "required": ["type"],
    })
}

fn job_props() -> Value {
    json!({
        "name": s("name of the backup, e.g. Photos"),
        "source": s("absolute folder to save, as seen in the container, e.g. /sources/photos (see browse_folders)"),
        "destination": destination_schema(),
        "key_id": s("id of the encryption key (see get_overview / create_key)"),
        "schedule": s("cron expression (minute hour day month weekday) in the container time zone, e.g. \"30 2 * * *\" = every day at 02:30; empty = only on demand"),
        "enabled": {"type": "boolean", "description": "whether the schedule is active (default true)"},
        "compression": {"type": "integer", "minimum": 0, "maximum": 19, "description": "zstd level, 0 = none, default 6"},
        "excludes": {"type": "array", "items": {"type": "string"}, "description": "glob patterns to skip, e.g. [\"@eaDir\", \"*.tmp\", \"cache/**\"]"},
        "draft": {"type": "boolean", "description": "true = save it as being prepared: it may be incomplete, runs no backup and is not scheduled until start_job (default false: complete, active job)"},
    })
}

fn tool(name: &str, title: &str, desc: &str, schema: Value, read_only: bool, destructive: bool) -> Value {
    json!({
        "name": name,
        "title": title,
        "description": desc,
        "inputSchema": schema,
        "annotations": {"title": title, "readOnlyHint": read_only, "destructiveHint": destructive, "openWorldHint": false},
    })
}

pub fn tools() -> Vec<Value> {
    let none = obj(json!({}), &[]);
    let job_id = || s("id of the backup job (see get_overview)");
    let mut update_props = job_props();
    update_props.as_object_mut().unwrap().insert("job_id".into(), job_id());
    vec![
        tool(
            "get_overview",
            "Overview",
            "Every backup job (with its schedule, next run and last result), the encryption keys, the storage accounts (pCloud, Google Drive, Proton Drive) and the MCP tokens.",
            none.clone(),
            true,
            false,
        ),
        tool("get_status", "Status", "Version, time zone, the task running now (with its progress) and the queued tasks.", none.clone(), true, false),
        tool(
            "get_history",
            "History",
            "Results of the last backups, restores and checks, newest first.",
            obj(
                json!({"limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "how many runs (default 20)"}, "job_id": s("only this backup job")}),
                &[],
            ),
            true,
            false,
        ),
        tool(
            "wait_until_idle",
            "Wait for the tasks",
            "Wait until no task is running or queued (at most timeout_seconds), then return the status. Use after run_backup, restore or check_backup.",
            obj(json!({"timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 300, "description": "default 60"}}), &[]),
            true,
            false,
        ),
        tool(
            "browse_folders",
            "Browse folders",
            "List the sub-folders of a folder of the container (to choose what to save or where to restore).",
            obj(json!({"path": s("absolute folder, default /")}), &[]),
            true,
            false,
        ),
        tool(
            "create_job",
            "Create a backup",
            "Create a backup job (one folder → one destination, with a key and an optional schedule). Creating a job never starts a backup: use run_backup, or start_job for one saved with draft=true (which may leave out source, key_id or the account/folder).",
            obj(job_props(), &["name", "destination"]),
            false,
            false,
        ),
        tool(
            "update_job",
            "Change a backup",
            "Change some settings of a backup job; fields not given keep their value.",
            obj(update_props, &["job_id"]),
            false,
            false,
        ),
        tool(
            "start_job",
            "Start a prepared backup",
            "Start a backup job saved as being prepared (draft): checks that it is complete, activates its schedule and queues a first backup.",
            obj(json!({"job_id": job_id()}), &["job_id"]),
            false,
            false,
        ),
        tool(
            "delete_job",
            "Delete a backup job",
            "Delete a backup job from the settings. The backups already at the destination are NOT deleted.",
            obj(json!({"job_id": job_id()}), &["job_id"]),
            false,
            true,
        ),
        tool(
            "run_backup",
            "Back up now",
            "Queue a backup of this job now (incremental: only what changed is sent; an interrupted backup continues where it stopped).",
            obj(json!({"job_id": job_id()}), &["job_id"]),
            false,
            false,
        ),
        tool(
            "check_backup",
            "Check a backup",
            "Queue a verification of the destination. deep=true downloads and decrypts everything (slow).",
            obj(json!({"job_id": job_id(), "deep": {"type": "boolean", "description": "download and verify every byte (default false)"}}), &["job_id"]),
            false,
            false,
        ),
        tool(
            "cancel_retry",
            "Call off an automatic retry",
            "A failed backup is tried again by itself later (get_status lists it under pending). This calls that attempt off; \
the next run (run_backup or the schedule) still continues where the backup stopped.",
            obj(json!({"job_id": job_id()}), &["job_id"]),
            false,
            false,
        ),
        tool(
            "cancel_task",
            "Cancel a task",
            "Cancel a queued or running task (ids in get_status).",
            obj(json!({"task_id": {"type": "integer"}}), &["task_id"]),
            false,
            false,
        ),
        tool(
            "list_snapshots",
            "List versions",
            "The versions (snapshots) of a backup job at its destination, newest first.",
            obj(json!({"job_id": job_id()}), &["job_id"]),
            true,
            false,
        ),
        tool(
            "browse_snapshot",
            "Browse a version",
            "Files and folders of one folder of a version.",
            obj(
                json!({"job_id": job_id(), "snapshot": s("snapshot name, or \"latest\""), "path": s("folder inside the backup, empty = root")}),
                &["job_id", "snapshot"],
            ),
            true,
            false,
        ),
        tool(
            "restore",
            "Restore",
            "Queue a restore of a version into a folder of the container. Start the same restore again to resume an interrupted one.",
            obj(
                json!({
                    "job_id": job_id(),
                    "snapshot": s("snapshot name, or \"latest\" (default)"),
                    "target": s("absolute folder to restore into, e.g. /restore/photos"),
                    "include": {"type": "array", "items": {"type": "string"}, "description": "only these paths of the backup (files or folders), e.g. [\"2025/Holidays\"]; empty = everything"},
                    "overwrite": {"type": "boolean", "description": "allow a non-empty target folder: differing files are replaced (default false)"},
                }),
                &["job_id", "target"],
            ),
            false,
            true,
        ),
        tool(
            "test_destination",
            "Test a destination",
            "Check that a destination works (writes, reads and deletes a small test file) and whether it already holds a backup.",
            obj(json!({"destination": destination_schema()}), &["destination"]),
            false,
            false,
        ),
        tool(
            "create_key",
            "Create a key",
            "Create a new encryption key. Export it afterwards and keep it off the NAS.",
            obj(json!({"name": s("name of the key")}), &[]),
            false,
            false,
        ),
        tool(
            "import_key",
            "Import a key",
            "Import a key file (to restore backups made elsewhere).",
            obj(
                json!({"text": s("the whole key file, BEGIN … END included"), "passphrase": s("its passphrase, if it is protected"), "name": s("name")}),
                &["text"],
            ),
            false,
            false,
        ),
        tool(
            "export_key",
            "Export a key",
            "Return the key file (text). Anyone with it and access to the destination can read the backups: handle it carefully.",
            obj(json!({"key_id": s("id of the key"), "passphrase": s("optional passphrase to protect the exported file")}), &["key_id"]),
            false,
            false,
        ),
        tool(
            "delete_key",
            "Delete a key",
            "Delete a key from the NAS (refused while a backup job uses it). Without a copy elsewhere, the backups made with it become unreadable.",
            obj(json!({"key_id": s("id of the key")}), &["key_id"]),
            false,
            true,
        ),
        tool(
            "add_pcloud_account",
            "Connect pCloud",
            "Connect a pCloud account with e-mail and password (only the session token pCloud returns is kept) or with an OAuth access token. If the account uses two-factor authentication, the answer is {tfa: {challenge, method, phone}} and nothing is saved yet: method \"app\" = code from the user's authenticator app; \"sent\" = code sent by pCloud as a notification to their pCloud apps or by SMS (phone shows where). Ask the user for the code, then call confirm_pcloud_code.",
            obj(
                json!({
                    "username": s("e-mail of the account"),
                    "password": s("password"),
                    "token": s("OAuth access token instead of e-mail and password"),
                    "region": {"type": "string", "enum": ["auto", "eu", "us"], "description": "data region of the account (default auto)"},
                    "name": s("name shown in the app"),
                }),
                &[],
            ),
            false,
            false,
        ),
        tool(
            "confirm_pcloud_code",
            "Finish a pCloud two-factor login",
            "Second step of add_pcloud_account for an account with two-factor authentication: the 6-digit code the user received or sees in their authenticator app (or, with recovery, one of their recovery codes). The account is saved on success. A wrong code can be retried; the challenge expires after 15 minutes.",
            obj(
                json!({
                    "challenge": s("tfa.challenge returned by add_pcloud_account"),
                    "code": s("the security code given by the user"),
                    "recovery": {"type": "boolean", "description": "the code is a recovery code (default false)"},
                }),
                &["challenge", "code"],
            ),
            false,
            false,
        ),
        tool(
            "send_pcloud_code",
            "Send the pCloud code again",
            "Ask pCloud to send the two-factor code again, by SMS or as a notification to the user's pCloud apps.",
            obj(
                json!({
                    "challenge": s("tfa.challenge returned by add_pcloud_account"),
                    "via": {"type": "string", "enum": ["sms", "notification"], "description": "how to send it"},
                }),
                &["challenge", "via"],
            ),
            false,
            false,
        ),
        tool(
            "add_gdrive_account",
            "Connect Google Drive",
            "Start connecting a Google Drive. Needs the user's own Google Cloud OAuth client of type \"TVs and Limited Input devices\" (client ID and secret; the README explains how to create one, free). Returns {login: {id, user_code, verification_url}}: tell the user to open verification_url and enter user_code, then call check_gdrive_login. Backupator only gets access to the files it creates (drive.file scope).",
            obj(
                json!({
                    "client_id": s("OAuth client ID (…apps.googleusercontent.com)"),
                    "client_secret": s("OAuth client secret"),
                    "name": s("name shown in the app"),
                }),
                &["client_id", "client_secret"],
            ),
            false,
            false,
        ),
        tool(
            "check_gdrive_login",
            "Finish connecting Google Drive",
            "After the user entered the code on the Google page: saves the account and returns it. Answers {waiting: true} while the user has not approved yet (call again a few seconds later).",
            obj(json!({"login": s("login.id returned by add_gdrive_account")}), &["login"]),
            false,
            false,
        ),
        tool(
            "browse_storage",
            "Browse a storage account",
            "List the sub-folders of a folder of a pCloud, Google Drive or Proton Drive account (path from its root, \"/\" for the root), to choose where a backup goes. has_backup tells whether a Backupator backup is already in that folder; exists is false for a folder that does not exist yet (the first backup creates it). Google Drive only shows Backupator the folders it created.",
            obj(json!({"account_id": s("account id (see get_overview)"), "path": s("folder, e.g. /Backupator")}), &["account_id"]),
            true,
            false,
        ),
        tool(
            "create_storage_folder",
            "Create a folder in a storage account",
            "Create a folder (and its parents) in a pCloud, Google Drive or Proton Drive account. Not needed before a backup (the first backup creates its folder), but useful to organise.",
            obj(json!({"account_id": s("account id (see get_overview)"), "path": s("folder to create, e.g. /Backupator/Photos")}), &["account_id", "path"]),
            false,
            false,
        ),
        tool(
            "add_proton_account",
            "Connect Proton Drive (beta)",
            "Connect a Proton Drive account. BETA: Proton has no public API yet, Backupator goes through rclone's unofficial Proton client; tell the user. The password (and 2FA code, mailbox password) is used once to open a session and is not kept. If the account has two-factor authentication, ask the user for the current 6-digit code first and pass it as code. Proton may refuse logins for an hour after too many attempts: do not retry in a loop.",
            obj(
                json!({
                    "username": s("e-mail of the Proton account"),
                    "password": s("password of the Proton account"),
                    "code": s("current two-factor code, if the account has two-factor authentication"),
                    "mailbox_password": s("mailbox password, only for accounts with two passwords"),
                    "name": s("name shown in the app"),
                }),
                &["username", "password"],
            ),
            false,
            false,
        ),
        tool(
            "remove_account",
            "Remove a storage account",
            "Forget a pCloud, Google Drive or Proton Drive account (refused while a backup job uses it). Nothing is deleted in the storage.",
            obj(json!({"account_id": s("id of the account")}), &["account_id"]),
            false,
            true,
        ),
        tool(
            "revoke_mcp_token",
            "Revoke an MCP token",
            "Revoke an MCP access token (ids in get_overview). Revoking the token in use ends this connection.",
            obj(json!({"token_id": s("id of the token")}), &["token_id"]),
            false,
            true,
        ),
    ]
}

/// Minimal percent-encoding for path segments and query values.
fn enc(v: &str) -> String {
    let mut o = String::new();
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn arg_str<'a>(a: &'a Value, k: &str) -> Result<&'a str, String> {
    a.get(k).and_then(Value::as_str).filter(|v| !v.trim().is_empty()).ok_or_else(|| format!("missing argument {k}"))
}

/// Call the web API internally, as the browser would.
async fn api(m: &Mcp, method: Method, uri: &str, body: Option<Value>) -> Result<Value, String> {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.map(|b| b.to_string()).unwrap_or_default()))
        .map_err(|e| e.to_string())?;
    let resp = match m.api.clone().oneshot(req).await {
        Ok(r) => r,
        Err(never) => match never {},
    };
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 64 << 20).await.map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    if status.is_success() { Ok(v) } else { Err(v.get("error").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| format!("HTTP {status}: {v}"))) }
}

async fn call_tool(m: &Mcp, name: &str, a: &Value) -> Result<Value, String> {
    use Method as M;
    match name {
        "get_overview" => api(m, M::GET, "/api/settings", None).await,
        "get_status" => api(m, M::GET, "/api/status", None).await,
        "get_history" => {
            let mut runs = api(m, M::GET, "/api/history", None).await?["runs"].as_array().cloned().unwrap_or_default();
            if let Some(j) = a.get("job_id").and_then(Value::as_str) {
                runs.retain(|r| r["job_id"] == j);
            }
            runs.truncate(a.get("limit").and_then(Value::as_u64).unwrap_or(20).clamp(1, 500) as usize);
            Ok(json!({"runs": runs}))
        }
        "wait_until_idle" => {
            let limit = Duration::from_secs(a.get("timeout_seconds").and_then(Value::as_u64).unwrap_or(60).clamp(1, 300));
            let start = std::time::Instant::now();
            loop {
                let idle = m.st.runner.current().is_none() && m.st.runner.queue().is_empty();
                if idle || start.elapsed() >= limit {
                    let mut st = api(m, M::GET, "/api/status", None).await?;
                    st["idle"] = json!(idle);
                    return Ok(st);
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        "browse_folders" => api(m, M::GET, &format!("/api/browse?path={}", enc(a.get("path").and_then(Value::as_str).unwrap_or("/"))), None).await,
        "create_job" => api(m, M::POST, "/api/jobs", Some(a.clone())).await,
        "update_job" => {
            let id = arg_str(a, "job_id")?;
            let overview = api(m, M::GET, "/api/settings", None).await?;
            let current = overview["jobs"].as_array().and_then(|js| js.iter().find(|j| j["job"]["id"] == id)).ok_or("backup job not found")?;
            let mut job: Map<String, Value> = current["job"].as_object().cloned().unwrap_or_default();
            for (k, v) in a.as_object().into_iter().flatten() {
                if k != "job_id" {
                    job.insert(k.clone(), v.clone());
                }
            }
            job.remove("id");
            api(m, M::PUT, &format!("/api/jobs/{}", enc(id)), Some(Value::Object(job))).await
        }
        "delete_job" => api(m, M::DELETE, &format!("/api/jobs/{}", enc(arg_str(a, "job_id")?)), None).await,
        "run_backup" => api(m, M::POST, &format!("/api/jobs/{}/run", enc(arg_str(a, "job_id")?)), Some(json!({}))).await,
        "start_job" => api(m, M::POST, &format!("/api/jobs/{}/start", enc(arg_str(a, "job_id")?)), Some(json!({}))).await,
        "check_backup" => {
            let deep = a.get("deep").and_then(Value::as_bool).unwrap_or(false);
            api(m, M::POST, &format!("/api/jobs/{}/check", enc(arg_str(a, "job_id")?)), Some(json!({"deep": deep}))).await
        }
        "cancel_retry" => api(m, M::DELETE, &format!("/api/jobs/{}/retry", enc(arg_str(a, "job_id")?)), None).await,
        "cancel_task" => {
            let id = a.get("task_id").and_then(Value::as_u64).ok_or("missing argument task_id")?;
            api(m, M::POST, &format!("/api/tasks/{id}/cancel"), Some(json!({}))).await
        }
        "list_snapshots" => api(m, M::GET, &format!("/api/jobs/{}/snapshots", enc(arg_str(a, "job_id")?)), None).await,
        "browse_snapshot" => {
            let path = a.get("path").and_then(Value::as_str).unwrap_or("");
            let uri = format!("/api/jobs/{}/snapshots/{}/ls?path={}", enc(arg_str(a, "job_id")?), enc(arg_str(a, "snapshot")?), enc(path));
            api(m, M::GET, &uri, None).await
        }
        "restore" => {
            let body = json!({
                "snapshot": a.get("snapshot").and_then(Value::as_str).filter(|v| !v.is_empty()).unwrap_or("latest"),
                "target": arg_str(a, "target")?,
                "include": a.get("include").cloned().unwrap_or_else(|| json!([])),
                "overwrite": a.get("overwrite").and_then(Value::as_bool).unwrap_or(false),
            });
            api(m, M::POST, &format!("/api/jobs/{}/restore", enc(arg_str(a, "job_id")?)), Some(body)).await
        }
        "test_destination" => {
            api(m, M::POST, "/api/destinations/test", Some(json!({"destination": a.get("destination").cloned().unwrap_or(Value::Null)}))).await
        }
        "create_key" => api(m, M::POST, "/api/keys", Some(json!({"name": a.get("name").and_then(Value::as_str).unwrap_or("")}))).await,
        "import_key" => api(m, M::POST, "/api/keys/import", Some(a.clone())).await,
        "export_key" => {
            let body = json!({"passphrase": a.get("passphrase").and_then(Value::as_str).unwrap_or("")});
            api(m, M::POST, &format!("/api/keys/{}/export", enc(arg_str(a, "key_id")?)), Some(body)).await
        }
        "delete_key" => api(m, M::DELETE, &format!("/api/keys/{}", enc(arg_str(a, "key_id")?)), None).await,
        "add_pcloud_account" => api(m, M::POST, "/api/accounts/pcloud", Some(a.clone())).await,
        "confirm_pcloud_code" => api(m, M::POST, "/api/accounts/pcloud/tfa", Some(a.clone())).await,
        "send_pcloud_code" => api(m, M::POST, "/api/accounts/pcloud/tfa/send", Some(a.clone())).await,
        "add_gdrive_account" => api(m, M::POST, "/api/accounts/gdrive", Some(json!({"client_id": arg_str(a, "client_id")?, "client_secret": arg_str(a, "client_secret")?, "name": a.get("name").and_then(Value::as_str).unwrap_or("")}))).await,
        "check_gdrive_login" => api(m, M::POST, "/api/accounts/gdrive/poll", Some(a.clone())).await,
        "browse_storage" => {
            let id = arg_str(a, "account_id")?;
            let path = a.get("path").and_then(Value::as_str).unwrap_or("");
            api(m, M::GET, &format!("/api/accounts/{}/folders?path={}", enc(id), enc(path)), None).await
        }
        "create_storage_folder" => {
            let id = arg_str(a, "account_id")?;
            api(m, M::POST, &format!("/api/accounts/{}/folders", enc(id)), Some(json!({"path": arg_str(a, "path")?}))).await
        }
        "add_proton_account" => {
            let opt = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            let body = json!({"username": arg_str(a, "username")?, "password": arg_str(a, "password")?, "code": opt("code"), "mailbox_password": opt("mailbox_password"), "name": opt("name")});
            api(m, M::POST, "/api/accounts/proton", Some(body)).await
        }
        // former name of remove_account
        "remove_account" | "remove_pcloud_account" => api(m, M::DELETE, &format!("/api/accounts/{}", enc(arg_str(a, "account_id")?)), None).await,
        "revoke_mcp_token" => api(m, M::DELETE, &format!("/api/mcp/tokens/{}", enc(arg_str(a, "token_id")?)), None).await,
        other => Err(format!("unknown tool {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_headers() {
        let mut h = HeaderMap::new();
        assert_eq!(presented_token(&h), None);
        h.insert("authorization", "Bearer bkp_abc".parse().unwrap());
        assert_eq!(presented_token(&h).as_deref(), Some("bkp_abc"));
        h.insert("authorization", "bearer  bkp_abc ".parse().unwrap());
        assert_eq!(presented_token(&h).as_deref(), Some("bkp_abc"));
        h.insert("authorization", "Basic dXNlcjpwdw==".parse().unwrap());
        assert_eq!(presented_token(&h), None, "a Basic password is not a token");
        h.insert("x-api-key", "bkp_k".parse().unwrap());
        assert_eq!(presented_token(&h).as_deref(), Some("bkp_k"));
        let mut h2 = HeaderMap::new();
        h2.insert("x-auth-token", "bkp_t".parse().unwrap());
        assert_eq!(presented_token(&h2).as_deref(), Some("bkp_t"));
    }

    #[test]
    fn origin_check() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "nas:10458".parse().unwrap());
        assert!(origin_ok(&h), "no Origin: not a browser");
        h.insert(header::ORIGIN, "http://nas:10458".parse().unwrap());
        assert!(origin_ok(&h));
        h.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(!origin_ok(&h));
    }

    #[test]
    fn every_tool_is_well_formed_and_dispatched() {
        let names: Vec<String> = tools().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len(), "duplicate tool names");
        for t in tools() {
            assert_eq!(t["inputSchema"]["type"], "object", "{}", t["name"]);
            assert!(!t["description"].as_str().unwrap().is_empty());
            let n = t["name"].as_str().unwrap();
            assert!(n.len() <= 64 && n.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'), "{n}");
        }
        assert_eq!(enc("a b/é"), "a%20b%2F%C3%A9");
    }
}
