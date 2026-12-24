//! The MCP endpoint, driven like an AI client would: authentication, protocol, and a complete backup → restore done
//! only through MCP tools.

mod common;

use backupator::app::mcp::{PROTOCOL_VERSIONS, tools};
use backupator::app::runner::Runner;
use backupator::app::server::{AppState, router};
use backupator::app::store::Store;
use common::*;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

struct App {
    base: String,
    store: Arc<Store>,
    agent: ureq::Agent,
}

fn start(data: &Path, auth: Option<(&str, &str)>) -> App {
    let store = Arc::new(Store::open(data).unwrap());
    let runner = Runner::new(store.clone());
    runner.start();
    let state = AppState::new(store.clone(), runner, "test".into(), auth.map(|(u, p)| (u.to_string(), p.to_string())));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(l.local_addr().unwrap().port()).unwrap();
            axum::serve(l, router(state)).await.unwrap();
        });
    });
    let port = rx.recv().unwrap();
    let agent = ureq::Agent::config_builder().http_status_as_error(false).build().new_agent();
    App { base: format!("http://127.0.0.1:{port}"), store, agent }
}

impl App {
    /// POST a raw body to /mcp with the given headers; (status, body).
    fn post(&self, headers: &[(&str, &str)], body: &str) -> (u16, String) {
        let mut req = self.agent.post(&format!("{}/mcp", self.base)).header("Content-Type", "application/json");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut r = req.send(body.to_string()).unwrap();
        (r.status().as_u16(), r.body_mut().read_to_string().unwrap_or_default())
    }

    fn rpc(&self, token: &str, method: &str, params: Value) -> Value {
        let auth = format!("Bearer {token}");
        let (s, b) = self.post(&[("Authorization", &auth)], &json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}).to_string());
        assert_eq!(s, 200, "{method}: {b}");
        let v: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(v["id"], 7);
        v
    }

    /// Call a tool; Ok(structured result) or Err(error text).
    fn tool(&self, token: &str, name: &str, args: Value) -> Result<Value, String> {
        let v = self.rpc(token, "tools/call", json!({"name": name, "arguments": args}));
        let r = &v["result"];
        let text = r["content"][0]["text"].as_str().unwrap_or_default().to_string();
        if r["isError"] == true { Err(text) } else { Ok(r["structuredContent"].clone()) }
    }

    fn ok(&self, token: &str, name: &str, args: Value) -> Value {
        self.tool(token, name, args.clone()).unwrap_or_else(|e| panic!("{name} {args}: {e}"))
    }
}

#[test]
fn only_a_valid_token_gets_in() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string();
    assert_eq!(app.post(&[], &ping).0, 401, "no token");
    assert_eq!(app.post(&[("Authorization", "Bearer bkp_0000")], &ping).0, 401, "unknown token");
    let (_, secret) = app.store.add_mcp_token("Claude").unwrap();
    for h in ["Authorization", "X-API-Key", "X-Auth-Token"] {
        let v = if h == "Authorization" { format!("Bearer {secret}") } else { secret.clone() };
        let (s, b) = app.post(&[(h, &v)], &ping);
        assert_eq!(s, 200, "{h}: {b}");
    }
    // a page of another site cannot use it from a browser
    assert_eq!(app.post(&[("Authorization", &format!("Bearer {secret}")), ("Origin", "https://evil.example")], &ping).0, 403);
    // GET (server-sent stream) is not offered
    let r = app.agent.get(&format!("{}/mcp", app.base)).header("Authorization", &format!("Bearer {secret}")).call().unwrap();
    assert_eq!(r.status().as_u16(), 405);
    // revoked = refused at once
    let id = app.store.get().mcp_tokens[0].id.clone();
    app.store.delete_mcp_token(&id).unwrap();
    assert_eq!(app.post(&[("Authorization", &format!("Bearer {secret}"))], &ping).0, 401);
}

#[test]
fn the_web_password_does_not_open_mcp_and_the_token_does_not_open_the_web_api() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), Some(("admin", "pw")));
    let (_, secret) = app.store.add_mcp_token("Claude").unwrap();
    let basic = "Basic YWRtaW46cHc="; // admin:pw
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string();
    assert_eq!(app.post(&[("Authorization", basic)], &ping).0, 401);
    assert_eq!(app.post(&[("Authorization", &format!("Bearer {secret}"))], &ping).0, 200);
    let r = app.agent.get(&format!("{}/api/settings", app.base)).header("Authorization", &format!("Bearer {secret}")).call().unwrap();
    assert_eq!(r.status().as_u16(), 401);
}

#[test]
fn protocol_handshake_and_errors() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    let (_, tok) = app.store.add_mcp_token("Claude").unwrap();
    let init = app.rpc(&tok, "initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}));
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18", "a supported version is kept");
    assert_eq!(init["result"]["serverInfo"]["name"], "backupator");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    let newer = app.rpc(&tok, "initialize", json!({"protocolVersion": "2099-01-01"}));
    assert_eq!(newer["result"]["protocolVersion"], PROTOCOL_VERSIONS[0], "otherwise the newest one is offered");
    // notifications get 202 and no body
    let (s, b) = app.post(&[("Authorization", &format!("Bearer {tok}"))], r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    assert_eq!((s, b.as_str()), (202, ""));
    // unsupported protocol version header
    let (s, _) =
        app.post(&[("Authorization", &format!("Bearer {tok}")), ("MCP-Protocol-Version", "1999-01-01")], r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
    assert_eq!(s, 400);
    let list = app.rpc(&tok, "tools/list", json!({}));
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), tools().len());
    assert_eq!(app.rpc(&tok, "nope/nope", json!({}))["error"]["code"], -32601);
    assert_eq!(app.rpc(&tok, "tools/call", json!({"name": "nope"}))["error"]["code"], -32602);
    let (s, b) = app.post(&[("Authorization", &format!("Bearer {tok}"))], "{not json");
    assert_eq!(s, 200);
    assert_eq!(serde_json::from_str::<Value>(&b).unwrap()["error"]["code"], -32700);
    // batches
    let (_, b) = app.post(
        &[("Authorization", &format!("Bearer {tok}"))],
        r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/x"},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#,
    );
    assert_eq!(serde_json::from_str::<Value>(&b).unwrap().as_array().unwrap().len(), 2);
}

/// Everything an assistant would do, only through MCP: key, backup job, backup, browse, restore, change, check, clean up.
#[test]
fn complete_management_through_mcp_only() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    let (_, tok) = app.store.add_mcp_token("Claude").unwrap();
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(77));
    let dest = t.path().join("dest");

    let key = app.ok(&tok, "create_key", json!({"name": "Maison"}))["key"]["id"].as_str().unwrap().to_string();
    // a key never leaves through MCP
    let r = app.rpc(&tok, "tools/call", json!({"name": "export_key", "arguments": {"key_id": key, "password": ""}}));
    assert!(r["error"].is_object() && !r.to_string().contains("BEGIN BACKUPATOR"), "{r}");
    assert!(!app.rpc(&tok, "tools/list", json!({})).to_string().contains("export_key"));
    let tested = app.ok(&tok, "test_destination", json!({"destination": {"type": "local", "path": dest}}));
    assert_eq!(tested["ok"], true);
    let folders = app.ok(&tok, "browse_folders", json!({"path": t.path()}));
    assert!(folders.to_string().contains("src"), "{folders}");

    let bad = app.tool(&tok, "create_job", json!({"name": "x", "source": "/does/not/exist", "key_id": key, "destination": {"type": "local", "path": dest}}));
    assert!(bad.unwrap_err().contains("does not exist"), "errors are explained to the assistant");
    let job = app.ok(
        &tok,
        "create_job",
        json!({"name": "Photos", "source": src, "key_id": key, "schedule": "30 2 * * *", "excludes": ["*.tmp"], "destination": {"type": "local", "path": dest}}),
    )["job"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let overview = app.ok(&tok, "get_overview", json!({}));
    assert_eq!(overview["jobs"][0]["job"]["name"], "Photos");
    assert_eq!(overview["mcp_tokens"][0]["name"], "Claude");
    assert!(!overview.to_string().contains(&tok[4..]), "the token itself is never shown");

    // partial update keeps the other settings
    app.ok(&tok, "update_job", json!({"job_id": job, "schedule": "0 4 * * 0", "compression": 9}));
    let j = app.ok(&tok, "get_overview", json!({}))["jobs"][0]["job"].clone();
    assert_eq!((j["schedule"].as_str(), j["compression"].as_i64(), j["name"].as_str()), (Some("0 4 * * 0"), Some(9), Some("Photos")));
    assert_eq!(j["excludes"], json!(["*.tmp"]));

    // backup, wait, result
    app.ok(&tok, "run_backup", json!({"job_id": job}));
    assert_eq!(app.ok(&tok, "wait_until_idle", json!({"timeout_seconds": 120}))["idle"], true);
    let h = app.ok(&tok, "get_history", json!({"limit": 1, "job_id": job}));
    assert_eq!(h["runs"][0]["status"], "success", "{h}");

    // versions, browse, restore everything elsewhere, identical
    let snaps = app.ok(&tok, "list_snapshots", json!({"job_id": job}));
    let name = snaps["snapshots"][0]["name"].as_str().unwrap().to_string();
    let root = app.ok(&tok, "browse_snapshot", json!({"job_id": job, "snapshot": "latest"}));
    assert!(!root["entries"].as_array().unwrap().is_empty(), "{root}");
    let target = t.path().join("restored");
    app.ok(&tok, "restore", json!({"job_id": job, "snapshot": name, "target": target}));
    app.ok(&tok, "wait_until_idle", json!({"timeout_seconds": 120}));
    assert_eq!(app.ok(&tok, "get_history", json!({"limit": 1}))["runs"][0]["status"], "success");
    assert_same_tree(&src, &target);

    // deep check, then the clean-up rules still apply through MCP
    app.ok(&tok, "check_backup", json!({"job_id": job, "deep": true}));
    app.ok(&tok, "wait_until_idle", json!({}));
    assert_eq!(app.ok(&tok, "get_history", json!({"limit": 1}))["runs"][0]["status"], "success");
    assert!(app.tool(&tok, "delete_key", json!({"key_id": key})).unwrap_err().contains("used by"), "a key in use is never deleted");
    app.ok(&tok, "delete_job", json!({"job_id": job}));
    assert!(dest.join("config").exists(), "deleting a job never deletes the backups");

    // a backup prepared in several steps, started at the end
    let draft =
        app.ok(&tok, "create_job", json!({"name": "Plus tard", "draft": true, "destination": {"type": "local"}}))["job"]["id"].as_str().unwrap().to_string();
    assert!(app.tool(&tok, "run_backup", json!({"job_id": draft})).unwrap_err().contains("being prepared"));
    assert!(app.tool(&tok, "start_job", json!({"job_id": draft})).is_err(), "incomplete: not started");
    let dest2 = t.path().join("dest2");
    app.ok(&tok, "update_job", json!({"job_id": draft, "source": src, "key_id": key, "destination": {"type": "local", "path": dest2}}));
    assert!(!dest2.exists(), "saving starts nothing");
    app.ok(&tok, "start_job", json!({"job_id": draft}));
    app.ok(&tok, "wait_until_idle", json!({"timeout_seconds": 120}));
    let h = app.ok(&tok, "get_history", json!({"limit": 1, "job_id": draft}));
    assert_eq!(h["runs"][0]["status"], "success", "{h}");
    app.ok(&tok, "delete_job", json!({"job_id": draft}));
    let status = app.ok(&tok, "get_status", json!({}));
    assert!(status["current"].is_null());

    // a backup that fails is tried again later; the retry is visible and can be called off
    let gone = t.path().join("gone");
    std::fs::create_dir_all(&gone).unwrap();
    let flaky = app.ok(
        &tok,
        "create_job",
        json!({"name": "Disque USB", "source": gone, "key_id": key, "destination": {"type": "local", "path": t.path().join("dest3")}}),
    )["job"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    std::fs::remove_dir(&gone).unwrap();
    app.ok(&tok, "run_backup", json!({"job_id": flaky}));
    app.ok(&tok, "wait_until_idle", json!({"timeout_seconds": 60}));
    assert_eq!(app.ok(&tok, "get_history", json!({"limit": 1, "job_id": flaky}))["runs"][0]["status"], "retry");
    let pending = app.ok(&tok, "get_status", json!({}))["pending"].clone();
    assert_eq!(pending[0]["job_id"], flaky.as_str(), "{pending}");
    assert_eq!(app.ok(&tok, "cancel_retry", json!({"job_id": flaky}))["cancelled"], true);
    assert_eq!(app.ok(&tok, "get_status", json!({}))["pending"], json!([]));
    app.ok(&tok, "delete_job", json!({"job_id": flaky}));

    // revoking its own token ends the access
    let tid = app.store.get().mcp_tokens[0].id.clone();
    app.ok(&tok, "revoke_mcp_token", json!({"token_id": tid}));
    assert_eq!(app.post(&[("Authorization", &format!("Bearer {tok}"))], r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).0, 401);
}

#[test]
fn proton_drive_tool_checks_its_arguments() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    let (_, tok) = app.store.add_mcp_token("Claude").unwrap();
    let list = app.rpc(&tok, "tools/list", json!({})).to_string();
    assert!(list.contains("add_proton_account") && list.contains("BETA"));
    assert!(list.contains("browse_storage") && list.contains("create_storage_folder"));
    assert!(list.contains("start_job") && list.contains("draft"));
    let r = app.rpc(&tok, "tools/call", json!({"name": "add_proton_account", "arguments": {"username": "me@proton.me"}})).to_string();
    assert!(r.contains("password"), "{r}");
    let r = app.rpc(&tok, "tools/call", json!({"name": "add_proton_account", "arguments": {"username": " ", "password": "x"}})).to_string();
    assert!(r.contains("username") && r.contains("isError"), "{r}");
}
