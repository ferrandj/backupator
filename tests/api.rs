//! The web app's HTTP API, end to end: keys, accounts, jobs, scheduled and manual runs, restore, security.

mod common;

use backupator::app::runner::Runner;
use backupator::app::schedule;
use backupator::app::server::{AppState, router};
use backupator::app::store::Store;
use chrono::{Local, TimeZone};
use common::*;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

struct App {
    base: String,
    store: Arc<Store>,
    runner: Arc<Runner>,
    agent: ureq::Agent,
}

fn start(data: &Path, auth: Option<(&str, &str)>) -> App {
    let store = Arc::new(Store::open(data).unwrap());
    let runner = Runner::new(store.clone());
    runner.start();
    let state = AppState::new(store.clone(), runner.clone(), "test".into(), auth.map(|(u, p)| (u.to_string(), p.to_string())));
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
    App { base: format!("http://127.0.0.1:{port}"), store, runner, agent }
}

impl App {
    fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let url = format!("{}{path}", self.base);
        let resp = match (method, body) {
            ("GET", _) => self.agent.get(&url).call(),
            ("DELETE", _) => self.agent.delete(&url).header("X-Backupator", "1").call(),
            (m, b) => {
                let req = if m == "POST" { self.agent.post(&url) } else { self.agent.put(&url) };
                req.header("X-Backupator", "1").header("Content-Type", "application/json").send(b.unwrap_or(json!({})).to_string())
            }
        };
        let mut r = resp.unwrap();
        let status = r.status().as_u16();
        let text = r.body_mut().read_to_string().unwrap_or_default();
        (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }
    fn ok(&self, method: &str, path: &str, body: Option<Value>) -> Value {
        let (s, v) = self.call(method, path, body);
        assert_eq!(s, 200, "{method} {path}: {v}");
        v
    }
    fn err(&self, method: &str, path: &str, body: Option<Value>) -> String {
        let (s, v) = self.call(method, path, body);
        assert_ne!(s, 200, "{method} {path} should fail: {v}");
        v["error"].as_str().unwrap_or("").to_string()
    }
    fn last_run(&self) -> Value {
        self.runner.wait_idle();
        self.ok("GET", "/api/history", None)["runs"][0].clone()
    }
}

#[test]
fn web_assets_health_and_security_headers() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    let mut r = app.agent.get(&format!("{}/", app.base)).call().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let csp = r.headers().get("content-security-policy").unwrap().to_str().unwrap().to_string();
    assert!(csp.contains("default-src 'self'"));
    assert!(r.body_mut().read_to_string().unwrap().contains("Backupator"));
    for p in ["/app.js", "/style.css", "/icon.svg", "/healthz"] {
        assert_eq!(app.agent.get(&format!("{}{p}", app.base)).call().unwrap().status().as_u16(), 200, "{p}");
    }
    // writes without the custom header are refused (cross-site request protection)
    let r = app.agent.post(&format!("{}/api/keys", app.base)).header("Content-Type", "application/json").send("{}").unwrap();
    assert_eq!(r.status().as_u16(), 403);
    assert!(app.store.get().keys.is_empty());
}

#[test]
fn optional_password() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), Some(("admin", "s3cret")));
    assert_eq!(app.call("GET", "/api/settings", None).0, 401);
    assert_eq!(app.agent.get(&format!("{}/healthz", app.base)).call().unwrap().status().as_u16(), 200, "health check stays open");
    use base64::Engine;
    let good = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("admin:s3cret"));
    let bad = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("admin:nope"));
    let r = app.agent.get(&format!("{}/api/settings", app.base)).header("Authorization", &good).call().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let r = app.agent.get(&format!("{}/api/settings", app.base)).header("Authorization", &bad).call().unwrap();
    assert_eq!(r.status().as_u16(), 401);
}

#[test]
fn keys_generate_export_import() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    let k = app.ok("POST", "/api/keys", Some(json!({"name": "Maison"})))["key"].clone();
    let id = k["id"].as_str().unwrap().to_string();
    assert_eq!(k["exported"], false);
    app.ok("POST", "/api/key-password", Some(json!({"new": "0123456789"})));
    let plain = app.ok("POST", &format!("/api/keys/{id}/export"), Some(json!({"password": "0123456789"})));
    let text = plain["text"].as_str().unwrap().to_string();
    assert!(text.contains("BEGIN BACKUPATOR KEY"));
    assert!(plain["filename"].as_str().unwrap().ends_with(".txt"));
    assert_eq!(app.ok("GET", "/api/settings", None)["keys"][0]["exported"], true);
    let prot =
        app.ok("POST", &format!("/api/keys/{id}/export"), Some(json!({"password": "0123456789", "passphrase": "pw"})))["text"].as_str().unwrap().to_string();
    assert!(prot.contains("ENCRYPTED"));

    // another NAS imports both forms
    let t2 = tempfile::tempdir().unwrap();
    let other = start(&t2.path().join("data"), None);
    assert!(other.err("POST", "/api/keys/import", Some(json!({"text": prot.clone()}))).contains("passphrase"));
    assert!(other.err("POST", "/api/keys/import", Some(json!({"text": prot.clone(), "passphrase": "bad"}))).contains("wrong passphrase"));
    let imp = other.ok("POST", "/api/keys/import", Some(json!({"text": prot, "passphrase": "pw"})))["key"].clone();
    assert_eq!(imp["id"], id);
    assert_eq!(imp["name"], "Maison", "name taken from the key file");
    other.ok("POST", "/api/keys/import", Some(json!({"text": text})));
    assert_eq!(other.ok("GET", "/api/settings", None)["keys"].as_array().unwrap().len(), 1, "same key imported twice = one key");
    assert!(other.err("POST", "/api/keys/import", Some(json!({"text": "garbage"}))).contains("not a Backupator key"));
    app.ok("DELETE", &format!("/api/keys/{id}"), None);
    assert!(app.store.get().keys.is_empty());
}

#[test]
fn a_key_is_only_downloaded_with_the_password() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    let data = t.path().join("data");
    let app = start(&data, None);
    let id = app.ok("POST", "/api/keys", Some(json!({"name": "k"})))["key"]["id"].as_str().unwrap().to_string();
    let export = format!("/api/keys/{id}/export");
    let set = "/api/key-password";
    // none chosen yet: refused, and nothing is marked as downloaded
    assert_eq!(app.ok("GET", "/api/settings", None)["key_password_set"], false);
    assert!(app.err("POST", &export, Some(json!({"password": ""}))).contains("choose a download password"));
    assert!(app.err("POST", set, Some(json!({"new": "short"}))).contains("at least 10"));
    app.ok("POST", set, Some(json!({"new": "first password"})));
    assert!(app.err("POST", &export, Some(json!({}))).contains("wrong download password"));
    assert!(app.err("POST", &export, Some(json!({"password": "First password"}))).contains("wrong download password"));
    assert_eq!(app.ok("GET", "/api/settings", None)["keys"][0]["exported"], false);
    // changing it needs the current one
    assert!(app.err("POST", set, Some(json!({"new": "second password"}))).contains("wrong download password"));
    assert!(app.err("POST", set, Some(json!({"current": "nope", "new": "second password"}))).contains("wrong download password"));
    app.ok("POST", set, Some(json!({"current": "first password", "new": "second password"})));
    assert!(app.err("POST", &export, Some(json!({"password": "first password"}))).contains("wrong download password"));
    assert!(app.ok("POST", &export, Some(json!({"password": "second password"})))["text"].as_str().unwrap().contains("BEGIN BACKUPATOR KEY"));
    // only a private hash is kept, and it is never shown
    let f = data.join("key-password");
    assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
    let hash = std::fs::read_to_string(&f).unwrap();
    assert!(hash.starts_with("argon2id$") && !hash.contains("second"));
    assert!(!app.ok("GET", "/api/settings", None).to_string().contains("argon2id"));
    // a damaged file locks, it does not open; deleting it is the documented reset
    std::fs::write(&f, b"").unwrap();
    app.err("POST", &export, Some(json!({"password": ""})));
    app.err("POST", set, Some(json!({"new": "third password"})));
    std::fs::remove_file(&f).unwrap();
    app.ok("POST", set, Some(json!({"new": "third password"})));
}

/// Backing up the folder that holds the app's data, then restoring it elsewhere, must not hand out the keys.
#[test]
fn keys_do_not_leak_through_a_backup_of_the_data_folder() {
    let t = tempfile::tempdir().unwrap();
    let docker = t.path().join("docker");
    let data = docker.join("data");
    let app = start(&data, None);
    write(&docker, "other/file.txt", b"saved");
    write(&docker, "other/keys/mine.txt", b"another folder called keys is saved");
    let link = t.path().join("link");
    std::os::unix::fs::symlink(&docker, &link).unwrap();
    let key = app.ok("POST", "/api/keys", Some(json!({"name": "k"})))["key"]["id"].as_str().unwrap().to_string();
    let job = |name: &str, source: &std::path::Path| json!({"name": name, "source": source, "key_id": key, "destination": {"type": "local", "path": t.path().join("dest").join(name)}});
    // reached by another path, as with a second mount of the same folder
    let id = app.ok("POST", "/api/jobs", Some(job("docker", &link)))["job"]["id"].as_str().unwrap().to_string();
    app.ok("POST", &format!("/api/jobs/{id}/run"), None);
    assert_eq!(app.last_run()["status"], "success");
    let target = t.path().join("restored");
    app.ok("POST", &format!("/api/jobs/{id}/restore"), Some(json!({"snapshot": "latest", "target": target})));
    assert_eq!(app.last_run()["status"], "success");
    assert!(target.join("other/file.txt").exists() && target.join("other/keys/mine.txt").exists() && target.join("data").exists());
    assert!(!target.join("data/keys").exists(), "the keys are not in the backup");

    let id = app.ok("POST", "/api/jobs", Some(job("keys", &link.join("data/keys"))))["job"]["id"].as_str().unwrap().to_string();
    app.ok("POST", &format!("/api/jobs/{id}/run"), None);
    let r = app.last_run();
    assert_ne!(r["status"], "success");
    assert!(r["message"].as_str().unwrap().contains("own keys"), "{r}");

    // nor can a restore replace the app's own files (its password, its settings)
    for target in [data.clone(), link.join("data"), link.join("data/new/sub"), docker.join("other/../data")] {
        let e = app.err("POST", &format!("/api/jobs/{id}/restore"), Some(json!({"snapshot": "latest", "target": target, "overwrite": true})));
        assert!(e.contains("own settings"), "{target:?}: {e}");
    }
}

#[test]
fn job_lifecycle_backup_restore_check_through_the_api() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(31));
    let key = app.ok("POST", "/api/keys", Some(json!({"name": "k"})))["key"]["id"].as_str().unwrap().to_string();
    let dest = t.path().join("dest");
    let job = json!({
        "name": "Documents", "source": src, "key_id": key, "schedule": "30 2 * * *", "compression": 6,
        "destination": {"type": "local", "path": dest}, "excludes": ["*.tmp", ""]
    });
    // validation errors are explained
    let mut bad = job.clone();
    bad["source"] = json!("/no/such/folder");
    assert!(app.err("POST", "/api/jobs", Some(bad)).contains("does not exist"));
    let mut bad = job.clone();
    bad["schedule"] = json!("tous les jours");
    assert!(app.err("POST", "/api/jobs", Some(bad)).contains("schedule"));
    let id = app.ok("POST", "/api/jobs", Some(job.clone()))["job"]["id"].as_str().unwrap().to_string();
    assert!(app.err("POST", "/api/jobs", Some(job.clone())).contains("name"), "duplicate names refused");
    assert!(app.err("DELETE", &format!("/api/keys/{key}"), None).contains("used"), "a key in use cannot be deleted");

    let s = app.ok("GET", "/api/settings", None);
    assert!(s["jobs"][0]["next_run"].is_string());
    assert!(!s["jobs"][0]["schedule_text"].as_str().unwrap().is_empty());

    // destination test, then a backup
    let tst = app.ok("POST", "/api/destinations/test", Some(json!({"destination": {"type": "local", "path": dest}})));
    assert_eq!(tst["existing_backup"], false);
    app.ok("POST", &format!("/api/jobs/{id}/run"), None);
    let run = app.last_run();
    assert_eq!(run["status"], "success", "{run}");
    assert_eq!(run["kind"], "backup");
    assert!(run["snapshot"].is_string());
    let tst = app.ok("POST", "/api/destinations/test", Some(json!({"destination": {"type": "local", "path": dest}})));
    assert_eq!(tst["existing_backup"], true);

    // second run: incremental
    app.ok("POST", &format!("/api/jobs/{id}/run"), None);
    let run2 = app.last_run();
    assert_eq!(run2["details"]["files_unchanged"], run2["details"]["files"]);

    let snaps = app.ok("GET", &format!("/api/jobs/{id}/snapshots"), None)["snapshots"].as_array().unwrap().clone();
    assert_eq!(snaps.len(), 2);
    let name = snaps[0]["name"].as_str().unwrap().to_string();
    // browse the snapshot
    let root = app.ok("GET", &format!("/api/jobs/{id}/snapshots/{name}/ls"), None);
    let names: Vec<&str> = root["entries"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"docs") && names.contains(&"big") && names.contains(&"empty.txt"));
    let docs = app.ok("GET", &format!("/api/jobs/{id}/snapshots/{name}/ls?path=docs"), None);
    assert!(docs["entries"].as_array().unwrap().iter().any(|e| e["name"] == "readme.md"));

    // restore all, then a part
    let target = t.path().join("restore/all");
    assert!(app.err("POST", &format!("/api/jobs/{id}/restore"), Some(json!({"snapshot": name, "target": "relative/path"}))).contains("absolute"));
    assert!(app.err("POST", &format!("/api/jobs/{id}/restore"), Some(json!({"snapshot": name, "target": src}))).contains("overwrite"));
    app.ok("POST", &format!("/api/jobs/{id}/restore"), Some(json!({"snapshot": name, "target": target})));
    let r = app.last_run();
    assert_eq!(r["status"], "success", "{r}");
    assert_same_tree(&src, &target);
    let part = t.path().join("restore/part");
    app.ok("POST", &format!("/api/jobs/{id}/restore"), Some(json!({"snapshot": "latest", "target": part, "include": ["docs"]})));
    assert_eq!(app.last_run()["status"], "success");
    assert!(part.join("docs/readme.md").exists() && !part.join("big").exists());
    // the same restore again: nothing to do, nothing downloaded
    app.ok("POST", &format!("/api/jobs/{id}/restore"), Some(json!({"snapshot": name, "target": target})));
    let r = app.last_run();
    assert_eq!(r["status"], "success", "{r}");
    assert_eq!(r["details"]["downloaded_bytes"], 0);
    // a folder holding different files is refused with a clear message
    std::fs::write(target.join("docs/readme.md"), b"changed").unwrap();
    app.ok("POST", &format!("/api/jobs/{id}/restore"), Some(json!({"snapshot": name, "target": target})));
    let r = app.last_run();
    assert_eq!(r["status"], "failed");
    assert!(r["message"].as_str().unwrap().contains("docs/readme.md"), "{r}");
    assert_eq!(std::fs::read(target.join("docs/readme.md")).unwrap(), b"changed", "nothing replaced without overwrite");

    // checks
    app.ok("POST", &format!("/api/jobs/{id}/check"), Some(json!({"deep": true})));
    let c = app.last_run();
    assert_eq!(c["status"], "success", "{c}");

    // edit, then delete the job: the backup itself stays at the destination
    let mut edited = job.clone();
    edited["name"] = json!("Docs");
    edited["schedule"] = json!("");
    app.ok("PUT", &format!("/api/jobs/{id}"), Some(edited));
    assert_eq!(app.store.job(&id).unwrap().name, "Docs");
    app.ok("DELETE", &format!("/api/jobs/{id}"), None);
    assert!(app.store.get().jobs.is_empty());
    assert!(dest.join("config").exists());
}

#[test]
fn cancel_a_running_backup() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    let src = t.path().join("src");
    let mut rng = Rng::new(32);
    for i in 0..40 {
        write(&src, &format!("f{i}.bin"), &rng.bytes(1_000_000));
    }
    let key = app.ok("POST", "/api/keys", Some(json!({})))["key"]["id"].as_str().unwrap().to_string();
    let id = app.ok(
        "POST",
        "/api/jobs",
        Some(json!({"name": "big", "source": src, "key_id": key, "destination": {"type": "local", "path": t.path().join("dest")}})),
    )["job"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let task = app.ok("POST", &format!("/api/jobs/{id}/run"), None)["task"].as_u64().unwrap();
    assert!(app.err("POST", &format!("/api/jobs/{id}/run"), None).contains("already"), "no duplicate backup");
    app.ok("POST", &format!("/api/tasks/{task}/cancel"), None);
    let r = app.last_run();
    assert!(r["status"] == "cancelled" || r["status"] == "success", "{r}");
    // the next backup completes
    app.ok("POST", &format!("/api/jobs/{id}/run"), None);
    assert_eq!(app.last_run()["status"], "success");
}

#[test]
fn scheduler_runs_due_jobs_once_and_catches_up_after_downtime() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    let src = t.path().join("src");
    write(&src, "a.txt", b"hello");
    let key = app.ok("POST", "/api/keys", Some(json!({})))["key"]["id"].as_str().unwrap().to_string();
    let id = app.ok(
        "POST",
        "/api/jobs",
        Some(
            json!({"name": "nightly", "source": src, "key_id": key, "schedule": "0 3 * * *", "destination": {"type": "local", "path": t.path().join("dest")}}),
        ),
    )["job"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let at = |d: u32, h: u32, m: u32| Local.with_ymd_and_hms(2026, 12, d, h, m, 0).unwrap();
    // first look: only remembers "now"
    schedule::tick(&app.store, &app.runner, at(7, 1, 0));
    app.runner.wait_idle();
    assert!(app.runner.history().is_empty());
    schedule::tick(&app.store, &app.runner, at(7, 2, 59));
    app.runner.wait_idle();
    assert!(app.runner.history().is_empty());
    schedule::tick(&app.store, &app.runner, at(7, 3, 0));
    app.runner.wait_idle();
    assert_eq!(app.runner.history().len(), 1);
    assert_eq!(app.runner.history()[0].trigger, "schedule");
    schedule::tick(&app.store, &app.runner, at(7, 3, 0));
    schedule::tick(&app.store, &app.runner, at(7, 18, 0));
    app.runner.wait_idle();
    assert_eq!(app.runner.history().len(), 1, "once per occurrence");
    // the NAS was off for three days: one catch-up run, not three
    schedule::tick(&app.store, &app.runner, at(10, 21, 0));
    app.runner.wait_idle();
    assert_eq!(app.runner.history().len(), 2);
    // a disabled job does not run
    let mut j = app.store.job(&id).unwrap();
    j.enabled = false;
    app.store
        .update(|s| {
            s.jobs[0] = j;
            Ok(())
        })
        .unwrap();
    schedule::tick(&app.store, &app.runner, at(12, 4, 0));
    app.runner.wait_idle();
    assert_eq!(app.runner.history().len(), 2);
    // the schedule state survives a restart
    let saved: Value = serde_json::from_slice(&std::fs::read(t.path().join("data/schedule.json")).unwrap()).unwrap();
    assert!(saved.get(&id).is_some());
    // history survives a restart too
    let again = Runner::new(app.store.clone());
    assert_eq!(again.history().len(), 2);
}

#[test]
fn pcloud_account_and_backup_through_the_api() {
    let (fake, api) = fake_pcloud::start();
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    assert!(
        app.err("POST", "/api/accounts/pcloud", Some(json!({"region": api, "username": fake_pcloud::USER, "password": "wrong"})))
            .contains("wrong e-mail or password")
    );
    let acc = app.ok("POST", "/api/accounts/pcloud", Some(json!({"region": api, "username": fake_pcloud::USER, "password": fake_pcloud::PASSWORD})));
    assert_eq!(acc["account"]["email"], fake_pcloud::USER);
    let acc_id = acc["account"]["id"].as_str().unwrap().to_string();
    // the password is never stored, the token never shown
    let saved = std::fs::read_to_string(t.path().join("data/settings.json")).unwrap();
    assert!(!saved.contains(fake_pcloud::PASSWORD));
    assert!(!app.ok("GET", "/api/settings", None).to_string().contains(fake_pcloud::TOKEN));

    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(33));
    let key = app.ok("POST", "/api/keys", Some(json!({})))["key"]["id"].as_str().unwrap().to_string();
    let dest = json!({"type": "pcloud", "account_id": acc_id, "folder": "Backupator/NAS"});
    app.ok("POST", "/api/destinations/test", Some(json!({"destination": dest})));
    let id =
        app.ok("POST", "/api/jobs", Some(json!({"name": "nas", "source": src, "key_id": key, "destination": dest})))["job"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        app.store.job(&id).unwrap().destination,
        backupator::app::store::Destination::Pcloud { account_id: acc_id.clone(), folder: "/Backupator/NAS".into() }
    );
    assert!(app.err("DELETE", &format!("/api/accounts/{acc_id}"), None).contains("used"));
    app.ok("POST", &format!("/api/jobs/{id}/run"), None);
    assert_eq!(app.last_run()["status"], "success");
    assert!(fake.files.lock().unwrap().keys().any(|k| k.starts_with("/Backupator/NAS/packs/")));
    let target = t.path().join("restored");
    app.ok("POST", &format!("/api/jobs/{id}/restore"), Some(json!({"snapshot": "latest", "target": target})));
    assert_eq!(app.last_run()["status"], "success");
    assert_same_tree(&src, &target);
}

#[test]
fn pcloud_account_with_two_factor_authentication() {
    let (f, api) = fake_pcloud::start();
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    let r = app.ok(
        "POST",
        "/api/accounts/pcloud",
        Some(json!({"region": api, "username": fake_pcloud::TFA_USER, "password": fake_pcloud::PASSWORD, "name": "perso"})),
    );
    let ch = r["tfa"]["challenge"].as_str().unwrap().to_string();
    assert_eq!(r["tfa"]["method"], "sent");
    // no pCloud app to notify: the code was sent by SMS right away, and the number is shown masked
    assert_eq!(r["tfa"]["phone"], "+33 6*****78");
    assert_eq!(f.sms_sent.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(app.ok("GET", "/api/settings", None)["accounts"].as_array().unwrap().is_empty(), "nothing saved before the code");
    // wrong code: refused, can try again
    assert!(app.err("POST", "/api/accounts/pcloud/tfa", Some(json!({"challenge": ch, "code": "000000"}))).contains("incorrect security code"));
    // send again, by SMS
    assert_eq!(app.ok("POST", "/api/accounts/pcloud/tfa/send", Some(json!({"challenge": ch, "via": "sms"})))["phone"], "+33 6*****78");
    assert!(app.err("POST", "/api/accounts/pcloud/tfa/send", Some(json!({"challenge": ch, "via": "pigeon"}))).contains("via"));
    let acc = app.ok("POST", "/api/accounts/pcloud/tfa", Some(json!({"challenge": ch, "code": fake_pcloud::TFA_CODE})));
    assert_eq!(acc["account"]["name"], "perso");
    assert_eq!(app.ok("GET", "/api/settings", None)["accounts"].as_array().unwrap().len(), 1);
    // the challenge is used up; unknown challenges are explained
    assert!(app.err("POST", "/api/accounts/pcloud/tfa", Some(json!({"challenge": ch, "code": fake_pcloud::TFA_CODE}))).contains("expired"));
    // recovery code path
    let ch2 = app.ok("POST", "/api/accounts/pcloud", Some(json!({"region": api, "username": fake_pcloud::TFA_USER, "password": fake_pcloud::PASSWORD})))["tfa"]
        ["challenge"]
        .as_str()
        .unwrap()
        .to_string();
    app.ok("POST", "/api/accounts/pcloud/tfa", Some(json!({"challenge": ch2, "code": fake_pcloud::TFA_RECOVERY, "recovery": true})));
    assert_eq!(app.ok("GET", "/api/settings", None)["accounts"].as_array().unwrap().len(), 2);
    let saved = std::fs::read_to_string(t.path().join("data/settings.json")).unwrap();
    assert!(!saved.contains(fake_pcloud::PASSWORD) && !saved.contains("tfa-login-token"));
}

#[test]
fn google_drive_account_and_backup_through_the_api() {
    use common::fake_gdrive;
    let (fake, api) = fake_gdrive::start();
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    let start_login = |id: &str| json!({"api": api, "client_id": id, "client_secret": fake_gdrive::CLIENT_SECRET, "name": "Drive perso"});
    assert!(app.err("POST", "/api/accounts/gdrive", Some(start_login("unknown"))).contains("client ID"));
    assert!(app.err("POST", "/api/accounts/gdrive", Some(json!({"api": "https://evil.example", "client_id": "x", "client_secret": "y"}))).contains("unknown"));
    let r = app.ok("POST", "/api/accounts/gdrive", Some(start_login(fake_gdrive::CLIENT_ID)));
    assert_eq!(r["login"]["user_code"], fake_gdrive::USER_CODE);
    let login = r["login"]["id"].as_str().unwrap().to_string();
    assert_eq!(app.ok("POST", "/api/accounts/gdrive/poll", Some(json!({"login": login})))["waiting"], true);
    fake.approved.store(true, std::sync::atomic::Ordering::SeqCst);
    let acc = app.ok("POST", "/api/accounts/gdrive/poll", Some(json!({"login": login})));
    assert_eq!(acc["account"]["provider"], "gdrive");
    assert_eq!(acc["account"]["name"], "Drive perso");
    assert_eq!(acc["account"]["email"], fake_gdrive::EMAIL);
    assert!(app.err("POST", "/api/accounts/gdrive/poll", Some(json!({"login": login}))).contains("expired"), "used up");
    let acc_id = acc["account"]["id"].as_str().unwrap().to_string();
    // the secrets never come back through the API
    let settings = app.ok("GET", "/api/settings", None).to_string();
    assert!(!settings.contains(fake_gdrive::REFRESH) && !settings.contains(fake_gdrive::CLIENT_SECRET));

    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(34));
    let key = app.ok("POST", "/api/keys", Some(json!({})))["key"]["id"].as_str().unwrap().to_string();
    // a pCloud destination cannot use a Google account
    let wrong = json!({"type": "pcloud", "account_id": acc_id, "folder": "B"});
    assert!(app.err("POST", "/api/jobs", Some(json!({"name": "x", "source": src, "key_id": key, "destination": wrong}))).contains("pCloud account"));
    let dest = json!({"type": "gdrive", "account_id": acc_id, "folder": "Backupator/NAS/"});
    app.ok("POST", "/api/destinations/test", Some(json!({"destination": dest})));
    let id =
        app.ok("POST", "/api/jobs", Some(json!({"name": "nas", "source": src, "key_id": key, "destination": dest})))["job"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        app.store.job(&id).unwrap().destination,
        backupator::app::store::Destination::Gdrive { account_id: acc_id.clone(), folder: "/Backupator/NAS".into() }
    );
    assert!(app.err("DELETE", &format!("/api/accounts/{acc_id}"), None).contains("used"));
    app.ok("POST", &format!("/api/jobs/{id}/run"), None);
    assert_eq!(app.last_run()["status"], "success");
    assert!(fake.file_count() > 3);
    let target = t.path().join("restored");
    app.ok("POST", &format!("/api/jobs/{id}/restore"), Some(json!({"snapshot": "latest", "target": target})));
    let run = app.last_run();
    assert_eq!(run["status"], "success", "{run}");
    assert_same_tree(&src, &target);
    app.ok("POST", &format!("/api/jobs/{id}/check"), Some(json!({"deep": true})));
    assert_eq!(app.last_run()["status"], "success");
}

#[test]
fn browse_folders() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    std::fs::create_dir_all(t.path().join("x/sub1")).unwrap();
    std::fs::create_dir_all(t.path().join("x/sub2")).unwrap();
    write(&t.path().join("x"), "file.txt", b"f");
    let v = app.ok("GET", &format!("/api/browse?path={}", t.path().join("x").display()), None);
    assert_eq!(v["dirs"], json!(["sub1", "sub2"]));
    assert!(app.err("GET", "/api/browse?path=relative", None).contains("absolute"));
}

/// Proton Drive goes through rclone: the account's session file is replaced here by an rclone remote on a local
/// folder (no Proton account in tests); everything else is the real path: jobs, backup, restore, check, removal.
#[test]
fn proton_drive_account_and_backup_through_the_api() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    assert!(app.err("POST", "/api/accounts/proton", Some(json!({"username": "", "password": "x"}))).contains("e-mail and the password"));
    assert!(app.err("POST", "/api/accounts/proton", Some(json!({"username": "me@proton.me", "password": ""}))).contains("e-mail and the password"));

    let store_dir = t.path().join("proton-store");
    std::fs::create_dir_all(&store_dir).unwrap();
    let acc_id = "a1b2c3d4e5f6".to_string();
    let config = app.store.proton_config(&acc_id).unwrap();
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(&config, format!("[proton]\ntype = alias\nremote = {}\n", store_dir.display())).unwrap();
    assert!(app.store.proton_config("../x").is_err());
    app.store
        .update(|s| {
            s.accounts.push(backupator::app::store::Account {
                id: acc_id.clone(),
                name: "Proton".into(),
                provider: backupator::app::store::Provider::Proton,
                api: "rclone".into(),
                token: String::new(),
                token_kind: Default::default(),
                email: "me@proton.me".into(),
                added: "2026-12-13T00:00:00Z".into(),
                client_id: String::new(),
                client_secret: String::new(),
            });
            Ok(())
        })
        .unwrap();
    let settings = app.ok("GET", "/api/settings", None);
    assert_eq!(settings["accounts"][0]["provider"], "proton");

    let src = t.path().join("src");
    edge_case_tree(&src, &mut Rng::new(35));
    let key = app.ok("POST", "/api/keys", Some(json!({})))["key"]["id"].as_str().unwrap().to_string();
    let wrong = json!({"type": "gdrive", "account_id": acc_id, "folder": "B"});
    assert!(app.err("POST", "/api/jobs", Some(json!({"name": "x", "source": src, "key_id": key, "destination": wrong}))).contains("Google Drive account"));
    let dest = json!({"type": "proton", "account_id": acc_id, "folder": "Backupator/NAS/"});
    app.ok("POST", "/api/destinations/test", Some(json!({"destination": dest})));
    let id =
        app.ok("POST", "/api/jobs", Some(json!({"name": "nas", "source": src, "key_id": key, "destination": dest})))["job"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        app.store.job(&id).unwrap().destination,
        backupator::app::store::Destination::Proton { account_id: acc_id.clone(), folder: "/Backupator/NAS".into() }
    );
    app.ok("POST", &format!("/api/jobs/{id}/run"), None);
    assert_eq!(app.last_run()["status"], "success");
    assert!(store_dir.join("Backupator/NAS").read_dir().unwrap().count() >= 3);
    let target = t.path().join("restored");
    app.ok("POST", &format!("/api/jobs/{id}/restore"), Some(json!({"snapshot": "latest", "target": target})));
    assert_eq!(app.last_run()["status"], "success");
    assert_same_tree(&src, &target);
    app.ok("POST", &format!("/api/jobs/{id}/check"), Some(json!({"deep": true})));
    assert_eq!(app.last_run()["status"], "success");

    // removing the account erases its session (once no job uses it)
    assert!(app.err("DELETE", &format!("/api/accounts/{acc_id}"), None).contains("used"));
    app.ok("DELETE", &format!("/api/jobs/{id}"), None);
    app.ok("DELETE", &format!("/api/accounts/{acc_id}"), None);
    assert!(!config.exists());
}

#[test]
fn browse_and_create_folders_of_an_account() {
    let (_fake, api) = fake_pcloud::start();
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    let acc = app.ok("POST", "/api/accounts/pcloud", Some(json!({"region": api, "username": fake_pcloud::USER, "password": fake_pcloud::PASSWORD})));
    let id = acc["account"]["id"].as_str().unwrap().to_string();
    let root = app.ok("GET", &format!("/api/accounts/{id}/folders"), None);
    assert_eq!(root["path"], "/");
    assert_eq!(root["parent"], Value::Null);
    let missing = app.ok("GET", &format!("/api/accounts/{id}/folders?path=%2FBackupator%2FPhotos"), None);
    assert_eq!(missing["exists"], false);
    assert_eq!(missing["parent"], "/Backupator");
    let made = app.ok("POST", &format!("/api/accounts/{id}/folders"), Some(json!({"path": "/Backupator/Photos"})));
    assert_eq!(made["exists"], true);
    assert_eq!(made["has_backup"], false);
    assert_eq!(app.ok("GET", &format!("/api/accounts/{id}/folders?path=Backupator"), None)["dirs"], json!(["Photos"]));
    assert!(app.err("POST", &format!("/api/accounts/{id}/folders"), Some(json!({"path": "/"}))).contains("name"));
    assert!(app.err("POST", &format!("/api/accounts/{id}/folders"), Some(json!({"path": "/a/../b"}))).contains("invalid"));
    assert!(app.err("GET", "/api/accounts/nope/folders", None).contains("not found"));
}

/// A backup can be saved while being prepared, even incomplete: nothing runs (by hand or on schedule)
/// until it is started, and starting checks everything, activates it and makes a first backup.
#[test]
fn prepare_a_backup_then_start_it() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"), None);
    // almost nothing filled in: no name, no folder, no account, no key
    let job = app.ok("POST", "/api/jobs", Some(json!({"draft": true, "destination": {"type": "pcloud"}, "schedule": "0 3 * * *"})))["job"].clone();
    let id = job["id"].as_str().unwrap().to_string();
    assert_eq!(job["name"], "Nouvelle sauvegarde", "a name is given when none was typed");
    assert_eq!(job["draft"], true);
    let second = app.ok("POST", "/api/jobs", Some(json!({"draft": true, "destination": {"type": "local"}})))["job"].clone();
    assert_eq!(second["name"], "Nouvelle sauvegarde 2");
    app.ok("DELETE", &format!("/api/jobs/{}", second["id"].as_str().unwrap()), None);
    // without draft, an incomplete backup is still refused
    assert!(!app.err("POST", "/api/jobs", Some(json!({"name": "x", "destination": {"type": "pcloud"}}))).is_empty());

    let view = |app: &App| app.ok("GET", "/api/settings", None)["jobs"].as_array().unwrap().iter().find(|j| j["job"]["id"] == id).unwrap().clone();
    let v = view(&app);
    assert_eq!(v["missing"], json!(["source", "destination", "key"]));
    assert!(v["next_run"].is_null(), "not scheduled while being prepared");
    assert!(v["problem"].is_string());

    // it cannot run, by hand, on schedule, or be started while incomplete
    assert!(app.err("POST", &format!("/api/jobs/{id}/run"), None).contains("being prepared"));
    assert!(!app.err("POST", &format!("/api/jobs/{id}/start"), None).is_empty());
    assert!(app.store.job(&id).unwrap().draft, "a refused start changes nothing");
    let at = |d: u32, h: u32| Local.with_ymd_and_hms(2026, 12, d, h, 0, 0).unwrap();
    for (d, h) in [(1, 1), (1, 3), (2, 3), (5, 4)] {
        schedule::tick(&app.store, &app.runner, at(d, h));
    }
    app.runner.wait_idle();
    assert!(app.runner.history().is_empty(), "nothing ran");

    // completed bit by bit, still without starting anything
    let src = t.path().join("src");
    write(&src, "a.txt", b"hello");
    write(&src, "sub/b.txt", b"world");
    let key = app.ok("POST", "/api/keys", Some(json!({"name": "k"})))["key"]["id"].as_str().unwrap().to_string();
    let dest = t.path().join("dest");
    let full = json!({"draft": true, "name": "Photos", "source": src, "key_id": key, "schedule": "0 3 * * *", "destination": {"type": "local", "path": dest}});
    app.ok("PUT", &format!("/api/jobs/{id}"), Some(full.clone()));
    let v = view(&app);
    assert_eq!(v["missing"], json!([]));
    assert!(v["problem"].is_null());
    assert!(app.err("POST", &format!("/api/jobs/{id}/run"), None).contains("being prepared"), "saving never starts it");
    schedule::tick(&app.store, &app.runner, at(6, 4));
    app.runner.wait_idle();
    assert!(app.runner.history().is_empty());
    assert!(!dest.exists(), "nothing was written at the destination");

    // start: active, scheduled and a first backup made
    let r = app.ok("POST", &format!("/api/jobs/{id}/start"), None);
    assert!(r["task"].is_u64());
    let run = app.last_run();
    assert_eq!(run["status"], "success", "{run}");
    assert_eq!(run["trigger"], "start");
    let v = view(&app);
    assert!(v["job"].get("draft").is_none() || v["job"]["draft"] == false);
    assert!(v["next_run"].is_string());
    assert!(app.err("POST", &format!("/api/jobs/{id}/start"), None).contains("already started"));
    // the first scheduled occurrence counts from the start (no catch-up of the time it was being prepared)
    schedule::tick(&app.store, &app.runner, at(7, 2));
    app.runner.wait_idle();
    assert_eq!(app.runner.history().len(), 1);
    schedule::tick(&app.store, &app.runner, at(7, 3));
    app.runner.wait_idle();
    assert_eq!(app.runner.history().len(), 2);
    // and what it saved restores identically
    let target = t.path().join("restored");
    app.ok("POST", &format!("/api/jobs/{id}/restore"), Some(json!({"snapshot": "latest", "target": target})));
    assert_eq!(app.last_run()["status"], "success");
    assert_same_tree(&src, &target);
}
