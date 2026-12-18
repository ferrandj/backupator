//! Notifications to phones (Web Push), end to end: a fake push service stands in for Google's, and the test plays the
//! phone: it subscribes with its own key, then decrypts what it receives and checks the VAPID signature, as a real
//! push service and a real phone do.

mod common;

use anyhow::bail;
use axum::extract::{Path as AxPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use backupator::app::push::{CONTACT, Notifier};
use backupator::app::runner::Runner;
use backupator::app::server::{AppState, router};
use backupator::app::store::Store;
use backupator::webpush;
use common::*;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct App {
    base: String,
    store: Arc<Store>,
    runner: Arc<Runner>,
    agent: ureq::Agent,
}

fn start(data: &Path) -> App {
    let store = Arc::new(Store::open(data).unwrap());
    let runner = Runner::new(store.clone());
    runner.start();
    let state = AppState::new(store.clone(), runner.clone(), "test".into(), None);
    let port = serve(router(state));
    let agent = ureq::Agent::config_builder().http_status_as_error(false).build().new_agent();
    App { base: format!("http://127.0.0.1:{port}"), store, runner, agent }
}

fn serve(r: axum::Router) -> u16 {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(l.local_addr().unwrap().port()).unwrap();
            axum::serve(l, r).await.unwrap();
        });
    });
    rx.recv().unwrap()
}

impl App {
    fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let url = format!("{}{path}", self.base);
        let resp = match method {
            "GET" => self.agent.get(&url).call(),
            "DELETE" => self.agent.delete(&url).header("X-Backupator", "1").call(),
            m => {
                let req = if m == "POST" { self.agent.post(&url) } else { self.agent.put(&url) };
                req.header("X-Backupator", "1").header("Content-Type", "application/json").send(body.unwrap_or(json!({})).to_string())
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
    /// Waits for the task and for the notifications it caused.
    fn settle(&self) {
        self.runner.wait_idle();
        self.runner.notifier().wait_idle();
    }
}

/// What the fake push service received.
#[derive(Clone)]
struct Received {
    path: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

#[derive(Clone, Default)]
struct FakePush {
    got: Arc<Mutex<Vec<Received>>>,
    /// Statuses to answer with, in order (then 201).
    answers: Arc<Mutex<VecDeque<u16>>>,
    delay: Arc<Mutex<Duration>>,
}

impl FakePush {
    fn start() -> (FakePush, u16) {
        let f = FakePush::default();
        let r = axum::Router::new()
            .route(
                "/push/{id}",
                post(|State(f): State<FakePush>, AxPath(id): AxPath<String>, headers: HeaderMap, body: axum::body::Bytes| async move {
                    let delay = *f.delay.lock().unwrap();
                    tokio::time::sleep(delay).await;
                    f.got.lock().unwrap().push(Received { path: id, headers, body: body.to_vec() });
                    let code = f.answers.lock().unwrap().pop_front().unwrap_or(201);
                    StatusCode::from_u16(code).unwrap()
                }),
            )
            .with_state(f.clone());
        let port = serve(r);
        (f, port)
    }
    fn take(&self) -> Vec<Received> {
        std::mem::take(&mut *self.got.lock().unwrap())
    }
}

/// A phone: its own key pair and secret, as a browser creates them when it subscribes.
struct Phone {
    secret: Vec<u8>,
    public: String,
    auth: String,
    auth_raw: [u8; 16],
}

impl Phone {
    fn new() -> Phone {
        let sk = loop {
            if let Ok(k) = p256::SecretKey::from_slice(&backupator::crypto::random_bytes::<32>()) {
                break k;
            }
        };
        let auth_raw = backupator::crypto::random_bytes::<16>();
        Phone { secret: sk.to_bytes().to_vec(), public: webpush::b64(&sk.public_key().to_sec1_bytes()), auth: webpush::b64(&auth_raw), auth_raw }
    }
    /// Checks what a push service checks, then decrypts as the phone does.
    fn open(&self, r: &Received, server_key: &str, audience: &str) -> Value {
        assert_eq!(r.headers["content-encoding"], "aes128gcm");
        assert_eq!(r.headers["ttl"], "86400");
        assert_eq!(r.headers["urgency"], "high");
        let (t, k) = webpush::parse_authorization(r.headers["authorization"].to_str().unwrap()).unwrap();
        assert_eq!(k, server_key, "signed with the key the phone subscribed with");
        let claims = webpush::verify_token(&t, &k).unwrap();
        assert_eq!(claims["aud"], audience);
        assert_eq!(claims["sub"], CONTACT);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let exp = claims["exp"].as_u64().unwrap();
        assert!(exp > now && exp <= now + 24 * 3600, "short-lived token");
        let plain = webpush::decrypt(&self.secret, &self.auth_raw, &r.body).expect("only this phone can read it");
        serde_json::from_slice(&plain).unwrap()
    }
}

fn local_only(endpoint: &str) -> anyhow::Result<()> {
    if endpoint.starts_with("http://127.0.0.1:") { Ok(()) } else { bail!("not the fake push service") }
}

#[test]
fn notifications_reach_the_phone_encrypted_and_signed() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"));
    let phone = Phone::new();

    // with the real rules, only the HTTPS endpoints of known push services are accepted
    let sub = |endpoint: &str, key: &str, auth: &str| json!({"endpoint": endpoint, "keys": {"p256dh": key, "auth": auth}, "name": "Pixel"});
    assert!(app.err("POST", "/api/push/devices", Some(sub("http://127.0.0.1:9/push/x", &phone.public, &phone.auth))).contains("https"));
    assert!(app.err("POST", "/api/push/devices", Some(sub("https://evil.example/push", &phone.public, &phone.auth))).contains("not a known push service"));
    assert!(!app.err("POST", "/api/push/devices", Some(sub("https://fcm.googleapis.com/fcm/send/x", "AAAA", &phone.auth))).is_empty());
    let real = app.ok("POST", "/api/push/devices", Some(sub("https://fcm.googleapis.com/fcm/send/abc:def", &phone.public, &phone.auth)));
    assert_eq!(real["device"]["service"], "Google (Android, Chrome)");
    app.ok("DELETE", &format!("/api/push/devices/{}", real["device"]["id"].as_str().unwrap()), None);

    // from here, a fake push service on this machine
    let (push, port) = FakePush::start();
    app.runner.set_notifier(Notifier::custom(app.store.clone(), local_only, Duration::from_millis(50)));
    let endpoint = format!("http://127.0.0.1:{port}/push/phone1");
    let audience = format!("http://127.0.0.1:{port}");
    let dev = app.ok("POST", "/api/push/devices", Some(sub(&endpoint, &phone.public, &phone.auth)))["device"].clone();
    let id = dev["id"].as_str().unwrap().to_string();
    assert_eq!((dev["on_success"].as_bool(), dev["on_failure"].as_bool()), (Some(true), Some(true)));
    // subscribing again (the browser renews it) keeps the same device and its settings
    app.ok("PUT", &format!("/api/push/devices/{id}"), Some(json!({"name": "Téléphone"})));
    let again = app.ok("POST", "/api/push/devices", Some(sub(&endpoint, &phone.public, &phone.auth)))["device"].clone();
    assert_eq!(again["id"], id.as_str());
    assert_eq!(app.store.get().push_devices.len(), 1);

    // the page gets the public key, never the endpoint or the device's keys
    let settings = app.ok("GET", "/api/settings", None);
    let server_key = settings["push"]["key"].as_str().unwrap().to_string();
    let text = settings.to_string();
    assert!(!text.contains("phone1") && !text.contains(&phone.auth) && !text.contains(&phone.public), "{text}");
    let mode = std::fs::metadata(t.path().join("data/vapid.key")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "the signing key is private");

    // a successful backup
    let src = t.path().join("src");
    write(&src, "a.txt", b"hello");
    let key = app.ok("POST", "/api/keys", Some(json!({"name": "k"})))["key"]["id"].as_str().unwrap().to_string();
    let job = app.ok(
        "POST",
        "/api/jobs",
        Some(json!({"name": "Docs", "source": src, "key_id": key, "destination": {"type": "local", "path": t.path().join("dest")}})),
    )["job"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    app.ok("POST", &format!("/api/jobs/{job}/run"), None);
    app.settle();
    let got = push.take();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].path, "phone1");
    let n = phone.open(&got[0], &server_key, &audience);
    assert_eq!(n["title"], "✅ Sauvegarde réussie : Docs");
    assert!(n["body"].as_str().unwrap().contains("1 fichier"), "{n}");
    assert_eq!(n["url"], "/?tab=history");
    assert!(!String::from_utf8_lossy(&got[0].body).contains("Docs"), "the push service cannot read it");
    assert!(app.store.get().push_devices[0].last_ok.len() > 10);

    // only failures wanted: a success sends nothing, a failure is sent
    app.ok("PUT", &format!("/api/push/devices/{id}"), Some(json!({"on_success": false})));
    app.ok("POST", &format!("/api/jobs/{job}/run"), None);
    app.settle();
    assert!(push.take().is_empty());
    std::fs::remove_dir_all(&src).unwrap();
    app.ok("POST", &format!("/api/jobs/{job}/run"), None);
    app.settle();
    let got = push.take();
    assert_eq!(got.len(), 1);
    let n = phone.open(&got[0], &server_key, &audience);
    assert_eq!(n["title"], "⏳ Sauvegarde interrompue, nouvel essai prévu : Docs");
    assert_eq!(n["status"], "retry");
    assert!(n["body"].as_str().unwrap().contains("Nouvel essai automatique"), "{n}");
    // the same notification slot: the final result replaces it on the phone
    assert_eq!(n["tag"], format!("{job}-backup"));
    // the last automatic attempt fails too: that is a failure
    app.runner.set_retry_delays(vec![]);
    assert!(app.runner.cancel_retry(&job));
    app.ok("POST", &format!("/api/jobs/{job}/run"), None);
    app.settle();
    let got = push.take();
    assert_eq!(got.len(), 1);
    let n = phone.open(&got[0], &server_key, &audience);
    assert_eq!(n["title"], "❌ Échec de la sauvegarde : Docs");
    assert_eq!(n["status"], "failed");

    // a busy push service: tried again
    push.answers.lock().unwrap().extend([500, 429]);
    let r = app.ok("POST", "/api/push/test", Some(json!({"device_id": id})));
    assert_eq!(r["results"][0]["ok"], true, "{r}");
    let got = push.take();
    assert_eq!(got.len(), 3);
    assert_eq!(phone.open(&got[2], &server_key, &audience)["title"], "🔔 Backupator");

    // refused: reported on the device, which is kept
    push.answers.lock().unwrap().push_back(403);
    let r = app.ok("POST", "/api/push/test", Some(json!({})));
    assert_eq!(r["results"][0]["ok"], false);
    assert!(r["results"][0]["error"].as_str().unwrap().contains("403"), "{r}");
    assert!(app.ok("GET", "/api/settings", None)["push"]["devices"][0]["last_error"].as_str().unwrap().contains("403"));
    push.take();

    // a slow push service never holds up the backups
    write(&src, "b.txt", b"again");
    app.ok("PUT", &format!("/api/push/devices/{id}"), Some(json!({"on_success": true})));
    *push.delay.lock().unwrap() = Duration::from_secs(3);
    let t0 = Instant::now();
    app.ok("POST", &format!("/api/jobs/{job}/run"), None);
    app.runner.wait_idle();
    assert!(t0.elapsed() < Duration::from_secs(2), "the backup finished without waiting for the notification");
    app.runner.notifier().wait_idle();
    assert_eq!(push.take().len(), 1);
    *push.delay.lock().unwrap() = Duration::ZERO;

    // the phone uninstalled the app: the push service says gone, the device is forgotten
    push.answers.lock().unwrap().push_back(410);
    assert_eq!(app.ok("POST", "/api/push/test", Some(json!({})))["results"][0]["ok"], false);
    assert!(app.store.get().push_devices.is_empty());
    assert!(app.err("POST", "/api/push/test", Some(json!({}))).contains("no device"));

    // the signing key survives a restart: phones subscribed earlier keep working
    let n2 = Notifier::new(app.store.clone());
    assert_eq!(n2.public_key().unwrap(), server_key);
}

#[test]
fn webapp_files_are_served() {
    let t = tempfile::tempdir().unwrap();
    let app = start(&t.path().join("data"));
    let get = |p: &str| {
        let mut r = app.agent.get(&format!("{}{p}", app.base)).call().unwrap();
        let ct = r.headers().get("content-type").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
        (r.status().as_u16(), ct, r.body_mut().with_config().limit(10 << 20).read_to_vec().unwrap())
    };
    let (s, ct, body) = get("/manifest.webmanifest");
    assert_eq!((s, ct.as_str()), (200, "application/manifest+json"));
    let m: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(m["display"], "standalone");
    for icon in m["icons"].as_array().unwrap() {
        let (s, ct, png) = get(icon["src"].as_str().unwrap());
        assert_eq!((s, ct.as_str()), (200, "image/png"));
        let size: u32 = icon["sizes"].as_str().unwrap().split('x').next().unwrap().parse().unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), size, "{}", icon["src"]);
    }
    let (s, ct, sw) = get("/sw.js");
    assert_eq!((s, ct.as_str()), (200, "text/javascript; charset=utf-8"));
    let sw = String::from_utf8(sw).unwrap();
    assert!(sw.contains("showNotification") && sw.contains("notificationclick"));
    let (s, _, _) = get("/badge.png");
    assert_eq!(s, 200);
    let (_, _, html) = get("/");
    assert!(String::from_utf8(html).unwrap().contains(r#"<link rel="manifest" href="/manifest.webmanifest" crossorigin="use-credentials">"#));
}
