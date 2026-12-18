//! Notifications to phones and browsers (Web Push) when a backup, restore or check ends, even when the app is closed.
//!
//! Each device subscribes from the web page; the message is encrypted for that device alone (see
//! [`crate::webpush`]) and goes through its push service (Google's for an Android phone). Sending happens on a
//! background thread: a slow or unreachable push service never delays the backups.

use super::runner::RunRecord;
use super::store::{PushDevice, Store, new_id};
use crate::webpush::{self, Message, Outcome, Subscription, Vapid};
use anyhow::{Result, anyhow, ensure};
use serde_json::json;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// The VAPID contact: the project page (no personal address is sent to the push services).
pub const CONTACT: &str = "https://github.com/ferrandj/backupator";
/// Attempts per message when the push service is busy or unreachable.
const ATTEMPTS: u32 = 3;

pub struct Notifier {
    store: Arc<Store>,
    vapid: Mutex<Option<Arc<Vapid>>>,
    agent: ureq::Agent,
    endpoint_rule: fn(&str) -> Result<()>,
    retry_delay: Duration,
    in_flight: Mutex<usize>,
    idle: Condvar,
}

impl Notifier {
    pub fn new(store: Arc<Store>) -> Arc<Self> {
        Self::custom(store, webpush::check_endpoint, Duration::from_secs(5))
    }

    /// With another rule for acceptable endpoints and another delay between attempts (tests use a local fake push
    /// service).
    pub fn custom(store: Arc<Store>, endpoint_rule: fn(&str) -> Result<()>, retry_delay: Duration) -> Arc<Self> {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(20)))
            .max_redirects(0)
            .user_agent("Backupator")
            .build()
            .new_agent();
        Arc::new(Notifier { store, vapid: Mutex::new(None), agent, endpoint_rule, retry_delay, in_flight: Mutex::new(0), idle: Condvar::new() })
    }

    fn vapid(&self) -> Result<Arc<Vapid>> {
        let mut g = self.vapid.lock().unwrap();
        if g.is_none() {
            *g = Some(Arc::new(self.store.vapid()?));
        }
        Ok(g.as_ref().unwrap().clone())
    }

    /// The `applicationServerKey` browsers subscribe with.
    pub fn public_key(&self) -> Result<String> {
        Ok(self.vapid()?.public_key_b64())
    }

    /// Adds a device, or refreshes it when it subscribes again (same endpoint): its settings are kept.
    pub fn subscribe(&self, endpoint: &str, p256dh: &str, auth: &str, name: &str) -> Result<PushDevice> {
        let endpoint = endpoint.trim();
        (self.endpoint_rule)(endpoint)?;
        let (key, secret) = (webpush::unb64(p256dh)?, webpush::unb64(auth)?);
        webpush::check_keys(&key, &secret)?;
        let name: String = name.trim().chars().filter(|c| !c.is_control()).take(60).collect();
        let name = if name.is_empty() { "Appareil".to_string() } else { name };
        self.store.update(|s| {
            if let Some(d) = s.push_devices.iter_mut().find(|d| d.endpoint == endpoint) {
                d.p256dh = webpush::b64(&key);
                d.auth = webpush::b64(&secret);
                d.name = name.clone();
                d.last_error.clear();
                return Ok(d.clone());
            }
            ensure!(s.push_devices.len() < 50, "too many devices: remove some first");
            let d = PushDevice {
                id: new_id(),
                name: name.clone(),
                created: chrono::Local::now().to_rfc3339(),
                endpoint: endpoint.to_string(),
                p256dh: webpush::b64(&key),
                auth: webpush::b64(&secret),
                on_success: true,
                on_failure: true,
                last_ok: String::new(),
                last_error: String::new(),
            };
            s.push_devices.push(d.clone());
            Ok(d)
        })
    }

    /// Called when a task ends: notifies, in the background, the devices that want this kind of result.
    pub fn run_finished(self: &Arc<Self>, rec: &RunRecord) {
        // cancelled by the user, or interrupted by a stop of the app (it resumes by itself): nothing to report
        if rec.status == "cancelled" || rec.status == "interrupted" {
            return;
        }
        let failure = rec.status != "success";
        let devices: Vec<PushDevice> = self.store.get().push_devices.into_iter().filter(|d| if failure { d.on_failure } else { d.on_success }).collect();
        if devices.is_empty() {
            return;
        }
        let payload = payload_for(rec);
        *self.in_flight.lock().unwrap() += 1;
        let me = self.clone();
        let spawned = std::thread::Builder::new().name("notify".into()).spawn(move || {
            for d in &devices {
                if let Err(e) = me.deliver(d, &payload) {
                    crate::log::warn(&format!("notification to \"{}\" not delivered: {e}", d.name));
                }
            }
            me.done();
        });
        if spawned.is_err() {
            self.done();
        }
    }

    fn done(&self) {
        let mut n = self.in_flight.lock().unwrap();
        *n -= 1;
        self.idle.notify_all();
    }

    /// Waits until every notification being sent has been dealt with (tests).
    pub fn wait_idle(&self) {
        let mut n = self.in_flight.lock().unwrap();
        while *n > 0 {
            n = self.idle.wait(n).unwrap();
        }
    }

    /// Sends a test notification to one device (or all of them), and says how it went for each.
    pub fn send_test(&self, id: Option<&str>) -> Result<Vec<(PushDevice, Result<(), String>)>> {
        let devices: Vec<PushDevice> = self.store.get().push_devices.into_iter().filter(|d| id.is_none_or(|id| d.id == id)).collect();
        ensure!(!devices.is_empty(), if id.is_some() { "device not found" } else { "no device receives notifications yet" });
        let payload = json!({
            "title": "🔔 Backupator",
            "body": "Notification de test : ce téléphone recevra les résultats des sauvegardes.",
            "tag": "test",
            "url": "/",
            "status": "success",
        })
        .to_string()
        .into_bytes();
        Ok(devices
            .into_iter()
            .map(|d| {
                let r = self.deliver(&d, &payload).map_err(|e| format!("{e:#}"));
                (d, r)
            })
            .collect())
    }

    /// Sends to one device, trying again while the push service is busy; records the result on the device.
    fn deliver(&self, d: &PushDevice, payload: &[u8]) -> Result<()> {
        let result = (|| -> Result<Outcome> {
            (self.endpoint_rule)(&d.endpoint)?;
            let vapid = self.vapid()?;
            let (key, secret) = (webpush::unb64(&d.p256dh)?, webpush::unb64(&d.auth)?);
            let sub = Subscription { endpoint: &d.endpoint, p256dh: &key, auth: &secret };
            let msg = Message { payload, ttl: 24 * 3600, urgency: "high" };
            let mut attempt = 1;
            loop {
                let out = webpush::send(&self.agent, &vapid, CONTACT, &sub, &msg)?;
                match out {
                    Outcome::Retry(after) if attempt < ATTEMPTS => {
                        let wait = after.unwrap_or(self.retry_delay * attempt).min(Duration::from_secs(60));
                        std::thread::sleep(wait);
                        attempt += 1;
                    }
                    other => return Ok(other),
                }
            }
        })();
        let now = chrono::Local::now().to_rfc3339();
        let (outcome, error) = match result {
            Ok(Outcome::Delivered) => (Some(Outcome::Delivered), None),
            Ok(Outcome::Gone) => (Some(Outcome::Gone), Some("the device no longer accepts notifications: it was removed".to_string())),
            Ok(Outcome::Retry(_)) => (None, Some("the push service did not answer, try again later".to_string())),
            Ok(Outcome::Rejected(why)) => (None, Some(format!("refused by the push service ({why})"))),
            Err(e) => (None, Some(format!("{e:#}"))),
        };
        let _ = self.store.update(|s| {
            if outcome == Some(Outcome::Gone) {
                s.push_devices.retain(|x| x.id != d.id);
            } else if let Some(x) = s.push_devices.iter_mut().find(|x| x.id == d.id) {
                match &error {
                    None => {
                        x.last_ok = now.clone();
                        x.last_error.clear();
                    }
                    Some(e) => x.last_error = format!("{now} {e}"),
                }
            }
            Ok(())
        });
        match error {
            None => Ok(()),
            Some(e) => Err(anyhow!(e)),
        }
    }
}

fn cut(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n - 1).collect::<String>()) }
}

/// What the phone shows: no secret, no path of the NAS beyond what the history already says.
pub fn payload_for(rec: &RunRecord) -> Vec<u8> {
    let job = cut(&rec.job_name, 80);
    let title = match (rec.kind.as_str(), rec.status.as_str()) {
        ("backup", "success") => format!("✅ Sauvegarde réussie : {job}"),
        ("backup", "warning") => format!("⚠️ Sauvegarde faite, avec des avertissements : {job}"),
        ("backup", "retry") => format!("⏳ Sauvegarde interrompue, nouvel essai prévu : {job}"),
        ("backup", _) => format!("❌ Échec de la sauvegarde : {job}"),
        ("restore", "success") => format!("✅ Restauration terminée : {job}"),
        ("restore", "warning") => format!("⚠️ Restauration terminée, avec des avertissements : {job}"),
        ("restore", _) => format!("❌ Échec de la restauration : {job}"),
        (_, "success") => format!("✅ Vérification réussie : {job}"),
        (_, "warning") => format!("⚠️ Vérification : des problèmes ont été trouvés : {job}"),
        (_, _) => format!("❌ Échec de la vérification : {job}"),
    };
    let mut body = cut(&rec.message, 400);
    if !rec.warnings.is_empty() {
        let n = rec.warnings.len();
        body.push_str(&format!(" · {n} avertissement{}", if n > 1 { "s" } else { "" }));
    }
    let v = json!({
        "title": title,
        "body": body,
        "tag": format!("{}-{}", rec.job_id, rec.kind),
        "url": "/?tab=history",
        "status": rec.status,
    });
    let out = v.to_string().into_bytes();
    debug_assert!(out.len() <= webpush::MAX_PLAINTEXT);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(kind: &str, status: &str, message: &str) -> RunRecord {
        serde_json::from_value(json!({
            "id": 1, "job_id": "j1", "job_name": "Photos", "kind": kind, "trigger": "schedule",
            "started": "", "finished": "", "status": status, "message": message
        }))
        .unwrap()
    }

    #[test]
    fn messages() {
        let p: serde_json::Value = serde_json::from_slice(&payload_for(&rec("backup", "success", "3 fichiers"))).unwrap();
        assert_eq!(p["title"], "✅ Sauvegarde réussie : Photos");
        assert_eq!(p["body"], "3 fichiers");
        assert_eq!(p["url"], "/?tab=history");
        let p: serde_json::Value = serde_json::from_slice(&payload_for(&rec("backup", "failed", "pCloud unreachable"))).unwrap();
        assert_eq!(p["title"], "❌ Échec de la sauvegarde : Photos");
        let p: serde_json::Value = serde_json::from_slice(&payload_for(&rec("check", "failed", ""))).unwrap();
        assert_eq!(p["title"], "❌ Échec de la vérification : Photos");
        // long names and messages always fit in one push message
        let mut r = rec("restore", "warning", &"é".repeat(5000));
        r.job_name = "n".repeat(5000);
        r.warnings = vec!["x".repeat(10000); 300];
        assert!(payload_for(&r).len() <= webpush::MAX_PLAINTEXT);
    }
}
