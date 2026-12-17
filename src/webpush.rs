//! Web Push (RFC 8030): what Backupator needs to send a notification to a phone or a browser, even when the app is
//! closed.
//!
//! * **Payload encryption** (RFC 8291, `aes128gcm` of RFC 8188): every message is encrypted for the one device that
//!   subscribed, with a fresh P-256 key pair and a random salt. The push service (Google for Android) only relays bytes
//!   it cannot read; only the device, with the key it generated, can decrypt them.
//! * **VAPID** (RFC 8292): every request carries a short-lived ES256 token signed with Backupator's own key. The push
//!   service only delivers to a subscription made for that key, so nobody else can push to these devices.
//! * **Where messages go**: only to the HTTPS endpoints of the known push services ([`check_endpoint`]): the server never
//!   sends anything to an address of the caller's choosing.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hkdf::Hkdf;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::{PublicKey, SecretKey};
use sha2::Sha256;
use std::time::Duration;
use zeroize::Zeroizing;

/// Record size announced in the header: the whole message always fits in one record.
const RECORD_SIZE: u32 = 4096;
/// Push services accept at least 4096 bytes of body; header (86) + tag (16) + delimiter leave this for the content.
pub const MAX_PLAINTEXT: usize = 3993;

pub fn b64(data: &[u8]) -> String {
    B64.encode(data)
}

/// Base64url, with or without padding (browsers give it without, some libraries with).
pub fn unb64(s: &str) -> Result<Vec<u8>> {
    B64.decode(s.trim().trim_end_matches('=')).map_err(|_| anyhow!("invalid base64url"))
}

fn random_secret() -> SecretKey {
    loop {
        let b = Zeroizing::new(crate::crypto::random_bytes::<32>());
        if let Ok(k) = SecretKey::from_slice(&*b) {
            return k;
        }
    }
}

/// Backupator's VAPID key pair (P-256), kept in the data folder.
pub struct Vapid {
    key: SecretKey,
}

impl Vapid {
    pub fn generate() -> Self {
        Vapid { key: random_secret() }
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        Ok(Vapid { key: SecretKey::from_slice(b).map_err(|_| anyhow!("invalid VAPID key"))? })
    }
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.key.to_bytes().to_vec())
    }
    /// Uncompressed public key (65 bytes): the `applicationServerKey` of the browser's subscription.
    pub fn public_key(&self) -> Vec<u8> {
        self.key.public_key().to_sec1_bytes().to_vec()
    }
    pub fn public_key_b64(&self) -> String {
        b64(&self.public_key())
    }

    /// The `Authorization` header for one request to `endpoint` (RFC 8292): a JWT valid 12 hours.
    pub fn authorization(&self, endpoint: &str, contact: &str, now_unix: u64) -> Result<String> {
        let header = b64(br#"{"typ":"JWT","alg":"ES256"}"#);
        let claims = serde_json::json!({ "aud": audience(endpoint)?, "exp": now_unix + 12 * 3600, "sub": contact });
        let signing_input = format!("{header}.{}", b64(claims.to_string().as_bytes()));
        let sig: Signature = SigningKey::from(&self.key).sign(signing_input.as_bytes());
        Ok(format!("vapid t={signing_input}.{}, k={}", b64(&sig.to_bytes()), self.public_key_b64()))
    }
}

/// `scheme://host[:port]` of an endpoint: the audience of its VAPID token.
pub fn audience(endpoint: &str) -> Result<String> {
    let uri: ureq::http::Uri = endpoint.parse().map_err(|_| anyhow!("invalid push endpoint"))?;
    let scheme = uri.scheme_str().ok_or_else(|| anyhow!("invalid push endpoint"))?;
    let authority = uri.authority().ok_or_else(|| anyhow!("invalid push endpoint"))?;
    ensure!(!authority.as_str().contains('@'), "invalid push endpoint");
    Ok(format!("{scheme}://{authority}"))
}

/// Push services a browser may subscribe with (exact hosts, or a dot-prefixed suffix).
const PUSH_HOSTS: &[&str] = &[
    "fcm.googleapis.com",                // Chrome, Edge, Samsung Internet, Android
    "android.googleapis.com",            // older Chrome
    "updates.push.services.mozilla.com", // Firefox
    "push.services.mozilla.com",
    "web.push.apple.com", // Safari (iOS / macOS)
    ".push.apple.com",
    ".notify.windows.com", // Edge on Windows (WNS)
];

/// Accepts only an HTTPS endpoint of a known push service, so the server never posts to an address chosen by a client.
pub fn check_endpoint(endpoint: &str) -> Result<()> {
    ensure!(endpoint.len() <= 2048, "push endpoint too long");
    let uri: ureq::http::Uri = endpoint.parse().map_err(|_| anyhow!("invalid push endpoint"))?;
    ensure!(uri.scheme_str() == Some("https"), "the push endpoint must use https");
    let authority = uri.authority().ok_or_else(|| anyhow!("invalid push endpoint"))?;
    ensure!(!authority.as_str().contains('@'), "invalid push endpoint");
    ensure!(matches!(authority.port_u16(), None | Some(443)), "unexpected port in the push endpoint");
    let host = authority.host().to_ascii_lowercase();
    let known = PUSH_HOSTS.iter().any(|h| if let Some(suffix) = h.strip_prefix('.') { host.ends_with(h) && host.len() > suffix.len() + 1 } else { host == *h });
    ensure!(known, "{host} is not a known push service");
    Ok(())
}

/// Checks the keys a browser gave with its subscription: an uncompressed P-256 point and a 16-byte secret.
pub fn check_keys(p256dh: &[u8], auth: &[u8]) -> Result<()> {
    ensure!(p256dh.len() == 65 && p256dh[0] == 4, "invalid subscription key");
    PublicKey::from_sec1_bytes(p256dh).map_err(|_| anyhow!("invalid subscription key"))?;
    ensure!(auth.len() == 16, "invalid subscription secret");
    Ok(())
}

fn derive(ua_public: &[u8], as_public: &[u8], ecdh_secret: &[u8], auth: &[u8], salt: &[u8]) -> Result<(Zeroizing<[u8; 16]>, [u8; 12])> {
    let mut key_info = b"WebPush: info\0".to_vec();
    key_info.extend_from_slice(ua_public);
    key_info.extend_from_slice(as_public);
    let mut ikm = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(auth), ecdh_secret).expand(&key_info, &mut *ikm).map_err(|_| anyhow!("hkdf"))?;
    let prk = Hkdf::<Sha256>::new(Some(salt), &*ikm);
    let mut cek = Zeroizing::new([0u8; 16]);
    let mut nonce = [0u8; 12];
    prk.expand(b"Content-Encoding: aes128gcm\0", &mut *cek).map_err(|_| anyhow!("hkdf"))?;
    prk.expand(b"Content-Encoding: nonce\0", &mut nonce).map_err(|_| anyhow!("hkdf"))?;
    Ok((cek, nonce))
}

/// Encrypts a message for one subscription (RFC 8291).
pub fn encrypt(ua_public: &[u8], auth: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    encrypt_with(ua_public, auth, plaintext, &random_secret(), crate::crypto::random_bytes::<16>())
}

fn encrypt_with(ua_public: &[u8], auth: &[u8], plaintext: &[u8], as_secret: &SecretKey, salt: [u8; 16]) -> Result<Vec<u8>> {
    ensure!(plaintext.len() <= MAX_PLAINTEXT, "notification too large");
    check_keys(ua_public, auth)?;
    let ua = PublicKey::from_sec1_bytes(ua_public).map_err(|_| anyhow!("invalid subscription key"))?;
    let as_public = as_secret.public_key().to_sec1_bytes();
    let shared = as_secret.diffie_hellman(&ua);
    let (cek, nonce) = derive(ua_public, &as_public, shared.raw_secret_bytes().as_slice(), auth, &salt)?;
    let mut padded = Zeroizing::new(Vec::with_capacity(plaintext.len() + 1));
    padded.extend_from_slice(plaintext);
    padded.push(2); // last (and only) record
    let ct =
        Aes128Gcm::new_from_slice(&*cek).expect("16-byte key").encrypt(&Nonce::from(nonce), padded.as_slice()).map_err(|_| anyhow!("encryption failed"))?;
    let mut out = Vec::with_capacity(86 + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    out.push(as_public.len() as u8);
    out.extend_from_slice(&as_public);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// What the device does with a message (used by the tests, which play the part of the phone).
pub fn decrypt(ua_secret: &[u8], auth: &[u8], body: &[u8]) -> Result<Vec<u8>> {
    ensure!(body.len() > 21, "message too short");
    let salt = &body[..16];
    let idlen = body[20] as usize;
    ensure!(body.len() > 21 + idlen, "message too short");
    let as_public = &body[21..21 + idlen];
    let ua_secret = SecretKey::from_slice(ua_secret).map_err(|_| anyhow!("invalid key"))?;
    let ua_public = ua_secret.public_key().to_sec1_bytes();
    let peer = PublicKey::from_sec1_bytes(as_public).map_err(|_| anyhow!("invalid sender key"))?;
    let shared = ua_secret.diffie_hellman(&peer);
    let (cek, nonce) = derive(&ua_public, as_public, shared.raw_secret_bytes().as_slice(), auth, salt)?;
    let mut pt = Aes128Gcm::new_from_slice(&*cek)
        .expect("16-byte key")
        .decrypt(&Nonce::from(nonce), &body[21 + idlen..])
        .map_err(|_| anyhow!("message cannot be decrypted"))?;
    let last = pt.iter().rposition(|&b| b != 0).ok_or_else(|| anyhow!("no padding delimiter"))?;
    ensure!(pt[last] == 2, "unexpected padding delimiter");
    pt.truncate(last);
    Ok(pt)
}

/// One subscription, as the browser gave it.
pub struct Subscription<'a> {
    pub endpoint: &'a str,
    pub p256dh: &'a [u8],
    pub auth: &'a [u8],
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Delivered,
    /// The subscription no longer exists (the app was uninstalled, notifications were turned off…): forget it.
    Gone,
    /// The push service is busy or failing: try again later (after the delay it asked for, if any).
    Retry(Option<Duration>),
    /// Refused for good (wrong key, message too large…).
    Rejected(String),
}

pub struct Message<'a> {
    pub payload: &'a [u8],
    /// How long the push service keeps it while the device is offline.
    pub ttl: u32,
    /// very-low, low, normal or high (high wakes an Android phone right away).
    pub urgency: &'a str,
}

/// Sends one message. Network errors become [`Outcome::Retry`].
pub fn send(agent: &ureq::Agent, vapid: &Vapid, contact: &str, sub: &Subscription, msg: &Message) -> Result<Outcome> {
    let body = encrypt(sub.p256dh, sub.auth, msg.payload)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).context("clock")?.as_secs();
    let auth = vapid.authorization(sub.endpoint, contact, now)?;
    let resp = agent
        .post(sub.endpoint)
        .header("TTL", msg.ttl.to_string())
        .header("Urgency", msg.urgency)
        .header("Content-Encoding", "aes128gcm")
        .header("Content-Type", "application/octet-stream")
        .header("Authorization", auth)
        .send(&body[..]);
    let mut resp = match resp {
        Ok(r) => r,
        Err(e) => return Ok(Outcome::Retry(None)).inspect(|_| crate::log::warn(&format!("push service unreachable: {e}"))),
    };
    let status = resp.status().as_u16();
    let retry_after = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok()).map(Duration::from_secs);
    Ok(match status {
        200..=299 => Outcome::Delivered,
        404 | 410 => Outcome::Gone,
        429 | 500..=599 => Outcome::Retry(retry_after),
        _ => {
            let text = resp.body_mut().with_config().limit(2048).read_to_string().unwrap_or_default();
            let text: String = text.chars().filter(|c| !c.is_control()).take(200).collect();
            Outcome::Rejected(if text.is_empty() { format!("HTTP {status}") } else { format!("HTTP {status}: {text}") })
        }
    })
}

/// Parses `vapid t=…, k=…` (for the tests and the fake push service).
pub fn parse_authorization(header: &str) -> Result<(String, String)> {
    let rest = header.strip_prefix("vapid ").ok_or_else(|| anyhow!("not a vapid authorization"))?;
    let (mut t, mut k) = (None, None);
    for part in rest.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("t=") {
            t = Some(v.to_string());
        } else if let Some(v) = part.strip_prefix("k=") {
            k = Some(v.to_string());
        }
    }
    match (t, k) {
        (Some(t), Some(k)) => Ok((t, k)),
        _ => bail!("incomplete vapid authorization"),
    }
}

/// Checks a VAPID token as a push service does, and returns its claims.
pub fn verify_token(token: &str, public_key_b64: &str) -> Result<serde_json::Value> {
    use p256::ecdsa::{VerifyingKey, signature::Verifier};
    let (input, sig) = token.rsplit_once('.').ok_or_else(|| anyhow!("malformed token"))?;
    let key = VerifyingKey::from_sec1_bytes(&unb64(public_key_b64)?).map_err(|_| anyhow!("invalid VAPID public key"))?;
    let sig = Signature::from_slice(&unb64(sig)?).map_err(|_| anyhow!("invalid signature"))?;
    key.verify(input.as_bytes(), &sig).map_err(|_| anyhow!("bad VAPID signature"))?;
    let claims = input.split('.').nth(1).ok_or_else(|| anyhow!("malformed token"))?;
    Ok(serde_json::from_slice(&unb64(claims)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Vec<u8> {
        unb64(&s.split_whitespace().collect::<String>()).unwrap()
    }

    /// The example of RFC 8291 (section 5 and appendix A), byte for byte.
    #[test]
    fn rfc8291_example() {
        let plaintext = b"When I grow up, I want to be a watermelon";
        let auth = d("BTBZMqHH6r4Tts7J_aSIgg");
        let ua_public = d("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcx aOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4");
        let ua_private = d("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94");
        let as_private = SecretKey::from_slice(&d("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")).unwrap();
        let salt: [u8; 16] = d("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
        let expected = d("DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml
            mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT
            pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN");
        let out = encrypt_with(&ua_public, &auth, plaintext, &as_private, salt).unwrap();
        assert_eq!(b64(&out), b64(&expected));
        assert_eq!(decrypt(&ua_private, &auth, &expected).unwrap(), plaintext);
    }

    #[test]
    fn round_trip_and_tampering() {
        let ua = random_secret();
        let ua_public = ua.public_key().to_sec1_bytes();
        let auth = crate::crypto::random_bytes::<16>();
        let msg = "✅ Sauvegarde réussie — Photos".as_bytes();
        let a = encrypt(&ua_public, &auth, msg).unwrap();
        let b = encrypt(&ua_public, &auth, msg).unwrap();
        assert_ne!(a, b, "a fresh key and salt every time");
        assert_eq!(decrypt(&ua.to_bytes(), &auth, &a).unwrap(), msg);
        let mut bad = a.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(decrypt(&ua.to_bytes(), &auth, &bad).is_err(), "authenticated");
        assert!(decrypt(&ua.to_bytes(), &[0u8; 16], &a).is_err(), "bound to the device secret");
        assert!(decrypt(&random_secret().to_bytes(), &auth, &a).is_err(), "only for this device");
        assert!(encrypt(&ua_public, &auth, &vec![b'x'; MAX_PLAINTEXT + 1]).is_err());
        assert!(encrypt(&ua_public, &auth, &vec![b'x'; MAX_PLAINTEXT]).unwrap().len() <= 4096 + 86);
    }

    #[test]
    fn vapid_token() {
        let v = Vapid::generate();
        let again = Vapid::from_bytes(&v.to_bytes()).unwrap();
        assert_eq!(again.public_key(), v.public_key());
        assert_eq!(v.public_key().len(), 65);
        let h = v.authorization("https://fcm.googleapis.com/fcm/send/abc:def", "https://example.org", 1_000_000).unwrap();
        let (t, k) = parse_authorization(&h).unwrap();
        assert_eq!(k, v.public_key_b64());
        let claims = verify_token(&t, &k).unwrap();
        assert_eq!(claims["aud"], "https://fcm.googleapis.com");
        assert_eq!(claims["exp"], 1_000_000 + 12 * 3600);
        assert_eq!(claims["sub"], "https://example.org");
        assert!(verify_token(&t, &Vapid::generate().public_key_b64()).is_err(), "signed with this key only");
        let mut forged = t.clone();
        forged.insert(40, 'x');
        assert!(verify_token(&forged, &k).is_err());
    }

    #[test]
    fn only_known_push_services() {
        for ok in [
            "https://fcm.googleapis.com/fcm/send/abc",
            "https://updates.push.services.mozilla.com/wpush/v2/x",
            "https://web.push.apple.com/QH",
            "https://api.push.apple.com/x",
            "https://wns2-par02p.notify.windows.com/w/?token=x",
            "https://FCM.googleapis.com:443/fcm/send/abc",
        ] {
            check_endpoint(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "http://fcm.googleapis.com/fcm/send/abc",
            "https://fcm.googleapis.com.evil.example/x",
            "https://evilfcm.googleapis.com/x",
            "https://push.apple.com/x",
            "https://x@fcm.googleapis.com/x",
            "https://fcm.googleapis.com:8443/x",
            "https://127.0.0.1/x",
            "https://192.168.1.1/x",
            "https://localhost/x",
            "file:///etc/passwd",
            "fcm.googleapis.com/x",
            "",
        ] {
            assert!(check_endpoint(bad).is_err(), "{bad}");
        }
        assert!(check_endpoint(&format!("https://fcm.googleapis.com/{}", "a".repeat(3000))).is_err());
    }

    #[test]
    fn subscription_keys_are_checked() {
        let k = random_secret().public_key().to_sec1_bytes();
        check_keys(&k, &[0; 16]).unwrap();
        assert!(check_keys(&k, &[0; 15]).is_err());
        assert!(check_keys(&k[..33], &[0; 16]).is_err());
        let mut off_curve = k.to_vec();
        off_curve[64] ^= 1;
        assert!(check_keys(&off_curve, &[0; 16]).is_err());
    }
}
