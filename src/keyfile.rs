//! Key files: the text form of a [`MasterKey`], the only thing needed (with access to the storage) to restore.
//!
//! ```text
//! -----BEGIN BACKUPATOR KEY-----
//! Key-Id: 3f2a…            (informative)
//! <base64: 0x01 | 64-byte master secret | 4-byte BLAKE3 checksum>
//! -----END BACKUPATOR KEY-----
//! ```
//!
//! A key can also be exported protected by a passphrase (Argon2id + XChaCha20-Poly1305):
//! `BEGIN BACKUPATOR ENCRYPTED KEY`, payload `0x02 | m_kib u32 | t u32 | p u32 | salt 16 | nonce 24 | ciphertext 80 | checksum 4`.

use crate::crypto::{MASTER_LEN, MasterKey, random_bytes};
use anyhow::{Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

const BEGIN_PLAIN: &str = "-----BEGIN BACKUPATOR KEY-----";
const END_PLAIN: &str = "-----END BACKUPATOR KEY-----";
const BEGIN_ENC: &str = "-----BEGIN BACKUPATOR ENCRYPTED KEY-----";
const END_ENC: &str = "-----END BACKUPATOR ENCRYPTED KEY-----";

/// Argon2id cost of passphrase-protected key files (64 MiB, 3 passes): fine on a NAS, costly for an attacker.
pub const DEFAULT_KDF: KdfParams = KdfParams { m_kib: 64 * 1024, t: 3, p: 1 };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

fn checksum(data: &[u8]) -> [u8; 4] {
    blake3::hash(data).as_bytes()[..4].try_into().unwrap()
}

fn wrap(begin: &str, end: &str, key_id: &str, name: Option<&str>, payload: &[u8]) -> String {
    let b64 = STANDARD.encode(payload);
    let mut s = String::new();
    s.push_str(begin);
    s.push('\n');
    s.push_str(&format!("Key-Id: {key_id}\n"));
    if let Some(n) = name.map(|n| n.replace(['\n', '\r'], " ")).filter(|n| !n.trim().is_empty()) {
        s.push_str(&format!("Name: {}\n", n.trim()));
    }
    for line in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str(end);
    s.push('\n');
    s
}

/// Plain key file text.
pub fn export_plain(key: &MasterKey, name: Option<&str>) -> String {
    let mut p = Zeroizing::new(Vec::with_capacity(1 + MASTER_LEN + 4));
    p.push(1);
    p.extend_from_slice(key.secret());
    let c = checksum(&p);
    p.extend_from_slice(&c);
    wrap(BEGIN_PLAIN, END_PLAIN, key.key_id(), name, &p)
}

fn kdf(pass: &str, salt: &[u8], params: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    let p = argon2::Params::new(params.m_kib, params.t, params.p, Some(32)).map_err(|e| anyhow!("argon2 params: {e}"))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(pass.as_bytes(), salt, &mut *out).map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(out)
}

/// What is kept of a password that is only ever checked: `argon2id$m$t$p$salt$hash`.
pub fn hash_password(password: &str, params: KdfParams) -> Result<String> {
    let salt = random_bytes::<16>();
    let h = kdf(password, &salt, params)?;
    Ok(format!("argon2id${}${}${}${}${}", params.m_kib, params.t, params.p, hex::encode(salt), hex::encode(*h)))
}

/// Is it the password of `stored`? A damaged `stored` is an error, never a match.
pub fn verify_password(password: &str, stored: &str) -> Result<bool> {
    let bad = || anyhow!("the stored password is damaged");
    let f: Vec<&str> = stored.trim().split('$').collect();
    ensure!(f.len() == 6 && f[0] == "argon2id", bad());
    let n = |i: usize| f[i].parse::<u32>().map_err(|_| bad());
    let params = KdfParams { m_kib: n(1)?, t: n(2)?, p: n(3)? };
    ensure!(params.m_kib <= 4 * 1024 * 1024 && params.t <= 64 && params.p <= 64, bad());
    let salt = hex::decode(f[4]).map_err(|_| bad())?;
    let want = hex::decode(f[5]).map_err(|_| bad())?;
    ensure!(want.len() == 32, bad());
    let got = kdf(password, &salt, params)?;
    // comparing hashes of both values: the time taken says nothing about them
    Ok(blake3::hash(&*got) == blake3::hash(&want))
}

/// Key file text protected by a passphrase.
pub fn export_encrypted(key: &MasterKey, name: Option<&str>, passphrase: &str, params: KdfParams) -> Result<String> {
    ensure!(!passphrase.is_empty(), "empty passphrase");
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<24>();
    let k = kdf(passphrase, &salt, params)?;
    let mut head = Vec::new();
    head.push(2u8);
    head.extend_from_slice(&params.m_kib.to_le_bytes());
    head.extend_from_slice(&params.t.to_le_bytes());
    head.extend_from_slice(&params.p.to_le_bytes());
    head.extend_from_slice(&salt);
    head.extend_from_slice(&nonce);
    let c = XChaCha20Poly1305::new_from_slice(&*k).unwrap();
    let ct = c.encrypt(&XNonce::from(nonce), Payload { msg: key.secret(), aad: &head }).map_err(|_| anyhow!("encryption failed"))?;
    let mut p = head;
    p.extend_from_slice(&ct);
    let cs = checksum(&p);
    p.extend_from_slice(&cs);
    Ok(wrap(BEGIN_ENC, END_ENC, key.key_id(), name, &p))
}

/// True when the text is a passphrase-protected key.
pub fn is_encrypted(text: &str) -> bool {
    text.contains(BEGIN_ENC)
}

fn extract(text: &str, begin: &str, end: &str) -> Result<Vec<u8>> {
    let start = text.find(begin).ok_or_else(|| anyhow!("not a Backupator key file"))? + begin.len();
    let stop = text[start..].find(end).ok_or_else(|| anyhow!("key file is incomplete (no END line)"))? + start;
    let mut b64 = String::new();
    for line in text[start..stop].lines() {
        let l = line.trim();
        if l.is_empty() || l.contains(':') {
            continue; // informative header such as Key-Id
        }
        b64.push_str(l);
    }
    let raw = STANDARD.decode(b64.as_bytes()).map_err(|_| anyhow!("key file is damaged (invalid base64)"))?;
    ensure!(raw.len() > 4, "key file is damaged (too short)");
    let (body, cs) = raw.split_at(raw.len() - 4);
    ensure!(checksum(body) == cs, "key file is damaged (checksum mismatch): check it was copied completely");
    Ok(body.to_vec())
}

/// Parse a key file. `passphrase` is needed only for an encrypted one.
pub fn import(text: &str, passphrase: Option<&str>) -> Result<MasterKey> {
    if is_encrypted(text) {
        let body = Zeroizing::new(extract(text, BEGIN_ENC, END_ENC)?);
        ensure!(body.len() == 1 + 12 + 16 + 24 + MASTER_LEN + 16 && body[0] == 2, "unsupported encrypted key format");
        let pass = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| anyhow!("this key is protected by a passphrase"))?;
        let rd = |o: usize| u32::from_le_bytes(body[o..o + 4].try_into().unwrap());
        let params = KdfParams { m_kib: rd(1), t: rd(5), p: rd(9) };
        ensure!(params.m_kib <= 4 * 1024 * 1024 && params.t <= 64 && params.p <= 64, "unreasonable key derivation parameters");
        let salt = &body[13..29];
        let nonce: [u8; 24] = body[29..53].try_into().unwrap();
        let k = kdf(pass, salt, params)?;
        let c = XChaCha20Poly1305::new_from_slice(&*k).unwrap();
        let secret = Zeroizing::new(c.decrypt(&XNonce::from(nonce), Payload { msg: &body[53..], aad: &body[..53] }).map_err(|_| anyhow!("wrong passphrase"))?);
        let arr: Zeroizing<[u8; MASTER_LEN]> = Zeroizing::new(secret[..].try_into().unwrap());
        Ok(MasterKey::from_secret(&arr))
    } else if text.contains(BEGIN_PLAIN) {
        let body = Zeroizing::new(extract(text, BEGIN_PLAIN, END_PLAIN)?);
        ensure!(body.len() == 1 + MASTER_LEN, "unsupported key format");
        if body[0] != 1 {
            bail!("unsupported key format version {}", body[0]);
        }
        let arr: Zeroizing<[u8; MASTER_LEN]> = Zeroizing::new(body[1..].try_into().unwrap());
        Ok(MasterKey::from_secret(&arr))
    } else {
        bail!("not a Backupator key file")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams { m_kib: 64, t: 1, p: 1 };

    #[test]
    fn plain_roundtrip() {
        let k = MasterKey::generate();
        let t = export_plain(&k, Some("NAS photos"));
        assert!(t.contains(k.key_id()));
        assert!(t.contains("Name: NAS photos"));
        let k2 = import(&t, None).unwrap();
        assert_eq!(k.secret(), k2.secret());
        assert_eq!(k.key_id(), k2.key_id());
    }

    #[test]
    fn tolerant_to_whitespace_and_surrounding_text() {
        let k = MasterKey::generate();
        let t = export_plain(&k, None);
        let messy = format!("Here is my key:\r\n\r\n   {}   \r\n(keep it safe)", t.replace('\n', "\r\n  "));
        assert_eq!(import(&messy, None).unwrap().key_id(), k.key_id());
    }

    #[test]
    fn damaged_key_is_detected() {
        let k = MasterKey::generate();
        let t = export_plain(&k, None);
        let lines: Vec<&str> = t.lines().collect();
        // change one character of the base64 body
        let body_line = lines.iter().position(|l| !l.contains(':') && !l.starts_with("-----")).unwrap();
        let mut chars: Vec<char> = lines[body_line].chars().collect();
        chars[10] = if chars[10] == 'A' { 'B' } else { 'A' };
        let mut l2: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
        l2[body_line] = chars.into_iter().collect();
        let err = import(&l2.join("\n"), None).unwrap_err().to_string();
        assert!(err.contains("damaged"), "{err}");
        // a missing line
        let mut l3 = l2.clone();
        l3.remove(body_line);
        assert!(import(&l3.join("\n"), None).is_err());
        assert!(import("hello", None).is_err());
        assert!(import(BEGIN_PLAIN, None).is_err());
    }

    #[test]
    fn password_hashes() {
        let p = KdfParams { m_kib: 64, t: 1, p: 1 };
        let h = hash_password("correct horse", p).unwrap();
        assert!(!h.contains("horse") && h != hash_password("correct horse", p).unwrap(), "salted");
        assert!(verify_password("correct horse", &h).unwrap());
        assert!(!verify_password("correct horsf", &h).unwrap() && !verify_password("", &h).unwrap());
        for damaged in ["", "x", "argon2id$64$1$1$00$", &h[..h.len() - 2]] {
            assert!(verify_password("correct horse", damaged).is_err(), "{damaged}");
        }
    }

    #[test]
    fn encrypted_roundtrip_and_wrong_passphrase() {
        let k = MasterKey::generate();
        let t = export_encrypted(&k, Some("x"), "correct horse battery staple", FAST).unwrap();
        assert!(is_encrypted(&t));
        assert!(t.contains(k.key_id()));
        assert!(!t.contains(&STANDARD.encode(k.secret())));
        let k2 = import(&t, Some("correct horse battery staple")).unwrap();
        assert_eq!(k.secret(), k2.secret());
        assert!(import(&t, Some("wrong")).unwrap_err().to_string().contains("wrong passphrase"));
        assert!(import(&t, None).unwrap_err().to_string().contains("passphrase"));
        assert!(export_encrypted(&k, None, "", FAST).is_err());
    }

    #[test]
    fn encrypted_with_default_params() {
        let k = MasterKey::generate();
        let t = export_encrypted(&k, None, "pass phrase é ü 🔑", DEFAULT_KDF).unwrap();
        assert_eq!(import(&t, Some("pass phrase é ü 🔑")).unwrap().key_id(), k.key_id());
    }

    #[test]
    fn encrypted_tampering_is_detected() {
        let k = MasterKey::generate();
        let t = export_encrypted(&k, None, "pw", FAST).unwrap();
        let body = extract(&t, BEGIN_ENC, END_ENC).unwrap();
        for i in 0..body.len() {
            let mut b = body.clone();
            b[i] ^= 1;
            let cs = checksum(&b);
            b.extend_from_slice(&cs); // attacker recomputes the (non-secret) checksum
            let forged = wrap(BEGIN_ENC, END_ENC, "x", None, &b);
            assert!(import(&forged, Some("pw")).is_err(), "byte {i}");
        }
    }
}
