//! All cryptography of Backupator lives here.
//!
//! * **Key encapsulation (post-quantum)**: every encrypted object starts with a fresh *hybrid* KEM encapsulation:
//!   ML-KEM-1024 (FIPS 203, the strongest standard parameter set, NIST category 5) **and** X25519. The object key is
//!   derived from both shared secrets (X-Wing style combiner, SHA3-256), so an attacker must break *both* ML-KEM
//!   (believed quantum-safe) *and* X25519 (decades of classical analysis) to read anything.
//! * **Data encryption**: XChaCha20-Poly1305 with 256-bit keys (Grover's algorithm only halves that to 128 bits, still
//!   out of reach) and random 192-bit nonces (no nonce-reuse risk). Every blob is authenticated, and bound to its
//!   object header and to its own identity through the associated data, so blobs cannot be swapped, truncated,
//!   reordered or replayed into another object without detection.
//! * **Compression before encryption**: zstd; incompressible data is stored as is (never larger than needed).
//! * **Content identity / deduplication**: chunk ids are *keyed* BLAKE3 MACs, so the storage provider cannot learn
//!   anything from them (not even whether two repositories hold the same file).
//!
//! The whole key is one 64-byte master secret (see [`crate::keyfile`]); every sub-key is derived from it, so the key
//! file alone is enough to restore anywhere.

use anyhow::{Context, Result, anyhow, bail, ensure};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use ml_kem::{B32, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024, Seed};
use sha3::{Digest, Sha3_256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// Size of the master secret held in a key file.
pub const MASTER_LEN: usize = 64;
/// ML-KEM-1024 ciphertext size.
pub const MLKEM_CT_LEN: usize = 1568;
/// ML-KEM-1024 encapsulation (public) key size.
pub const MLKEM_EK_LEN: usize = 1568;
/// Object header: magic(4) kind(1) version(1) reserved(2) x25519 ephemeral(32) ML-KEM ciphertext(1568).
pub const HEADER_LEN: usize = 8 + 32 + MLKEM_CT_LEN;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
/// Bytes added by [`ObjectKey::seal`] to every blob (nonce + tag + codec byte).
pub const BLOB_OVERHEAD: usize = NONCE_LEN + TAG_LEN + 1;

const MAGIC: &[u8; 4] = b"BKPT";
const FORMAT_VERSION: u8 = 1;

const CODEC_RAW: u8 = 0;
const CODEC_ZSTD: u8 = 1;

/// What an encrypted object is. Part of the authenticated header: an index can never be passed off as a snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ObjectKind {
    Pack = 1,
    Index = 2,
    Snapshot = 3,
    KeyCheck = 4,
    /// Local only: what an interrupted backup already saved (never stored at the destination).
    Checkpoint = 5,
}

impl ObjectKind {
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            1 => Self::Pack,
            2 => Self::Index,
            3 => Self::Snapshot,
            4 => Self::KeyCheck,
            5 => Self::Checkpoint,
            _ => bail!("unknown object kind {v}"),
        })
    }
}

fn derive(context: &str, material: &[u8], out: &mut [u8]) {
    let mut h = blake3::Hasher::new_derive_key(context);
    h.update(material);
    h.finalize_xof().fill(out);
}

/// Cryptographically secure random bytes from the operating system.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the operating system random generator failed");
    b
}

/// The repository key: everything is derived from the 64-byte master secret.
pub struct MasterKey {
    master: Zeroizing<[u8; MASTER_LEN]>,
    mlkem_dk: DecapsulationKey<MlKem1024>,
    mlkem_ek: EncapsulationKey<MlKem1024>,
    mlkem_ek_bytes: Vec<u8>,
    x_secret: StaticSecret,
    x_public: PublicKey,
    id_key: Zeroizing<[u8; 32]>,
    key_id: String,
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MasterKey({})", self.key_id)
    }
}

impl Clone for MasterKey {
    fn clone(&self) -> Self {
        Self::from_secret(&self.master)
    }
}

impl MasterKey {
    /// A brand new random key.
    pub fn generate() -> Self {
        let mut m = Zeroizing::new(random_bytes::<MASTER_LEN>());
        let k = Self::from_secret(&m);
        m.zeroize();
        k
    }

    /// Rebuild the key from its master secret (deterministic: same secret, same key, on any machine).
    pub fn from_secret(master: &[u8; MASTER_LEN]) -> Self {
        let mut seed = Zeroizing::new([0u8; 64]);
        derive("backupator 2026 v1 ML-KEM-1024 seed", master, &mut *seed);
        let mlkem_dk = DecapsulationKey::<MlKem1024>::from_seed(Seed::from(*seed));
        let mlkem_ek = mlkem_dk.encapsulation_key().clone();
        let mlkem_ek_bytes = mlkem_ek.to_bytes().to_vec();

        let mut xs = Zeroizing::new([0u8; 32]);
        derive("backupator 2026 v1 X25519 secret", master, &mut *xs);
        let x_secret = StaticSecret::from(*xs);
        let x_public = PublicKey::from(&x_secret);

        let mut id_key = Zeroizing::new([0u8; 32]);
        derive("backupator 2026 v1 chunk id key", master, &mut *id_key);

        let mut fp = blake3::Hasher::new_derive_key("backupator 2026 v1 key id");
        fp.update(&mlkem_ek_bytes);
        fp.update(x_public.as_bytes());
        let key_id = hex::encode(&fp.finalize().as_bytes()[..10]);

        Self { master: Zeroizing::new(*master), mlkem_dk, mlkem_ek, mlkem_ek_bytes, x_secret, x_public, id_key, key_id }
    }

    pub fn secret(&self) -> &[u8; MASTER_LEN] {
        &self.master
    }

    /// Public fingerprint of the key (20 hex characters). Stored in the clear in a repository so that a wrong key is
    /// reported as such, instead of as "corrupted data".
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Keyed identity of a chunk of plaintext (used for deduplication; reveals nothing without the key).
    pub fn chunk_id(&self, data: &[u8]) -> [u8; 32] {
        *blake3::keyed_hash(&self.id_key, data).as_bytes()
    }

    /// Secret seed of the content-defined chunker: chunk boundaries depend on the key, so the sizes of the stored
    /// blobs cannot be used to fingerprint known files.
    pub fn cdc_seed(&self) -> u64 {
        let mut b = [0u8; 8];
        derive("backupator 2026 v1 chunker seed", &self.master[..], &mut b);
        u64::from_le_bytes(b)
    }

    /// Start a new encrypted object: fresh hybrid encapsulation, returns the header to write first and the key
    /// to seal the object's blobs with.
    pub fn new_object(&self, kind: ObjectKind) -> (Vec<u8>, ObjectKey) {
        let eph = StaticSecret::from(random_bytes::<32>());
        let eph_pub = PublicKey::from(&eph);
        let ss_x = eph.diffie_hellman(&self.x_public);
        let m = B32::from(random_bytes::<32>());
        let (ct_m, ss_m) = self.mlkem_ek.encapsulate_deterministic(&m);

        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(MAGIC);
        header.push(kind as u8);
        header.push(FORMAT_VERSION);
        header.extend_from_slice(&[0, 0]);
        header.extend_from_slice(eph_pub.as_bytes());
        header.extend_from_slice(ct_m.as_slice());
        debug_assert_eq!(header.len(), HEADER_LEN);

        let key = self.combine(ss_m.as_slice(), ss_x.as_bytes(), &header);
        (header, key)
    }

    /// Open an encrypted object from its header. Fails if the header is malformed or of another kind.
    pub fn open_object(&self, header: &[u8], kind: ObjectKind) -> Result<ObjectKey> {
        ensure!(header.len() >= HEADER_LEN, "encrypted object too short ({} bytes)", header.len());
        let header = &header[..HEADER_LEN];
        ensure!(&header[..4] == MAGIC, "not a Backupator object (bad magic)");
        let k = ObjectKind::from_u8(header[4])?;
        ensure!(k == kind, "unexpected object kind {:?}, expected {:?}", k, kind);
        ensure!(header[5] == FORMAT_VERSION, "unsupported object format version {}", header[5]);
        let eph_bytes: [u8; 32] = header[8..40].try_into().unwrap();
        let eph_pub = PublicKey::from(eph_bytes);
        let ss_x = self.x_secret.diffie_hellman(&eph_pub);
        // ML-KEM decapsulation never fails (implicit rejection): a wrong key or tampered ciphertext yields a random
        // shared secret, and the AEAD tags then refuse to open.
        let ss_m = self.mlkem_dk.decapsulate_slice(&header[40..40 + MLKEM_CT_LEN]).map_err(|_| anyhow!("bad ML-KEM ciphertext size"))?;
        Ok(self.combine(ss_m.as_slice(), ss_x.as_bytes(), header))
    }

    /// Hybrid combiner: SHA3-256 over both shared secrets, the full header (both ciphertexts) and both public keys.
    fn combine(&self, ss_m: &[u8], ss_x: &[u8; 32], header: &[u8]) -> ObjectKey {
        let mut h = Sha3_256::new();
        h.update(b"backupator 2026 v1 hybrid ML-KEM-1024 + X25519");
        h.update(ss_m);
        h.update(ss_x);
        h.update(header);
        h.update(self.x_public.as_bytes());
        h.update(&self.mlkem_ek_bytes);
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&h.finalize());
        let header_hash = *blake3::hash(header).as_bytes();
        ObjectKey { cipher: XChaCha20Poly1305::new_from_slice(&*key).expect("32-byte key"), header_hash }
    }
}

/// Key of one encrypted object (derived per object, never stored).
pub struct ObjectKey {
    cipher: XChaCha20Poly1305,
    header_hash: [u8; 32],
}

impl ObjectKey {
    fn aad(&self, label: &[u8]) -> Vec<u8> {
        let mut a = Vec::with_capacity(32 + label.len());
        a.extend_from_slice(&self.header_hash);
        a.extend_from_slice(label);
        a
    }

    /// Compress (when it helps) then encrypt. `label` is authenticated but not stored: the reader must know it.
    pub fn seal(&self, label: &[u8], plaintext: &[u8], zstd_level: i32) -> Vec<u8> {
        let mut framed = Zeroizing::new(Vec::with_capacity(plaintext.len() + 1));
        let compressed =
            if zstd_level > 0 && plaintext.len() > 64 { zstd::bulk::compress(plaintext, zstd_level).ok().filter(|c| c.len() < plaintext.len()) } else { None };
        match compressed {
            Some(c) => {
                framed.push(CODEC_ZSTD);
                framed.extend_from_slice(&c);
            }
            None => {
                framed.push(CODEC_RAW);
                framed.extend_from_slice(plaintext);
            }
        }
        let nonce_bytes = random_bytes::<NONCE_LEN>();
        let nonce = XNonce::from(nonce_bytes);
        let aad = self.aad(label);
        let ct = self.cipher.encrypt(&nonce, Payload { msg: &framed, aad: &aad }).expect("XChaCha20-Poly1305 encryption cannot fail");
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        out
    }

    /// Authenticate, decrypt and decompress. `max_len` bounds the decompressed size.
    pub fn open(&self, label: &[u8], sealed: &[u8], max_len: usize) -> Result<Vec<u8>> {
        ensure!(sealed.len() > NONCE_LEN + TAG_LEN, "encrypted blob too short");
        let nonce = XNonce::try_from(&sealed[..NONCE_LEN]).map_err(|_| anyhow!("bad nonce"))?;
        let aad = self.aad(label);
        let framed = Zeroizing::new(
            self.cipher
                .decrypt(&nonce, Payload { msg: &sealed[NONCE_LEN..], aad: &aad })
                .map_err(|_| anyhow!("authentication failed: wrong key, or the data was altered or corrupted"))?,
        );
        match framed[0] {
            CODEC_RAW => {
                ensure!(framed.len() - 1 <= max_len, "blob larger than allowed");
                Ok(framed[1..].to_vec())
            }
            CODEC_ZSTD => decompress_bounded(&framed[1..], max_len),
            c => bail!("unknown compression codec {c}"),
        }
    }
}

fn decompress_bounded(data: &[u8], max_len: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let dec = zstd::stream::read::Decoder::new(data).context("zstd")?;
    let mut out = Vec::new();
    dec.take(max_len as u64 + 1).read_to_end(&mut out).context("zstd decompression")?;
    ensure!(out.len() <= max_len, "decompressed blob larger than allowed");
    Ok(out)
}

/// Single-blob encrypted object (index, snapshot, key check): header || sealed payload.
pub fn seal_object(key: &MasterKey, kind: ObjectKind, payload: &[u8], zstd_level: i32) -> Vec<u8> {
    let (mut out, ok) = key.new_object(kind);
    out.extend_from_slice(&ok.seal(b"object", payload, zstd_level));
    out
}

pub fn open_object(key: &MasterKey, kind: ObjectKind, data: &[u8], max_len: usize) -> Result<Vec<u8>> {
    let ok = key.open_object(data, kind)?;
    ok.open(b"object", &data[HEADER_LEN..], max_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: usize = 64 << 20;

    #[test]
    fn same_secret_gives_same_key_everywhere() {
        let a = MasterKey::generate();
        let b = MasterKey::from_secret(a.secret());
        assert_eq!(a.key_id(), b.key_id());
        assert_eq!(a.chunk_id(b"hello"), b.chunk_id(b"hello"));
        // an object sealed by one opens with the other (restore on another machine)
        let obj = seal_object(&a, ObjectKind::Snapshot, b"tree", 3);
        assert_eq!(open_object(&b, ObjectKind::Snapshot, &obj, MAX).unwrap(), b"tree");
    }

    #[test]
    fn known_answer_key_derivation_is_stable() {
        // Guards the on-disk format: if this changes, old backups could not be restored any more.
        let k = MasterKey::from_secret(&[7u8; MASTER_LEN]);
        assert_eq!(k.key_id().len(), 20);
        let k2 = MasterKey::from_secret(&[7u8; MASTER_LEN]);
        assert_eq!(k.key_id(), k2.key_id());
        assert_eq!(hex::encode(k.chunk_id(b"")), hex::encode(k2.chunk_id(b"")));
        assert_eq!(k.key_id(), KAT_KEY_ID, "key derivation changed: existing backups would be unreadable");
        assert_eq!(hex::encode(k.chunk_id(b"abc")), KAT_CHUNK_ID);
    }
    const KAT_KEY_ID: &str = "4cb4d410f37190acc275";
    const KAT_CHUNK_ID: &str = "d6266d67c0c9f56fa8af9fdfd48b338f97c69cc2ebddfd6afac85cbca0923d7d";

    #[test]
    fn different_keys_differ() {
        let a = MasterKey::generate();
        let b = MasterKey::generate();
        assert_ne!(a.key_id(), b.key_id());
        assert_ne!(a.chunk_id(b"x"), b.chunk_id(b"x"));
    }

    #[test]
    fn roundtrip_all_sizes_and_compressibility() {
        let k = MasterKey::generate();
        let mut sizes = vec![0usize, 1, 2, 63, 64, 65, 100, 4095, 4096, 4097, 65536, 1 << 20, (4 << 20) + 3];
        sizes.sort();
        for &n in &sizes {
            let zeros = vec![0u8; n];
            let mut random = vec![0u8; n];
            getrandom::fill(&mut random).unwrap();
            for data in [&zeros, &random] {
                for level in [0, 1, 3, 19] {
                    let (h, ok) = k.new_object(ObjectKind::Pack);
                    let sealed = ok.seal(b"lbl", data, level);
                    // incompressible data never grows by more than the fixed overhead
                    assert!(sealed.len() <= data.len() + BLOB_OVERHEAD, "n={n} level={level}");
                    let ok2 = k.open_object(&h, ObjectKind::Pack).unwrap();
                    assert_eq!(&ok2.open(b"lbl", &sealed, MAX).unwrap(), data, "n={n} level={level}");
                }
            }
        }
    }

    #[test]
    fn compression_shrinks_redundant_data() {
        let k = MasterKey::generate();
        let text = "the same line again and again\n".repeat(10_000);
        let obj = seal_object(&k, ObjectKind::Index, text.as_bytes(), 6);
        assert!(obj.len() < text.len() / 20, "{} vs {}", obj.len(), text.len());
        assert_eq!(open_object(&k, ObjectKind::Index, &obj, MAX).unwrap(), text.as_bytes());
    }

    #[test]
    fn ciphertext_is_randomised() {
        let k = MasterKey::generate();
        let a = seal_object(&k, ObjectKind::Snapshot, b"same", 3);
        let b = seal_object(&k, ObjectKind::Snapshot, b"same", 3);
        assert_ne!(a, b);
        // each object has its own encapsulation (fresh X25519 and ML-KEM randomness)
        assert_ne!(a[8..40], b[8..40]);
        assert_ne!(a[40..HEADER_LEN], b[40..HEADER_LEN]);
    }

    #[test]
    fn plaintext_never_appears_in_ciphertext() {
        let k = MasterKey::generate();
        let secret = b"TOP-SECRET-MARKER-0123456789-TOP-SECRET-MARKER";
        let obj = seal_object(&k, ObjectKind::Snapshot, secret, 0);
        assert!(!obj.windows(16).any(|w| w == &secret[..16]));
    }

    #[test]
    fn wrong_key_is_refused() {
        let a = MasterKey::generate();
        let b = MasterKey::generate();
        let obj = seal_object(&a, ObjectKind::Snapshot, b"secret", 3);
        let err = open_object(&b, ObjectKind::Snapshot, &obj, MAX).unwrap_err().to_string();
        assert!(err.contains("authentication failed"), "{err}");
    }

    #[test]
    fn every_single_bit_flip_is_detected() {
        let k = MasterKey::generate();
        let obj = seal_object(&k, ObjectKind::Index, b"a small but precious payload", 3);
        for i in 0..obj.len() {
            for bit in [0u8, 3, 7] {
                let mut t = obj.clone();
                t[i] ^= 1 << bit;
                assert!(open_object(&k, ObjectKind::Index, &t, MAX).is_err(), "flip of byte {i} bit {bit} accepted");
            }
        }
    }

    #[test]
    fn truncation_and_extension_are_detected() {
        let k = MasterKey::generate();
        let obj = seal_object(&k, ObjectKind::Index, b"payload payload payload", 3);
        for n in 0..obj.len() {
            assert!(open_object(&k, ObjectKind::Index, &obj[..n], MAX).is_err(), "truncated to {n} accepted");
        }
        let mut longer = obj.clone();
        longer.push(0);
        assert!(open_object(&k, ObjectKind::Index, &longer, MAX).is_err());
    }

    #[test]
    fn object_kind_and_label_are_bound() {
        let k = MasterKey::generate();
        let obj = seal_object(&k, ObjectKind::Index, b"x", 3);
        assert!(open_object(&k, ObjectKind::Snapshot, &obj, MAX).is_err());
        // forging the kind byte breaks authentication
        let mut forged = obj.clone();
        forged[4] = ObjectKind::Snapshot as u8;
        assert!(open_object(&k, ObjectKind::Snapshot, &forged, MAX).is_err());

        let (h, ok) = k.new_object(ObjectKind::Pack);
        let blob = ok.seal(b"chunk-A", b"data", 3);
        let ok2 = k.open_object(&h, ObjectKind::Pack).unwrap();
        assert!(ok2.open(b"chunk-B", &blob, MAX).is_err(), "blob accepted under another identity");
        assert_eq!(ok2.open(b"chunk-A", &blob, MAX).unwrap(), b"data");
    }

    #[test]
    fn blob_cannot_be_moved_to_another_object() {
        let k = MasterKey::generate();
        let (_h1, ok1) = k.new_object(ObjectKind::Pack);
        let (h2, _ok2) = k.new_object(ObjectKind::Pack);
        let blob = ok1.seal(b"id", b"data", 3);
        let other = k.open_object(&h2, ObjectKind::Pack).unwrap();
        assert!(other.open(b"id", &blob, MAX).is_err());
    }

    #[test]
    fn decompression_is_bounded() {
        let k = MasterKey::generate();
        let big = vec![0u8; 1 << 20];
        let obj = seal_object(&k, ObjectKind::Index, &big, 3);
        assert!(open_object(&k, ObjectKind::Index, &obj, 1000).is_err());
        assert!(open_object(&k, ObjectKind::Index, &obj, 1 << 20).is_ok());
        let raw = seal_object(&k, ObjectKind::Index, &big, 0);
        assert!(open_object(&k, ObjectKind::Index, &raw, 1000).is_err());
    }

    #[test]
    fn garbage_is_refused_without_panicking() {
        let k = MasterKey::generate();
        for n in [0usize, 1, 8, HEADER_LEN - 1, HEADER_LEN, HEADER_LEN + 41, 5000] {
            let mut g = vec![0u8; n];
            getrandom::fill(&mut g).unwrap();
            assert!(open_object(&k, ObjectKind::Index, &g, MAX).is_err());
            if n >= 4 {
                g[..4].copy_from_slice(MAGIC);
            }
            if n >= 6 {
                g[4] = ObjectKind::Index as u8;
                g[5] = FORMAT_VERSION;
            }
            assert!(open_object(&k, ObjectKind::Index, &g, MAX).is_err());
        }
    }

    #[test]
    fn chunk_id_is_a_keyed_hash() {
        let k = MasterKey::generate();
        assert_ne!(k.chunk_id(b"abc"), *blake3::hash(b"abc").as_bytes());
        assert_ne!(k.chunk_id(b"abc"), k.chunk_id(b"abd"));
    }
}
