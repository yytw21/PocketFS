//! PocketFS secure channel: dual-side one-time-code handshake + AES-256-GCM framing.
//!
//! Handshake (PC = initiator, phone = responder), commit-then-reveal so a
//! man-in-the-middle cannot grind keys to make the 6-digit codes collide:
//!
//! 1. PC -> phone  HS_HELLO   : pc_name, pc_info, commit = SHA256("pocketfs-commit-v1" || pk_pc || n_pc)
//! 2. phone -> PC  (response) : phone_name, phone_info, pk_phone, n_phone
//! 3. PC -> phone  HS_REVEAL  : pk_pc, n_pc        (phone checks commit, both sides pop up)
//! 4. Both sides derive K = HKDF(X25519(..), salt = transcript hash).
//!    PC shows code("pc"), phone shows code("phone"). Each user types the code shown
//!    on the OTHER device. A MITM ends up with different K on each leg, so the
//!    typed codes cannot match (1e-6 chance).
//! 5. PC -> phone  HS_CONFIRM : HMAC(K, "confirm-pc")  (only after PC user typed the right code)
//!    phone -> PC  (response) : session_id, HMAC(K, "confirm-phone") (only after phone user did too)
//!
//! Every TCP connection (including the pool and reconnects) then authenticates with
//! RESUME_INIT / RESUME_PROOF: a fresh server challenge (no replay), and per-connection
//! AES-256-GCM keys derived from K and both nonces.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub const CODE_ROLE_PC: &str = "pc";
pub const CODE_ROLE_PHONE: &str = "phone";

/// Incremental transcript hash; every field is length-prefixed (u32 LE) so field
/// boundaries are unambiguous.
pub struct Transcript(Sha256);

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

impl Transcript {
    pub fn new() -> Self {
        let mut h = Sha256::new();
        h.update(b"pocketfs-hs-v1");
        Self(h)
    }

    pub fn add(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u32).to_le_bytes());
        self.0.update(bytes);
    }

    pub fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

pub fn commitment(pk: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"pocketfs-commit-v1");
    h.update(pk);
    h.update(nonce);
    h.finalize().into()
}

/// Full transcript hash; argument order is fixed and mirrored on Android.
#[allow(clippy::too_many_arguments)]
pub fn transcript_hash(
    pc_name: &str,
    pc_info: &str,
    commit: &[u8; 32],
    phone_name: &str,
    phone_info: &str,
    pk_phone: &[u8; 32],
    n_phone: &[u8; 16],
    pk_pc: &[u8; 32],
    n_pc: &[u8; 16],
) -> [u8; 32] {
    let mut t = Transcript::new();
    t.add(pc_name.as_bytes());
    t.add(pc_info.as_bytes());
    t.add(commit);
    t.add(phone_name.as_bytes());
    t.add(phone_info.as_bytes());
    t.add(pk_phone);
    t.add(n_phone);
    t.add(pk_pc);
    t.add(n_pc);
    t.finish()
}

/// Returns None when the shared secret is all-zero (low-order peer key).
pub fn session_key(shared: &[u8; 32], th: &[u8; 32]) -> Option<[u8; 32]> {
    if shared.iter().all(|b| *b == 0) {
        return None;
    }
    let hk = Hkdf::<Sha256>::new(Some(th), shared);
    let mut out = [0u8; 32];
    hk.expand(b"pocketfs-session-v1", &mut out).ok()?;
    Some(out)
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// Six-digit one-time code shown on the device with the given role.
pub fn one_time_code(key: &[u8; 32], role: &str) -> String {
    let d = hmac(key, &[b"pocketfs-code-", role.as_bytes()]);
    let v = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 1_000_000;
    format!("{v:06}")
}

pub fn confirm_mac(key: &[u8; 32], role: &str) -> [u8; 32] {
    hmac(key, &[b"pocketfs-confirm-", role.as_bytes()])
}

pub fn resume_mac(key: &[u8; 32], role: &str, sid: &str, cn: &[u8; 16], sn: &[u8; 16]) -> [u8; 32] {
    let sid_len = (sid.len() as u16).to_le_bytes();
    hmac(
        key,
        &[b"pocketfs-resume-", role.as_bytes(), &sid_len, sid.as_bytes(), cn, sn],
    )
}

/// Per-connection directional keys: (client->server, server->client).
pub fn connection_keys(key: &[u8; 32], cn: &[u8; 16], sn: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let mut salt = [0u8; 32];
    salt[..16].copy_from_slice(cn);
    salt[16..].copy_from_slice(sn);
    let hk = Hkdf::<Sha256>::new(Some(&salt), key);
    let mut okm = [0u8; 64];
    hk.expand(b"pocketfs-conn-v1", &mut okm)
        .expect("64 bytes is a valid HKDF-SHA256 length");
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    c2s.copy_from_slice(&okm[..32]);
    s2c.copy_from_slice(&okm[32..]);
    (c2s, s2c)
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// One direction of an AES-256-GCM stream. Nonce = 4 zero bytes || u64 LE counter;
/// each direction has its own key, so nonces never repeat under one key.
pub struct CipherState {
    cipher: Aes256Gcm,
    counter: u64,
}

impl CipherState {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: Aes256Gcm::new_from_slice(key).expect("32-byte key"),
            counter: 0,
        }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.counter.to_le_bytes());
        self.counter += 1;
        n
    }

    pub fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        let n = self.next_nonce();
        self.cipher
            .encrypt(Nonce::from_slice(&n), plain)
            .expect("AES-GCM encryption cannot fail for in-memory buffers")
    }

    pub fn open(&mut self, ct: &[u8]) -> Option<Vec<u8>> {
        let n = self.next_nonce();
        self.cipher.decrypt(Nonce::from_slice(&n), ct).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed vector shared with the Kotlin unit test (SecureSessionTest.kt) so both
    /// ends are proven to derive identical codes and keys.
    #[test]
    fn cross_language_vector() {
        let pk_pc = [1u8; 32];
        let n_pc = [2u8; 16];
        let pk_phone = [3u8; 32];
        let n_phone = [4u8; 16];
        let commit = commitment(&pk_pc, &n_pc);
        let th = transcript_hash("PC", "Windows", &commit, "Phone", "Android 14", &pk_phone, &n_phone, &pk_pc, &n_pc);
        let shared = [5u8; 32];
        let k = session_key(&shared, &th).unwrap();
        assert_eq!(hex::encode(commit), "a0a0b2e704f9aafcdaa2d52aa205652cb2e5c64be9ee1de3c43945cad52841b8");
        assert_eq!(hex::encode(th), "331515c353291824d6a17ed1cad77d0196878e4f11ac9f1e906f3ceedccf6720");
        assert_eq!(hex::encode(k), "ec3a8ece55ed200dacb736c2808c4f624c87bd3d770dd961d51704bf63b34041");
        assert_eq!(one_time_code(&k, CODE_ROLE_PC), "781267");
        assert_eq!(one_time_code(&k, CODE_ROLE_PHONE), "903303");
        assert_eq!(
            hex::encode(confirm_mac(&k, CODE_ROLE_PC)),
            "b1d58acc2ef783ff0df370449867c11dcf36607c5edb4aeccd94aeb42b570beb"
        );
        assert_eq!(
            hex::encode(resume_mac(&k, "client", "adb", &[6u8; 16], &[7u8; 16])),
            "7d41b8480cf64c236863b429ed43babc21af3aeb64ad5aadbf327c495d135fab"
        );
        assert_eq!(
            hex::encode(connection_keys(&k, &[6u8; 16], &[7u8; 16]).0),
            "e70f02f4542c20f16e6dbb9c937de52deeb70740d9adb38782301922f1a35dfb"
        );
    }

    #[test]
    fn x25519_roundtrip_and_codes_match() {
        use rand::rngs::OsRng;
        use x25519_dalek::{PublicKey, StaticSecret};
        let a = StaticSecret::random_from_rng(OsRng);
        let b = StaticSecret::random_from_rng(OsRng);
        let pa = PublicKey::from(&a);
        let pb = PublicKey::from(&b);
        let s1 = a.diffie_hellman(&pb).to_bytes();
        let s2 = b.diffie_hellman(&pa).to_bytes();
        let th = [9u8; 32];
        let k1 = session_key(&s1, &th).unwrap();
        let k2 = session_key(&s2, &th).unwrap();
        assert_eq!(k1, k2);
        assert_eq!(one_time_code(&k1, CODE_ROLE_PC), one_time_code(&k2, CODE_ROLE_PC));
        assert_ne!(one_time_code(&k1, CODE_ROLE_PC), one_time_code(&k1, CODE_ROLE_PHONE));
        assert_eq!(one_time_code(&k1, CODE_ROLE_PC).len(), 6);
    }

    #[test]
    fn zero_shared_secret_rejected() {
        assert!(session_key(&[0u8; 32], &[1u8; 32]).is_none());
    }

    #[test]
    fn cipher_roundtrip_and_tamper() {
        let mut tx = CipherState::new(&[7u8; 32]);
        let mut rx = CipherState::new(&[7u8; 32]);
        let ct = tx.seal(b"hello");
        assert_eq!(rx.open(&ct).unwrap(), b"hello");
        let mut ct2 = tx.seal(b"world");
        ct2[0] ^= 1;
        assert!(rx.open(&ct2).is_none());
    }

    #[test]
    fn replayed_frame_fails() {
        let mut tx = CipherState::new(&[7u8; 32]);
        let mut rx = CipherState::new(&[7u8; 32]);
        let ct = tx.seal(b"a");
        assert!(rx.open(&ct).is_some());
        assert!(rx.open(&ct).is_none(), "same ciphertext must not decrypt twice");
    }
}
