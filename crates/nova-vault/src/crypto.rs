//! Argon2id KDF + chacha20poly1305 AEAD helpers for entry sealing.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;

/// 24-byte nonce (XChaCha would be nicer but C20P1256 is fine per-entry).
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;

/// Derive the vault encryption key from the keychain secret + salt using
/// argon2id. Parameters: m=19MiB (low-memory desktop default), t=2, p=1 —
/// OWASP-recommended for interactive use.
pub fn derive_key(secret: &[u8], salt: &[u8]) -> [u8; KEY_LEN] {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(19 * 1024, 2, 1, Some(KEY_LEN))
        .unwrap_or_else(|e| panic!("invalid argon2 params: {e}"));
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    // Tests + production both control inputs; a KDF failure is fatal but
    // unreachable with valid params.
    a2.hash_password_into(secret, salt, &mut key)
        .unwrap_or_else(|e| panic!("argon2id failed: {e}"));
    key
}

/// Random salt for key derivation (stored alongside the vault metadata).
pub fn random_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    salt
}

/// Seal plaintext with a key. Output: nonce || ciphertext || tag, base64.
pub fn seal(key: &[u8; KEY_LEN], plaintext: &[u8]) -> Result<String, String> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad: &[] })
        .map_err(|e| format!("seal failed: {e}"))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &out))
}

/// Open a sealed value. Errors on wrong key (auth failure).
pub fn open(key: &[u8; KEY_LEN], sealed_b64: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(sealed_b64)
        .map_err(|e| format!("bad base64: {e}"))?;
    if raw.len() < NONCE_LEN + 16 {
        return Err("sealed value too short".into());
    }
    let (nonce_bytes, ct) = raw.split_at(NONCE_LEN);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), Payload { msg: ct, aad: &[] })
        .map_err(|e| format!("open failed: {e}"))
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let secret = b"keychain-secret-material";
        let salt = random_salt();
        let key = derive_key(secret, &salt);
        let sealed = seal(&key, b"hunter2-password").unwrap_or_else(|e| panic!("{e}"));
        let opened = open(&key, &sealed).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(opened, b"hunter2-password");
    }

    #[test]
    fn wrong_key_fails_to_open() {
        let salt = random_salt();
        let key1 = derive_key(b"secret-one", &salt);
        let key2 = derive_key(b"secret-two", &salt);
        let sealed = seal(&key1, b"data").unwrap_or_else(|e| panic!("{e}"));
        assert!(open(&key2, &sealed).is_err());
    }

    #[test]
    fn different_salts_derive_different_keys() {
        let k1 = derive_key(b"secret", &random_salt());
        let k2 = derive_key(b"secret", &random_salt());
        assert_ne!(k1, k2);
    }

    #[test]
    fn garbage_input_rejected() {
        let key = derive_key(b"x", &random_salt());
        assert!(open(&key, "not-base64!!").is_err());
        assert!(open(&key, "AAAA").is_err()); // too short even if valid b64
    }
}
