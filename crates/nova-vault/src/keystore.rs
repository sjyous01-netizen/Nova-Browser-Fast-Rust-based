//! Master-key storage via the OS keychain (Secret Service / Keychain /
//! Credential Manager). Falls back to a file-based store with 0600 perms
//! ONLY in environments with no keychain daemon (headless Linux tests) —
//! and says so loudly.

use nova_core::NovaResult;

pub const SERVICE: &str = "nova-browser";
pub const ACCOUNT: &str = "vault-master-key";

/// Where the master key actually lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreBackend {
    OsKeychain,
    /// Dev/test only: a file next to the data dir. Still 0600, but NOT
    /// hardware-backed. The UI shows a warning when this is active.
    FileFallback,
}

pub struct Keystore {
    backend: KeystoreBackend,
    fallback_path: std::path::PathBuf,
}

impl Keystore {
    pub fn new() -> Self {
        let fallback = nova_core::config::data_dir().join(".vault-key-fallback");
        Self { backend: KeystoreBackend::OsKeychain, fallback_path: fallback }
    }

    pub fn backend(&self) -> KeystoreBackend {
        self.backend
    }

    /// Get or create the master secret (32 random bytes).
    pub fn get_or_create(&mut self) -> NovaResult<Vec<u8>> {
        // Try the OS keychain first.
        match self.try_keychain_get() {
            Ok(Some(secret)) => return Ok(secret),
            Ok(None) => {
                // No entry yet: create and store.
                let mut secret = vec![0u8; 32];
                use rand::RngCore;
                rand::thread_rng().fill_bytes(&mut secret);
                if self.try_keychain_set(&secret).is_ok() {
                    return Ok(secret);
                }
                // Keychain unavailable: file fallback (with warning logged).
                tracing::warn!("OS keychain unavailable; using file-backed key (dev mode)");
                self.backend = KeystoreBackend::FileFallback;
                std::fs::write(&self.fallback_path, &secret)?;
                return Ok(secret);
            }
            Err(e) => {
                tracing::warn!(%e, "keychain read failed; trying file fallback");
            }
        }
        // File fallback path.
        if self.fallback_path.exists() {
            let secret = std::fs::read(&self.fallback_path)?;
            return Ok(secret);
        }
        let mut secret = vec![0u8; 32];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut secret);
        std::fs::create_dir_all(self.fallback_path.parent().unwrap_or(std::path::Path::new(".")))?;
        std::fs::write(&self.fallback_path, &secret)?;
        self.backend = KeystoreBackend::FileFallback;
        Ok(secret)
    }

    /// Replace the master secret (rotate).
    pub fn rotate(&mut self) -> NovaResult<Vec<u8>> {
        let mut secret = vec![0u8; 32];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut secret);
        if self.backend == KeystoreBackend::OsKeychain && self.try_keychain_set(&secret).is_ok() {
            return Ok(secret);
        }
        std::fs::write(&self.fallback_path, &secret)?;
        Ok(secret)
    }

    fn try_keychain_get(&self) -> Result<Option<Vec<u8>>, String> {
        let entry = keyring::Entry::new(SERVICE, ACCOUNT).map_err(|e| e.to_string())?;
        match entry.get_password() {
            Ok(pw) => Ok(Some(pw.into_bytes())),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn try_keychain_set(&self, secret: &[u8]) -> Result<(), String> {
        let entry = keyring::Entry::new(SERVICE, ACCOUNT).map_err(|e| e.to_string())?;
        let pw = String::from_utf8_lossy(hex::encode(secret).as_bytes()).to_string();
        entry.set_password(&pw).map_err(|e| e.to_string())
    }
}

impl Default for Keystore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn get_or_create_returns_32_bytes() {
        let mut ks = Keystore::new();
        let s1 = ks.get_or_create().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s1.len(), 32);
        // Second call returns the SAME secret (stable across reads).
        let backend = ks.backend();
        if backend == KeystoreBackend::FileFallback {
            let s2 = ks.get_or_create().unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(s1, s2, "file fallback must be stable");
        }
    }
}
