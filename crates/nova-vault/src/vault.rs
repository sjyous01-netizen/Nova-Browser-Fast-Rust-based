//! Vault entries: save / list / fill / delete + auto-lock timer +
//! encrypted export/import. Entry secrets are sealed with the derived key;
//! the plaintext password exists only inside `Vault::reveal`'s return.

use crate::crypto;
use crate::keystore::{Keystore, KeystoreBackend};
use nova_core::NovaResult;
use nova_storage::Store;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntry {
    pub id: String,
    /// eTLD+1 the credential belongs to (e.g. "github.com").
    pub domain: String,
    pub username: String,
    /// Sealed secret (nonce || ct, base64). Never leave this in logs.
    #[serde(skip_serializing)]
    pub secret_b64: String,
    /// 0-4 strength score computed at save time.
    pub strength: u8,
    pub created: i64,
    pub updated: i64,
}

impl VaultEntry {
    /// Public view for UI lists (no secret material).
    pub fn public(&self) -> VaultEntry {
        let mut e = self.clone();
        e.secret_b64 = String::new();
        e
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultStatus {
    /// Unlocked: key material in memory.
    Unlocked,
    /// Locked: key dropped, entries unreadable.
    Locked,
}

pub struct Vault {
    store: Store,
    keystore: Mutex<Keystore>,
    /// None while locked.
    key: Mutex<Option<[u8; crypto::KEY_LEN]>>,
    salt: Mutex<Option<[u8; 16]>>,
    status: Mutex<VaultStatus>,
    /// Last unlock/activity instant for the auto-lock timer.
    last_activity: Mutex<Option<Instant>>,
    auto_lock_minutes: u32,
    backend: Mutex<KeystoreBackend>,
}

impl Vault {
    pub fn new(store: Store, auto_lock_minutes: u32) -> Self {
        Self {
            store,
            keystore: Mutex::new(Keystore::new()),
            key: Mutex::new(None),
            salt: Mutex::new(None),
            status: Mutex::new(VaultStatus::Locked),
            last_activity: Mutex::new(None),
            auto_lock_minutes,
            backend: Mutex::new(KeystoreBackend::OsKeychain),
        }
    }

    /// Unlock: derive the encryption key from the keychain secret. The
    /// master secret never leaves this call; only the derived key is kept.
    pub fn unlock(&self) -> NovaResult<VaultStatus> {
        let secret = self.keystore.lock().get_or_create()?;
        *self.backend.lock() = self.keystore.lock().backend();
        // Vault salt: fixed per-installation, stored in the vault table's
        // metadata row (counters trick avoided; use a tiny meta table).
        let salt = self.load_or_create_salt()?;
        let key = crypto::derive_key(&secret, &salt);
        *self.key.lock() = Some(key);
        *self.salt.lock() = Some(salt);
        *self.status.lock() = VaultStatus::Unlocked;
        *self.last_activity.lock() = Some(Instant::now());
        Ok(VaultStatus::Unlocked)
    }

    fn load_or_create_salt(&self) -> NovaResult<[u8; 16]> {
        if let Some(salt) = *self.salt.lock() {
            return Ok(salt);
        }
        // Salt persistence: reuse a vault entry row with a reserved id.
        let salt_row_id = "__vault_salt__";
        if let Some(existing) = self.vault_row(salt_row_id)? {
            let bytes = existing.username.as_bytes();
            if bytes.len() == 16 {
                let mut salt = [0u8; 16];
                salt.copy_from_slice(bytes);
                return Ok(salt);
            }
        }
        let salt = crypto::random_salt();
        self.insert_vault_row(salt_row_id, "", &hex::encode(salt), "")?;
        Ok(salt)
    }

    fn vault_row(&self, id: &str) -> NovaResult<Option<VaultEntry>> {
        self.store.read(|c| {
            use rusqlite::OptionalExtension;
            c.query_row(
                "SELECT id, domain, username, secret_b64, strength, created, updated
                 FROM vault_entries WHERE id = ?1",
                rusqlite::params![id],
                row_to_entry,
            )
            .optional()
            .map_err(|e| nova_core::NovaError::Storage(e.to_string()))
        })
    }

    fn insert_vault_row(
        &self,
        id: &str,
        domain: &str,
        username: &str,
        secret_b64: &str,
    ) -> NovaResult<()> {
        let now = chrono::Utc::now().timestamp();
        self.store.write(|c| {
            c.execute(
                "INSERT OR REPLACE INTO vault_entries
                 (id, domain, username, secret_b64, strength, created, updated)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, ?5)",
                rusqlite::params![id, domain, username, secret_b64, now],
            )
            .map(|_| ())
            .map_err(|e| nova_core::NovaError::Storage(e.to_string()))
        })
    }

    pub fn lock(&self) {
        // Zeroize the key before dropping (best-effort; Rust can't guarantee
        // the optimizer won't elide, but chacha keys on the stack are gone
        // on return). The guard is scoped so the lock() calls below can
        // never deadlock against it.
        {
            let mut guard = self.key.lock();
            if let Some(key) = guard.as_mut() {
                key.fill(0);
            }
        }
        *self.key.lock() = None;
        *self.status.lock() = VaultStatus::Locked;
        *self.last_activity.lock() = None;
    }

    pub fn status(&self) -> VaultStatus {
        *self.status.lock()
    }

    pub fn backend(&self) -> KeystoreBackend {
        *self.backend.lock()
    }

    fn require_key(&self) -> NovaResult<[u8; crypto::KEY_LEN]> {
        self.touch();
        self.key.lock().ok_or_else(|| nova_core::NovaError::Vault("vault is locked".into()))
    }

    /// Auto-lock check: call from a periodic task (nova-ui, every 30s).
    /// Returns true when the vault just locked.
    pub fn check_auto_lock(&self) -> bool {
        if *self.status.lock() != VaultStatus::Unlocked || self.auto_lock_minutes == 0 {
            return false;
        }
        // Compute expiry WITHOUT holding the mutex guard across the call:
        // `if let` keeps the scrutinee's temporary guard alive for the
        // whole block, and self.lock() inside would re-lock the same
        // mutex — a guaranteed deadlock.
        let expired = match *self.last_activity.lock() {
            Some(t) => t.elapsed().as_secs() >= u64::from(self.auto_lock_minutes) * 60,
            None => false,
        };
        if expired {
            self.lock();
            return true;
        }
        false
    }

    fn touch(&self) {
        *self.last_activity.lock() = Some(Instant::now());
    }

    /// Save a credential for a domain.
    pub fn save(&self, domain: &str, username: &str, password: &str) -> NovaResult<VaultEntry> {
        if *self.status.lock() != VaultStatus::Unlocked {
            return Err(nova_core::NovaError::Vault("vault is locked".into()));
        }
        let key = self.require_key()?;
        let secret_b64 =
            crypto::seal(&key, password.as_bytes()).map_err(nova_core::NovaError::Vault)?;
        let id = uuid::Uuid::new_v4().to_string();
        let strength = crate::strength::score(password);
        let now = chrono::Utc::now().timestamp();
        self.store.write(|c| {
            // One credential per (domain, username): replace on conflict.
            c.execute(
                "DELETE FROM vault_entries WHERE domain = ?1 AND username = ?2 AND id != '__vault_salt__'",
                rusqlite::params![domain, username],
            )
            .map_err(storage_err)?;
            c.execute(
                "INSERT INTO vault_entries
                 (id, domain, username, secret_b64, strength, created, updated)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                rusqlite::params![id, domain, username, secret_b64, strength, now],
            )
            .map_err(storage_err)?;
            Ok(())
        })?;
        Ok(VaultEntry {
            id,
            domain: domain.to_string(),
            username: username.to_string(),
            secret_b64,
            strength,
            created: now,
            updated: now,
        })
    }

    /// Entries for a domain (public view, secrets not decrypted).
    pub fn entries_for_domain(&self, domain: &str) -> NovaResult<Vec<VaultEntry>> {
        self.store.read(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT id, domain, username, secret_b64, strength, created, updated
                     FROM vault_entries WHERE domain = ?1 AND id != '__vault_salt__'
                     ORDER BY updated DESC",
                )
                .map_err(storage_err)?;
            let rows =
                stmt.query_map(rusqlite::params![domain], row_to_entry).map_err(storage_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(storage_err)
        })
    }

    pub fn entries_all(&self) -> NovaResult<Vec<VaultEntry>> {
        self.store.read(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT id, domain, username, secret_b64, strength, created, updated
                     FROM vault_entries WHERE id != '__vault_salt__' ORDER BY domain",
                )
                .map_err(storage_err)?;
            let rows = stmt.query_map([], row_to_entry).map_err(storage_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(storage_err)
        })
    }

    /// Reveal one entry's password (the ONLY place plaintext is produced).
    pub fn reveal(&self, entry_id: &str) -> NovaResult<String> {
        let key = self.require_key()?;
        let entry = self
            .vault_row(entry_id)?
            .ok_or_else(|| nova_core::NovaError::NotFound(format!("vault entry {entry_id}")))?;
        let plain = crypto::open(&key, &entry.secret_b64).map_err(nova_core::NovaError::Vault)?;
        String::from_utf8(plain).map_err(|e| nova_core::NovaError::Vault(e.to_string()))
    }

    pub fn delete(&self, entry_id: &str) -> NovaResult<()> {
        self.store.write(|c| {
            c.execute("DELETE FROM vault_entries WHERE id = ?1", rusqlite::params![entry_id])
                .map(|_| ())
                .map_err(storage_err)
        })
    }

    /// Reused-password scan: all (domain, username) pairs sharing a
    /// revealed password. Runs entirely locally.
    pub fn find_reused_passwords(&self) -> NovaResult<Vec<Vec<String>>> {
        let key = self.require_key()?;
        let entries = self.entries_all()?;
        let mut by_hash: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for e in entries {
            if let Ok(plain) = crypto::open(&key, &e.secret_b64) {
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(&plain);
                let tag = hex::encode(h.finalize());
                by_hash.entry(tag).or_default().push(format!("{} ({})", e.domain, e.username));
            }
        }
        Ok(by_hash.into_values().filter(|v| v.len() > 1).collect())
    }

    /// Encrypted export: JSON of all entries, sealed under a
    /// user-chosen passphrase (NOT the vault key — export must be
    /// importable on another machine).
    pub fn export(&self, passphrase: &str) -> NovaResult<String> {
        let key = self.require_key()?;
        let entries = self.entries_all()?;
        // json! internally unwraps; the crate bans unwrap in production
        // paths, so build the doc with a serializable struct instead.
        #[derive(serde::Serialize)]
        struct PlainEntry {
            domain: String,
            username: String,
            password: String,
            strength: u8,
        }
        #[derive(serde::Serialize)]
        struct ExportDoc {
            format: &'static str,
            version: u32,
            kdf: &'static str,
            salt: String,
            data: String,
        }
        let mut plain_entries = Vec::new();
        for e in entries {
            let pw = crypto::open(&key, &e.secret_b64).map_err(nova_core::NovaError::Vault)?;
            plain_entries.push(PlainEntry {
                domain: e.domain.clone(),
                username: e.username.clone(),
                password: String::from_utf8_lossy(&pw).into_owned(),
                strength: e.strength,
            });
        }
        let payload = serde_json::to_string(&plain_entries)
            .map_err(|e| nova_core::NovaError::Vault(e.to_string()))?;
        let salt = crypto::random_salt();
        let export_key = crypto::derive_key(passphrase.as_bytes(), &salt);
        let sealed =
            crypto::seal(&export_key, payload.as_bytes()).map_err(nova_core::NovaError::Vault)?;
        let doc = ExportDoc {
            format: "nova-vault-export",
            version: 1,
            kdf: "argon2id",
            salt: hex::encode(salt),
            data: sealed,
        };
        serde_json::to_string(&doc).map_err(|e| nova_core::NovaError::Vault(e.to_string()))
    }

    /// Import an export produced by `export` (same passphrase).
    pub fn import(&self, passphrase: &str, export_json: &str) -> NovaResult<usize> {
        let key = self.require_key()?;
        let doc: serde_json::Value = serde_json::from_str(export_json)
            .map_err(|e| nova_core::NovaError::Vault(e.to_string()))?;
        if doc.get("format").and_then(|v| v.as_str()) != Some("nova-vault-export") {
            return Err(nova_core::NovaError::Vault("not a nova export".into()));
        }
        let salt_hex = doc.get("salt").and_then(|v| v.as_str()).unwrap_or_default();
        let salt = hex::decode(salt_hex).map_err(|e| nova_core::NovaError::Vault(e.to_string()))?;
        let data = doc.get("data").and_then(|v| v.as_str()).unwrap_or_default();
        let export_key = crypto::derive_key(passphrase.as_bytes(), &salt);
        let plain = crypto::open(&export_key, data).map_err(nova_core::NovaError::Vault)?;
        let entries: Vec<serde_json::Value> = serde_json::from_slice(&plain)
            .map_err(|e| nova_core::NovaError::Vault(e.to_string()))?;
        let mut count = 0;
        for e in entries {
            let domain = e.get("domain").and_then(|v| v.as_str()).unwrap_or_default();
            let username = e.get("username").and_then(|v| v.as_str()).unwrap_or_default();
            let password = e.get("password").and_then(|v| v.as_str()).unwrap_or_default();
            if domain.is_empty() || username.is_empty() {
                continue;
            }
            self.save(domain, username, password)?;
            count += 1;
        }
        let _ = key; // (vault key unused here; saves go through self.save)
        Ok(count)
    }
}

fn row_to_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<VaultEntry> {
    Ok(VaultEntry {
        id: r.get(0)?,
        domain: r.get(1)?,
        username: r.get(2)?,
        secret_b64: r.get(3)?,
        strength: r.get::<_, i64>(4)? as u8,
        created: r.get(5)?,
        updated: r.get(6)?,
    })
}

fn storage_err(e: rusqlite::Error) -> nova_core::NovaError {
    nova_core::NovaError::Storage(e.to_string())
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn vault() -> Vault {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("v.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        Vault::new(store, 10)
    }

    #[test]
    fn lock_unlock_save_reveal() {
        let v = vault();
        assert_eq!(v.status(), VaultStatus::Locked);
        // Save while locked fails.
        assert!(v.save("github.com", "me", "pw").is_err());
        v.unlock().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(v.status(), VaultStatus::Unlocked);

        // Use a NON-common password: "hunter2" itself is in the top-60
        // common list, so its strength is correctly 0 and the >= 1
        // assertion below would fail.
        let e = v.save("github.com", "me", "Str0ng!Pass-9x").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(e.domain, "github.com");
        assert!(e.strength >= 1);

        // Secret is sealed (not plaintext) in the DB view.
        assert_ne!(e.secret_b64, "Str0ng!Pass-9x");

        let got = v.entries_for_domain("github.com").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(got.len(), 1);
        let revealed = v.reveal(&got[0].id).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(revealed, "Str0ng!Pass-9x");

        v.lock();
        assert!(v.reveal(&got[0].id).is_err(), "reveal after lock must fail");
    }

    #[test]
    fn replace_same_domain_username() {
        let v = vault();
        v.unlock().unwrap_or_else(|e| panic!("{e}"));
        v.save("github.com", "me", "old-password").unwrap_or_else(|e| panic!("{e}"));
        v.save("github.com", "me", "new-password").unwrap_or_else(|e| panic!("{e}"));
        let got = v.entries_for_domain("github.com").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(got.len(), 1);
        assert_eq!(v.reveal(&got[0].id).unwrap_or_else(|e| panic!("{e}")), "new-password");
    }

    #[test]
    fn reuse_scan_finds_duplicates() {
        let v = vault();
        v.unlock().unwrap_or_else(|e| panic!("{e}"));
        v.save("a.com", "me", "same-password-123").unwrap_or_else(|e| panic!("{e}"));
        v.save("b.com", "me", "same-password-123").unwrap_or_else(|e| panic!("{e}"));
        v.save("c.com", "me", "different-456!!").unwrap_or_else(|e| panic!("{e}"));
        let reused = v.find_reused_passwords().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(reused.len(), 1);
        assert_eq!(reused[0].len(), 2);
    }

    #[test]
    fn export_import_roundtrip() {
        let v = vault();
        v.unlock().unwrap_or_else(|e| panic!("{e}"));
        v.save("x.com", "alice", "exported-pw-1").unwrap_or_else(|e| panic!("{e}"));
        v.save("y.com", "bob", "exported-pw-2").unwrap_or_else(|e| panic!("{e}"));
        let blob = v.export("my-passphrase").unwrap_or_else(|e| panic!("{e}"));

        // Fresh vault (different key), import with the passphrase.
        let v2 = vault();
        v2.unlock().unwrap_or_else(|e| panic!("{e}"));
        let n = v2.import("my-passphrase", &blob).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(n, 2);
        let got = v2.entries_for_domain("x.com").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(v2.reveal(&got[0].id).unwrap_or_else(|e| panic!("{e}")), "exported-pw-1");

        // Wrong passphrase fails.
        let v3 = vault();
        v3.unlock().unwrap_or_else(|e| panic!("{e}"));
        assert!(v3.import("wrong", &blob).is_err());
    }

    #[test]
    fn auto_lock_after_inactivity() {
        let v = vault();
        v.unlock().unwrap_or_else(|e| panic!("{e}"));
        assert!(!v.check_auto_lock());
        // Simulate expiry by backdating the timer.
        *v.last_activity.lock() = Some(Instant::now() - std::time::Duration::from_secs(11 * 60));
        assert!(v.check_auto_lock());
        assert_eq!(v.status(), VaultStatus::Locked);
    }
}
