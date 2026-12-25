//! nova-vault: the password vault.
//!
//! Threat model: database file stolen (disk compromise, backup leak). The
//! master key never touches SQLite — it lives in the OS keychain; every
//! entry is sealed with chacha20poly1305 under a key derived from the
//! keychain secret via argon2id. The vault auto-locks after inactivity.
//!
//! Phishing correlation (the KEY feature): autofill is refused on hosts the
//! shield has flagged, and saving/using a credential on an origin that
//! doesn't match its stored domain requires an explicit extra confirmation
//! — surfaced to the UI via `AutofillDecision`.

pub mod crypto;
pub mod keystore;
pub mod phishing_guard;
pub mod strength;
pub mod vault;

pub use phishing_guard::{AutofillDecision, PhishingGuard};
pub use vault::{Vault, VaultEntry, VaultStatus};
