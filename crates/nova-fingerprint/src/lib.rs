//! nova-fingerprint: Brave-style farbling engine.
//!
//! Farbling = returning plausible-but-noisy values instead of real ones so
//! that fingerprinting scripts get a DIFFERENT answer every session (per
//! site), while the page keeps working. The JS shim is generated per-site
//! with a seed derived from (site, session), which this crate computes.

pub mod farbling;
pub mod policy;
pub mod selftest;

pub use farbling::{farble_script, session_seed, FarbleOptions, SESSION_SALT};
pub use policy::{FingerprintPolicy, PerSiteOverrides};
pub use selftest::SELFTEST_SCRIPT;
