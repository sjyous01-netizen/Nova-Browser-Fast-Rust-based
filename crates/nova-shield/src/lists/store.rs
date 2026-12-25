//! Layer 1 store: in-memory SHA256 hash set with a Bloom prefilter.
//!
//! Hot-path contract: `contains()` is pure in-memory, O(1), no I/O, no
//! allocation beyond the hash — comfortably under 1ms even at millions of
//! entries. Updates swap a whole new `ThreatHashes` behind an ArcSwap-style
//! `arc_swap` guard so lookups never see a half-updated set.

use crate::lists::canonical;
use parking_lot::RwLock;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::Arc;

/// Immutable snapshot of one list's hashes. Cloning the Arc is O(1).
#[derive(Default)]
pub struct ThreatHashes {
    /// Full SHA256 set of canonical URLs.
    exact: HashSet<[u8; 32]>,
    /// SHA256 set of host-only entries (blocks every path on the host).
    hosts: HashSet<[u8; 32]>,
    /// Bloom filter over both sets for a fast negative answer. False
    /// positives fall through to the exact sets, so correctness holds.
    bloom: Option<Bloom>,
    pub name: &'static str,
    pub updated_at: i64,
}

impl ThreatHashes {
    pub fn from_urls(name: &'static str, urls: impl IntoIterator<Item = String>) -> Self {
        let mut exact = HashSet::new();
        let mut hosts = HashSet::new();
        for u in urls {
            // Full canonical URL hash.
            if let Some(c) = canonical::canonicalize(&u) {
                exact.insert(hash_of(&c));
            }
            // Host-only hash catches path variations of a bad host.
            if let Ok(parsed) = url::Url::parse(&u) {
                if let Some(h) = parsed.host_str() {
                    hosts.insert(hash_of(&format!("host:{}", h.to_lowercase())));
                }
            }
        }
        let bloom = Bloom::build(exact.iter().chain(hosts.iter()).copied());
        Self { exact, hosts, bloom: Some(bloom), name, updated_at: now() }
    }

    /// O(1) membership test for a URL: bloom first, then exact sets.
    pub fn contains_url(&self, url: &str) -> bool {
        let keys = canonical::lookup_keys(url);
        self.contains_keys(&keys, url)
    }

    fn contains_keys(&self, keys: &[String], url: &str) -> bool {
        let Some(bloom) = &self.bloom else { return self.slow_contains(keys, url) };
        // Fast path: if none of the candidate hashes is even in the bloom,
        // the answer is definitely no — no set lookups needed at all.
        let candidates: Vec<[u8; 32]> = keys
            .iter()
            .map(|k| hash_of(k))
            .chain(std::iter::once(hash_of(&host_key_of(url))))
            .collect();
        if !candidates.iter().any(|h| bloom.may_contain(h)) {
            return false;
        }
        self.slow_contains(keys, url)
    }

    fn slow_contains(&self, keys: &[String], url: &str) -> bool {
        if keys.iter().any(|k| self.exact.contains(&hash_of(k))) {
            return true;
        }
        self.hosts.contains(&hash_of(&host_key_of(url)))
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.hosts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.hosts.is_empty()
    }
}

fn host_key_of(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| format!("host:{}", h.to_lowercase())))
        .unwrap_or_default()
}

fn hash_of(s: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Space-efficient probabilistic set membership. 1% FPR target at ~10 bits
/// per entry keeps memory tiny (1M URLs ≈ 1.2MB) with hash-only storage.
pub struct Bloom {
    bits: Vec<u64>,
    num_hashes: u32,
    mask: u64,
}

impl Bloom {
    /// Build a bloom filter sized for `items`. Named `build`, not
    /// `from_iter`, to avoid confusion with the std trait method.
    pub fn build(items: impl Iterator<Item = [u8; 32]>) -> Self {
        let n = items.size_hint().1.unwrap_or(1024).max(64);
        // bits = n * 10, rounded up to a power of two >= 1024 for cheap
        // masking. k = 7 hashes ≈ optimal for 10 bits/element.
        let mut bits_len = 1024usize.next_power_of_two();
        while bits_len < n * 10 {
            bits_len *= 2;
        }
        let bits = vec![0u64; bits_len.div_ceil(64)];
        let mut bloom = Self { bits, num_hashes: 7, mask: (bits_len - 1) as u64 };
        for item in items {
            bloom.insert(&item);
        }
        bloom
    }

    pub fn insert(&mut self, item: &[u8; 32]) {
        let (h1, h2) = split_hash(item);
        for k in 0..self.num_hashes {
            let idx = self.index(h1, h2, k);
            self.bits[idx / 64] |= 1u64 << (idx % 64);
        }
    }

    pub fn may_contain(&self, item: &[u8; 32]) -> bool {
        let (h1, h2) = split_hash(item);
        (0..self.num_hashes).all(|k| {
            let idx = self.index(h1, h2, k);
            self.bits[idx / 64] & (1u64 << (idx % 64)) != 0
        })
    }

    fn index(&self, h1: u64, h2: u64, k: u32) -> usize {
        // Double hashing (Kirsch–Mitzenmacher): h_k = h1 + k*h2 mod m.
        (h1.wrapping_add((k as u64).wrapping_mul(h2)) & self.mask) as usize
    }
}

fn split_hash(item: &[u8; 32]) -> (u64, u64) {
    let mut b1 = [0u8; 8];
    let mut b2 = [0u8; 8];
    b1.copy_from_slice(&item[0..8]);
    b2.copy_from_slice(&item[8..16]);
    (u64::from_be_bytes(b1), u64::from_be_bytes(b2))
}

/// Live, updatable collection of lists. Lookups take a read lock and probe
/// each list; updates build a fresh `ThreatHashes` and swap it in.
#[derive(Default)]
pub struct ListStore {
    lists: RwLock<Vec<Arc<ThreatHashes>>>,
}

impl ListStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace (or add) a list by name. The swap is atomic for readers.
    pub fn set_list(&self, hashes: ThreatHashes) {
        let mut lists = self.lists.write();
        if let Some(slot) = lists.iter_mut().find(|l| l.name == hashes.name) {
            *slot = Arc::new(hashes);
        } else {
            lists.push(Arc::new(hashes));
        }
    }

    pub fn remove_list(&self, name: &str) {
        self.lists.write().retain(|l| l.name != name);
    }

    /// Probe every list; returns the list name on a hit. This is the <1ms
    /// hot path — no allocation beyond the lookup keys.
    pub fn find_hit(&self, url: &str) -> Option<&'static str> {
        let lists = self.lists.read();
        for l in lists.iter() {
            if l.contains_url(url) {
                // Name borrows from the static list definition, safe to
                // return without cloning the guard.
                return Some(l.name);
            }
        }
        None
    }

    pub fn total_entries(&self) -> usize {
        self.lists.read().iter().map(|l| l.len()).sum()
    }

    pub fn list_names(&self) -> Vec<&'static str> {
        self.lists.read().iter().map(|l| l.name).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URLS: &[&str] =
        &["https://phish.example-bad.top/login", "https://malware.example-bad.xyz/download.exe"];

    fn store_with_urls() -> ListStore {
        let s = ListStore::new();
        s.set_list(ThreatHashes::from_urls("test", URLS.iter().map(|u| u.to_string())));
        s
    }
    #[test]
    fn exact_hits_and_misses() {
        let s = store_with_urls();
        assert_eq!(s.find_hit("https://phish.example-bad.top/login"), Some("test"));
        assert_eq!(s.find_hit("https://malware.example-bad.xyz/download.exe"), Some("test"));
        assert_eq!(s.find_hit("https://ok.example-good.com/"), None);
    }

    #[test]
    fn host_variant_caught_via_host_set() {
        // A different path on a listed host still hits (host-only hash).
        let s = store_with_urls();
        assert_eq!(s.find_hit("https://phish.example-bad.top/other/path"), Some("test"));
    }

    #[test]
    fn canonical_equivalence_hits() {
        // Different case / fragment / default port must still match.
        let s = store_with_urls();
        assert_eq!(s.find_hit("HTTPS://PHISH.EXAMPLE-BAD.TOP/login#now"), Some("test"));
    }

    #[test]
    fn bloom_no_false_negatives() {
        // Every inserted URL must be reported (bloom never says "no" to a
        // member). Random non-members are usually fast-rejected.
        let hashes = ThreatHashes::from_urls("t", URLS.iter().map(|u| u.to_string()));
        for u in URLS {
            assert!(hashes.contains_url(u), "false negative for {u}");
        }
    }

    #[test]
    fn swap_replaces_list() {
        let s = store_with_urls();
        s.set_list(ThreatHashes::from_urls("test", ["https://other.bad.io/".to_string()]));
        assert_eq!(s.find_hit("https://phish.example-bad.top/login"), None);
        assert_eq!(s.find_hit("https://other.bad.io/"), Some("test"));
    }

    #[test]
    fn hot_path_latency_budget() {
        // Guard the <1ms budget: 1000 lookups against a populated list
        // should complete well under 1s aggregate (i.e. <1ms each).
        let urls: Vec<String> = (0..20_000)
            .map(|i| format!("https://host{i}.example.com/page/{i}"))
            .chain(URLS.iter().map(|u| u.to_string()))
            .collect();
        let hashes = ThreatHashes::from_urls("bench", urls);
        let s = ListStore::new();
        s.set_list(hashes);

        let t0 = std::time::Instant::now();
        for i in 0..1000 {
            let url = format!("https://host{i}.example.com/page/{i}");
            let _ = s.find_hit(&url);
        }
        let per_lookup = t0.elapsed().as_micros() as f64 / 1000.0;
        assert!(per_lookup < 1000.0, "per-lookup {per_lookup}µs exceeds 1ms budget");
    }
}
