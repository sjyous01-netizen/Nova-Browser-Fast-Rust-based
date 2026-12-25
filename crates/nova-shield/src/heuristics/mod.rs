//! Layer 3: local heuristics engine. All modules are pure/fast except
//! domain age (RDAP, cached) and shortener expansion (bounded, best-effort).

pub mod domain_age;
pub mod homograph;
pub mod shortener;
pub mod signals;
pub mod typosquat;

use crate::verdict::Signal;
use nova_core::url_util::UrlInfo;

/// Run every pure heuristic synchronously. Domain age and shortener
/// expansion are orchestrated by the pipeline (lib.rs) because they do I/O.
pub fn check_all(info: &UrlInfo, full_url: &str) -> Vec<Signal> {
    let mut signals = Vec::new();
    signals.extend(homograph::check(info));
    signals.extend(typosquat::check(info));
    signals.extend(signals::check(info, full_url));
    signals.sort_by(|a, b| {
        b.confidence.partial_cmp(&a.confidence).unwrap_or(std::cmp::Ordering::Equal)
    });
    signals
}
