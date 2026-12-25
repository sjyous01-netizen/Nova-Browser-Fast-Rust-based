//! Typosquatting detection (Layer 3): damerau-levenshtein distance against
//! the bundled Umbrella top-200k + curated brand domains, plus the
//! "brand-keyword-in-subdomain but wrong eTLD+1" pattern.

use crate::lists::feeds::bundled_top_domains;
use crate::verdict::{Confidence, Layer, Signal};
use nova_core::url_util::UrlInfo;
use once_cell::sync::Lazy;
use std::collections::HashSet;
use strsim::jaro_winkler;

/// Top domains loaded once into a set. The 200k-entry set is ~5MB in
/// memory; lookups are O(1).
static TOP_DOMAINS: Lazy<HashSet<String>> =
    Lazy::new(|| bundled_top_domains().into_iter().collect());

/// Popular domains most-impersonated (top ~150 by rank from the bundle,
/// plus the brand list). Distance checks run against this small set for
/// speed; full set membership distinguishes "typo of a popular site" from
/// "typo of some long-tail site".
static POPULAR: Lazy<Vec<String>> = Lazy::new(|| {
    bundled_top_domains()
        .into_iter()
        .take(150)
        .chain(
            crate::lists::feeds::BRANDS.iter().flat_map(|(_, ds)| ds.iter().map(|d| d.to_string())),
        )
        .collect()
});

/// Suspicious TLDs weighted by abuse statistics (Spamhaus/ICANN reports):
/// cheap/free registrations dominate phishing.
const HIGH_ABUSE_TLDS: &[&str] = &[
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "icu", "cyou", "monster", "rest", "click", "link",
    "vip", "work", "fit", "bar",
];
const MEDIUM_ABUSE_TLDS: &[&str] =
    &["info", "online", "site", "website", "space", "live", "shop", "store", "fun"];

pub fn check(info: &UrlInfo) -> Vec<Signal> {
    let mut signals = Vec::new();
    let Some(rd) = &info.registrable_domain else {
        return signals;
    };

    // Exact top-domain match is a strong benign signal — short-circuit.
    if TOP_DOMAINS.contains(rd) {
        return signals;
    }

    // 1) Damerau-Levenshtein vs popular domains: single-character typos of
    // famous sites ("goggle.com", "arnazon.in").
    if let Some((target, dist)) = closest_typo_target(rd) {
        let confidence = match dist {
            1 => Confidence::HIGH.get(),
            2 => Confidence::MEDIUM.get(),
            _ => Confidence::LOW.get(),
        };
        signals.push(Signal {
            layer: Layer::Heuristic,
            confidence,
            code: "typosquat:edit-distance".into(),
            evidence: format!(
                "This domain is only {dist} character{} away from '{target}' — likely a typo-squat of the real site.",
                if dist == 1 { "" } else { "s" }
            ),
        });
    }

    // 2) Brand keyword in the domain but brand owns a different eTLD+1:
    // "sbi-netbanking.verify-account.top" contains "sbi" but the
    // registrable domain isn't sbi.co.in.
    if let Some(brand) = brand_keyword_mismatch(info, rd) {
        signals.push(Signal {
            layer: Layer::Heuristic,
            confidence: Confidence::HIGH.get(),
            code: "typosquat:brand-subdomain".into(),
            evidence: format!(
                "The name mentions '{brand}' but the site is served from '{rd}', which is not a {brand} domain."
            ),
        });
    }

    // 3) Jaro-Winkler similarity catch for multi-char rearrangements the
    // edit-distance check misses at distance > 2.
    if signals.iter().all(|s| s.code != "typosquat:edit-distance") {
        if let Some((target, sim)) = closest_jaro(rd) {
            if sim > 0.92 {
                signals.push(Signal {
                    layer: Layer::Heuristic,
                    confidence: Confidence::MEDIUM.get(),
                    code: "typosquat:similar-name".into(),
                    evidence: format!(
                        "This domain is suspiciously similar to '{target}' (similarity {sim:.0}%)."
                    ),
                });
            }
        }
    }

    // 4) High-abuse TLD bump: only when combined with other suspicion — a
    // lone .top site isn't phishing. We add it as a LOW signal that tips
    // warn-level decisions when another weak signal exists.
    let tld = rd.rsplit('.').next().unwrap_or_default().to_lowercase();
    if HIGH_ABUSE_TLDS.contains(&tld.as_str()) {
        signals.push(Signal {
            layer: Layer::Heuristic,
            confidence: Confidence::LOW.get(),
            code: "tld:high-abuse".into(),
            evidence: format!(
                "The '.{tld}' zone has a very high rate of fraudulent registrations."
            ),
        });
    } else if MEDIUM_ABUSE_TLDS.contains(&tld.as_str()) {
        signals.push(Signal {
            layer: Layer::Heuristic,
            confidence: 0.2,
            code: "tld:medium-abuse".into(),
            evidence: format!("The '.{tld}' zone is commonly used by low-reputation sites."),
        });
    }

    signals
}

/// Closest popular domain by damerau-levenshtein distance within 2 edits.
fn closest_typo_target(rd: &str) -> Option<(&'static str, u32)> {
    let mut best: Option<(&'static str, u32)> = None;
    // Same-TLD comparison only: "amazon.xyz" should compare against
    // "amazon.com" not random .xyz domains.
    let rd_tld = rd.rsplit('.').next().unwrap_or_default();
    for target in POPULAR.iter() {
        let target_tld = target.rsplit('.').next().unwrap_or_default();
        if target_tld != rd_tld {
            continue;
        }
        let d = strsim::damerau_levenshtein(rd, target) as u32;
        if d == 0 {
            return None; // exact popular domain — handled by caller
        }
        if d <= 2 && best.map(|(_, bd)| d < bd).unwrap_or(true) {
            best = Some((target.as_str(), d));
        }
    }
    best
}

fn closest_jaro(rd: &str) -> Option<(&'static str, f64)> {
    let rd_tld = rd.rsplit('.').next().unwrap_or_default();
    let mut best: Option<(&'static str, f64)> = None;
    for target in POPULAR.iter() {
        let target_tld = target.rsplit('.').next().unwrap_or_default();
        if target_tld != rd_tld || target.len() < 6 {
            continue;
        }
        let sim = jaro_winkler(rd, target);
        if sim < 1.0 && best.map(|(_, bs)| sim > bs).unwrap_or(true) {
            best = Some((target.as_str(), sim));
        }
    }
    best
}

/// "brand-keyword-in-subdomain-but-wrong-eTLD" pattern: the host (or its
/// labels) mention a brand whose real domains are known, yet the
/// registrable domain is unrelated.
fn brand_keyword_mismatch(info: &UrlInfo, rd: &str) -> Option<&'static str> {
    // The full host without dots, lowercased, for compound checks.
    let host_flat = info.host.replace(['-', '.'], "");
    for (brand, domains) in crate::lists::feeds::BRANDS {
        // Legit when the registrable domain IS one of the brand's domains
        // (e.g. mail.google.com → rd google.com). This check must come
        // first: brands appear in their own subdomains all the time.
        let legit = domains.iter().any(|d| rd.eq_ignore_ascii_case(d));
        if legit {
            continue;
        }
        // Short brands produce false positives ("sbi" inside "asbestos…"),
        // so require the brand token to appear as its own label or a
        // leading token of a label.
        let appears = info.host.split('.').any(|label| {
            label.split('-').any(|tok| {
                tok.eq_ignore_ascii_case(brand)
                    || tok.len() > 3 && tok.to_lowercase().starts_with(brand)
            })
        }) || host_flat.contains(&format!("{}secure", brand))
            || host_flat.contains(&format!("secure{}", brand))
            || host_flat.contains(&format!("{}account", brand))
            || host_flat.contains(&format!("{}verify", brand))
            || host_flat.contains(&format!("{}login", brand))
            || host_flat.contains(&format!("{}support", brand));
        if appears {
            return Some(brand);
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn check_host(host: &str) -> Vec<Signal> {
        let info = UrlInfo::parse(&format!("https://{host}/")).unwrap_or_else(|e| panic!("{e}"));
        check(&info)
    }

    fn codes(sigs: &[Signal]) -> Vec<&str> {
        sigs.iter().map(|s| s.code.as_str()).collect()
    }

    #[test]
    fn popular_domain_clean() {
        assert!(check_host("google.com").is_empty());
        assert!(check_host("en.wikipedia.org").is_empty());
    }

    #[test]
    fn single_char_typo_high_confidence() {
        let sigs = check_host("goggle.com");
        assert!(codes(&sigs).contains(&"typosquat:edit-distance"), "{sigs:?}");
        let typo = sigs
            .iter()
            .find(|s| s.code == "typosquat:edit-distance")
            .unwrap_or_else(|| panic!("missing"));
        assert!(typo.evidence.contains("google.com"), "{}", typo.evidence);
        assert!(typo.confidence >= 0.85);
    }

    #[test]
    fn amazon_two_char_typo() {
        let sigs = check_host("arnazon.com");
        assert!(codes(&sigs).contains(&"typosquat:edit-distance"), "{sigs:?}");
    }

    #[test]
    fn brand_in_subdomain_wrong_etld() {
        let sigs = check_host("sbi-netbanking.verify-account.top");
        assert!(codes(&sigs).contains(&"typosquat:brand-subdomain"), "{sigs:?}");
        let sig = sigs
            .iter()
            .find(|s| s.code == "typosquat:brand-subdomain")
            .unwrap_or_else(|| panic!("missing"));
        assert!(sig.evidence.contains("sbi"));
        assert!(sig.confidence >= 0.85);
    }

    #[test]
    fn real_brand_domain_not_flagged() {
        // The brand's own country domain must stay clean.
        assert!(check_host("onlinesbi.sbi").is_empty());
        assert!(check_host("amazon.in").is_empty());
    }

    #[test]
    fn abuse_tld_signal() {
        let sigs = check_host("totally-unknown-random-thing.xyz");
        assert!(codes(&sigs).contains(&"tld:high-abuse"), "{sigs:?}");
    }

    #[test]
    fn jaro_catches_rearrangement() {
        // "micorsoft" style rearrangements.
        let sigs = check_host("micorsoft.com");
        assert!(
            codes(&sigs).iter().any(|c| c.starts_with("typosquat")),
            "micorsoft.com not flagged: {sigs:?}"
        );
    }
}
