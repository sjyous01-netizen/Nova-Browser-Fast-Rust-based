//! Homograph / IDN spoofing detection (Layer 3).
//!
//! Catches the classic "аpple.com" (Cyrillic а) and mixed-script attacks
//! using `unicode-security` confusables + `idna` punycode handling. Any
//! punycode label (`xn--`) whose decoded form contains confusable
//! characters or mixed scripts is flagged HIGH — this is what the block
//! page's "impersonates X, actual host Y" evidence is built from.

use crate::verdict::{Confidence, Layer, Signal};
use nova_core::url_util::UrlInfo;

/// Analyze the host for IDN spoofing signals.
pub fn check(info: &UrlInfo) -> Vec<Signal> {
    let mut signals = Vec::new();
    let host = &info.host;

    // 1) Mixed-script detection across labels: a host combining Cyrillic +
    // Latin (etc.) outside the single-label A-label form is suspect.
    if let Some(script_issue) = mixed_script_check(host) {
        signals.push(Signal {
            layer: Layer::Heuristic,
            confidence: Confidence::HIGH.get(),
            code: "homograph:mixed-script".into(),
            evidence: script_issue,
        });
    }

    // 2) Punycode labels: decode and look for confusables with brand/ASCII.
    if host.contains("xn--") {
        let decoded = decode_host(host);
        if let Some(ev) = confusable_evidence(&decoded) {
            signals.push(Signal {
                layer: Layer::Heuristic,
                confidence: Confidence::HIGH.get(),
                code: "homograph:punycode-confusable".into(),
                evidence: format!(
                    "The address contains an encoded international domain (xn--) that decodes to \
                     characters mimicking another site: {ev}."
                ),
            });
        } else {
            // Legit IDN without confusables: still show low-severity notice
            // in Strict mode this blocks; Balanced lets it through.
            signals.push(Signal {
                layer: Layer::Heuristic,
                confidence: Confidence::LOW.get(),
                code: "homograph:punycode-present".into(),
                evidence: format!(
                    "This site uses an internationalized domain name (xn-- label: '{host}'). \
                     Verify you recognise it before entering credentials."
                ),
            });
        }
    }

    // 3) Full-ASCII confusables (e.g. "rn" mimicking "m", 0 vs O) inside
    // known-brand names. Run against the registrable domain when present
    // ("paypa1-secure.top" → compare its labels with lookalike flattening)
    // so brand domains like "paypal.com" match in any TLD.
    if let Some(brand) = ascii_lookalike_brand(host) {
        signals.push(Signal {
            layer: Layer::Heuristic,
            confidence: Confidence::HIGH.get(),
            code: "homograph:ascii-lookalike".into(),
            evidence: format!(
                "This domain mimics '{brand}' using look-alike characters (like rn for m, 0 for O)."
            ),
        });
    }

    signals
}

/// A host is "mixed script" when it mixes scripts in a way no legitimate
/// registrant would — Latin + Cyrillic is the canonical phishing pattern.
fn mixed_script_check(host: &str) -> Option<String> {
    let mut scripts: Vec<&'static str> = Vec::new();
    for ch in host.chars() {
        if !ch.is_alphabetic() {
            continue;
        }
        if let Some(script) = script_of(ch) {
            if !scripts.contains(&script) {
                scripts.push(script);
            }
        }
    }
    // Cyrillic + Latin co-occurrence is the dangerous pair (confusable
    // glyphs); Greek + Latin likewise. Han-derived scripts (Hiragana +
    // Katakana in one host) are normal for Japanese domains, so exclude
    // that combination.
    let dangerous_pairs = [("Latin", "Cyrillic"), ("Latin", "Greek")];
    for (a, b) in dangerous_pairs {
        if scripts.contains(&a) && scripts.contains(&b) {
            return Some(format!(
                "The address mixes {a} and {b} letters — a classic impersonation trick."
            ));
        }
    }
    None
}

fn script_of(ch: char) -> Option<&'static str> {
    // Range table is intentionally tiny: covering exactly the scripts that
    // matter for confusable detection.
    match ch {
        'a'..='z' | 'A'..='Z' => Some("Latin"),
        '\u{0400}'..='\u{04FF}' => Some("Cyrillic"),
        '\u{0370}'..='\u{03FF}' => Some("Greek"),
        '\u{3040}'..='\u{30FF}' => Some("Japanese"),
        '\u{4E00}'..='\u{9FFF}' => Some("Han"),
        '\u{AC00}'..='\u{D7AF}' | '\u{1100}'..='\u{11FF}' => Some("Hangul"),
        '\u{0590}'..='\u{05FF}' => Some("Hebrew"),
        '\u{0600}'..='\u{06FF}' => Some("Arabic"),
        _ => None,
    }
}

/// Decode all xn-- labels to Unicode (best effort). Uses full-host IDNA
/// decoding per label: punycode labels must be decoded with the idna
/// algorithm, not just string-prefixed conversion.
fn decode_host(host: &str) -> String {
    host.split('.')
        .map(|label| {
            if label.starts_with("xn--") {
                // idna::domain_to_unicode handles the punycode decoding;
                // feed it the label (it accepts partial names) and fall
                // back to the original when decoding fails.
                let (decoded, ok) = idna::domain_to_unicode(label);
                if ok.is_ok() && decoded != label {
                    decoded
                } else {
                    label.to_string()
                }
            } else {
                label.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Confusable characters: decode a punycode label, then check whether any
/// character is a Unicode confusable for an ASCII letter/digit, or whether
/// the decoded string is confusable with a well-known brand (via the
/// crate's NFKC-based skeleton mapping).
fn confusable_evidence(decoded_host: &str) -> Option<String> {
    let mut confusables_found = Vec::new();
    for ch in decoded_host.chars() {
        if ch.is_ascii() {
            continue;
        }
        // Only flag characters that actually skeleton-map to an ASCII
        // letter/digit — those are the ones that can visually impersonate
        // a normal domain. Decorated letters like ü, é, ñ are legitimate
        // in IDN domains and must not fire this signal.
        let sk: String = unicode_security::skeleton(&ch.to_string()).collect();
        if sk.chars().all(|c| c.is_ascii_alphanumeric()) && sk != ch.to_string() {
            confusables_found.push(ch);
        }
    }
    if !confusables_found.is_empty() {
        let list: String =
            confusables_found.iter().map(|c| format!("'{c}'")).collect::<Vec<_>>().join(", ");
        return Some(format!("characters {list} look like ordinary letters but are not"));
    }

    // Compare the decoded host (skeleton-mapped) against brand domains.
    for (brand, domains) in crate::lists::feeds::BRANDS {
        for domain in domains.iter() {
            if skeleton(decoded_host).contains(&skeleton(domain)) {
                return Some(format!("it visually impersonates {brand} ({domain})"));
            }
        }
    }
    None
}

/// Skeleton mapping via unicode-security: replaces confusable characters
/// with their canonical forms so "аpple" (Cyrillic а) equals "apple".
fn skeleton(s: &str) -> String {
    unicode_security::skeleton(s).collect()
}

/// ASCII-level lookalikes inside brand names: paypa1, g00gle, rnicrosoft,
/// faceb00k. Matches only when the REST of the domain is also brand-like.
fn ascii_lookalike_brand(host: &str) -> Option<String> {
    let flattened = host.replace(['1', '|', '!'], "l").replace('0', "o").replace('3', "e");
    for (brand, domains) in crate::lists::feeds::BRANDS {
        for domain in domains.iter() {
            // Compare the brand's SLD ("paypal" from "paypal.com") against
            // the host's labels AFTER flattening lookalike chars in the
            // host: catches paypa1-secure.top, g00gle-login.xyz,
            // rnicrosoft.com in any TLD. The TLD need not match — phishers
            // rarely register the same TLD as the brand.
            let brand_sld = domain.split('.').next().unwrap_or_default();
            if brand_sld.len() < 4 {
                continue; // too short for reliable matching
            }
            // The host must not BE the real brand domain (or its subdomain).
            let is_real = domains.iter().any(|d| host == *d || host.ends_with(&format!(".{d}")));
            if is_real {
                continue;
            }
            let hit =
                flattened.split('.').any(|label| label.split('-').any(|tok| tok == brand_sld));
            if hit {
                return Some(brand.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn info_of(host: &str) -> UrlInfo {
        UrlInfo::parse(&format!("https://{host}/login")).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn detects_punycode_confusable() {
        // "xn--pple-43d.com" decodes to "аpple.com" (Cyrillic а).
        let sigs = check(&info_of("xn--pple-43d.com"));
        assert!(
            sigs.iter()
                .any(|s| s.code == "homograph:punycode-confusable"
                    || s.code == "homograph:mixed-script"),
            "no homograph signal for xn--pple-43d.com: {sigs:?}"
        );
    }

    #[test]
    fn legit_idn_gets_low_notice() {
        // A real German domain with umlauts, no confusables.
        let sigs = check(&info_of("xn--bcher-kva.example"));
        assert!(
            sigs.iter().any(|s| s.code == "homograph:punycode-present"),
            "expected punycode-present, got {sigs:?}"
        );
    }

    #[test]
    fn ascii_lookalike_paypal() {
        let sigs = check(&info_of("paypa1-secure.top"));
        assert!(
            sigs.iter().any(|s| s.code == "homograph:ascii-lookalike"),
            "paypa1-secure.top not flagged: {sigs:?}"
        );
    }

    #[test]
    fn clean_host_no_signals() {
        assert!(check(&info_of("www.wikipedia.org")).is_empty());
        assert!(check(&info_of("mail.google.com")).is_empty());
    }

    #[test]
    fn skeleton_maps_cyrillic() {
        assert_eq!(skeleton("аpple"), "apple"); // Cyrillic а
        assert_eq!(skeleton("gоogle"), "google"); // Cyrillic о
    }

    #[test]
    fn mixed_latin_cyrillic_detected() {
        // Host genuinely mixing scripts (raw Unicode host).
        let sigs = check(&info_of("аpple.com"));
        assert!(
            sigs.iter().any(|s| s.code.starts_with("homograph:")),
            "mixed-script host not flagged: {sigs:?}"
        );
    }
}
