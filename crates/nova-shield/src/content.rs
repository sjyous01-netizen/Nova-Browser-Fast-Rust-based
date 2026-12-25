//! Layer 4: content-level inspection. The heavy lifting happens in injected
//! JavaScript (runs in the page, sees the DOM live); this module owns the
//! script text, the message schema the script posts back, and the Rust-side
//! evaluation of those reports.

use crate::verdict::{Confidence, Layer, Signal};
use serde::{Deserialize, Serialize};

/// The inspection script injected into every page load (post-DOM-ready).
/// It reports:
///   1. Credential forms POSTing to a DIFFERENT origin than the page URL
///      (classic credential exfiltration),
///   2. Page identity mismatch: <title> claims a known brand but the
///      domain is not that brand's,
///   3. Password fields being typed into (vault correlation hook).
///
/// Posted back via `window.__novaReport` polled by the IPC bridge, or (in
/// Tauri) via `window.__TAURI__` when available. The script is defensive:
/// any throw is caught and swallowed — a broken page must not loop forever.
pub const INSPECT_SCRIPT: &str = r#"
(function () {
  if (window.__novaInspectInstalled) return;
  window.__novaInspectInstalled = true;

  var PAGE_ORIGIN = location.origin;
  var BRAND_WORDS = ["google","gmail","apple","icloud","microsoft","outlook","office",
    "amazon","facebook","instagram","whatsapp","netflix","paypal","ebay","twitter",
    "linkedin","github","dropbox","adobe","sbi","hdfc","icici","axis","kotak","pnb",
    "airtel","jio","irctc","lic","chase","wellsfargo","bankofamerica","citibank",
    "hsbc","barclays","lloyds","santander","revolut","binance","coinbase","metamask",
    "steam","roblox","discord","zoom","dhl","fedex","ups","usps"];

  function isPasswordLike(el) {
    if (!el) return false;
    var t = (el.type || "").toLowerCase();
    var n = (el.name || "") + " " + (el.id || "") + " " + (el.placeholder || "");
    n = n.toLowerCase();
    return t === "password" || /pass(word)?|pwd|passwd/.test(n);
  }
  function isEmailLike(el) {
    var t = (el.type || "").toLowerCase();
    var n = ((el.name || "") + " " + (el.id || "") + " " + (el.placeholder || "")).toLowerCase();
    return t === "email" || /e-?mail|userid|username|login|user_id|user/.test(n);
  }
  function abs(u) {
    try { return new URL(u, document.baseURI).href; } catch (e) { return null; }
  }
  function originOf(u) {
    try { return new URL(u).origin; } catch (e) { return null; }
  }

  function report(obj) {
    try {
      window.__novaReports = window.__novaReports || [];
      window.__novaReports.push(obj);
      // Tauri IPC path (when the core bridge is present).
      if (window.__novaIpc) window.__novaIpc(JSON.stringify(obj));
    } catch (e) { /* never break the page */ }
  }

  // ---- 1) form hijack detection -------------------------------------
  function scanForms() {
    var forms = document.querySelectorAll("form");
    for (var i = 0; i < forms.length; i++) {
      var f = forms[i];
      var action = f.getAttribute("action") || location.href;
      var target = abs(action) || location.href;
      var tOrigin = originOf(target);
      var hasPass = f.querySelector("input[type=password]") != null;
      var fields = f.querySelectorAll("input, select, textarea");
      var hasEmail = false;
      for (var k = 0; k < fields.length; k++) { if (isEmailLike(fields[k])) { hasEmail = true; break; } }
      if (!hasPass && !hasEmail) continue;
      if (tOrigin && tOrigin !== PAGE_ORIGIN) {
        report({
          type: "credential-exfil",
          pageOrigin: PAGE_ORIGIN,
          formOrigin: tOrigin,
          formAction: target,
          hasPassword: hasPass
        });
      }
    }
  }

  // ---- 2) script-based exfil (fetch/XHR/sendBeacon) ------------------
  function hookNetwork() {
    var origFetch = window.fetch;
    if (origFetch) {
      window.fetch = function (input, init) {
        try {
          var u = typeof input === "string" ? input : (input && input.url) || "";
          if (u && (init && init.body || "")) {
            var body = String(init && init.body || "");
            var uO = originOf(abs(u) || "");
            if (uO && uO !== PAGE_ORIGIN && /pass(word)?|pwd|secret|token|credential/i.test(body)) {
              report({ type: "credential-exfil", pageOrigin: PAGE_ORIGIN, formOrigin: uO, formAction: abs(u), hasPassword: true });
            }
          }
        } catch (e) {}
        return origFetch.apply(this, arguments);
      };
    }
    var OrigXHR = window.XMLHttpRequest;
    if (OrigXHR) {
      var origOpen = OrigXHR.prototype.open;
      OrigXHR.prototype.open = function (method, url) {
        this.__novaUrl = url;
        return origOpen.apply(this, arguments);
      };
      var origSend = OrigXHR.prototype.send;
      OrigXHR.prototype.send = function (body) {
        try {
          var uO = originOf(abs(this.__novaUrl || "") || "");
          var b = String(body || "");
          if (uO && uO !== PAGE_ORIGIN && /pass(word)?|pwd|secret|token|credential/i.test(b)) {
            report({ type: "credential-exfil", pageOrigin: PAGE_ORIGIN, formOrigin: uO, formAction: abs(this.__novaUrl), hasPassword: true });
          }
        } catch (e) {}
        return origSend.apply(this, arguments);
      };
    }
  }

  // ---- 3) brand-in-title mismatch -----------------------------------
  function scanTitle() {
    var title = (document.title || "").toLowerCase();
    var host = location.hostname.toLowerCase();
    for (var i = 0; i < BRAND_WORDS.length; i++) {
      var b = BRAND_WORDS[i];
      if (title.indexOf(b) !== -1 && host.indexOf(b + ".") === -1 && host.indexOf("." + b + ".") === -1) {
        // The title claims brand b but the host doesn't contain it.
        report({ type: "brand-mismatch", pageOrigin: PAGE_ORIGIN, brand: b, title: document.title });
        break;
      }
    }
  }

  // ---- 4) password typing hook (vault correlation) -------------------
  document.addEventListener("input", function (ev) {
    try {
      if (isPasswordLike(ev.target)) {
        report({ type: "password-typed", pageOrigin: PAGE_ORIGIN, host: location.hostname });
      }
    } catch (e) {}
  }, true);

  function boot() {
    try { scanForms(); scanTitle(); } catch (e) {}
    setTimeout(function () { try { scanForms(); } catch (e) {} }, 1500);
    setTimeout(function () { try { scanForms(); } catch (e) {} }, 4000);
  }

  hookNetwork();
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
"#;

/// A report posted by the inspection script. `type` discriminates.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum ContentReport {
    /// A form/fetch is sending credential fields to a foreign origin.
    CredentialExfil {
        page_origin: String,
        form_origin: String,
        form_action: String,
        has_password: bool,
    },
    /// Page title claims a brand the domain doesn't own.
    BrandMismatch { page_origin: String, brand: String, title: String },
    /// User typed into a password field (vault shows a mismatch warning if
    /// the domain differs from where the credential was saved).
    PasswordTyped { page_origin: String, host: String },
}

impl ContentReport {
    /// Parse the raw JSON posted by the injected script. Unparseable
    /// payloads are dropped silently: page JS is untrusted input.
    pub fn parse(raw: &str) -> Option<Self> {
        serde_json::from_str(raw).ok()
    }

    /// Rust-side verdict contribution of this report.
    pub fn to_signals(&self) -> Vec<Signal> {
        match self {
            Self::CredentialExfil { page_origin, form_origin, form_action, has_password } => {
                vec![Signal {
                    layer: Layer::Content,
                    confidence: if *has_password {
                        Confidence::HIGH.get()
                    } else {
                        Confidence::MEDIUM.get()
                    },
                    code: "content:credential-exfil".into(),
                    evidence: format!(
                        "This page is sending {} fields to {form_origin} while showing {page_origin} \
                         in the address bar — the credentials would be stolen by {form_action}.",
                        if *has_password { "password" } else { "login" }
                    ),
                }]
            }
            Self::BrandMismatch { page_origin, brand, title } => {
                vec![Signal {
                    layer: Layer::Content,
                    confidence: Confidence::MEDIUM.get(),
                    code: "content:brand-mismatch".into(),
                    evidence: format!(
                        "The page title claims '{title}' (mentions '{brand}') but it is served from {page_origin}, \
                         which does not belong to {brand}."
                    ),
                }]
            }
            Self::PasswordTyped { .. } => Vec::new(), // consumed by vault, not a shield signal
        }
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn script_is_valid_js_skeleton() {
        // Smoke checks that catch truncation bugs at build time, not on a
        // user's machine. Brace counting only looks at code outside string
        // literals and comments (the script contains '{' inside strings).
        let stripped = strip_js_strings_and_comments(INSPECT_SCRIPT);
        let open = stripped.matches('{').count() + stripped.matches('(').count();
        let close = stripped.matches('}').count() + stripped.matches(')').count();
        assert_eq!(open, close, "inspection script braces unbalanced");
        assert!(INSPECT_SCRIPT.contains("credential-exfil"));
        assert!(INSPECT_SCRIPT.contains("password-typed"));
        // The script must be idempotent (guarded install) and never throws
        // at top level.
        assert!(INSPECT_SCRIPT.contains("__novaInspectInstalled"));
        assert!(INSPECT_SCRIPT.trim_start().starts_with("(function"));
    }

    /// Remove '…' and "…" string bodies plus // and /* */ comments so brace
    /// counting reflects actual code structure.
    fn strip_js_strings_and_comments(js: &str) -> String {
        let mut out = String::with_capacity(js.len());
        let mut chars = js.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\'' | '"' | '`' => {
                    // Skip the string body, keep the quotes so structure
                    // stays visible (quotes themselves are balanced).
                    let quote = c;
                    out.push(quote);
                    while let Some(nc) = chars.next() {
                        if nc == '\\' {
                            chars.next(); // skip escaped char
                        } else if nc == quote {
                            out.push(quote);
                            break;
                        }
                    }
                }
                '/' if chars.peek() == Some(&'/') => {
                    for nc in chars.by_ref() {
                        if nc == '\n' {
                            out.push('\n');
                            break;
                        }
                    }
                }
                '/' if chars.peek() == Some(&'*') => {
                    chars.next();
                    let mut prev = '\0';
                    for nc in chars.by_ref() {
                        if prev == '*' && nc == '/' {
                            break;
                        }
                        prev = nc;
                    }
                }
                _ => out.push(c),
            }
        }
        out
    }

    #[test]
    fn parse_reports() {
        let exfil = ContentReport::parse(
            r#"{"type":"credential-exfil","page_origin":"https://evil.top","form_origin":"https://collector.top","form_action":"https://collector.top/p","has_password":true}"#,
        )
        .unwrap_or_else(|| panic!("parse"));
        match &exfil {
            ContentReport::CredentialExfil { form_origin, has_password, .. } => {
                assert_eq!(form_origin, "https://collector.top");
                assert!(*has_password);
            }
            other => panic!("wrong variant {other:?}"),
        }
        let sigs = exfil.to_signals();
        assert_eq!(sigs[0].layer, Layer::Content);
        assert!(sigs[0].confidence >= 0.85);

        let brand = ContentReport::parse(
            r#"{"type":"brand-mismatch","page_origin":"https://x.top","brand":"paypal","title":"PayPal Login"}"#,
        )
        .unwrap_or_else(|| panic!("parse"));
        assert!(matches!(brand, ContentReport::BrandMismatch { .. }));
        assert_eq!(brand.to_signals()[0].confidence, 0.6);

        let typed = ContentReport::parse(
            r#"{"type":"password-typed","page_origin":"https://a.com","host":"a.com"}"#,
        )
        .unwrap_or_else(|| panic!("parse"));
        assert!(typed.to_signals().is_empty());
    }

    #[test]
    fn junk_payloads_dropped() {
        assert!(ContentReport::parse("not json").is_none());
        assert!(ContentReport::parse(r#"{"type":"unknown-thing"}"#).is_none());
    }
}
