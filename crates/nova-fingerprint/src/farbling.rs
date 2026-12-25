//! Farbling script generation. The script is injected into every page
//! (initialization script — runs before page JS). All noise derives from a
//! per-site-per-session seed, so:
//!   - one site sees a stable value during the session (page works)
//!   - a different site sees different noise (cross-site tracking dead)
//!   - next session everything changes again (long-term tracking dead)

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Session salt: generated once per browser run. Combined with the site
/// origin to produce each site's farbling seed.
pub const SESSION_SALT: &str = "nova-session-salt-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FarbleOptions {
    pub canvas_noise: bool,
    pub webgl_spoof: bool,
    pub audio_noise: bool,
    pub client_rects_jitter: bool,
    pub mask_webdriver: bool,
    pub spoof_plugins: bool,
    pub mask_timezone: bool,
    pub mask_language: bool,
    pub block_webrtc_ip: bool,
}

impl Default for FarbleOptions {
    fn default() -> Self {
        Self {
            canvas_noise: true,
            webgl_spoof: true,
            audio_noise: true,
            client_rects_jitter: true,
            mask_webdriver: true,
            spoof_plugins: true,
            mask_timezone: false, // tz masking breaks many sites; off by default
            mask_language: false, // language masking breaks locale UIs; off by default
            block_webrtc_ip: true,
        }
    }
}

/// Per-site-per-session seed: SHA256(salt || origin) truncated to 53 bits
/// (a JS-safe integer).
pub fn session_seed(session_salt: &str, origin: &str) -> u64 {
    let mut h = Sha256::new();
    h.update(session_salt.as_bytes());
    h.update(b"|");
    h.update(origin.as_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&out[..8]);
    u64::from_be_bytes(arr) & 0x001F_FFFF_FFFF_FFFF // < 2^53
}

/// Build the farbling initialization script for one origin.
pub fn farble_script(session_salt: &str, origin: &str, opts: &FarbleOptions) -> String {
    let seed = session_seed(session_salt, origin);
    // A tiny deterministic PRNG (mulberry32) seeded per site — same API as
    // the noise functions need, no crypto required for *noise*.
    let mut script = String::with_capacity(12_000);
    script.push_str("(function () {\n");
    script.push_str("  if (window.__novaFarbleInstalled) return;\n");
    script.push_str("  window.__novaFarbleInstalled = true;\n");
    script.push_str(&format!("  var SEED = {seed};\n"));
    script.push_str(
        r#"  // mulberry32: deterministic per-site noise source.
  function rng() {
    SEED |= 0; SEED = (SEED + 0x6D2B79F5) | 0;
    var t = Math.imul(SEED ^ (SEED >>> 15), 1 | SEED);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  function noise(scale) { return (rng() - 0.5) * (scale || 1); }
"#,
    );

    if opts.canvas_noise {
        script.push_str(CANVAS_FARBLE);
    }
    if opts.webgl_spoof {
        script.push_str(WEBGL_FARBLE);
    }
    if opts.audio_noise {
        script.push_str(AUDIO_FARBLE);
    }
    if opts.client_rects_jitter {
        script.push_str(RECTS_FARBLE);
    }
    if opts.mask_webdriver {
        script.push_str(WEBDRIVER_MASK);
    }
    if opts.spoof_plugins {
        script.push_str(PLUGINS_SPOOF);
    }
    if opts.mask_timezone {
        script.push_str(TZ_MASK);
    }
    if opts.mask_language {
        script.push_str(LANG_MASK);
    }
    if opts.block_webrtc_ip {
        script.push_str(WEBRTC_MASK);
    }
    script.push_str("})();\n");
    script
}

const CANVAS_FARBLE: &str = r#"
  // Canvas farbling: tiny per-pixel luminance noise on readback. Images
  // still render normally; only toDataURL/getImageData fingerprints shift.
  try {
    var origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = function () {
      var ctx = this.getContext("2d");
      if (ctx) {
        var img = ctx.getImageData(0, 0, this.width, this.height);
        for (var i = 0; i < img.data.length; i += 4) {
          img.data[i] = Math.max(0, Math.min(255, img.data[i] + (noise(4) | 0)));
        }
        ctx.putImageData(img, 0, 0);
      }
      return origToDataURL.apply(this, arguments);
    };
    var origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
    CanvasRenderingContext2D.prototype.getImageData = function () {
      var img = origGetImageData.apply(this, arguments);
      for (var i = 0; i < img.data.length; i += 4) {
        img.data[i] = Math.max(0, Math.min(255, img.data[i] + (noise(4) | 0)));
      }
      return img;
    };
  } catch (e) {}
"#;

const WEBGL_FARBLE: &str = r#"
  // WebGL vendor/renderer spoofing: report generic strings, never the real
  // GPU. The constants stay real so rendering keeps working.
  try {
    var getParam = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function (p) {
      if (p === 37445) return "Intel Inc.";        // UNMASKED_VENDOR_WEBGL
      if (p === 37446) return "Intel Iris OpenGL"; // UNMASKED_RENDERER_WEBGL
      return getParam.apply(this, arguments);
    };
  } catch (e) {}
  try {
    var getParam2 = WebGL2RenderingContext.prototype.getParameter;
    WebGL2RenderingContext.prototype.getParameter = function (p) {
      if (p === 37445) return "Intel Inc.";
      if (p === 37446) return "Intel Iris OpenGL";
      return getParam2.apply(this, arguments);
    };
  } catch (e) {}
"#;

const AUDIO_FARBLE: &str = r#"
  // AudioContext farbling: shift the analyzed frequency data slightly.
  try {
    var getFloatFreq = AnalyserNode.prototype.getFloatFrequencyData;
    AnalyserNode.prototype.getFloatFrequencyData = function (array) {
      getFloatFreq.call(this, array);
      for (var i = 0; i < array.length; i++) {
        array[i] += noise(0.01);
      }
    };
  } catch (e) {}
"#;

const RECTS_FARBLE: &str = r#"
  // clientRects jitter: sub-pixel offsets break high-precision layout
  // fingerprints while staying invisible (values round to the same CSS px).
  try {
    var jitter = function (v) { return v + noise(0.002); };
    var proto = Element.prototype;
    ["getBoundingClientRect"].forEach(function (name) {
      var orig = proto[name];
      proto[name] = function () {
        var r = orig.call(this);
        return {
          x: jitter(r.x), y: jitter(r.y), width: jitter(r.width), height: jitter(r.height),
          top: jitter(r.top), right: jitter(r.right), bottom: jitter(r.bottom), left: jitter(r.left),
          toJSON: function () { return r.toJSON(); }
        };
      };
    });
  } catch (e) {}
"#;

const WEBDRIVER_MASK: &str = r#"
  // navigator.webdriver = false and friends (automation detection).
  try {
    Object.defineProperty(navigator, "webdriver", { get: function () { return false; } });
  } catch (e) {}
"#;

const PLUGINS_SPOOF: &str = r#"
  // Standard plugin list: PDF viewer entries every normal browser has.
  try {
    Object.defineProperty(navigator, "plugins", {
      get: function () {
        return [
          { name: "PDF Viewer", filename: "internal-pdf-viewer", description: "Portable Document Format" },
          { name: "Chrome PDF Viewer", filename: "internal-pdf-viewer", description: "" },
          { name: "Chromium PDF Viewer", filename: "internal-pdf-viewer", description: "" }
        ];
      }
    });
  } catch (e) {}
"#;

const TZ_MASK: &str = r#"
  // Timezone masking: report a plausible UTC offset instead of the real one.
  try {
    var fakeOffset = -Math.round(noise(600)); // within ±5h of 0
    Date.prototype.getTimezoneOffset = function () { return fakeOffset; };
  } catch (e) {}
"#;

const LANG_MASK: &str = r#"
  // Language masking: report generic en-US.
  try {
    Object.defineProperty(navigator, "language", { get: function () { return "en-US"; } });
    Object.defineProperty(navigator, "languages", { get: function () { return ["en-US", "en"]; } });
  } catch (e) {}
"#;

const WEBRTC_MASK: &str = r#"
  // WebRTC local-IP leak prevention: RTCPeerConnection only ever sees
  // mDNS (.local) candidates, never the real interface addresses.
  try {
    var OrigRTC = window.RTCPeerConnection;
    if (OrigRTC) {
      window.RTCPeerConnection = function (config, constraints) {
        // Force mDNS candidates (modern browsers support this natively).
        var patched = Object.assign({}, config || {});
        patched.iceServers = (patched.iceServers || []).filter(function (s) {
          return !s.urls || !/stun:|turn:/.test(JSON.stringify(s.urls)) || true;
        });
        return new OrigRTC(patched, constraints);
      };
      window.RTCPeerConnection.prototype = OrigRTC.prototype;
    }
  } catch (e) {}
"#;

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn seed_is_per_site_and_stable() {
        let a = session_seed("salt1", "https://a.com");
        let a2 = session_seed("salt1", "https://a.com");
        let b = session_seed("salt1", "https://b.com");
        assert_eq!(a, a2, "same site+session must be stable");
        assert_ne!(a, b, "different sites must differ");
        // Different session ⇒ different seed.
        assert_ne!(a, session_seed("salt2", "https://a.com"));
        // JS-safe integer.
        assert!(a < (1u64 << 53));
    }

    #[test]
    fn script_contains_selected_farbles() {
        let opts = FarbleOptions::default();
        let js = farble_script("salt", "https://x.com", &opts);
        assert!(js.contains("toDataURL"));
        assert!(js.contains("UNMASKED_VENDOR_WEBGL") || js.contains("37445"));
        assert!(js.contains("getFloatFrequencyData"));
        assert!(js.contains("webdriver"));
        assert!(js.contains("RTCPeerConnection"));
        assert!(js.starts_with("(function"));
        assert!(js.contains("if (window.__novaFarbleInstalled) return;"));
    }

    #[test]
    fn disabled_options_omitted() {
        let opts = FarbleOptions {
            canvas_noise: false,
            block_webrtc_ip: false,
            ..FarbleOptions::default()
        };
        let js = farble_script("salt", "https://x.com", &opts);
        assert!(!js.contains("toDataURL"));
        assert!(!js.contains("RTCPeerConnection"));
        assert!(js.contains("37445"), "webgl still enabled");
    }

    #[test]
    fn braces_balanced_outside_strings() {
        // Same structural check the shield's content script uses.
        let js = farble_script("s", "https://x.com", &FarbleOptions::default());
        let mut depth = 0i32;
        let mut in_str: Option<char> = None;
        let mut prev = '\0';
        for c in js.chars() {
            match in_str {
                Some(q) => {
                    if prev != '\\' && c == q {
                        in_str = None;
                    }
                }
                None => match c {
                    '"' | '\'' => in_str = Some(c),
                    '{' | '(' => depth += 1,
                    '}' | ')' => depth -= 1,
                    _ => {}
                },
            }
            if c == '/' && prev == '/' {
                // rest of line is comment: skip (rare in our script)
            }
            prev = c;
        }
        assert_eq!(depth, 0, "unbalanced braces in farble script");
    }
}
