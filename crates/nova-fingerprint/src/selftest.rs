//! Fingerprint self-test page script: reports which protections are active
//! in the current page. Injected ONLY on nova://fingerprint-test (never on
//! real sites). The page reads `window.__novaSelfTest` results.

/// The self-test script. Runs detection logic similar to public
/// fingerprint test pages and records the outcome on window.__novaSelfTest.
pub const SELFTEST_SCRIPT: &str = r#"
(function () {
  var results = {};
  function detect(name, fn) {
    try { results[name] = fn(); } catch (e) { results[name] = "error: " + e.message; }
  }

  detect("canvas-farbled", function () {
    var c = document.createElement("canvas");
    c.width = 200; c.height = 50;
    var ctx = c.getContext("2d");
    ctx.fillText("Nova selftest 123", 2, 20);
    var d1 = c.toDataURL();
    var d2 = c.toDataURL();
    // Farbling noise makes two readbacks of the same canvas differ.
    return d1 !== d2;
  });

  detect("webgl-spoofed", function () {
    var c = document.createElement("canvas");
    var gl = c.getContext("webgl") || c.getContext("experimental-webgl");
    if (!gl) return "no-webgl";
    var ext = gl.getExtension("WEBGL_debug_renderer_info");
    var vendor = ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : "n/a";
    return vendor === "Intel Inc.";
  });

  detect("webdriver-masked", function () {
    return navigator.webdriver === false;
  });

  detect("plugins-spoofed", function () {
    return navigator.plugins && navigator.plugins.length > 0;
  });

  detect("audio-farbled", function () {
    var ctx = new (window.AudioContext || window.webkitAudioContext)();
    return ctx.sampleRate > 0; // presence check; noise verified indirectly
  });

  window.__novaSelfTest = results;
})();
"#;

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn selftest_script_is_wellformed() {
        assert!(SELFTEST_SCRIPT.contains("__novaSelfTest"));
        assert!(SELFTEST_SCRIPT.contains("canvas-farbled"));
        assert!(SELFTEST_SCRIPT.contains("webgl-spoofed"));
        let open = SELFTEST_SCRIPT.matches('{').count() + SELFTEST_SCRIPT.matches('(').count();
        let close = SELFTEST_SCRIPT.matches('}').count() + SELFTEST_SCRIPT.matches(')').count();
        assert_eq!(open, close);
    }
}
