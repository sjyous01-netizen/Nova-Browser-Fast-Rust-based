//! Verdict model: the single vocabulary every shield layer speaks. Layers
//! produce a `Verdict`; the pipeline combines them per `ShieldMode`.

use nova_core::config::ShieldMode;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Which defense layer produced a signal. The label doubles as the Threat
/// Monitor "caught by" column, so keep the strings stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Layer {
    /// Exact threat lists (OpenPhish/URLhaus/Safe Browsing hashes).
    List,
    /// Cloud reputation (Safe Browsing v4 Lookup).
    Reputation,
    /// Local heuristics (homograph, typosquat, domain age, signals).
    Heuristic,
    /// Post-load content inspection (credential exfiltration).
    Content,
    /// Download protection.
    Download,
}

impl Layer {
    pub fn as_str(&self) -> &'static str {
        match self {
            Layer::List => "L1-list",
            Layer::Reputation => "L2-reputation",
            Layer::Heuristic => "L3-heuristic",
            Layer::Content => "L4-content",
            Layer::Download => "L5-download",
        }
    }
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How sure the layer is. Confidence drives the action decision:
/// Balanced mode blocks at >= 0.8, warns at >= 0.5; Strict mode blocks on
/// ANY signal (>= 0.3) and treats "unknown" as warn.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct Confidence(pub f64);

impl Confidence {
    pub const HIGH: Confidence = Confidence(0.9);
    pub const MEDIUM: Confidence = Confidence(0.6);
    pub const LOW: Confidence = Confidence(0.35);

    pub fn get(&self) -> f64 {
        self.0.clamp(0.0, 1.0)
    }
}

/// Final action the browser takes for a URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Load normally.
    Allow,
    /// Show interstitial with type-hostname-to-proceed.
    Warn,
    /// Full block; in Strict mode there is no proceed button.
    Block,
}

impl Action {
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Warn => "warn",
            Action::Block => "block",
        }
    }
}

/// One layer's finding: what happened and the evidence behind it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signal {
    pub layer: Layer,
    pub confidence: f64,
    /// Short machine reason, e.g. "homograph:mixed-script".
    pub code: String,
    /// Human-readable evidence for the block page.
    pub evidence: String,
}

/// Complete pipeline output for one URL check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub url: String,
    /// Final destination after shortener expansion (equals `url` normally).
    pub effective_url: String,
    pub host: String,
    pub action: Action,
    /// All signals that fired, most severe first (shown as evidence list).
    pub signals: Vec<Signal>,
    /// Overall confidence = max of signal confidences.
    pub confidence: f64,
    /// The signal that decided the outcome (headline reason).
    pub primary_reason: String,
    /// True when the decision came from a cached verdict, not live checks.
    pub from_cache: bool,
    /// When layers disagree this is the recommended headline for the block
    /// page: "Phishing detected: impersonates <brand>, actual host <host>".
    pub impersonates: Option<String>,
}

impl Verdict {
    pub fn allow(url: &str, host: &str) -> Self {
        Self {
            url: url.into(),
            effective_url: url.into(),
            host: host.into(),
            action: Action::Allow,
            signals: Vec::new(),
            confidence: 0.0,
            primary_reason: String::new(),
            from_cache: false,
            impersonates: None,
        }
    }

    pub fn is_blocked(&self) -> bool {
        self.action == Action::Block
    }

    pub fn is_warn(&self) -> bool {
        self.action == Action::Warn
    }
}

/// Decide the action from a set of signals and the shield mode. This is the
/// fail-closed core of the engine:
/// - Any Layer-1/2 hit at HIGH confidence ⇒ Block in both modes.
/// - Strict: any signal ≥ LOW (0.3) ⇒ Block; uncertain ⇒ Block (fail-closed).
/// - Balanced: ≥ 0.8 ⇒ Block; ≥ 0.5 ⇒ Warn; below ⇒ Allow.
pub fn decide_action(signals: &[Signal], mode: ShieldMode) -> (Action, f64, usize) {
    if signals.is_empty() {
        return (Action::Allow, 0.0, 0);
    }
    // Index of the strongest signal (ties: earliest layer wins).
    let mut best = 0usize;
    for (i, s) in signals.iter().enumerate() {
        if s.confidence > signals[best].confidence {
            best = i;
        }
    }
    let conf = signals[best].confidence;
    let action = match mode {
        ShieldMode::Strict => {
            // Fail-closed: anything the engine noticed gets blocked. The
            // only exception is a lone LOW-confidence heuristic that also
            // has an explicit "benign-adjacent" code (kept out for now).
            Action::Block
        }
        ShieldMode::Balanced => {
            if conf >= 0.8 {
                Action::Block
            } else if conf >= 0.5 {
                Action::Warn
            } else {
                Action::Allow
            }
        }
    };
    (action, conf, best)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn sig(layer: Layer, conf: f64, code: &str) -> Signal {
        Signal { layer, confidence: conf, code: code.into(), evidence: code.into() }
    }

    #[test]
    fn balanced_thresholds() {
        let none: Vec<Signal> = vec![];
        assert_eq!(decide_action(&none, ShieldMode::Balanced).0, Action::Allow);

        let low = vec![sig(Layer::Heuristic, 0.35, "tld-weight")];
        assert_eq!(decide_action(&low, ShieldMode::Balanced).0, Action::Allow);

        let mid = vec![sig(Layer::Heuristic, 0.6, "typosquat")];
        assert_eq!(decide_action(&mid, ShieldMode::Balanced).0, Action::Warn);

        let high = vec![sig(Layer::List, 0.95, "exact-match")];
        assert_eq!(decide_action(&high, ShieldMode::Balanced).0, Action::Block);
    }

    #[test]
    fn strict_blocks_everything_noticed() {
        let low = vec![sig(Layer::Heuristic, 0.35, "tld-weight")];
        assert_eq!(decide_action(&low, ShieldMode::Strict).0, Action::Block);
        let none: Vec<Signal> = vec![];
        assert_eq!(decide_action(&none, ShieldMode::Strict).0, Action::Allow);
    }

    #[test]
    fn strongest_signal_wins() {
        let sigs =
            vec![sig(Layer::Heuristic, 0.5, "typosquat"), sig(Layer::List, 0.99, "exact-match")];
        let (_, conf, best) = decide_action(&sigs, ShieldMode::Balanced);
        assert!((conf - 0.99).abs() < 1e-9);
        assert_eq!(sigs[best].code, "exact-match");
    }
}
