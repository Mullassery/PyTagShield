//! Policy-as-code: versioning, environment scoping, enforcement modes and
//! the structured finding shape shared by runtime payload inspection
//! ([`crate::inspect`]) and configuration lint ([`crate::lint`]).
//!
//! A finding is never a bare boolean. It carries a stable rule id, a
//! severity, what was done about it (observed, redacted, dropped, blocked),
//! where it was found, sanitized evidence, a remediation hint, and a
//! fingerprint that stays stable across events so downstream systems
//! (CI, dashboards, Squid-CRM) can deduplicate.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Ordered severity. `fail_on` thresholds compare with `>=`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// SARIF `level` for this severity.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }
}

/// Deployment environment a policy is written for. Lint escalates some
/// rules in `prod`, and `prod` turns on the load-time gate by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    #[serde(alias = "development", alias = "local")]
    Dev,
    #[serde(alias = "stage", alias = "qa", alias = "test")]
    Staging,
    #[serde(alias = "production")]
    Prod,
}

impl Environment {
    pub fn as_str(self) -> &'static str {
        match self {
            Environment::Dev => "dev",
            Environment::Staging => "staging",
            Environment::Prod => "prod",
        }
    }
}

/// Global enforcement switch. `observe` turns every enforcing inspection
/// rule into a reporting one (a dry run); it never relaxes the base
/// minimization drop list, consent gating or erasure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    #[default]
    Enforce,
    #[serde(alias = "audit", alias = "dry-run", alias = "dry_run")]
    Observe,
}

/// Per-rule mode for payload inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleMode {
    Off,
    #[serde(alias = "audit")]
    Observe,
    Enforce,
}

/// Lint threshold at which configuration load fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailOn {
    /// Never fail load on lint findings.
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl FailOn {
    pub fn severity(self) -> Option<Severity> {
        match self {
            FailOn::None => None,
            FailOn::Low => Some(Severity::Low),
            FailOn::Medium => Some(Severity::Medium),
            FailOn::High => Some(Severity::High),
            FailOn::Critical => Some(Severity::Critical),
        }
    }
}

// Rule ids. Stable: downstream dashboards and suppressions key on them.
pub const RULE_EMAIL: &str = "pii.email";
pub const RULE_PHONE: &str = "pii.phone";
pub const RULE_CARD: &str = "pii.card_number";
pub const RULE_JWT: &str = "secret.jwt";
pub const RULE_BEARER: &str = "secret.bearer_token";
pub const RULE_QUERY_PARAM: &str = "secret.query_param";
pub const RULE_NESTED_KEY: &str = "pii.nested_key";
pub const RULE_SENSITIVE_KEY: &str = "pii.sensitive_key";
pub const RULE_UNDECLARED_PURPOSE: &str = "consent.undeclared_purpose";

/// Every inspection rule id, for validating `block_on` and suppressions.
pub const INSPECTION_RULES: &[&str] = &[
    RULE_EMAIL,
    RULE_PHONE,
    RULE_CARD,
    RULE_JWT,
    RULE_BEARER,
    RULE_QUERY_PARAM,
    RULE_NESTED_KEY,
    RULE_SENSITIVE_KEY,
];

/// Mode per inspection rule. Defaults favour high-confidence detectors
/// (enforced) and keep noisy ones (`phone`, `sensitive_key`) in observe so
/// they can be measured on real traffic before they mutate payloads.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleModes {
    #[serde(default = "enforce")]
    pub email: RuleMode,
    #[serde(default = "observe")]
    pub phone: RuleMode,
    #[serde(default = "enforce")]
    pub card_number: RuleMode,
    #[serde(default = "enforce")]
    pub jwt: RuleMode,
    #[serde(default = "enforce")]
    pub bearer_token: RuleMode,
    #[serde(default = "enforce")]
    pub secret_query_param: RuleMode,
    #[serde(default = "enforce")]
    pub nested_pii_key: RuleMode,
    #[serde(default = "observe")]
    pub sensitive_key: RuleMode,
}

fn enforce() -> RuleMode {
    RuleMode::Enforce
}
fn observe() -> RuleMode {
    RuleMode::Observe
}

impl Default for RuleModes {
    fn default() -> Self {
        Self {
            email: enforce(),
            phone: observe(),
            card_number: enforce(),
            jwt: enforce(),
            bearer_token: enforce(),
            secret_query_param: enforce(),
            nested_pii_key: enforce(),
            sensitive_key: observe(),
        }
    }
}

impl RuleModes {
    /// Configured mode for a rule id.
    pub fn get(&self, rule: &str) -> RuleMode {
        match rule {
            RULE_EMAIL => self.email,
            RULE_PHONE => self.phone,
            RULE_CARD => self.card_number,
            RULE_JWT => self.jwt,
            RULE_BEARER => self.bearer_token,
            RULE_QUERY_PARAM => self.secret_query_param,
            RULE_NESTED_KEY => self.nested_pii_key,
            RULE_SENSITIVE_KEY => self.sensitive_key,
            _ => RuleMode::Off,
        }
    }

    /// Rules configured `off` (lint reports these in prod).
    pub fn disabled(&self) -> Vec<&'static str> {
        INSPECTION_RULES
            .iter()
            .copied()
            .filter(|r| self.get(r) == RuleMode::Off)
            .collect()
    }
}

/// Structured payload inspection settings.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InspectionConfig {
    /// Master switch. When false no payload inspection runs at all.
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub rules: RuleModes,
    /// Rule ids whose enforcement blocks the whole event instead of
    /// redacting the value (e.g. `[pii.card_number]`).
    #[serde(default)]
    pub block_on: Vec<String>,
    /// Extra key fragments treated as sensitive by `pii.sensitive_key`
    /// (matched against the key lowercased with separators removed).
    #[serde(default)]
    pub sensitive_key_terms: Vec<String>,
    /// Extra query-parameter names whose values are redacted by
    /// `secret.query_param`.
    #[serde(default)]
    pub secret_query_params: Vec<String>,
    /// Glob paths (`*`, `?`) exempt from inspection, e.g.
    /// `properties.support_email` or `properties.items[*].sku`. The
    /// false-positive escape hatch: prefer a narrow path over turning a
    /// rule off.
    #[serde(default)]
    pub exempt_paths: Vec<String>,
    /// Findings reported per event; enforcement still applies past it.
    #[serde(default = "default_max_findings")]
    pub max_findings: usize,
}

fn default_true() -> bool {
    true
}
fn default_max_findings() -> usize {
    50
}

impl Default for InspectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rules: RuleModes::default(),
            block_on: Vec::new(),
            sensitive_key_terms: Vec::new(),
            secret_query_params: Vec::new(),
            exempt_paths: Vec::new(),
            max_findings: default_max_findings(),
        }
    }
}

/// Top-level `policy:` block.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Version of this policy (a date, semver or git ref). Stamped on every
    /// outcome so you can tell which policy evaluated an event.
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub environment: Option<Environment>,
    #[serde(default)]
    pub mode: PolicyMode,
    /// Lint severity that fails configuration load. Default: `high` when
    /// `environment: prod`, otherwise never.
    #[serde(default)]
    pub fail_on: Option<FailOn>,
    #[serde(default)]
    pub inspection: InspectionConfig,
}

impl PolicyConfig {
    /// Effective load-gate threshold.
    pub fn gate_threshold(&self) -> Option<Severity> {
        match self.fail_on {
            Some(f) => f.severity(),
            None if self.environment == Some(Environment::Prod) => Some(Severity::High),
            None => None,
        }
    }

    /// Mode a rule actually runs in after the global switch.
    pub fn effective_mode(&self, rule: &str) -> RuleMode {
        match (self.mode, self.inspection.rules.get(rule)) {
            (_, RuleMode::Off) => RuleMode::Off,
            (PolicyMode::Observe, _) => RuleMode::Observe,
            (PolicyMode::Enforce, m) => m,
        }
    }

    pub fn is_prod(&self) -> bool {
        self.environment == Some(Environment::Prod)
    }
}

/// What happened because of a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingAction {
    /// Reported only (observe mode).
    Observed,
    /// The matching part of a value was replaced with a placeholder.
    Redacted,
    /// The key and its value were removed.
    Dropped,
    /// The event was not routed or delivered anywhere.
    Blocked,
    /// A static (config) finding; nothing to enforce at runtime.
    Reported,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub severity: Severity,
    pub action: FindingAction,
    /// `properties.user.email`, `event`, `consent.ads`,
    /// `destinations[ph]`, ...
    pub location: String,
    pub message: String,
    /// Sanitized excerpt. Never contains the matched raw value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    pub remediation: String,
    /// Stable dedup key: same rule at the same (index-normalized) location
    /// for the same event name under the same policy version.
    pub fingerprint: String,
}

/// Overall decision for one event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    #[default]
    Allow,
    /// Findings were only observed.
    Warn,
    /// Values were redacted or keys dropped; the event still routes.
    Redact,
    /// The event is not routed anywhere.
    Block,
}

/// Policy outcome attached to every processed event.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyReport {
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<Environment>,
    pub mode: PolicyMode,
    /// Hash of the configuration text, to tie an outcome to the exact
    /// config that produced it (drift detection across environments).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub config_fingerprint: String,
    pub findings: Vec<Finding>,
    /// Findings not listed because `max_findings` was reached. Their
    /// enforcement still happened.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub findings_suppressed: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl PolicyReport {
    /// Recompute the verdict from the recorded actions.
    pub fn settle(&mut self, blocked: bool, mutated: bool, observed: bool) {
        self.verdict = if blocked {
            Verdict::Block
        } else if mutated {
            Verdict::Redact
        } else if observed {
            Verdict::Warn
        } else {
            Verdict::Allow
        };
    }
}

/// 16-hex-char SHA-256 over `\x1f`-joined parts.
pub fn fingerprint(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            h.update(b"\x1f");
        }
        h.update(p.as_bytes());
    }
    hex::encode(&h.finalize()[..8])
}

/// Replace array indices with `[]` so `items[0].email` and `items[7].email`
/// deduplicate to one issue.
pub fn normalize_location(location: &str) -> String {
    let mut out = String::with_capacity(location.len());
    let mut in_index = false;
    for c in location.chars() {
        match c {
            '[' => {
                in_index = true;
                out.push('[');
            }
            ']' => {
                in_index = false;
                out.push(']');
            }
            c if in_index && c.is_ascii_digit() => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_orders_for_thresholds() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Low > Severity::Info);
    }

    #[test]
    fn prod_gates_on_high_by_default() {
        let mut p = PolicyConfig::default();
        assert_eq!(p.gate_threshold(), None);
        p.environment = Some(Environment::Prod);
        assert_eq!(p.gate_threshold(), Some(Severity::High));
        p.fail_on = Some(FailOn::None);
        assert_eq!(p.gate_threshold(), None);
        p.fail_on = Some(FailOn::Medium);
        assert_eq!(p.gate_threshold(), Some(Severity::Medium));
    }

    #[test]
    fn global_observe_downgrades_but_never_enables() {
        let mut p = PolicyConfig::default();
        assert_eq!(p.effective_mode(RULE_EMAIL), RuleMode::Enforce);
        p.mode = PolicyMode::Observe;
        assert_eq!(p.effective_mode(RULE_EMAIL), RuleMode::Observe);
        p.inspection.rules.email = RuleMode::Off;
        assert_eq!(p.effective_mode(RULE_EMAIL), RuleMode::Off);
    }

    #[test]
    fn locations_normalize_indices() {
        assert_eq!(
            normalize_location("properties.items[12].email"),
            "properties.items[].email"
        );
    }

    #[test]
    fn fingerprint_is_stable_and_separated() {
        assert_eq!(fingerprint(&["a", "b"]), fingerprint(&["a", "b"]));
        assert_ne!(fingerprint(&["ab", ""]), fingerprint(&["a", "b"]));
        assert_eq!(fingerprint(&["a"]).len(), 16);
    }
}
