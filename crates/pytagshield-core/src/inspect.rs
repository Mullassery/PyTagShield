//! Structured payload inspection.
//!
//! Minimization ([`crate::minimize`]) removes properties by *top-level key
//! name*. That misses PII that hides:
//!
//! - under nested keys (`{"user": {"email": ...}}`, `items[0].phone`),
//! - under keys that are not on the exact drop list (`customerEmail`),
//! - inside values (`"/reset?email=a@b.c&token=..."`, a JWT in a label,
//!   a card number in a free-text field, `Authorization: Bearer ...`),
//! - percent-encoded (`email=a%40b.c`),
//! - in the event name itself.
//!
//! This stage runs after minimization and walks every property value and
//! the event name. Each rule runs `off`, `observe` (report only) or
//! `enforce` (redact the matching span, drop the key, or block the event
//! when listed in `block_on`). Every hit becomes a [`Finding`] with a
//! reason code, sanitized evidence and a remediation hint.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::config::Config;
use crate::event::Event;
use crate::policy::{
    fingerprint, normalize_location, Finding, FindingAction, PolicyReport, RuleMode, Severity,
    RULE_BEARER, RULE_CARD, RULE_EMAIL, RULE_JWT, RULE_NESTED_KEY, RULE_PHONE, RULE_QUERY_PARAM,
    RULE_SENSITIVE_KEY, RULE_UNDECLARED_PURPOSE,
};
use crate::route::pattern_matches;

/// Value detectors in the order they are applied.
const VALUE_RULES: &[&str] = &[
    RULE_JWT,
    RULE_BEARER,
    RULE_QUERY_PARAM,
    RULE_EMAIL,
    RULE_CARD,
    RULE_PHONE,
];

/// Query-parameter names whose values are credentials or direct
/// identifiers. Compared case-insensitively after percent-decoding.
pub const DEFAULT_SECRET_QUERY_PARAMS: &[&str] = &[
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "auth",
    "auth_token",
    "authorization",
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "api-key",
    "private_key",
    "session",
    "sessionid",
    "session_id",
    "sid",
    "jsessionid",
    "phpsessid",
    "email",
    "e-mail",
    "email_address",
    "phone",
    "ssn",
    "otp",
    "signature",
    "sig",
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
];

/// Key fragments for `pii.sensitive_key`, matched against the key
/// lowercased with every non-alphanumeric character removed, so
/// `customerEmail`, `billing_phone` and `X-Auth-Token` all match.
pub const DEFAULT_SENSITIVE_KEY_TERMS: &[&str] = &[
    "email",
    "phone",
    "mobile",
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "ssn",
    "socialsecurity",
    "creditcard",
    "cardnumber",
    "cvv",
    "cvc",
    "iban",
    "accountnumber",
    "routingnumber",
    "dateofbirth",
    "birthdate",
    "birthday",
    "passport",
    "driverslicense",
    "taxid",
    "sessionid",
    "authorization",
    "cookie",
];

struct RuleSpec {
    severity: Severity,
    message: &'static str,
    remediation: &'static str,
}

fn spec(rule: &str) -> RuleSpec {
    match rule {
        RULE_EMAIL => RuleSpec {
            severity: Severity::High,
            message: "email address in payload",
            remediation: "Stop sending the address; send a pseudonymous id, or hash it client-side for destinations that match on hashed email.",
        },
        RULE_PHONE => RuleSpec {
            severity: Severity::Medium,
            message: "international phone number in payload",
            remediation: "Remove the number at the source. If it is a false positive, add the path to policy.inspection.exempt_paths.",
        },
        RULE_CARD => RuleSpec {
            severity: Severity::Critical,
            message: "payment card number (Luhn-valid) in payload",
            remediation: "Never collect PANs in analytics. Find the form or tag capturing input values and exclude the field; consider block_on: [pii.card_number].",
        },
        RULE_JWT => RuleSpec {
            severity: Severity::High,
            message: "JSON Web Token in payload",
            remediation: "A session/identity token is leaking into analytics. Strip it from URLs and properties at the source and rotate if it reached a vendor.",
        },
        RULE_BEARER => RuleSpec {
            severity: Severity::High,
            message: "HTTP authorization credential in payload",
            remediation: "Do not capture request headers into events. Remove the header capture and rotate the credential.",
        },
        RULE_QUERY_PARAM => RuleSpec {
            severity: Severity::High,
            message: "sensitive query parameter in URL value",
            remediation: "Strip credential/identifier parameters from page URLs before tagging (e.g. a URL sanitizer in the tag manager) and move tokens out of query strings.",
        },
        RULE_NESTED_KEY => RuleSpec {
            severity: Severity::High,
            message: "drop-listed key nested inside a property",
            remediation: "The drop list only matches top-level keys; this one was nested. Flatten or remove it at the source.",
        },
        RULE_SENSITIVE_KEY => RuleSpec {
            severity: Severity::Medium,
            message: "property key looks sensitive",
            remediation: "Rename or remove the property. If it is safe (e.g. email_opened), add it to minimization.allowlist_properties or policy.inspection.exempt_paths.",
        },
        RULE_UNDECLARED_PURPOSE => RuleSpec {
            severity: Severity::Low,
            message: "event consent names a purpose this instance does not declare",
            remediation: "Align the CMP's purpose names with consent.purposes; undeclared purposes are ignored, so the user's choice is not applied.",
        },
        _ => RuleSpec {
            severity: Severity::Info,
            message: "finding",
            remediation: "",
        },
    }
}

fn placeholder(rule: &str) -> &'static str {
    match rule {
        RULE_EMAIL => "[redacted:email]",
        RULE_PHONE => "[redacted:phone]",
        RULE_CARD => "[redacted:card_number]",
        RULE_JWT => "[redacted:jwt]",
        RULE_BEARER => "[redacted:credential]",
        RULE_QUERY_PARAM => "[redacted]",
        _ => "[redacted]",
    }
}

const EVIDENCE_MAX_CHARS: usize = 96;

struct Inspector<'a> {
    cfg: &'a Config,
    modes: BTreeMap<&'static str, RuleMode>,
    drop_lower: Vec<String>,
    allow_lower: Vec<String>,
    sensitive_terms: Vec<String>,
    query_params: Vec<String>,
    event_name: String,
    findings: Vec<Finding>,
    suppressed: usize,
    blocked: bool,
    mutated: bool,
    observed: bool,
}

/// Inspect (and, for enforcing rules, sanitize) an event in place.
pub fn inspect(event: &mut Event, cfg: &Config) -> PolicyReport {
    let policy = &cfg.policy;
    let mut report = PolicyReport {
        policy_version: policy.version.clone(),
        environment: policy.environment,
        mode: policy.mode,
        config_fingerprint: cfg.fingerprint.clone(),
        ..PolicyReport::default()
    };

    let mut ins = Inspector::new(cfg, String::new());
    // Fingerprints must not hash raw PII: use the fully-redacted name.
    ins.event_name = scan(&event.name, VALUE_RULES, &ins.query_params).0;

    // Event consent naming purposes this instance does not know: the
    // user's choice silently does nothing. Report, never enforce.
    if let Some(consent) = &event.consent {
        for purpose in consent.keys() {
            if !cfg.consent.purposes.contains(purpose) {
                let location = format!("consent.{purpose}");
                ins.record(
                    RULE_UNDECLARED_PURPOSE,
                    &location,
                    FindingAction::Reported,
                    None,
                );
            }
        }
    }

    if policy.inspection.enabled {
        // Event name.
        let name = event.name.clone();
        if let Some(new_name) = ins.inspect_string(&name, "event") {
            event.name = new_name;
        }

        // Properties: top-level keys get the sensitive-key check (the
        // drop list already ran in minimization), then values are walked.
        let keys: Vec<String> = event.properties.keys().cloned().collect();
        for key in keys {
            let path = format!("properties.{key}");
            if ins.exempt(&path) {
                continue;
            }
            if !ins.allow_lower.contains(&key.to_ascii_lowercase())
                && ins.key_check(RULE_SENSITIVE_KEY, &key, &path)
            {
                event.properties.remove(&key);
                continue;
            }
            if let Some(value) = event.properties.get_mut(&key) {
                ins.walk(value, &path);
            }
        }
    }

    report.findings = ins.findings;
    report.findings_suppressed = ins.suppressed;
    report.settle(ins.blocked, ins.mutated, ins.observed);
    report
}

impl<'a> Inspector<'a> {
    fn new(cfg: &'a Config, event_name: String) -> Self {
        let policy = &cfg.policy;
        let modes = crate::policy::INSPECTION_RULES
            .iter()
            .map(|r| (*r, policy.effective_mode(r)))
            .collect();
        let mut sensitive_terms: Vec<String> = DEFAULT_SENSITIVE_KEY_TERMS
            .iter()
            .map(|s| s.to_string())
            .collect();
        for t in &policy.inspection.sensitive_key_terms {
            let n = normalize_key(t);
            if !n.is_empty() && !sensitive_terms.contains(&n) {
                sensitive_terms.push(n);
            }
        }
        let mut query_params: Vec<String> = DEFAULT_SECRET_QUERY_PARAMS
            .iter()
            .map(|s| s.to_string())
            .collect();
        for p in &policy.inspection.secret_query_params {
            let l = p.trim().to_ascii_lowercase();
            if !l.is_empty() && !query_params.contains(&l) {
                query_params.push(l);
            }
        }
        Self {
            cfg,
            modes,
            drop_lower: cfg
                .minimization
                .drop_properties
                .iter()
                .map(|k| k.to_ascii_lowercase())
                .collect(),
            allow_lower: cfg
                .minimization
                .allowlist_properties
                .iter()
                .map(|k| k.to_ascii_lowercase())
                .collect(),
            sensitive_terms,
            query_params,
            event_name,
            findings: Vec::new(),
            suppressed: 0,
            blocked: false,
            mutated: false,
            observed: false,
        }
    }

    fn mode(&self, rule: &str) -> RuleMode {
        self.modes.get(rule).copied().unwrap_or(RuleMode::Off)
    }

    fn blocks(&self, rule: &str) -> bool {
        self.cfg
            .policy
            .inspection
            .block_on
            .iter()
            .any(|r| r == rule)
    }

    fn exempt(&self, path: &str) -> bool {
        self.cfg
            .policy
            .inspection
            .exempt_paths
            .iter()
            .any(|p| pattern_matches(p, path))
    }

    fn record(
        &mut self,
        rule: &str,
        location: &str,
        action: FindingAction,
        evidence: Option<String>,
    ) {
        match action {
            FindingAction::Blocked => self.blocked = true,
            FindingAction::Redacted | FindingAction::Dropped => self.mutated = true,
            FindingAction::Observed | FindingAction::Reported => self.observed = true,
        }
        if self.findings.len() >= self.cfg.policy.inspection.max_findings {
            self.suppressed += 1;
            return;
        }
        let s = spec(rule);
        let version = self.cfg.policy.version.as_deref().unwrap_or("");
        let fp = fingerprint(&[
            rule,
            &normalize_location(location),
            &self.event_name,
            version,
        ]);
        self.findings.push(Finding {
            rule: rule.to_owned(),
            severity: s.severity,
            action,
            location: location.to_owned(),
            message: s.message.to_owned(),
            evidence,
            remediation: s.remediation.to_owned(),
            fingerprint: fp,
        });
    }

    /// Action an enforcing rule takes.
    fn enforce_action(&self, rule: &str, default: FindingAction) -> FindingAction {
        if self.blocks(rule) {
            FindingAction::Blocked
        } else {
            default
        }
    }

    /// Key-level check. Returns true when the key must be removed.
    fn key_check(&mut self, rule: &'static str, key: &str, path: &str) -> bool {
        let mode = self.mode(rule);
        if mode == RuleMode::Off {
            return false;
        }
        let hit = match rule {
            RULE_NESTED_KEY => self.drop_lower.contains(&key.to_ascii_lowercase()),
            RULE_SENSITIVE_KEY => {
                let n = normalize_key(key);
                self.sensitive_terms.iter().any(|t| n.contains(t.as_str()))
            }
            _ => false,
        };
        if !hit {
            return false;
        }
        let evidence = Some(format!("key={}", sanitize_key(key)));
        match mode {
            RuleMode::Enforce => {
                let action = self.enforce_action(rule, FindingAction::Dropped);
                self.record(rule, path, action, evidence);
                action == FindingAction::Dropped
            }
            _ => {
                self.record(rule, path, FindingAction::Observed, evidence);
                false
            }
        }
    }

    fn walk(&mut self, value: &mut Value, path: &str) {
        match value {
            Value::String(s) => {
                if let Some(new) = self.inspect_string(s, path) {
                    *s = new;
                }
            }
            Value::Array(items) => {
                for (i, item) in items.iter_mut().enumerate() {
                    let child = format!("{path}[{i}]");
                    if !self.exempt(&child) {
                        self.walk(item, &child);
                    }
                }
            }
            Value::Object(map) => self.walk_object(map, path),
            _ => {}
        }
    }

    fn walk_object(&mut self, map: &mut Map<String, Value>, path: &str) {
        let keys: Vec<String> = map.keys().cloned().collect();
        for key in keys {
            let child = format!("{path}.{key}");
            if self.exempt(&child) {
                continue;
            }
            if self.key_check(RULE_NESTED_KEY, &key, &child)
                || self.key_check(RULE_SENSITIVE_KEY, &key, &child)
            {
                map.remove(&key);
                continue;
            }
            if let Some(v) = map.get_mut(&key) {
                self.walk(v, &child);
            }
        }
    }

    /// Scan one string. Records findings; returns the sanitized string when
    /// an enforcing rule changed it.
    fn inspect_string(&mut self, s: &str, path: &str) -> Option<String> {
        let enabled: Vec<&'static str> = VALUE_RULES
            .iter()
            .copied()
            .filter(|r| self.mode(r) != RuleMode::Off)
            .collect();
        if enabled.is_empty() || s.is_empty() {
            return None;
        }
        let (all_redacted, hits) = scan(s, &enabled, &self.query_params);
        if hits.is_empty() {
            return None;
        }
        let evidence = Some(truncate_chars(&all_redacted, EVIDENCE_MAX_CHARS));

        let enforced: Vec<&'static str> = hits
            .iter()
            .copied()
            .filter(|r| self.mode(r) == RuleMode::Enforce)
            .collect();
        for rule in &hits {
            let action = if self.mode(rule) == RuleMode::Enforce {
                self.enforce_action(rule, FindingAction::Redacted)
            } else {
                FindingAction::Observed
            };
            self.record(rule, path, action, evidence.clone());
        }
        if enforced.is_empty() {
            return None;
        }
        let (redacted, _) = scan(s, &enforced, &self.query_params);
        Some(redacted)
    }
}

/// Lowercase and strip every non-alphanumeric character.
fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Keys are reported as evidence; bound them and strip control characters.
fn sanitize_key(key: &str) -> String {
    truncate_chars(
        &key.chars().filter(|c| !c.is_control()).collect::<String>(),
        64,
    )
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push('…');
        t
    }
}

/// Apply `rules` to `s`, returning the redacted text and the rules that hit
/// (deduplicated, in rule order). Also catches percent-encoded variants
/// (`a%40b.c`): when the decoded text has hits the raw one did not, the
/// decoded, redacted text is returned.
pub fn scan(
    s: &str,
    rules: &[&'static str],
    query_params: &[String],
) -> (String, Vec<&'static str>) {
    let (first, mut hits) = scan_raw(s, rules, query_params);
    if first.contains('%') {
        if let Some(decoded) = percent_decode(&first) {
            let (second, more) = scan_raw(&decoded, rules, query_params);
            if !more.is_empty() {
                for r in more {
                    if !hits.contains(&r) {
                        hits.push(r);
                    }
                }
                return (second, order(hits, rules));
            }
        }
    }
    (first, order(hits, rules))
}

fn order(hits: Vec<&'static str>, rules: &[&'static str]) -> Vec<&'static str> {
    rules.iter().copied().filter(|r| hits.contains(r)).collect()
}

fn scan_raw(
    s: &str,
    rules: &[&'static str],
    query_params: &[String],
) -> (String, Vec<&'static str>) {
    let b = s.as_bytes();
    let mut spans: Vec<(usize, usize, &'static str)> = Vec::new();
    for &rule in rules {
        let found = match rule {
            RULE_EMAIL => email_spans(b),
            RULE_CARD => card_spans(b),
            RULE_JWT => jwt_spans(b),
            RULE_BEARER => credential_spans(b),
            RULE_QUERY_PARAM => query_param_spans(b, query_params),
            RULE_PHONE => phone_spans(b),
            _ => Vec::new(),
        };
        spans.extend(found.into_iter().map(|(a, z)| (a, z, rule)));
    }
    if spans.is_empty() {
        return (s.to_owned(), Vec::new());
    }
    let mut hits: Vec<&'static str> = Vec::new();
    for (_, _, r) in &spans {
        if !hits.contains(r) {
            hits.push(r);
        }
    }
    // Merge overlapping spans; the earliest-starting (then longest) span's
    // rule names the placeholder.
    spans.sort_by(|x, y| x.0.cmp(&y.0).then(y.1.cmp(&x.1)));
    let mut merged: Vec<(usize, usize, &'static str)> = Vec::new();
    for sp in spans {
        match merged.last_mut() {
            Some(last) if sp.0 < last.1 => last.1 = last.1.max(sp.1),
            _ => merged.push(sp),
        }
    }
    let mut out = String::with_capacity(s.len());
    let mut cursor = 0;
    for (a, z, rule) in merged {
        // Spans start and end on ASCII bytes, so these are char boundaries.
        out.push_str(&s[cursor..a]);
        out.push_str(placeholder(rule));
        cursor = z;
    }
    out.push_str(&s[cursor..]);
    (out, hits)
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

fn email_spans(b: &[u8]) -> Vec<(usize, usize)> {
    let is_local = |c: u8| c.is_ascii_alphanumeric() || b"._%+-".contains(&c);
    let is_domain = |c: u8| c.is_ascii_alphanumeric() || c == b'.' || c == b'-';
    let mut out = Vec::new();
    for at in 0..b.len() {
        if b[at] != b'@' {
            continue;
        }
        let mut l = at;
        while l > 0 && is_local(b[l - 1]) {
            l -= 1;
        }
        while l < at && b[l] == b'.' {
            l += 1;
        }
        let mut r = at + 1;
        while r < b.len() && is_domain(b[r]) {
            r += 1;
        }
        while r > at + 1 && (b[r - 1] == b'.' || b[r - 1] == b'-') {
            r -= 1;
        }
        if l == at || r <= at + 1 {
            continue;
        }
        let domain = &b[at + 1..r];
        if domain[0] == b'.' || domain[0] == b'-' {
            continue;
        }
        let Some(dot) = domain.iter().rposition(|&c| c == b'.') else {
            continue;
        };
        let tld = &domain[dot + 1..];
        if tld.len() < 2 || !tld.iter().all(u8::is_ascii_alphabetic) {
            continue;
        }
        if out.last().is_some_and(|&(_, z)| l < z) {
            continue;
        }
        out.push((l, r));
    }
    out
}

fn luhn(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = (*d - b'0') as u32;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

/// 13-19 digits, optionally grouped with single spaces or dashes, starting
/// with a card-network digit (2-6) and Luhn-valid. Leading `1` (epoch
/// millis, most order ids) is excluded on purpose.
fn card_spans(b: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_digit() || (i > 0 && is_word(b[i - 1])) {
            i += 1;
            continue;
        }
        let mut digits: Vec<u8> = Vec::new();
        let mut j = i;
        let mut end = i;
        while j < b.len() {
            if b[j].is_ascii_digit() {
                digits.push(b[j]);
                j += 1;
                end = j;
            } else if (b[j] == b' ' || b[j] == b'-')
                && j + 1 < b.len()
                && b[j + 1].is_ascii_digit()
                && digits.len() < 19
            {
                j += 1;
            } else {
                break;
            }
        }
        let bounded = end >= b.len() || !is_word(b[end]);
        if bounded
            && (13..=19).contains(&digits.len())
            && (b'2'..=b'6').contains(&digits[0])
            && luhn(&digits)
        {
            out.push((i, end));
        }
        i = end.max(i + 1);
    }
    out
}

fn is_b64url(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

fn jwt_spans(b: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 <= b.len() {
        if &b[i..i + 3] != b"eyJ" || (i > 0 && is_b64url(b[i - 1])) {
            i += 1;
            continue;
        }
        let seg = |start: usize| {
            let mut k = start;
            while k < b.len() && is_b64url(b[k]) {
                k += 1;
            }
            k
        };
        let h_end = seg(i);
        if h_end - i < 10 || h_end >= b.len() || b[h_end] != b'.' {
            i += 1;
            continue;
        }
        let p_end = seg(h_end + 1);
        if p_end - (h_end + 1) < 4 || p_end >= b.len() || b[p_end] != b'.' {
            i += 1;
            continue;
        }
        let s_end = seg(p_end + 1);
        out.push((i, s_end));
        i = s_end.max(i + 1);
    }
    out
}

/// `Bearer <token>` / `Basic <base64>` (case-insensitive). The scheme word
/// is kept; only the credential is redacted.
fn credential_spans(b: &[u8]) -> Vec<(usize, usize)> {
    let is_tok = |c: u8| c.is_ascii_alphanumeric() || b"._~+/=-".contains(&c);
    let mut out = Vec::new();
    for (scheme, min) in [(&b"bearer"[..], 16usize), (&b"basic"[..], 12usize)] {
        let mut i = 0;
        while i + scheme.len() < b.len() {
            let matches = b[i..i + scheme.len()].eq_ignore_ascii_case(scheme)
                && (i == 0 || !is_word(b[i - 1]))
                && b[i + scheme.len()] == b' ';
            if !matches {
                i += 1;
                continue;
            }
            let mut t = i + scheme.len();
            while t < b.len() && b[t] == b' ' {
                t += 1;
            }
            let start = t;
            while t < b.len() && is_tok(b[t]) {
                t += 1;
            }
            if t - start >= min {
                out.push((start, t));
            }
            i = t.max(i + 1);
        }
    }
    out
}

/// `name=value` pairs introduced by `?`, `&`, `#`, `;` or the start of the
/// string, whose (percent-decoded, lowercased) name is a secret parameter.
fn query_param_spans(b: &[u8], names: &[String]) -> Vec<(usize, usize)> {
    let is_key = |c: u8| c.is_ascii_alphanumeric() || b"_.-[]%".contains(&c);
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let key_start = if i == 0 && is_key(b[0]) {
            0
        } else if b"?&#;".contains(&b[i]) {
            i + 1
        } else {
            i += 1;
            continue;
        };
        let mut k = key_start;
        while k < b.len() && is_key(b[k]) {
            k += 1;
        }
        if k == key_start || k >= b.len() || b[k] != b'=' {
            i = k.max(i + 1);
            continue;
        }
        let raw_key = std::str::from_utf8(&b[key_start..k]).unwrap_or("");
        let key = percent_decode(raw_key)
            .unwrap_or_else(|| raw_key.to_owned())
            .to_ascii_lowercase();
        let v_start = k + 1;
        let mut v = v_start;
        while v < b.len() && !b"&#".contains(&b[v]) && !b[v].is_ascii_whitespace() {
            v += 1;
        }
        if v > v_start && names.contains(&key) {
            out.push((v_start, v));
            i = v.max(i + 1);
        } else {
            // A non-secret value can carry a nested URL (redirect and
            // chained pixels: `?u=https://x/cb?access_token=...`).
            i = v_start.max(i + 1);
        }
    }
    out
}

/// `+` then 10-15 digits with optional space, dash, dot or parenthesis
/// separators. International format only, to keep false positives low.
fn phone_spans(b: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'+' || (i > 0 && is_word(b[i - 1])) {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        let mut digits = 0usize;
        let mut end = i + 1;
        if j >= b.len() || !(b'1'..=b'9').contains(&b[j]) {
            i += 1;
            continue;
        }
        while j < b.len() {
            if b[j].is_ascii_digit() {
                digits += 1;
                j += 1;
                end = j;
            } else if b" -.()".contains(&b[j]) && digits < 15 {
                j += 1;
            } else {
                break;
            }
        }
        let bounded = end >= b.len() || !is_word(b[end]);
        if bounded && (10..=15).contains(&digits) {
            out.push((i, end));
        }
        i = end.max(i + 1);
    }
    out
}

/// Decode `%XX` escapes. `None` when nothing was decoded or the result is
/// not UTF-8.
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut changed = false;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                changed = true;
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    if !changed {
        return None;
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> Vec<String> {
        DEFAULT_SECRET_QUERY_PARAMS
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    fn all(s: &str) -> (String, Vec<&'static str>) {
        scan(s, VALUE_RULES, &params())
    }

    #[test]
    fn email_in_free_text_and_urls() {
        let (out, hits) = all("contact jane.doe+x@mail.example.co.uk today");
        assert_eq!(out, "contact [redacted:email] today");
        assert_eq!(hits, vec![RULE_EMAIL]);
        // Not emails: handles, versions, missing TLD.
        for s in ["@handle", "user@localhost", "a@b.1", "pkg@1.2.3"] {
            assert!(all(s).1.is_empty(), "{s}");
        }
    }

    #[test]
    fn percent_encoded_email_is_caught() {
        let (out, hits) = all("/thanks?ref=jane%40example.com");
        assert!(hits.contains(&RULE_EMAIL));
        assert!(!out.contains("jane"));
        assert!(!out.contains("example.com"));
    }

    #[test]
    fn luhn_valid_cards_only() {
        let (out, hits) = all("card 4111 1111 1111 1111 ok");
        assert_eq!(hits, vec![RULE_CARD]);
        assert_eq!(out, "card [redacted:card_number] ok");
        assert_eq!(all("5555-5555-5555-4444").1, vec![RULE_CARD]);
        // Luhn-invalid, epoch millis, and order-like ids pass.
        assert!(all("4111111111111112").1.is_empty());
        assert!(all("1768488000000").1.is_empty());
        assert!(all("order 4111111111111111A").1.is_empty());
    }

    #[test]
    fn jwt_and_bearer() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl";
        let (out, hits) = all(&format!("token was {jwt}"));
        assert_eq!(hits, vec![RULE_JWT]);
        assert_eq!(out, "token was [redacted:jwt]");
        let (out, hits) = all("Authorization: Bearer abcdefghijklmnop1234");
        assert_eq!(hits, vec![RULE_BEARER]);
        assert_eq!(out, "Authorization: Bearer [redacted:credential]");
        assert!(all("bearer short").1.is_empty());
    }

    #[test]
    fn secret_query_params_keep_the_url_usable() {
        let (out, hits) =
            all("https://x.test/cb?state=ok&access_token=abc123&utm_source=mail#sid=zzz");
        assert_eq!(hits, vec![RULE_QUERY_PARAM]);
        assert_eq!(
            out,
            "https://x.test/cb?state=ok&access_token=[redacted]&utm_source=mail#sid=[redacted]"
        );
        // Non-secret params untouched.
        assert!(all("/p?utm_campaign=spring&page=2").1.is_empty());
        // Overlap: email param holding an email reports both rules once.
        let (out, hits) = all("/reset?email=a@b.co&x=1");
        assert_eq!(hits, vec![RULE_QUERY_PARAM, RULE_EMAIL]);
        assert_eq!(out, "/reset?email=[redacted]&x=1");
    }

    #[test]
    fn phone_needs_international_format() {
        let (out, hits) = all("call +1 (415) 555-0100 now");
        assert_eq!(hits, vec![RULE_PHONE]);
        assert_eq!(out, "call [redacted:phone] now");
        assert!(all("415 555 0100").1.is_empty());
        assert!(all("+12").1.is_empty());
    }

    #[test]
    fn unicode_text_survives_redaction() {
        let (out, _) = all("héllo — a@b.co ✓");
        assert_eq!(out, "héllo — [redacted:email] ✓");
    }

    #[test]
    fn keys_normalize() {
        assert_eq!(normalize_key("X-Auth-Token"), "xauthtoken");
        assert_eq!(normalize_key("customerEmail"), "customeremail");
    }
}
