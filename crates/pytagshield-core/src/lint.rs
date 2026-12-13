//! Static policy lint for a loaded configuration.
//!
//! `Config::validate` rejects configurations that cannot work. Lint reports
//! configurations that *work* but leak: a destination with no consent gate,
//! a client that can grant itself consent, a rename that walks a drop-listed
//! key past minimization, plaintext egress, a placeholder salt. Some rules
//! escalate when `policy.environment` is `prod`.
//!
//! Findings use the same [`Finding`] shape as runtime inspection, so one
//! pipeline (CI gate, SARIF upload, webhook) can consume both.

use serde_json::{json, Value};

use crate::config::{
    Action, Config, ConsentMode, DefaultPolicy, DestinationConfig, DestinationType, EventConsent,
};
use crate::error::PipelineError;
use crate::policy::{fingerprint, Finding, FindingAction, PolicyMode, Severity};

/// Lint rule catalogue: id, base severity, severity in prod, remediation.
struct Rule {
    id: &'static str,
    base: Severity,
    prod: Severity,
    remediation: &'static str,
}

const RULES: &[Rule] = &[
    Rule {
        id: "consent.destination_without_purpose",
        base: Severity::High,
        prod: Severity::Critical,
        remediation: "Set `purpose:` on the destination. Without it every routed event is delivered regardless of consent.",
    },
    Rule {
        id: "consent.default_allow",
        base: Severity::Medium,
        prod: Severity::High,
        remediation: "Use `consent.default_policy: deny` so purposes nobody answered for stay closed.",
    },
    Rule {
        id: "consent.event_can_grant",
        base: Severity::Medium,
        prod: Severity::High,
        remediation: "Set `consent.event_consent: narrow_only` (event consent can only withdraw), or store consent server-side / use `consent.mode: canonical`.",
    },
    Rule {
        id: "consent.vendor_not_required",
        base: Severity::Medium,
        prod: Severity::High,
        remediation: "Keep `consent.require_vendor_consent: true` in canonical mode so a purpose grant does not cover every vendor.",
    },
    Rule {
        id: "consent.destination_without_vendor",
        base: Severity::Low,
        prod: Severity::Medium,
        remediation: "Set `vendor:` on the destination so canonical consent can check the vendor, not only the purpose.",
    },
    Rule {
        id: "ingest.unauthenticated_public_bind",
        base: Severity::High,
        prod: Severity::Critical,
        remediation: "Set `ingest.token` or bind `server.listen` to loopback behind an authenticating gateway.",
    },
    Rule {
        id: "transport.plaintext_destination",
        base: Severity::Medium,
        prod: Severity::High,
        remediation: "Use an https:// URL. Events, ids and credentials are sent in clear over http://.",
    },
    Rule {
        id: "destination.debug_in_prod",
        base: Severity::Low,
        prod: Severity::Medium,
        remediation: "Remove `ga4.debug_mode` / `meta.test_event_code` from production configuration.",
    },
    Rule {
        id: "minimization.pseudonymization_disabled",
        base: Severity::High,
        prod: Severity::High,
        remediation: "Set `minimization.pseudonymize_ids: true`; raw distinct ids otherwise leave the process.",
    },
    Rule {
        id: "minimization.weak_salt",
        base: Severity::Medium,
        prod: Severity::High,
        remediation: "Use a random salt of at least 16 characters from a secret store (`${PYTAGSHIELD_SALT}`).",
    },
    Rule {
        id: "minimization.drop_list_empty",
        base: Severity::High,
        prod: Severity::High,
        remediation: "Restore `minimization.drop_properties` (or set an allowlist); nothing removes PII keys otherwise.",
    },
    Rule {
        id: "minimization.ip_forwarded",
        base: Severity::Low,
        prod: Severity::Medium,
        remediation: "Leave `minimization.forward_ip: false` unless a destination needs it, then restrict per destination with `forward_ip: false`.",
    },
    Rule {
        id: "transform.rename_evades_drop",
        base: Severity::High,
        prod: Severity::High,
        remediation: "This rename moves a drop-listed key to a name minimization does not drop. Drop the key instead, or hash it before it reaches PyTagShield.",
    },
    Rule {
        id: "transform.set_pii_literal",
        base: Severity::Medium,
        prod: Severity::High,
        remediation: "A `set` action writes a literal that looks like PII or a credential into every matching event. Remove it.",
    },
    Rule {
        id: "attribution.ungated_click_ids",
        base: Severity::Low,
        prod: Severity::Medium,
        remediation: "Set `attribution.require_consent: true`; click ids are advertising signals.",
    },
    Rule {
        id: "route.orphan_destination",
        base: Severity::Info,
        prod: Severity::Low,
        remediation: "Route the destination or remove it; unused credentials are still credentials.",
    },
    Rule {
        id: "policy.observe_in_prod",
        base: Severity::Info,
        prod: Severity::Medium,
        remediation: "`policy.mode: observe` reports but does not redact. Switch to `enforce` once false positives are measured.",
    },
    Rule {
        id: "policy.inspection_disabled",
        base: Severity::Medium,
        prod: Severity::High,
        remediation: "Re-enable `policy.inspection.enabled`; prefer exempt_paths or per-rule `observe` for false positives.",
    },
    Rule {
        id: "policy.rule_off",
        base: Severity::Info,
        prod: Severity::Medium,
        remediation: "Run the rule in `observe` instead of `off` so leaks stay visible.",
    },
    Rule {
        id: "policy.unversioned",
        base: Severity::Info,
        prod: Severity::Low,
        remediation: "Set `policy.version` so outcomes and findings name the policy that produced them.",
    },
    Rule {
        id: "secret.inline_credential",
        base: Severity::Info,
        prod: Severity::Low,
        remediation: "Reference the credential as `${ENV_VAR}` instead of committing it in the config file.",
    },
];

fn rule(id: &str) -> &'static Rule {
    RULES
        .iter()
        .find(|r| r.id == id)
        .expect("lint rule must be registered")
}

struct Linter<'a> {
    cfg: &'a Config,
    out: Vec<Finding>,
}

impl Linter<'_> {
    fn push(&mut self, id: &str, location: impl Into<String>, message: impl Into<String>) {
        let r = rule(id);
        let severity = if self.cfg.policy.is_prod() {
            r.prod
        } else {
            r.base
        };
        let location = location.into();
        let env = self
            .cfg
            .policy
            .environment
            .map(|e| e.as_str())
            .unwrap_or("");
        self.out.push(Finding {
            rule: id.to_owned(),
            severity,
            action: FindingAction::Reported,
            fingerprint: fingerprint(&[id, &location, env]),
            location,
            message: message.into(),
            evidence: None,
            remediation: r.remediation.to_owned(),
        });
    }
}

/// Run every lint rule. Findings are sorted most severe first.
pub fn lint(cfg: &Config) -> Vec<Finding> {
    let mut l = Linter {
        cfg,
        out: Vec::new(),
    };
    let prod = cfg.policy.is_prod();

    // --- consent -------------------------------------------------------
    for d in &cfg.destinations {
        if d.purpose.is_none() && d.kind != DestinationType::Log {
            l.push(
                "consent.destination_without_purpose",
                format!("destinations[{}]", d.name),
                format!(
                    "destination '{}' has no purpose: it receives events without any consent check",
                    d.name
                ),
            );
        }
    }
    if cfg.consent.default_policy == DefaultPolicy::Allow {
        l.push(
            "consent.default_allow",
            "consent.default_policy",
            "unanswered purposes are treated as granted",
        );
    }
    if cfg.consent.mode == ConsentMode::Legacy && cfg.consent.event_consent == EventConsent::Grant {
        l.push(
            "consent.event_can_grant",
            "consent.event_consent",
            "with no stored consent, consent carried on the event can grant purposes: any client (or an early inline snippet) can self-grant advertising",
        );
    }
    if cfg.consent.mode == ConsentMode::Canonical {
        if !cfg.consent.require_vendor_consent {
            l.push(
                "consent.vendor_not_required",
                "consent.require_vendor_consent",
                "a purpose grant covers every vendor",
            );
        }
        for d in &cfg.destinations {
            if d.purpose.is_some() && d.vendor.is_none() && d.kind != DestinationType::Log {
                l.push(
                    "consent.destination_without_vendor",
                    format!("destinations[{}]", d.name),
                    format!("destination '{}' has no vendor in canonical mode", d.name),
                );
            }
        }
    }

    // --- ingest / transport ---------------------------------------------
    if cfg.ingest.token.is_none() && !is_loopback_listen(&cfg.server.listen) {
        l.push(
            "ingest.unauthenticated_public_bind",
            "server.listen",
            format!(
                "server listens on {} with no ingest.token",
                cfg.server.listen
            ),
        );
    }
    for (idx, d) in cfg.destinations.iter().enumerate() {
        for (field, url) in destination_urls(d) {
            if url.trim().starts_with("http://") && !is_loopback_url(url) {
                l.push(
                    "transport.plaintext_destination",
                    format!("destinations[{}].{field}", d.name),
                    format!("destination '{}' sends over plaintext http", d.name),
                );
            }
        }
        if prod {
            if d.ga4.as_ref().is_some_and(|g| g.debug_mode) {
                l.push(
                    "destination.debug_in_prod",
                    format!("destinations[{}].ga4.debug_mode", d.name),
                    "GA4 debug_mode is on",
                );
            }
            if d.meta.as_ref().is_some_and(|m| m.test_event_code.is_some()) {
                l.push(
                    "destination.debug_in_prod",
                    format!("destinations[{}].meta.test_event_code", d.name),
                    "Meta test_event_code is set: events land in Test Events, not production",
                );
            }
        }
        for field in inline_credentials(cfg, idx, d) {
            l.push(
                "secret.inline_credential",
                format!("destinations[{}].{field}", d.name),
                "credential is a literal in the config file",
            );
        }
    }

    // --- minimization ---------------------------------------------------
    let m = &cfg.minimization;
    if !m.pseudonymize_ids {
        l.push(
            "minimization.pseudonymization_disabled",
            "minimization.pseudonymize_ids",
            "distinct ids leave the process unhashed",
        );
    } else if is_weak_salt(&m.pseudonymize_salt) {
        l.push(
            "minimization.weak_salt",
            "minimization.pseudonymize_salt",
            "salt is short or a known placeholder: pseudonyms can be reversed by dictionary attack",
        );
    }
    if m.drop_properties.is_empty() && m.allowlist_properties.is_empty() {
        l.push(
            "minimization.drop_list_empty",
            "minimization.drop_properties",
            "no drop list and no allowlist",
        );
    }
    if m.forward_ip {
        l.push(
            "minimization.ip_forwarded",
            "minimization.forward_ip",
            "client IP addresses are forwarded to destinations",
        );
    }

    // --- transforms -----------------------------------------------------
    let dropped: Vec<String> = m
        .drop_properties
        .iter()
        .map(|k| k.to_ascii_lowercase())
        .collect();
    for (i, t) in cfg.transforms.iter().enumerate() {
        for (j, a) in t.actions.iter().enumerate() {
            match a {
                Action::Rename { from, to }
                    if dropped.contains(&from.to_ascii_lowercase())
                        && !dropped.contains(&to.to_ascii_lowercase()) =>
                {
                    l.push(
                        "transform.rename_evades_drop",
                        format!("transforms[{i}].actions[{j}]"),
                        format!(
                            "rename '{from}' -> '{to}' moves a drop-listed key past minimization"
                        ),
                    );
                }
                Action::Set { key, value } => {
                    let text = value.to_string();
                    let params: Vec<String> = crate::inspect::DEFAULT_SECRET_QUERY_PARAMS
                        .iter()
                        .map(|s| s.to_string())
                        .collect();
                    let (_, hits) = crate::inspect::scan(
                        &text,
                        &[
                            crate::policy::RULE_EMAIL,
                            crate::policy::RULE_CARD,
                            crate::policy::RULE_JWT,
                            crate::policy::RULE_BEARER,
                        ],
                        &params,
                    );
                    if !hits.is_empty() {
                        l.push(
                            "transform.set_pii_literal",
                            format!("transforms[{i}].actions[{j}]"),
                            format!("set '{key}' writes a literal matching {}", hits.join(", ")),
                        );
                    }
                }
                _ => {}
            }
        }
    }

    // --- attribution / routes ---------------------------------------------
    if cfg.attribution.preserve_click_ids && !cfg.attribution.require_consent {
        l.push(
            "attribution.ungated_click_ids",
            "attribution.require_consent",
            "click ids are preserved and forwarded without an advertising consent check",
        );
    }
    for d in &cfg.destinations {
        let routed = cfg
            .routes
            .iter()
            .any(|r| r.enabled && r.destinations.iter().any(|n| n == &d.name));
        if !routed {
            l.push(
                "route.orphan_destination",
                format!("destinations[{}]", d.name),
                format!("destination '{}' is not used by any enabled route", d.name),
            );
        }
    }

    // --- policy -----------------------------------------------------------
    let p = &cfg.policy;
    if !p.inspection.enabled {
        l.push(
            "policy.inspection_disabled",
            "policy.inspection.enabled",
            "payload inspection is off: nested and in-value PII is not detected",
        );
    } else {
        if p.mode == PolicyMode::Observe {
            l.push(
                "policy.observe_in_prod",
                "policy.mode",
                "inspection reports findings but does not redact",
            );
        }
        for r in p.inspection.rules.disabled() {
            l.push(
                "policy.rule_off",
                format!("policy.inspection.rules.{r}"),
                format!("inspection rule {r} is off"),
            );
        }
    }
    if !p.version.as_deref().is_some_and(|v| !v.trim().is_empty()) {
        l.push(
            "policy.unversioned",
            "policy.version",
            "policy has no version",
        );
    }

    l.out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.location.cmp(&b.location))
    });
    l.out
}

/// Fail when any finding reaches `threshold`.
pub fn gate(findings: &[Finding], threshold: Severity) -> Result<(), PipelineError> {
    let failing: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.severity >= threshold)
        .collect();
    if failing.is_empty() {
        return Ok(());
    }
    let lines: Vec<String> = failing
        .iter()
        .map(|f| {
            format!(
                "[{}] {} at {}: {}",
                f.severity.as_str(),
                f.rule,
                f.location,
                f.message
            )
        })
        .collect();
    Err(PipelineError::Config(format!(
        "policy lint failed at fail_on={} ({} finding(s)); fix them or lower policy.fail_on:\n  {}",
        threshold.as_str(),
        failing.len(),
        lines.join("\n  ")
    )))
}

/// SARIF 2.1.0 log for code-scanning upload.
pub fn to_sarif(findings: &[Finding], artifact_uri: &str) -> Value {
    let mut rule_ids: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    rule_ids.sort_unstable();
    rule_ids.dedup();
    let rules: Vec<Value> = rule_ids
        .iter()
        .map(|id| {
            let help = RULES
                .iter()
                .find(|r| r.id == *id)
                .map(|r| r.remediation)
                .unwrap_or("");
            json!({"id": id, "shortDescription": {"text": id}, "help": {"text": help}})
        })
        .collect();
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule,
                "level": f.severity.sarif_level(),
                "message": {"text": format!("{} ({}). Fix: {}", f.message, f.location, f.remediation)},
                "partialFingerprints": {"pytagshield/v1": f.fingerprint},
                "properties": {"severity": f.severity.as_str(), "location": f.location},
                "locations": [{
                    "physicalLocation": {"artifactLocation": {"uri": artifact_uri}},
                    "logicalLocations": [{"fullyQualifiedName": f.location}]
                }]
            })
        })
        .collect();
    json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "pytagshield-policy-lint",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules
            }},
            "results": results
        }]
    })
}

fn is_loopback_listen(listen: &str) -> bool {
    let host = listen
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(listen)
        .trim_start_matches('[')
        .trim_end_matches(']');
    host == "localhost" || host == "::1" || host.starts_with("127.")
}

fn is_loopback_url(url: &str) -> bool {
    let rest = url.trim().trim_start_matches("http://");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    is_loopback_listen(authority)
        || authority == "localhost"
        || authority.starts_with("127.")
        || authority.starts_with("[::1]")
}

fn destination_urls(d: &DestinationConfig) -> Vec<(&'static str, &str)> {
    let mut v = Vec::new();
    if let Some(s) = &d.posthog {
        v.push(("posthog.host", s.host.as_str()));
    }
    if let Some(s) = &d.ga4 {
        v.push(("ga4.host", s.host.as_str()));
    }
    if let Some(s) = &d.meta {
        v.push(("meta.host", s.host.as_str()));
    }
    if let Some(s) = &d.sgtm {
        v.push(("sgtm.url", s.url.as_str()));
    }
    if let Some(s) = &d.webhook {
        v.push(("webhook.url", s.url.as_str()));
    }
    if let Some(s) = &d.pycustomerhub {
        v.push(("pycustomerhub.url", s.url.as_str()));
    }
    v
}

/// Credential fields that were literals in the file (not `${VAR}`).
fn inline_credentials(cfg: &Config, idx: usize, d: &DestinationConfig) -> Vec<&'static str> {
    let mut v = Vec::new();
    let lit = |field: &'static str| {
        let path = format!("destinations[{idx}].{field}");
        !cfg.env_paths.contains(&path)
    };
    if d.ga4.is_some() && lit("ga4.api_secret") {
        v.push("ga4.api_secret");
    }
    if d.meta.is_some() && lit("meta.access_token") {
        v.push("meta.access_token");
    }
    if d.pycustomerhub.is_some() && lit("pycustomerhub.write_key") {
        v.push("pycustomerhub.write_key");
    }
    v
}

fn is_weak_salt(salt: &str) -> bool {
    const PLACEHOLDERS: &[&str] = &[
        "change-me",
        "changeme",
        "change_me",
        "salt",
        "secret",
        "test",
        "default",
        "example",
    ];
    let lower = salt.trim().to_ascii_lowercase();
    salt.chars().count() < 16 || PLACEHOLDERS.iter().any(|p| lower.contains(p))
}
