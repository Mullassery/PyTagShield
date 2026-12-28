//! Lints a server-side GTM container export: the configuration mistakes that
//! are wrong on sight. PyTagShield audits server-side GTM; it does not
//! replace it.
//!
//! | Rule | Severity | What |
//! | --- | --- | --- |
//! | `sgtm.no_client` | high | No client: no request is ever claimed, so no tag fires. |
//! | `sgtm.duplicate_tag` | high | Two enabled tags send the same GA4 id or Meta pixel for the same events: each event is counted twice. |
//! | `sgtm.tag_without_trigger` | medium | An enabled tag with no firing trigger never fires. |
//! | `sgtm.no_consent_check` | medium | A GA4 / Meta tag with no consent setting and no consent condition in its triggers. |
//! | `sgtm.unused_trigger` | low | A trigger no tag uses. |
//! | `sgtm.unused_variable` | low | A variable nothing references. |
//! | `sgtm.paused_tag` | info | A paused tag. |

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use crate::sgtm::server_tags;

/// One lint finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LintFinding {
    pub rule: String,
    pub severity: String,
    /// The tag, trigger, variable or client the finding is about.
    pub item: String,
    pub message: String,
    pub fix: String,
}

fn finding(rule: &str, severity: &str, item: &str, message: String, fix: &str) -> LintFinding {
    LintFinding {
        rule: rule.to_owned(),
        severity: severity.to_owned(),
        item: item.to_owned(),
        message,
        fix: fix.to_owned(),
    }
}

fn list<'a>(version: &'a Value, key: &str) -> Vec<&'a Value> {
    version
        .get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

fn name(item: &Value) -> &str {
    item.get("name")
        .and_then(Value::as_str)
        .unwrap_or("unnamed")
}

fn ids(item: &Value, key: &str) -> Vec<String> {
    item.get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn events_overlap(a: &[String], b: &[String]) -> bool {
    a.iter().any(|x| x == "*") || b.iter().any(|x| x == "*") || a.iter().any(|x| b.contains(x))
}

/// Lints a server-side GTM container export.
///
/// # Errors
/// When the document is not a server container export (see
/// [`server_tags`]).
pub fn lint(export: &Value) -> Result<Vec<LintFinding>, String> {
    let destinations = server_tags(export)?;
    let version = &export["containerVersion"];
    let tags = list(version, "tag");
    let triggers = list(version, "trigger");
    let variables = list(version, "variable");
    let clients = list(version, "client");
    let text = serde_json::to_string(version).unwrap_or_default();
    let mut out = Vec::new();

    if clients.is_empty() && version.get("client").is_some() {
        out.push(finding(
            "sgtm.no_client",
            "high",
            "container",
            "The server container has no client: no incoming request is claimed, so no tag fires."
                .into(),
            "Add the GA4 client (or the client for your data source).",
        ));
    }

    // Duplicates: enabled destinations sharing an id with overlapping events.
    let enabled: Vec<_> = destinations
        .iter()
        .filter(|d| d.enabled && !d.tag_ids.is_empty())
        .collect();
    let mut reported = BTreeSet::new();
    for (i, a) in enabled.iter().enumerate() {
        for b in &enabled[i + 1..] {
            let shared: Vec<&String> = a
                .tag_ids
                .iter()
                .filter(|id| b.tag_ids.contains(id))
                .collect();
            if shared.is_empty() || !events_overlap(&a.events, &b.events) {
                continue;
            }
            if reported.insert((a.name.clone(), b.name.clone())) {
                out.push(finding(
                    "sgtm.duplicate_tag",
                    "high",
                    &a.name,
                    format!(
                        "Server tags '{}' and '{}' both send {} for overlapping events: each event is counted twice.",
                        a.name,
                        b.name,
                        shared.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                    ),
                    "Keep one tag per destination and event, or make their triggers exclusive.",
                ));
            }
        }
    }

    let mut used_triggers = BTreeSet::new();
    for tag in &tags {
        let paused = tag.get("paused").and_then(Value::as_bool).unwrap_or(false);
        let firing = ids(tag, "firingTriggerId");
        used_triggers.extend(firing.iter().cloned());
        used_triggers.extend(ids(tag, "blockingTriggerId"));
        if paused {
            out.push(finding(
                "sgtm.paused_tag",
                "info",
                name(tag),
                format!("Tag '{}' is paused.", name(tag)),
                "Delete it if it is no longer needed.",
            ));
            continue;
        }
        if firing.is_empty() {
            out.push(finding(
                "sgtm.tag_without_trigger",
                "medium",
                name(tag),
                format!(
                    "Tag '{}' has no firing trigger, so it never fires.",
                    name(tag)
                ),
                "Add a trigger, or delete the tag.",
            ));
        }
    }

    // Consent: GA4 / Meta tags without a consent setting or condition.
    let trigger_by_id: BTreeMap<String, &Value> = triggers
        .iter()
        .filter_map(|t| {
            t.get("triggerId")
                .and_then(Value::as_str)
                .map(|id| (id.to_owned(), *t))
        })
        .collect();
    let consent_word = |s: &str| {
        let s = s.to_ascii_lowercase();
        s.contains("consent")
            || s.contains("gcs")
            || s.contains("gcd")
            || s.contains("ad_storage")
            || s.contains("analytics_storage")
            || s.contains("ad_user_data")
    };
    for d in destinations.iter().filter(|d| d.enabled) {
        let Some(tag) = tags.iter().find(|t| name(t) == d.name) else {
            continue;
        };
        let setting = tag
            .pointer("/consentSettings/consentStatus")
            .and_then(Value::as_str)
            .unwrap_or("NOT_SET");
        if setting == "NEEDED" {
            continue;
        }
        let in_triggers = ids(tag, "firingTriggerId")
            .iter()
            .chain(ids(tag, "blockingTriggerId").iter())
            .filter_map(|id| trigger_by_id.get(id))
            .any(|t| consent_word(&t.to_string()));
        if !in_triggers
            && !consent_word(
                &tag.get("parameter")
                    .map(Value::to_string)
                    .unwrap_or_default(),
            )
        {
            out.push(finding(
                "sgtm.no_consent_check",
                "medium",
                &d.name,
                format!(
                    "Tag '{}' sends to {} with no consent setting and no consent condition in its triggers or \
                     settings.",
                    d.name,
                    if d.tag_ids.is_empty() { d.kind.clone() } else { d.tag_ids.join(", ") }
                ),
                "Require consent on the tag (Consent Settings), or add a trigger condition on the consent state \
                 the client passes (e.g. x-ga-gcs / ad_storage).",
            ));
        }
    }

    for t in &triggers {
        let id = t.get("triggerId").and_then(Value::as_str).unwrap_or("");
        if !id.is_empty() && !used_triggers.contains(id) {
            out.push(finding(
                "sgtm.unused_trigger",
                "low",
                name(t),
                format!("Trigger '{}' is not used by any tag.", name(t)),
                "Delete it.",
            ));
        }
    }
    for v in &variables {
        let reference = format!("{{{{{}}}}}", name(v));
        if !text.contains(&reference) {
            out.push(finding(
                "sgtm.unused_variable",
                "low",
                name(v),
                format!("Variable '{}' is not referenced anywhere.", name(v)),
                "Delete it.",
            ));
        }
    }

    let rank = |s: &str| match s {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    };
    out.sort_by(|a, b| {
        rank(&a.severity)
            .cmp(&rank(&b.severity))
            .then(a.rule.cmp(&b.rule))
            .then(a.item.cmp(&b.item))
    });
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn param(key: &str, value: &str) -> Value {
        json!({"type": "TEMPLATE", "key": key, "value": value})
    }

    #[test]
    fn finds_each_problem() {
        let export = json!({"containerVersion": {
            "container": {"usageContext": ["SERVER"]},
            "client": [],
            "tag": [
                {"name": "GA4 all", "type": "sgtmgaaw", "parameter": [param("measurementIdOverride", "G-ABC")],
                 "firingTriggerId": ["1"]},
                {"name": "GA4 again", "type": "sgtmgaaw", "parameter": [param("measurementIdOverride", "G-ABC")],
                 "firingTriggerId": ["1"], "consentSettings": {"consentStatus": "NEEDED"}},
                {"name": "No trigger", "type": "cvt_1", "parameter": [param("pixelId", "123")],
                 "consentSettings": {"consentStatus": "NEEDED"}},
                {"name": "Old", "type": "cvt_1", "parameter": [], "paused": true}
            ],
            "trigger": [{"triggerId": "1", "name": "All", "type": "ALWAYS"},
                        {"triggerId": "2", "name": "Spare", "type": "ALWAYS"}],
            "variable": [{"name": "Unused"}, {"name": "Used"}],
            "zone": [{"note": "{{Used}}"}]
        }});
        let found = lint(&export).unwrap();
        let rules: Vec<(&str, &str)> = found
            .iter()
            .map(|f| (f.rule.as_str(), f.item.as_str()))
            .collect();
        assert_eq!(
            rules,
            vec![
                ("sgtm.duplicate_tag", "GA4 all"),
                ("sgtm.no_client", "container"),
                ("sgtm.no_consent_check", "GA4 all"),
                ("sgtm.tag_without_trigger", "No trigger"),
                ("sgtm.unused_trigger", "Spare"),
                ("sgtm.unused_variable", "Unused"),
                ("sgtm.paused_tag", "Old"),
            ]
        );
    }

    #[test]
    fn a_consent_condition_in_a_trigger_counts() {
        let export = json!({"containerVersion": {
            "container": {"usageContext": ["SERVER"]},
            "tag": [{"name": "GA4", "type": "sgtmgaaw", "parameter": [param("measurementIdOverride", "G-ABC")],
                     "firingTriggerId": ["1"]}],
            "trigger": [{"triggerId": "1", "name": "Consented", "type": "CUSTOM",
                         "filter": [{"type": "CONTAINS", "parameter": [param("arg0", "{{x-ga-gcs}}"), param("arg1", "G1")]}]}]
        }});
        assert!(lint(&export).unwrap().is_empty());
    }
}
