//! Browser/server tag overlap: the audit PyTagShield and PyTagManager run in
//! unison. PyTagManager audits the web GTM container (browser tags);
//! PyTagShield audits server-side GTM. Neither replaces GTM.
//!
//! The same GA4 measurement id or Meta pixel is often sent from the browser
//! and from the server. Done right, one path carries each event: the browser
//! sends through the server container, or the server tag only covers what
//! the browser cannot (ad-blocked visits). Done wrong, every event is counted
//! twice.
//!
//! Two documents carry each side to the other, neither with credentials or
//! endpoint URLs:
//!
//! * `pytagshield.destinations.v1` ([`manifest`]): the server-side tags,
//!   from a server-side GTM container ([`crate::sgtm`]) and/or PyTagShield's
//!   own configuration: tag ids and the events each sends.
//! * `pytagmanager.client_tags.v1` (from PyTagManager): the browser tags
//!   that send directly to the vendor, their events, and whether they send
//!   an event id.
//!
//! [`check`] compares them. PyTagManager implements the same rules;
//! `tests/fixtures/overlap-vectors.v1.json` is shared by both repositories so
//! the two always agree.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::{Config, DestinationConfig, DestinationType};
use crate::route::pattern_matches;

pub const DESTINATIONS_SCHEMA: &str = "pytagshield.destinations.v1";
pub const CLIENT_TAGS_SCHEMA: &str = "pytagmanager.client_tags.v1";

fn kind_name(kind: DestinationType) -> &'static str {
    match kind {
        DestinationType::Posthog => "posthog",
        DestinationType::Ga4 => "ga4",
        DestinationType::Meta => "meta",
        DestinationType::Sgtm => "sgtm",
        DestinationType::Webhook => "webhook",
        DestinationType::PyCustomerHub => "pycustomerhub",
        DestinationType::Log => "log",
    }
}

/// Tag ids a PyTagShield destination sends to, as `kind:id`. A server-side
/// GTM destination with a `measurement_id` reaches that GA4 property.
fn config_tag_ids(dest: &DestinationConfig) -> Vec<String> {
    let id = match dest.kind {
        DestinationType::Ga4 => dest
            .ga4
            .as_ref()
            .map(|g| format!("ga4:{}", g.measurement_id.trim())),
        DestinationType::Sgtm => dest
            .sgtm
            .as_ref()
            .and_then(|s| s.measurement_id.as_ref())
            .map(|m| format!("ga4:{}", m.trim())),
        DestinationType::Meta => dest
            .meta
            .as_ref()
            .map(|m| format!("meta:{}", m.pixel_id.trim())),
        _ => None,
    };
    id.into_iter().collect()
}

/// One server-side tag, as `pytagshield.destinations.v1` lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerDestination {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub tag_ids: Vec<String>,
    /// Event name patterns the tag sends; `["*"]` when any.
    #[serde(default = "all_events")]
    pub events: Vec<String>,
    /// Some route or trigger also filters on properties, so not every
    /// matching event name is sent.
    #[serde(default)]
    pub conditional: bool,
    /// `sgtm` (a server-side GTM container) or `pytagshield` (PyTagShield's
    /// own configuration).
    #[serde(default = "default_source")]
    pub source: String,
    /// The tag takes its ids from variables (e.g. forwards the measurement id
    /// of the browser hit that reached the server container), so it has no
    /// literal id to compare.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ids_from_variables: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
}

fn default_source() -> String {
    "pytagshield".to_owned()
}

fn all_events() -> Vec<String> {
    vec!["*".to_owned()]
}

/// PyTagShield's own destinations, as server-side tags.
pub fn server_destinations(config: &Config) -> Vec<ServerDestination> {
    config
        .destinations
        .iter()
        .map(|dest| {
            let routes: Vec<_> = config
                .routes
                .iter()
                .filter(|r| r.enabled && r.destinations.iter().any(|d| d == &dest.name))
                .collect();
            let mut events: Vec<String> = Vec::new();
            for pattern in routes.iter().flat_map(|r| &r.rule.events) {
                if !events.contains(pattern) {
                    events.push(pattern.clone());
                }
            }
            ServerDestination {
                name: dest.name.clone(),
                kind: kind_name(dest.kind).to_owned(),
                enabled: dest.enabled,
                tag_ids: config_tag_ids(dest),
                events,
                conditional: routes.iter().any(|r| !r.rule.properties.is_empty()),
                source: default_source(),
                ids_from_variables: false,
                purpose: dest.purpose.clone(),
            }
        })
        .collect()
}

/// `pytagshield.destinations.v1` for any server-side tags: a server-side GTM
/// container's ([`crate::sgtm::server_tags`]), PyTagShield's own
/// ([`server_destinations`]), or both.
pub fn manifest(destinations: Vec<ServerDestination>) -> Value {
    json!({
        "schema": DESTINATIONS_SCHEMA,
        "destinations": destinations,
    })
}

/// One browser tag from `pytagmanager.client_tags.v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientTag {
    /// `ga4:G-ABC123` or `meta:1234567890`. Only tags that send directly to
    /// the vendor; a tag sending through the server container is not a
    /// second path.
    pub tag_id: String,
    #[serde(default)]
    pub name: Option<String>,
    /// Event names the tag sends; `["*"]` (the default) when unknown.
    #[serde(default = "all_events")]
    pub events: Vec<String>,
    /// Sends an event id the vendor deduplicates on (Meta `eventID`).
    #[serde(default)]
    pub sends_event_id: bool,
}

/// `pytagmanager.client_tags.v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientTags {
    pub schema: String,
    #[serde(default)]
    pub tags: Vec<ClientTag>,
}

#[derive(Clone, Debug, Deserialize)]
struct ServerDestinations {
    schema: String,
    #[serde(default)]
    destinations: Vec<ServerDestination>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OverlapFinding {
    /// `overlap.double_count`, `overlap.meta_without_event_id` or
    /// `overlap.no_server_path`.
    pub rule: &'static str,
    /// `high`, `medium` or `info`.
    pub severity: &'static str,
    pub tag_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    pub message: String,
    pub fix: String,
}

fn same_tag(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// Whether some event could be sent by both: a pattern on either side
/// matches a name (or pattern) on the other.
fn events_overlap(server: &[String], client: &[String]) -> bool {
    server.iter().any(|s| {
        client
            .iter()
            .any(|c| pattern_matches(s, c) || pattern_matches(c, s))
    })
}

fn server_label(dest: &ServerDestination) -> String {
    if dest.source == "sgtm" {
        format!("server-side GTM tag '{}'", dest.name)
    } else {
        format!("PyTagShield destination '{}'", dest.name)
    }
}

/// Compares the server-side tags with the browser's. Findings are ordered
/// most severe first, then by tag id.
pub fn check(server: &[ServerDestination], client: &ClientTags) -> Vec<OverlapFinding> {
    let mut findings = Vec::new();
    let enabled: Vec<&ServerDestination> = server.iter().filter(|d| d.enabled).collect();

    for tag in &client.tags {
        let mut has_server = false;
        for dest in enabled
            .iter()
            .filter(|d| d.tag_ids.iter().any(|id| same_tag(id, &tag.tag_id)))
        {
            has_server = true;
            if !events_overlap(&dest.events, &tag.events) {
                continue; // each side sends different events
            }
            let server = server_label(dest);
            if tag.tag_id.to_ascii_lowercase().starts_with("meta:") {
                if !tag.sends_event_id {
                    findings.push(OverlapFinding {
                        rule: "overlap.meta_without_event_id",
                        severity: "medium",
                        tag_id: tag.tag_id.clone(),
                        destination: Some(dest.name.clone()),
                        message: format!(
                            "The browser pixel and {server} both send {} events, and the browser sends no eventID, so Meta cannot tell the copies apart.",
                            tag.tag_id
                        ),
                        fix: "Send the same event id from both: set the pixel's eventID and the Conversions API event_id from one value.".to_owned(),
                    });
                }
            } else {
                findings.push(OverlapFinding {
                    rule: "overlap.double_count",
                    severity: "high",
                    tag_id: tag.tag_id.clone(),
                    destination: Some(dest.name.clone()),
                    message: format!(
                        "The browser sends {} directly and {server} sends the same events to it again. GA4 does not deduplicate, so each event is counted twice.",
                        tag.tag_id
                    ),
                    fix: "Send the browser tag through the server container (its transport URL) instead of directly, or stop one of the two from sending these events.".to_owned(),
                });
            }
        }
        if !has_server {
            findings.push(OverlapFinding {
                rule: "overlap.no_server_path",
                severity: "info",
                tag_id: tag.tag_id.clone(),
                destination: None,
                message: format!(
                    "{} is sent only from the browser: visits where an ad blocker stops the tag are not counted.",
                    tag.tag_id
                ),
                fix: "If the loss matters, send this tag through server-side GTM.".to_owned(),
            });
        }
    }

    let rank = |s: &str| match s {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    };
    findings.sort_by(|a, b| {
        rank(a.severity)
            .cmp(&rank(b.severity))
            .then_with(|| a.tag_id.cmp(&b.tag_id))
    });
    findings
}

/// [`check`] over the two JSON documents.
///
/// # Errors
/// When either document is malformed or has the wrong `schema`.
pub fn check_documents(server: &Value, client: &Value) -> Result<Vec<OverlapFinding>, String> {
    let server: ServerDestinations =
        serde_json::from_value(server.clone()).map_err(|e| format!("destinations: {e}"))?;
    if server.schema != DESTINATIONS_SCHEMA {
        return Err(format!(
            "destinations: schema must be {DESTINATIONS_SCHEMA}"
        ));
    }
    let client: ClientTags =
        serde_json::from_value(client.clone()).map_err(|e| format!("client tags: {e}"))?;
    if client.schema != CLIENT_TAGS_SCHEMA {
        return Err(format!("client tags: schema must be {CLIENT_TAGS_SCHEMA}"));
    }
    Ok(check(&server.destinations, &client))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vectors PyTagManager runs too.
    #[test]
    fn shared_overlap_vectors() {
        let raw = include_str!("../../../tests/fixtures/overlap-vectors.v1.json");
        let doc: Value = serde_json::from_str(raw).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 8);
        for v in vectors {
            let got = check_documents(&v["destinations"], &v["client_tags"]).unwrap();
            let got: Vec<Value> = got
                .iter()
                .map(|f| json!({"rule": f.rule, "tag_id": f.tag_id, "destination": f.destination}))
                .collect();
            assert_eq!(Value::Array(got), v["expected"], "vector {}", v["name"]);
        }
    }

    #[test]
    fn config_destinations_list_ids_and_events_without_credentials() {
        let cfg = Config::from_yaml(
            r#"
minimization: { pseudonymize_ids: false }
destinations:
  - name: ga4
    type: ga4
    purpose: analytics
    ga4: { measurement_id: G-ABC123, api_secret: very-secret }
  - name: capi
    type: meta
    meta: { pixel_id: "123456", access_token: also-secret }
  - name: sgtm
    type: sgtm
    sgtm: { url: "https://sgtm.example.com/g/collect?k=secret", measurement_id: G-ABC123 }
routes:
  - name: commerce
    destinations: [ga4, capi]
    match: { events: [purchase, "add_*"] }
  - name: all
    destinations: [sgtm]
    match: { events: ["*"], properties: { env: [prod] } }
"#,
        )
        .unwrap();
        let manifest = manifest(server_destinations(&cfg));
        let text = manifest.to_string();
        assert!(!text.contains("secret"), "no credentials or URLs: {text}");
        let d = &manifest["destinations"];
        assert_eq!(d[0]["tag_ids"], json!(["ga4:G-ABC123"]));
        assert_eq!(d[0]["events"], json!(["purchase", "add_*"]));
        assert_eq!(d[0]["source"], "pytagshield");
        assert_eq!(d[1]["tag_ids"], json!(["meta:123456"]));
        assert_eq!(d[2]["tag_ids"], json!(["ga4:G-ABC123"]));
        assert_eq!(d[2]["conditional"], true);
    }
}
