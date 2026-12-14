//! Reads a server-side GTM container export so PyTagShield can audit the
//! server-side tagging a site already runs. PyTagShield sits alongside
//! server-side GTM; it does not replace it.
//!
//! Each server tag becomes a [`ServerDestination`] with `source: "sgtm"`:
//! its literal GA4 measurement ids and Meta pixel ids, and the event names
//! its firing triggers accept. If the browser also sends the same id
//! directly, every event is counted twice.
//!
//! A tag whose id comes from a variable (most often a GA4 tag forwarding the
//! id of the browser hit that reached the server container) has no literal
//! id and is listed with `ids_from_variables: true`. It forwards hits rather
//! than duplicating them, and the overlap check leaves it out.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::overlap::ServerDestination;

fn params(item: &Value) -> impl Iterator<Item = &Value> {
    item.get("parameter")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// Every TEMPLATE/INTEGER string value under `node` with its key, depth
/// first (lists and maps included).
fn values<'a>(node: &'a Value, out: &mut Vec<(&'a str, &'a str)>) {
    match node {
        Value::Array(items) => items.iter().for_each(|v| values(v, out)),
        Value::Object(map) => {
            if let (Some(key), Some(value)) = (
                map.get("key").and_then(Value::as_str),
                map.get("value").and_then(Value::as_str),
            ) {
                out.push((key, value));
            }
            for child in ["list", "map", "parameter"] {
                if let Some(v) = map.get(child) {
                    values(v, out);
                }
            }
        }
        _ => {}
    }
}

fn is_ga4_id(v: &str) -> bool {
    v.len() > 4
        && v.starts_with("G-")
        && v[2..]
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

fn is_pixel_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase().replace('_', "");
    k == "pixelid" || k == "pixelids" || k == "datasetid"
}

/// Event names a trigger accepts, or `["*"]` when it filters on anything
/// other than an exact event name.
fn trigger_events(trigger: &Value) -> Vec<String> {
    let mut names = Vec::new();
    for group in ["filter", "customEventFilter"] {
        for condition in trigger
            .get(group)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let kind = condition.get("type").and_then(Value::as_str).unwrap_or("");
            let mut arg0 = "";
            let mut arg1 = "";
            for p in params(condition) {
                match p.get("key").and_then(Value::as_str) {
                    Some("arg0") => arg0 = p.get("value").and_then(Value::as_str).unwrap_or(""),
                    Some("arg1") => arg1 = p.get("value").and_then(Value::as_str).unwrap_or(""),
                    _ => {}
                }
            }
            let on_event_name = arg0.contains("Event Name") || arg0.contains("event_name");
            if on_event_name && kind.eq_ignore_ascii_case("EQUALS") && !arg1.is_empty() {
                names.push(arg1.to_owned());
            } else if on_event_name {
                return vec!["*".to_owned()];
            }
        }
    }
    if names.is_empty() {
        vec!["*".to_owned()]
    } else {
        names
    }
}

/// The server tags of a server-side GTM container export (the JSON from
/// Admin > Export Container), as destinations.
///
/// # Errors
/// When the document has no `containerVersion`, or is a web container.
pub fn server_tags(export: &Value) -> Result<Vec<ServerDestination>, String> {
    let version = export
        .get("containerVersion")
        .ok_or("not a GTM container export: no containerVersion")?;
    let usage = version
        .pointer("/container/usageContext")
        .and_then(Value::as_array)
        .map(|u| u.iter().filter_map(Value::as_str).collect::<Vec<_>>())
        .unwrap_or_default();
    if !usage.is_empty() && !usage.iter().any(|u| u.eq_ignore_ascii_case("SERVER")) {
        return Err(format!(
            "a {} container, not a server container: PyTagManager audits web containers",
            usage.join("/")
        ));
    }

    let triggers: BTreeMap<&str, &Value> = version
        .get("trigger")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|t| t.get("triggerId").and_then(Value::as_str).map(|id| (id, t)))
        .collect();

    let mut out = Vec::new();
    for tag in version
        .get("tag")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = tag
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed tag");
        let mut found = Vec::new();
        values(tag, &mut found);

        let mut tag_ids: Vec<String> = Vec::new();
        let mut from_variables = false;
        let mut kind = "sgtm";
        for (key, value) in &found {
            let value = value.trim();
            let lower_key = key.to_ascii_lowercase();
            if is_ga4_id(value) {
                let id = format!("ga4:{value}");
                if !tag_ids.contains(&id) {
                    tag_ids.push(id);
                }
                kind = "ga4";
            } else if is_pixel_key(key) {
                for pixel in value.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                    if pixel.chars().all(|c| c.is_ascii_digit()) {
                        let id = format!("meta:{pixel}");
                        if !tag_ids.contains(&id) {
                            tag_ids.push(id);
                        }
                        kind = "meta";
                    } else if pixel.contains("{{") {
                        from_variables = true;
                    }
                }
            } else if lower_key.contains("measurementid") && value.contains("{{") {
                from_variables = true;
            }
        }
        if tag_ids.is_empty() && !from_variables {
            continue; // not a GA4 or Meta tag
        }

        let mut events: Vec<String> = Vec::new();
        let mut any = false;
        for id in tag
            .get("firingTriggerId")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            for e in triggers
                .get(id)
                .map_or_else(|| vec!["*".to_owned()], |t| trigger_events(t))
            {
                if e == "*" {
                    any = true;
                } else if !events.contains(&e) {
                    events.push(e);
                }
            }
        }
        if any || events.is_empty() {
            events = vec!["*".to_owned()];
        }

        out.push(ServerDestination {
            name: name.to_owned(),
            kind: kind.to_owned(),
            enabled: !tag.get("paused").and_then(Value::as_bool).unwrap_or(false),
            tag_ids,
            events,
            conditional: false,
            purpose: None,
            source: "sgtm".to_owned(),
            ids_from_variables: from_variables,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn export() -> Value {
        json!({"exportFormatVersion": 2, "containerVersion": {
            "container": {"usageContext": ["SERVER"]},
            "tag": [
                {"tagId": "1", "name": "GA4 forward", "type": "sgtmgaaw",
                 "parameter": [{"type": "TEMPLATE", "key": "measurementId", "value": "{{Measurement ID}}"}],
                 "firingTriggerId": ["10"]},
                {"tagId": "2", "name": "GA4 purchases", "type": "sgtmgaaw",
                 "parameter": [{"type": "TEMPLATE", "key": "measurementIdOverride", "value": "G-ABC123"}],
                 "firingTriggerId": ["11"]},
                {"tagId": "3", "name": "Meta CAPI", "type": "cvt_123",
                 "parameter": [{"type": "TEMPLATE", "key": "pixelId", "value": "111, 222"}],
                 "firingTriggerId": ["12"], "paused": true},
                {"tagId": "4", "name": "Logger", "type": "cvt_9", "parameter": []}
            ],
            "trigger": [
                {"triggerId": "10", "type": "ALWAYS"},
                {"triggerId": "11", "type": "CUSTOM", "filter": [{"type": "EQUALS", "parameter": [
                    {"type": "TEMPLATE", "key": "arg0", "value": "{{Event Name}}"},
                    {"type": "TEMPLATE", "key": "arg1", "value": "purchase"}]}]},
                {"triggerId": "12", "type": "CUSTOM", "filter": [{"type": "MATCH_REGEX", "parameter": [
                    {"type": "TEMPLATE", "key": "arg0", "value": "{{Event Name}}"},
                    {"type": "TEMPLATE", "key": "arg1", "value": "purchase|lead"}]}]}
            ]
        }})
    }

    #[test]
    fn lists_server_tags_with_ids_and_events() {
        let tags = server_tags(&export()).unwrap();
        assert_eq!(tags.len(), 3, "the logger has no GA4 or Meta id");
        assert!(tags[0].ids_from_variables && tags[0].tag_ids.is_empty());
        assert_eq!(tags[1].tag_ids, vec!["ga4:G-ABC123"]);
        assert_eq!(tags[1].events, vec!["purchase"]);

        assert_eq!(tags[2].tag_ids, vec!["meta:111", "meta:222"]);
        assert_eq!(tags[2].events, vec!["*"]);
        assert!(!tags[2].enabled, "paused");
        assert!(tags.iter().all(|t| t.source == "sgtm"));
    }

    #[test]
    fn rejects_web_containers_and_other_documents() {
        let mut web = export();
        web["containerVersion"]["container"]["usageContext"] = json!(["WEB"]);
        assert!(server_tags(&web).unwrap_err().contains("PyTagManager"));
        assert!(server_tags(&json!({})).is_err());
    }
}
