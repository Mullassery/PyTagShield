//! PyCustomerHub destination: a Segment-shaped `track` call to the CDP's
//! HTTP tracking source (`POST {url}/v1/track`).
//!
//! The hand-off contract with PyCustomerHub:
//! - `messageId` is the PyTagShield event id (the caller's `event_id` when one
//!   was supplied). PyCustomerHub uses a UUID `messageId` as its own
//!   `event_id`, so a retried delivery lands on the same CDP event.
//! - `distinct_id` (pseudonymized by default) becomes `anonymousId`, or
//!   `userId` when the destination is configured for known customer ids.
//! - The consent decision travels in `context.consent`; PyCustomerHub stores
//!   it as client context and does not re-decide it.
//! - `x-correlation-id` from the original request is forwarded as a header
//!   and in `context.correlation_id`.

use serde_json::{json, Map, Value};

use crate::config::{PchIdentityField, PyCustomerHubSettings};
use crate::consent::ConsentSnapshot;
use crate::destination::webhook::CONSENT_SCHEMA;
use crate::destination::{absolute_base, HttpRequestPlan};
use crate::event::Event;

pub fn track(
    settings: &PyCustomerHubSettings,
    event: &Event,
    consent: &ConsentSnapshot,
    include_ip: bool,
) -> HttpRequestPlan {
    let mut context = Map::new();
    context.insert(
        "library".into(),
        json!({"name": "pytagshield", "version": env!("CARGO_PKG_VERSION")}),
    );
    context.insert(
        "consent".into(),
        json!({
            "schema": CONSENT_SCHEMA,
            "decisions": consent.purposes,
            "source": consent.source,
        }),
    );
    if let Some(ua) = &event.context.user_agent {
        context.insert("userAgent".into(), json!(ua));
    }
    if include_ip {
        if let Some(ip) = &event.context.ip {
            context.insert("ip".into(), json!(ip));
        }
    }
    if let Some(cid) = &event.context.correlation_id {
        context.insert("correlation_id".into(), json!(cid));
    }

    let identity_key = match settings.identity_field {
        PchIdentityField::AnonymousId => "anonymousId",
        PchIdentityField::UserId => "userId",
    };
    let mut body = Map::new();
    body.insert("type".into(), json!("track"));
    body.insert("event".into(), json!(event.name));
    body.insert(identity_key.into(), json!(event.distinct_id));
    body.insert("messageId".into(), json!(event.id));
    body.insert("timestamp".into(), json!(event.timestamp_rfc3339()));
    body.insert(
        "properties".into(),
        serde_json::to_value(&event.properties).unwrap_or_else(|_| Value::Object(Map::new())),
    );
    body.insert("context".into(), Value::Object(context));

    let mut headers: Vec<(String, String)> = vec![
        ("content-type".to_owned(), "application/json".to_owned()),
        (
            "authorization".to_owned(),
            format!(
                "Basic {}",
                base64(format!("{}:", settings.write_key).as_bytes())
            ),
        ),
    ];
    if let Some(cid) = &event.context.correlation_id {
        headers.push(("x-correlation-id".to_owned(), cid.clone()));
    }
    for (k, v) in &settings.headers {
        if k.eq_ignore_ascii_case("content-type") || k.eq_ignore_ascii_case("authorization") {
            continue;
        }
        headers.push((k.clone(), v.clone()));
    }

    HttpRequestPlan {
        url: format!("{}/v1/track", absolute_base(&settings.url)),
        headers,
        body: Value::Object(body),
    }
}

/// Standard base64 (RFC 4648, padded). Only used for the Basic auth header,
/// so it is kept local instead of adding a dependency.
fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ConsentConfig, IngestConfig};
    use crate::consent::resolve as resolve_consent;
    use chrono::Utc;
    use std::collections::{BTreeMap, HashMap};

    fn settings(identity_field: PchIdentityField) -> PyCustomerHubSettings {
        PyCustomerHubSettings {
            url: "http://127.0.0.1:8080/".into(),
            write_key: "lab-write".into(),
            identity_field,
            headers: HashMap::from([("Authorization".into(), "Bearer nope".into())]),
        }
    }

    fn consent() -> ConsentSnapshot {
        let cfg = ConsentConfig::default();
        let purposes: BTreeMap<String, bool> =
            cfg.purposes.iter().map(|p| (p.clone(), true)).collect();
        resolve_consent(Some(&purposes), None, &cfg)
    }

    fn event() -> Event {
        let mut e = Event::parse(
            &json!({"event":"signup","distinct_id":"ps_abc","event_id":"5b0d4c0e-1111-4222-8333-944455556666","properties":{"plan":"pro"}}),
            &IngestConfig::default(),
            Utc::now(),
        )
        .unwrap();
        e.context.correlation_id = Some("corr-1".into());
        e.context.ip = Some("192.0.2.1".into());
        e
    }

    #[test]
    fn builds_a_track_call_pycustomerhub_accepts() {
        let plan = track(
            &settings(PchIdentityField::AnonymousId),
            &event(),
            &consent(),
            false,
        );
        assert_eq!(plan.url, "http://127.0.0.1:8080/v1/track");
        assert_eq!(plan.body["type"], "track");
        assert_eq!(plan.body["event"], "signup");
        assert_eq!(plan.body["anonymousId"], "ps_abc");
        assert!(plan.body.get("userId").is_none());
        assert_eq!(
            plan.body["messageId"],
            "5b0d4c0e-1111-4222-8333-944455556666"
        );
        assert_eq!(plan.body["properties"]["plan"], "pro");
        assert_eq!(plan.body["context"]["correlation_id"], "corr-1");
        assert_eq!(plan.body["context"]["consent"]["schema"], CONSENT_SCHEMA);
        assert!(plan.body["context"].get("ip").is_none());
        // Basic base64("lab-write:"); a configured Authorization header can't override it.
        let auth: Vec<_> = plan
            .headers
            .iter()
            .filter(|(k, _)| k == "authorization" || k == "Authorization")
            .collect();
        assert_eq!(
            auth,
            vec![&(
                "authorization".to_string(),
                "Basic bGFiLXdyaXRlOg==".to_string()
            )]
        );
        assert!(plan
            .headers
            .contains(&("x-correlation-id".into(), "corr-1".into())));
    }

    #[test]
    fn user_id_mode_and_ip_forwarding() {
        let plan = track(
            &settings(PchIdentityField::UserId),
            &event(),
            &consent(),
            true,
        );
        assert_eq!(plan.body["userId"], "ps_abc");
        assert!(plan.body.get("anonymousId").is_none());
        assert_eq!(plan.body["context"]["ip"], "192.0.2.1");
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }
}
