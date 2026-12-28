//! Golden-vector harness for payload inspection and policy lint.
//!
//! Vectors live in `tests/fixtures/policy-vectors.v1.json`. Runtime cases
//! assert the exact `[rule, action, location]` findings, the verdict, the
//! ingest status, the routed destinations and what may or may not appear in
//! the outbound event. Lint cases assert load success under the gate and the
//! rules / locations reported.

use std::collections::HashMap;
use std::sync::Arc;

use pytagshield_core::pipeline::process_and_enqueue;
use pytagshield_core::{Config, ConsentStore, EventContext, Metrics, Pipeline};
use serde_json::Value;

fn vectors() -> Value {
    let raw = include_str!("fixtures/policy-vectors.v1.json");
    serde_json::from_str(raw).expect("vectors parse")
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|x| x.as_str().unwrap_or_default().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn runtime_vectors() {
    let all = vectors();
    let base = all["base_config"].as_str().unwrap();
    let cases = all["runtime"].as_array().unwrap();
    assert!(cases.len() >= 20, "keep the golden set broad");

    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let yaml = match case.get("config").and_then(Value::as_str) {
            Some(full) => full.to_owned(),
            None => format!(
                "{base}{}",
                case.get("config_extra")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            ),
        };
        let config =
            Arc::new(Config::from_yaml(&yaml).unwrap_or_else(|e| panic!("{name}: config: {e}")));
        let pipeline = Pipeline::new(
            config.clone(),
            Arc::new(ConsentStore::new()),
            Arc::new(Metrics::default()),
        );
        let mut queues = HashMap::new();
        let mut receivers = Vec::new();
        for d in &config.destinations {
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            queues.insert(d.name.clone(), tx);
            receivers.push(rx);
        }

        let mut event = case["event"].clone();
        let obj = event.as_object_mut().unwrap();
        obj.entry("distinct_id").or_insert(Value::from("user-1"));
        obj.entry("consent")
            .or_insert(serde_json::json!({"analytics": true}));

        let processed = pipeline
            .process(&event, EventContext::default())
            .unwrap_or_else(|e| panic!("{name}: process: {e}"));
        let outcome = process_and_enqueue(&pipeline, &queues, &event, EventContext::default())
            .unwrap_or_else(|e| panic!("{name}: enqueue: {e}"));

        let expect = &case["expect"];
        let got_findings: Vec<Vec<String>> = processed
            .policy
            .findings
            .iter()
            .map(|f| {
                vec![
                    f.rule.clone(),
                    serde_json::to_value(f.action)
                        .unwrap()
                        .as_str()
                        .unwrap()
                        .to_owned(),
                    f.location.clone(),
                ]
            })
            .collect();
        let want_findings: Vec<Vec<String>> = expect["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(strs)
            .collect();
        if got_findings != want_findings {
            failures.push(format!(
                "{name}: findings\n   got  {got_findings:?}\n   want {want_findings:?}"
            ));
        }

        let verdict = serde_json::to_value(processed.policy.verdict).unwrap();
        if verdict != expect["verdict"] {
            failures.push(format!(
                "{name}: verdict got {verdict} want {}",
                expect["verdict"]
            ));
        }
        if outcome.status != expect["status"].as_str().unwrap() {
            failures.push(format!(
                "{name}: status got {} want {}",
                outcome.status, expect["status"]
            ));
        }
        if processed.routing.destinations != strs(&expect["destinations"]) {
            failures.push(format!(
                "{name}: destinations got {:?} want {}",
                processed.routing.destinations, expect["destinations"]
            ));
        }

        let outbound = serde_json::to_string(&processed.event).unwrap();
        for needle in strs(&expect["absent"]) {
            if outbound.contains(&needle) {
                failures.push(format!(
                    "{name}: outbound still contains {needle:?}: {outbound}"
                ));
            }
        }
        for needle in strs(&expect["present"]) {
            if !outbound.contains(&needle) {
                failures.push(format!("{name}: outbound lacks {needle:?}: {outbound}"));
            }
        }

        // Evidence must never carry a removed value. (A dropped key's name
        // is its location, so key names are allowed.)
        let report = serde_json::to_string(&processed.policy).unwrap();
        for needle in strs(&expect["absent"]) {
            let is_key = processed
                .policy
                .findings
                .iter()
                .any(|f| f.location.contains(&needle));
            if !is_key && report.contains(&needle) {
                failures.push(format!("{name}: policy report leaks {needle:?}"));
            }
        }
        for f in &processed.policy.findings {
            assert_eq!(f.fingerprint.len(), 16, "{name}: fingerprint");
            assert!(
                !f.remediation.is_empty(),
                "{name}: remediation for {}",
                f.rule
            );
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn lint_vectors() {
    let all = vectors();
    let mut failures = Vec::new();
    for case in all["lint"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let yaml = case["config"].as_str().unwrap();
        let expect = &case["expect"];

        let gated = Config::from_yaml(yaml);
        if gated.is_err() != expect["load_fails"].as_bool().unwrap() {
            failures.push(format!("{name}: load_fails mismatch: {:?}", gated.err()));
        }
        if expect["invalid"].as_bool() == Some(true) {
            if Config::from_yaml_ungated(yaml).is_ok() {
                failures.push(format!("{name}: expected validation failure"));
            }
            continue;
        }
        let findings = Config::from_yaml_ungated(yaml)
            .unwrap_or_else(|e| panic!("{name}: {e}"))
            .lint();
        let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        let locations: Vec<&str> = findings.iter().map(|f| f.location.as_str()).collect();

        if let Some(exact) = expect.get("rules_exact") {
            if rules != strs(exact) {
                failures.push(format!("{name}: rules got {rules:?} want {exact}"));
            }
        }
        for r in strs(&expect["rules_include"]) {
            if !rules.contains(&r.as_str()) {
                failures.push(format!("{name}: missing rule {r} (got {rules:?})"));
            }
        }
        for r in strs(&expect["rules_exclude"]) {
            if rules.contains(&r.as_str()) {
                failures.push(format!("{name}: unexpected rule {r}"));
            }
        }
        for l in strs(&expect["locations_include"]) {
            if !locations.contains(&l.as_str()) {
                failures.push(format!("{name}: missing location {l} (got {locations:?})"));
            }
        }
        for l in strs(&expect["locations_exclude"]) {
            if locations.contains(&l.as_str()) {
                failures.push(format!("{name}: unexpected location {l}"));
            }
        }
        // Most severe first, every finding actionable.
        for w in findings.windows(2) {
            assert!(w[0].severity >= w[1].severity, "{name}: ordering");
        }
        for f in &findings {
            assert!(!f.remediation.is_empty(), "{name}: {}", f.rule);
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn sarif_output_is_well_formed() {
    let cfg = Config::from_yaml_ungated(
        "server:\n  listen: \"0.0.0.0:8080\"\nminimization:\n  pseudonymize_salt: \"change-me\"\n",
    )
    .unwrap();
    let findings = cfg.lint();
    let sarif = pytagshield_core::lint::to_sarif(&findings, "config.yaml");
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), findings.len());
    assert!(results
        .iter()
        .any(|r| r["ruleId"] == "ingest.unauthenticated_public_bind" && r["level"] == "error"));
    assert!(results
        .iter()
        .all(|r| r["partialFingerprints"]["pytagshield/v1"].is_string()));
}

#[test]
fn findings_fingerprints_dedupe_across_array_indices_and_events() {
    let cfg = Arc::new(
        Config::from_yaml(
            "minimization:\n  pseudonymize_salt: \"fixture-salt-0123456789\"\npolicy:\n  version: \"v1\"\n",
        )
        .unwrap(),
    );
    let pipeline = Pipeline::new(
        cfg,
        Arc::new(ConsentStore::new()),
        Arc::new(Metrics::default()),
    );
    let run = |props: Value| {
        let e = serde_json::json!({"event": "purchase", "distinct_id": "u", "properties": props});
        pipeline
            .process(&e, EventContext::default())
            .unwrap()
            .policy
    };
    let a = run(serde_json::json!({"items": [{"email": "a@b.co"}]}));
    let b = run(serde_json::json!({"items": [{"sku": 1}, {"sku": 2}, {"email": "z@y.co"}]}));
    assert_eq!(a.findings[0].fingerprint, b.findings[0].fingerprint);
    assert_eq!(a.policy_version.as_deref(), Some("v1"));
    assert_eq!(a.config_fingerprint.len(), 16);
}

#[test]
fn enforcement_continues_past_max_findings() {
    let cfg = Arc::new(
        Config::from_yaml(
            "minimization:\n  pseudonymize_salt: \"fixture-salt-0123456789\"\npolicy:\n  inspection:\n    max_findings: 1\n",
        )
        .unwrap(),
    );
    let pipeline = Pipeline::new(
        cfg,
        Arc::new(ConsentStore::new()),
        Arc::new(Metrics::default()),
    );
    let e = serde_json::json!({"event": "e", "distinct_id": "u", "properties": {
        "a": "x1@y.co", "b": "x2@y.co", "c": "x3@y.co"}});
    let p = pipeline.process(&e, EventContext::default()).unwrap();
    assert_eq!(p.policy.findings.len(), 1);
    assert_eq!(p.policy.findings_suppressed, 2);
    let out = serde_json::to_string(&p.event).unwrap();
    assert!(!out.contains("@y.co"), "{out}");
}

#[test]
fn metrics_count_findings_and_blocks() {
    let metrics = Arc::new(Metrics::default());
    let cfg = Arc::new(
        Config::from_yaml(
            "minimization:\n  pseudonymize_salt: \"fixture-salt-0123456789\"\npolicy:\n  inspection:\n    block_on: [secret.jwt]\n",
        )
        .unwrap(),
    );
    let pipeline = Pipeline::new(cfg, Arc::new(ConsentStore::new()), metrics.clone());
    let e = serde_json::json!({"event": "e", "distinct_id": "u", "properties": {
        "t": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2ln", "m": "a@b.co"}});
    pipeline.process(&e, EventContext::default()).unwrap();
    let text = metrics.render_prometheus();
    assert!(text.contains("pytagshield_events_blocked 1"), "{text}");
    assert!(text.contains("pytagshield_policy_findings 2"), "{text}");
    assert!(text.contains("pytagshield_policy_redactions 1"), "{text}");
}
