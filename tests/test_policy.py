"""Policy inspection, lint and the load-time gate through the Python API."""

import json

import pytest

import pytagshield

BASE = """
minimization:
  pseudonymize_salt: "py-test-salt-0123456789"
destinations:
  - name: ph
    type: posthog
    purpose: analytics
    posthog:
      api_key: "phc_test"
routes:
  - name: all
    destinations: [ph]
policy:
  version: "py-1"
"""


def _process(props, extra=""):
    pipeline = pytagshield.Pipeline(pytagshield.Config.from_yaml(BASE + extra))
    return pipeline.process(
        {
            "event": "page_view",
            "distinct_id": "u1",
            "consent": {"analytics": True},
            "properties": props,
        }
    )


def test_nested_and_in_value_pii_is_redacted_with_findings():
    result = _process(
        {
            "user": {"email": "jane@shop.test"},
            "url": "https://shop.test/cb?access_token=abc123&utm_source=x",
        }
    )
    policy = result["policy"]
    assert policy["verdict"] == "redact"
    assert policy["policy_version"] == "py-1"
    rules = {(f["rule"], f["action"], f["location"]) for f in policy["findings"]}
    assert ("pii.nested_key", "dropped", "properties.user.email") in rules
    assert ("secret.query_param", "redacted", "properties.url") in rules
    out = json.dumps(result["event"])
    assert "jane@shop.test" not in out
    assert "abc123" not in out
    assert "utm_source=x" in out
    for f in policy["findings"]:
        assert f["remediation"]
        assert len(f["fingerprint"]) == 16


def test_observe_mode_reports_without_mutating():
    result = _process({"url": "/r?email=jane@shop.test"}, "  mode: observe\n")
    assert result["policy"]["verdict"] == "warn"
    assert "jane@shop.test" in json.dumps(result["event"])


def test_block_on_stops_routing():
    result = _process(
        {"note": "4111 1111 1111 1111"},
        "  inspection:\n    block_on: [pii.card_number]\n",
    )
    assert result["policy"]["verdict"] == "block"
    assert result["routing"]["destinations"] == []


def test_lint_and_sarif():
    cfg = pytagshield.Config.from_yaml(
        'server:\n  listen: "0.0.0.0:8080"\nminimization:\n  pseudonymize_salt: "change-me"\n'
    )
    rules = [f["rule"] for f in cfg.lint()]
    assert "ingest.unauthenticated_public_bind" in rules
    assert "minimization.weak_salt" in rules
    sarif = json.loads(cfg.lint_sarif("cfg.yaml"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(rules)
    assert len(cfg.fingerprint) == 16


def test_prod_gate_rejects_unsafe_config():
    with pytest.raises(pytagshield.ConfigError) as exc:
        pytagshield.Config.from_yaml(
            'server:\n  listen: "0.0.0.0:8080"\n'
            'minimization:\n  pseudonymize_salt: "change-me"\n'
            "policy:\n  environment: prod\n"
        )
    assert "policy lint failed" in str(exc.value)
