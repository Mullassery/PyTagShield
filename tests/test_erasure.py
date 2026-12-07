"""PyDSR erasure registry checked at collection, through the binding."""

import hashlib
import hmac
import json

import pytest

import pytagshield

KEY = "0123456789abcdef-test-key"


def fingerprint(kind, value):
    return hmac.new(KEY.encode(), f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()


def config(registry):
    return pytagshield.Config.from_yaml(
        f"""
minimization:
  pseudonymize_salt: "test-salt"
destinations:
  - name: ga
    type: log
    purpose: analytics
routes:
  - name: all
    destinations: [ga]
erasure:
  registry: {registry}
  identifiers:
    subject_id: distinct_id
    email: properties.email
"""
    )


def test_erased_people_are_not_routed(tmp_path, monkeypatch):
    monkeypatch.setenv("PYDSR_ERASURE_KEY", KEY)
    registry = tmp_path / "erased.json"
    registry.write_text(json.dumps([{"fingerprint": fingerprint("email", "ada@example.com")}]))
    pipeline = pytagshield.Pipeline(config(registry))
    consent = {"analytics": True}

    erased = pipeline.process(
        {"event": "page_view", "distinct_id": "u1", "properties": {"email": " Ada@Example.com"}, "consent": consent}
    )
    assert erased["erased"] is True
    assert erased["routing"]["destinations"] == []

    other = pipeline.process({"event": "page_view", "distinct_id": "u2", "consent": consent})
    assert other["erased"] is False
    assert other["routing"]["destinations"] == ["ga"]


def test_missing_key_refuses_to_start(tmp_path, monkeypatch):
    monkeypatch.delenv("PYDSR_ERASURE_KEY", raising=False)
    registry = tmp_path / "erased.json"
    registry.write_text("[]")
    with pytest.raises(ValueError, match="PYDSR_ERASURE_KEY"):
        pytagshield.Pipeline(config(registry))
