import pytest

import pytagshield

CONFIG = """
consent:
  mode: canonical
  purposes: [analytics, advertising]
minimization:
  pseudonymize_salt: "test-salt"
destinations:
  - name: ga
    type: log
    purpose: analytics
    vendor: google
  - name: meta
    type: log
    purpose: advertising
    vendor: meta
routes:
  - name: all
    match:
      events: ["purchase"]
    destinations: [ga, meta]
"""


def record(revision, status="active"):
    rec = {
        "schema": "consent.v1",
        "consent_id": "c1",
        "subject_id": "u1",
        "source": "cmp",
        "policy_version": "2026.1",
        "consent_revision": revision,
        "jurisdiction": "IN",
        "status": status,
        "purposes": {"analytics": "granted", "advertising": "granted"},
        "vendors": {"google": "granted", "meta": "denied"},
        "collected_at": "2026-01-01T00:00:00Z",
        "effective_at": "2026-01-01T00:00:00Z",
    }
    if status == "withdrawn":
        rec["withdrawn_at"] = "2026-01-02T00:00:00Z"
    return rec


EVENT = {
    "event": "purchase",
    "distinct_id": "u1",
    "consent": {"analytics": True, "advertising": True},
}


def destinations(result):
    return result["routing"]["destinations"]


def test_no_record_means_nothing_routes_even_if_browser_grants():
    pipe = pytagshield.Pipeline(pytagshield.Config.from_yaml(CONFIG))
    result = pipe.process(EVENT)
    assert destinations(result) == []
    reasons = {s["reason"] for s in result["routing"]["skipped"]}
    assert "consent_unknown:analytics:no_record" in reasons


def test_record_gates_by_vendor_and_revision():
    pipe = pytagshield.Pipeline(pytagshield.Config.from_yaml(CONFIG))
    assert pipe.put_consent_record(record(2))["result"] == "applied"
    assert destinations(pipe.process(EVENT)) == ["ga"]
    assert pipe.put_consent_record(record(1)) == {"result": "stale", "consent_revision": 2}
    assert pipe.put_consent_record(record(3, "withdrawn"))["result"] == "applied"
    assert destinations(pipe.process(EVENT)) == []


def test_records_need_canonical_mode():
    legacy = CONFIG.replace("  mode: canonical\n", "").replace("    vendor: google\n", "").replace(
        "    vendor: meta\n", ""
    )
    pipe = pytagshield.Pipeline(pytagshield.Config.from_yaml(legacy))
    with pytest.raises(ValueError):
        pipe.put_consent_record(record(1))


def test_invalid_record_is_rejected():
    pipe = pytagshield.Pipeline(pytagshield.Config.from_yaml(CONFIG))
    with pytest.raises(ValueError, match="consent.v1"):
        pipe.put_consent_record({"schema": "consent.v2"})
