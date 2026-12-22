import pytest

import pytagshield
from pytagshield import _core


def test_public_api_is_reexported_from_core():
    assert pytagshield.__version__
    assert pytagshield.Config is _core.Config
    assert pytagshield.Pipeline is _core.Pipeline
    assert pytagshield.ConfigError is _core.ConfigError
    assert pytagshield.ValidationError is _core.ValidationError
    assert pytagshield.__all__ == [
        "Config", "ConfigError", "Pipeline", "ValidationError", "__version__",
        "check_overlap", "server_manifest", "sgtm_lint",
    ]


def test_public_types_keep_public_module_path():
    assert pytagshield.Config.__module__ == "pytagshield"
    assert pytagshield.Pipeline.__module__ == "pytagshield"


def test_config_destinations_manifest_has_no_credentials():
    import json

    import pytagshield

    cfg = pytagshield.Config.from_yaml(
        """
minimization: { pseudonymize_ids: false }
destinations:
  - name: ga4
    type: ga4
    ga4: { measurement_id: G-ABC123, api_secret: hush }
routes:
  - name: all
    destinations: [ga4]
"""
    )
    manifest = cfg.destinations_manifest()
    assert manifest["schema"] == "pytagshield.destinations.v1"
    assert manifest["destinations"][0]["tag_ids"] == ["ga4:G-ABC123"]
    assert "hush" not in json.dumps(manifest)
    both = pytagshield.server_manifest(config=cfg)
    assert both == manifest

def test_audit_server_side_gtm_with_the_browser_tags():
    import pytagshield

    sgtm = {
        "containerVersion": {
            "container": {"usageContext": ["SERVER"]},
            "tag": [
                {
                    "tagId": "2",
                    "name": "GA4 purchases",
                    "parameter": [{"type": "TEMPLATE", "key": "measurementIdOverride", "value": "G-ABC123"}],
                    "firingTriggerId": [],
                }
            ],
        }
    }
    manifest = pytagshield.server_manifest(sgtm=sgtm)
    assert manifest["destinations"][0]["source"] == "sgtm"
    client = {
        "schema": "pytagmanager.client_tags.v1",
        "tags": [{"tag_id": "ga4:G-ABC123"}],
    }
    findings = pytagshield.check_overlap(manifest, client)
    assert [f["rule"] for f in findings] == ["overlap.double_count"]
    assert "server-side GTM" in findings[0]["message"]
    import pytest

    with pytest.raises(ValueError, match="config and/or sgtm"):
        pytagshield.server_manifest()


def test_sgtm_lint():
    export = {"containerVersion": {
        "container": {"usageContext": ["SERVER"]},
        "tag": [
            {"name": "A", "type": "sgtmgaaw", "firingTriggerId": ["1"],
             "parameter": [{"type": "TEMPLATE", "key": "measurementIdOverride", "value": "G-ABC123"}]},
            {"name": "B", "type": "sgtmgaaw", "firingTriggerId": ["1"],
             "parameter": [{"type": "TEMPLATE", "key": "measurementIdOverride", "value": "G-ABC123"}]},
        ],
        "trigger": [{"triggerId": "1", "name": "All", "type": "ALWAYS"}],
    }}
    rules = [f["rule"] for f in pytagshield.sgtm_lint(export)]
    assert rules[0] == "sgtm.duplicate_tag"
    assert "sgtm.no_consent_check" in rules
    with pytest.raises(ValueError):
        pytagshield.sgtm_lint({})
