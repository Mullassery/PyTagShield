"""pytagshield.web, with MudFish and QuillSift replaced by fakes. A real
end-to-end run needs the optional `web` extra."""

from __future__ import annotations

import sys
import types

import pytest
from pytagshield import web

SGTM = ["sgtm.shop.test"]


def test_page_routing():
    via = '<script async src="https://sgtm.shop.test/gtm.js?id=GTM-A"></script>'
    direct = '<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>'
    transport = (
        "gtag('config','G-1',{'server_container_url':'https://sgtm.shop.test'});"
    )
    assert (
        web.page_routing(via, "https://shop.test/", SGTM)["routing"]
        == "server_container"
    )
    assert web.page_routing(direct, "https://shop.test/", SGTM)["routing"] == "direct"
    assert (
        web.page_routing(
            direct + "<script>" + transport + "</script>", "https://shop.test/", SGTM
        )["routing"]
        == "server_container"
    )
    assert (
        web.page_routing(via + direct, "https://shop.test/", SGTM)["routing"] == "mixed"
    )
    assert (
        web.page_routing("<p>hi</p>", "https://shop.test/", SGTM)["routing"] == "no_tag"
    )
    pixel = web.page_routing(
        "<script>fbq('init', '1234567')</script>", "https://shop.test/", SGTM
    )
    assert pixel["direct_meta_pixels"] == ["1234567"]


def _fake_mudfish(monkeypatch, pages, runs=1, diff_pages=()):
    calls = {}
    mod = types.SimpleNamespace(
        crawl_dict=lambda url, **kw: (
            calls.setdefault("crawl", kw) and {"pages": pages} or {"pages": pages}
        ),
        snapshot_runs=lambda store: [{}] * runs,
        diff=lambda store, **kw: {"pages": list(diff_pages)},
    )
    monkeypatch.setitem(sys.modules, "mudfish", mod)
    return calls


def test_sgtm_coverage_with_rerun_context(monkeypatch, tmp_path):
    direct = '<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>'
    calls = _fake_mudfish(
        monkeypatch,
        [
            {"url": "https://shop.test/", "status_code": 200, "html": direct},
            {"url": "https://shop.test/old", "status_code": 404, "html": "<p>gone</p>"},
            {
                "url": "https://shop.test/same",
                "status_code": 304,
                "html": "<p>stored body</p>",
            },
        ],
        runs=2,
        diff_pages=[
            {"url": "https://shop.test/", "change": "content_changed"},
            {"url": "https://shop.test/old", "change": "removed"},
        ],
    )
    out = web.sgtm_coverage(
        "https://shop.test/", sgtm_hosts=SGTM, snapshot_store=tmp_path
    )
    assert (
        calls["crawl"]["include_html"] is True and calls["crawl"]["revalidate"] is True
    )
    assert [(p["url"], p["routing"], p["change"]) for p in out["pages"]] == [
        ("https://shop.test/", "direct", "content_changed"),
        ("https://shop.test/same", "no_tag", "new_page"),
    ], "revalidated (304) pages are audited from the stored body; error pages are not"
    assert out["pages_gone"] == [{"url": "https://shop.test/old", "change": "removed"}]
    assert out["findings"][0]["rule"] == "sgtm.page_bypasses_server_container"
    assert "changed since the last audit" in out["findings"][0]["message"]
    with pytest.raises(ValueError):
        web.sgtm_coverage("https://shop.test/", sgtm_hosts=[])


def test_policy_disclosure(monkeypatch, tmp_path):
    _fake_mudfish(monkeypatch, [])
    monkeypatch.setitem(
        sys.modules,
        "quillsift",
        types.SimpleNamespace(
            extract_changed=lambda store, schema, **kw: {
                "pages": [
                    {"status": "reused", "data": {"recipients": ["Google Analytics"]}}
                ]
            }
        ),
    )
    manifest = {
        "schema": "pytagshield.destinations.v1",
        "destinations": [
            {"name": "GA4", "type": "ga4", "enabled": True},
            {"name": "CAPI", "type": "meta", "enabled": True},
            {"name": "Paused", "type": "meta", "enabled": False},
        ],
    }
    out = web.policy_disclosure(
        "https://shop.test/privacy",
        manifest,
        snapshot_store=tmp_path / "s",
        cache=tmp_path / "c",
        model="m",
    )
    assert [f["destination"] for f in out["findings"]] == ["CAPI"]
    assert out["extraction"]["reused"] is True


def test_missing_extra_is_a_clear_error(monkeypatch):
    monkeypatch.setitem(sys.modules, "mudfish", None)
    with pytest.raises(RuntimeError, match=r"pytagshield\[web\]"):
        web.sgtm_coverage("https://shop.test/", sgtm_hosts=SGTM)
