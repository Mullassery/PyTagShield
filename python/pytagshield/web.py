"""Site lookups for the server-side GTM audit (optional: `pip install
pytagshield[web]`).

PyTagShield audits server-side GTM; it does not replace it. A container
export says what the server tags do. These lookups add what only the live
site can tell, using the family's crawler and extractor:

* `sgtm_coverage()` crawls the site with MudFish and reports, per URL,
  whether the page loads its tags through the server container (a
  first-party sGTM host) or straight from Google. Pages that bypass the
  server container are invisible to every server tag.
* `policy_disclosure()` reads the privacy policy with QuillSift and checks
  that every vendor a server tag sends to is named in it.

Both are built for re-running: with `snapshot_store=` MudFish revalidates
pages instead of downloading them again and reports what changed since the
last audit (new, removed, redirected, content changed), and QuillSift's
`cache=` only calls the model when the policy text changed.

Nothing else in PyTagShield imports MudFish or QuillSift.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any
from urllib.parse import urljoin, urlsplit

_SCRIPT_SRC = re.compile(
    r"<script\b[^>]*\bsrc\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE
)
_LOADER_PATH = re.compile(r"/(gtm\.js|gtag/js)\b|[?&]id=(GTM|G)-", re.IGNORECASE)
_SERVER_URL = re.compile(
    r"(?:transport_url|server_container_url)[\"']?\s*[:=,]\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
_PIXEL_INIT = re.compile(r"fbq\(\s*[\"']init[\"']\s*,\s*[\"'](\d{6,20})[\"']")
_GOOGLE_HOSTS = ("googletagmanager.com", "google-analytics.com")


def _module(name: str):
    try:
        return __import__(name)
    except ImportError as exc:
        raise RuntimeError(
            f"This lookup uses {name}. Install it with `pip install pytagshield[web]`."
        ) from exc


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _matches(host: str, hosts: Iterable[str]) -> bool:
    return any(host == h or host.endswith("." + h) for h in hosts)


def page_routing(html: str, page_url: str, sgtm_hosts: Sequence[str]) -> dict[str, Any]:
    """How one page loads its Google tags: `"server_container"` (through an
    sGTM host), `"direct"` (from Google), `"mixed"`, or `"no_tag"`; with the
    loaders found and any Meta pixel initialised directly in the page."""
    hosts = [h.lower().strip() for h in sgtm_hosts if h.strip()]
    via_server: list[str] = []
    direct: list[str] = []
    for src in _SCRIPT_SRC.findall(html):
        absolute = urljoin(page_url, src)
        if not _LOADER_PATH.search(absolute):
            continue
        host = _host(absolute)
        if _matches(host, hosts):
            via_server.append(absolute)
        elif _matches(host, _GOOGLE_HOSTS):
            direct.append(absolute)
    server_urls = [u for u in _SERVER_URL.findall(html) if _matches(_host(u), hosts)]
    if via_server or server_urls:
        routing = "mixed" if direct and not server_urls else "server_container"
    elif direct:
        routing = "direct"
    else:
        routing = "no_tag"
    return {
        "routing": routing,
        "server_loaders": via_server + server_urls,
        "direct_loaders": direct,
        "direct_meta_pixels": sorted(set(_PIXEL_INIT.findall(html))),
    }


def sgtm_coverage(
    url: str,
    *,
    sgtm_hosts: Sequence[str],
    snapshot_store: str | os.PathLike[str] | None = None,
    revalidate: bool = True,
    depth: int = 3,
    max_urls: int = 500,
    allow_private_networks: bool = False,
    **crawl_options: Any,
) -> dict[str, Any]:
    """Crawls `url` with MudFish and reports, for each HTML page, how it
    loads its tags relative to the server container at `sgtm_hosts` (e.g.
    `["sgtm.example.com"]`).

    With `snapshot_store`, each audit is kept as a MudFish run: repeat audits
    revalidate unchanged pages, and every page carries `change` (what
    happened since the previous audit: `new_page`, `content_changed`,
    `redirected`, `removed`, ...). `pages_gone` lists URLs the previous audit
    had that this one could not load. Other keyword arguments go to
    `mudfish.crawl_dict`.
    """
    if not sgtm_hosts:
        raise ValueError("sgtm_hosts must name at least one server container host")
    mudfish = _module("mudfish")
    kwargs: dict[str, Any] = dict(
        depth=depth,
        max_urls=max_urls,
        allow_private_networks=allow_private_networks,
        include_html=True,
        **crawl_options,
    )
    if snapshot_store is not None:
        kwargs.update(snapshot_store=os.fspath(snapshot_store), revalidate=revalidate)
    result = mudfish.crawl_dict(url, **kwargs)

    changes: dict[str, str] = {}
    pages_gone: list[dict[str, str]] = []
    if (
        snapshot_store is not None
        and len(mudfish.snapshot_runs(os.fspath(snapshot_store))) > 1
    ):
        diff = mudfish.diff(os.fspath(snapshot_store), include_unchanged=True)
        for page in diff.get("pages", []):
            changes[page["url"]] = page["change"]
            if page["change"] in ("removed", "unavailable", "blocked", "unlinked"):
                pages_gone.append({"url": page["url"], "change": page["change"]})

    pages = []
    counts: dict[str, int] = {}
    for page in result.get("pages", []):
        html = page.get("html")
        status = int(page.get("status_code") or 0)
        if not html or not (
            200 <= status < 300 or status == 304
        ):  # 304: revalidated, stored body
            continue  # error pages are reported through `change` / `pages_gone`
        row = {
            "url": page["url"],
            **page_routing(html, page.get("final_url") or page["url"], sgtm_hosts),
        }
        if changes:
            row["change"] = changes.get(page["url"], "new_page")
        counts[row["routing"]] = counts.get(row["routing"], 0) + 1
        pages.append(row)

    findings = [
        {
            "rule": "sgtm.page_bypasses_server_container",
            "severity": "medium",
            "url": p["url"],
            "message": "The page loads Google tags directly, so no server-side GTM tag sees its events"
            + (
                " (this page changed since the last audit)"
                if p.get("change") not in (None, "unchanged")
                else ""
            )
            + ".",
        }
        for p in pages
        if p["routing"] in ("direct", "mixed")
    ]
    return {
        "summary": counts,
        "pages": pages,
        "pages_gone": pages_gone,
        "findings": findings,
    }


#: Vendors server tags send to, with the names a privacy policy may use.
VENDOR_NAMES: Mapping[str, tuple[str, ...]] = {
    "ga4": ("google",),
    "sgtm": ("google",),
    "meta": ("meta", "facebook"),
    "posthog": ("posthog",),
}

POLICY_SCHEMA: Mapping[str, Any] = {
    "type": "object",
    "properties": {
        "recipients": {
            "type": "array",
            "description": "Every third party the policy says personal data or analytics/advertising "
            "data is shared with or collected by (company or product names, as written)",
            "items": {"type": "string"},
        }
    },
    "required": ["recipients"],
    "additionalProperties": False,
}


def policy_disclosure(
    policy_url: str,
    manifest: Mapping[str, Any],
    *,
    snapshot_store: str | os.PathLike[str],
    cache: str | os.PathLike[str],
    model: str,
    provider: str = "openai",
    base_url: str | None = None,
    api_key_env: str = "OPENAI_API_KEY",
    allow_private: bool = False,
    allow_private_networks: bool = False,
) -> dict[str, Any]:
    """Checks that the privacy policy at `policy_url` names every vendor the
    server-side tags in `manifest` (a `pytagshield.destinations.v1` document,
    e.g. from `server_manifest(sgtm=...)`) send to.

    MudFish keeps the policy in `snapshot_store`; QuillSift reads the
    recipients it names, reusing the stored result from `cache` unless the
    policy text changed (`extraction.reused`). The policy's text goes to the
    configured model: prefer a local one (`provider="ollama"`).
    """
    mudfish = _module("mudfish")
    quillsift = _module("quillsift")
    mudfish.crawl_dict(
        policy_url,
        depth=0,
        max_urls=1,
        include_html=False,
        snapshot_store=os.fspath(snapshot_store),
        allow_private_networks=allow_private_networks,
    )
    run = quillsift.extract_changed(
        os.fspath(snapshot_store),
        dict(POLICY_SCHEMA),
        cache=os.fspath(cache),
        provider=provider,
        base_url=base_url,
        model=model,
        api_key_env=api_key_env,
        allow_private=allow_private,
        content="full",
    )
    page = next(
        (p for p in run.get("pages", []) if p.get("status") in ("extracted", "reused")),
        None,
    )
    if page is None:
        failed = [p for p in run.get("pages", [])]
        raise RuntimeError(f"the policy could not be read: {failed}")
    named = " | ".join(page["data"]["recipients"]).casefold()

    findings = []
    seen: set[tuple[str, str]] = set()
    for dest in manifest.get("destinations", []):
        if not dest.get("enabled"):
            continue
        names = VENDOR_NAMES.get(dest.get("type", ""))
        if not names or (dest["type"], dest["name"]) in seen:
            continue
        seen.add((dest["type"], dest["name"]))
        if not any(n in named for n in names):
            findings.append(
                {
                    "rule": "disclosure.vendor_not_named",
                    "severity": "medium",
                    "destination": dest["name"],
                    "vendor": names[0],
                    "message": f"Server tag '{dest['name']}' sends data to {names[0].title()}, "
                    "which the privacy policy does not name.",
                }
            )
    return {
        "policy_url": policy_url,
        "recipients": page["data"]["recipients"],
        "extraction": {"reused": page["status"] == "reused"},
        "findings": findings,
    }
