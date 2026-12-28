<p align="center">
  <img src="docs/assets/pytagshield-banner.svg" alt="PyTagShield — consent-aware, privacy-minimizing analytics events" width="100%" />
</p>

<div align="center">

# PyTagShield

**Consent-aware, privacy-minimizing analytics events — with a Rust core and a Python API.**

Validate → resolve consent → transform → minimize → route → deliver.  
Fail closed by default. Pseudonymize before egress. No vendor lock-in.

<!-- badges:start -->
[![PyPI Version](https://img.shields.io/pypi/v/pytagshield?logo=pypi&logoColor=white)](https://pypi.org/project/pytagshield/)
[![PyPI Downloads](https://img.shields.io/pypi/dm/pytagshield?label=downloads%2Fmonth&logo=pypi&logoColor=white)](https://pypistats.org/packages/pytagshield)
[![Python Versions](https://img.shields.io/pypi/pyversions/pytagshield?logo=python&logoColor=white)](https://pypi.org/project/pytagshield/)
[![License](https://img.shields.io/github/license/Mullassery/PyTagShield)](https://github.com/Mullassery/PyTagShield/blob/main/LICENSE)

[![CI](https://github.com/Mullassery/PyTagShield/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Mullassery/PyTagShield/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.75%2B-orange.svg)](https://www.rust-lang.org/)
[![Status](https://img.shields.io/badge/status-alpha-orange.svg)](#status-and-roadmap)

[![GitHub Stars](https://img.shields.io/github/stars/Mullassery/PyTagShield?style=social)](https://github.com/Mullassery/PyTagShield/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/Mullassery/PyTagShield?style=social)](https://github.com/Mullassery/PyTagShield/forks)
[![Last Commit](https://img.shields.io/github/last-commit/Mullassery/PyTagShield)](https://github.com/Mullassery/PyTagShield/commits/main)
[![Open Issues](https://img.shields.io/github/issues/Mullassery/PyTagShield)](https://github.com/Mullassery/PyTagShield/issues)
<!-- badges:end -->

[Quick start](#quick-start) · [Configuration](#configuration) · [Destinations](#destinations) · [Privacy model](#privacy-model) · [Python API](#python-api) · [Contributing](#contributing)

</div>

---

> **Status: alpha.** The Rust core and Python bindings are implemented and
> tested (144 Rust tests). Wheels for CPython 3.10+ are built for Linux, macOS
> and Windows; other platforms build from source. The HTTP server is
> runnable: it loads validated YAML, starts bounded delivery workers, and shuts
> down gracefully on SIGINT/SIGTERM.

> **PyTagShield audits server-side tagging; it does not replace server-side GTM.**
> PyTagManager audits the web GTM container; PyTagShield audits the server-side
> GTM container and checks the two together, so you learn when a tag the browser already sent is
> sent from the server too. See [Auditing server-side GTM](#auditing-server-side-gtm) and the
> [product vision](docs/VISION.md).

## Why PyTagShield

Most analytics stacks collect first, then ask questions about consent and PII
later. That is backwards: by the time an event reaches GA4, Meta or PostHog, the
data has already left your boundary.

PyTagShield runs the privacy-sensitive stages **before** egress:

- **Consent is a gate, not a report.** A destination receives an event only when
  its required purpose is granted. The default policy is `deny`. Stored
  (server-side) consent is the reference: consent carried on an event can
  narrow it but never grant what stored consent denies. With no stored consent,
  the event's values apply, then the default.
- **Canonical consent (opt-in).** With `consent.mode: canonical`, PyTagShield
  holds the CMP's `consent.v1` records and checks every destination per purpose
  *and* vendor. No record means nothing is sent. See
  [Canonical consent](#canonical-consent).
- **Minimize before sending.** Drop or allowlist properties, cap count and depth,
  truncate strings, clear IPs, and pseudonymize identifiers with a salted hash.
- **Deterministic transforms.** Rename, drop and map always run. Enrichment
  (`set`) runs only when at least one purpose is granted.
- **Bounded delivery.** Per-destination queues, explicit backpressure, timeouts,
  exponential backoff and a bounded delivery log. Overload is visible, never
  silent.
- **One core, two surfaces.** Rust crates for your ingest service and a Python
  package for scripts, tests and pipelines.

## Quick start

```bash
pip install pytagshield
# or
uv add pytagshield
```

Current release: **0.7.0**. Requires CPython 3.10+. It has cp310-abi3 wheels for
Linux (x86_64, aarch64), macOS (arm64, x86_64) and Windows (x64), attached to the
[GitHub release](https://github.com/Mullassery/PyTagShield/releases). Where pip
finds no wheel, it builds from source with Rust 1.75+ (see
[Development](#development)).

**Coming from 0.6:** a `Purchase` now goes to Meta under its order number. If your
browser pixel sends PyTagShield's event id as `eventID`, see
[Event ids and correlation](#event-ids-and-correlation) first.

```python
import pytagshield

CONFIG = """
consent:
  purposes: [analytics, advertising]
  default_policy: deny

minimization:
  pseudonymize_salt: "change-me"
  forward_ip: false

destinations:
  - name: ph
    type: posthog
    purpose: analytics
    posthog:
      api_key: "phc_..."

routes:
  - name: analytics
    match:
      events: ["page_view", "signup"]
    destinations: [ph]
"""

pipeline = pytagshield.Pipeline(pytagshield.Config.from_yaml(CONFIG))

result = pipeline.process(
    {
        "event": "page_view",
        "distinct_id": "user-42",
        "properties": {
            "email": "a@b.c",       # dropped by default
            "url": "/pricing",
        },
        "consent": {"analytics": True},
    }
)

print(result["routing"]["destinations"])             # ['ph']
print(result["event"]["distinct_id"])                # 'sha256:...'
print(result["minimization"]["properties_dropped"])  # 1
```

`process()` is synchronous and side-effect free: it validates, resolves consent,
transforms, minimizes and routes. Destination queues are a transport concern, so
the caller keeps explicit control over backpressure.

Store and reuse consent decisions:

```python
pipeline.set_consent("user-42", {"analytics": True, "advertising": False})
print(pipeline.get_consent("user-42"))
# canonical mode: store the CMP's consent.v1 record instead
# pipeline.put_consent_record(record)
print(pipeline.metrics())  # Prometheus text
```

Run the HTTP server from the same validated YAML:

```bash
cargo run -p pytagshield-server -- config.yaml
# or
PYTAGSHIELD_CONFIG=config.yaml cargo run -p pytagshield-server
```

The server exposes `/api/v1/event`, `/api/v1/batch`, `/api/v1/consent`,
`/api/v1/consent/records` (canonical mode), `/api/v1/deliveries`, `/healthz`,
and Prometheus `/metrics`, with optional bearer-token auth,
bounded queues, and graceful SIGINT/SIGTERM shutdown.

## How the pipeline works

```mermaid
flowchart LR
    In[Raw event] --> V[Validate<br/>types · limits · clock skew]
    V --> C[Resolve consent<br/>stored, narrowed by event]
    C --> T[Transform<br/>rename · drop · map · gated set]
    T --> M[Minimize<br/>PII · depth · size · pseudonymize]
    M --> R[Route<br/>rules + purpose gates]
    R --> Q[Bounded queues]
    Q --> D[Deliver<br/>consent re-check · retry · backoff · logs]
    D --> Dest[PostHog · GA4 · Meta · sGTM · webhook · PyCustomerHub]
```

Every stage reports what it did: consent source, matched routes, skipped
destinations with reasons, transform counts, minimization counts and delivery
outcomes. Nothing is silently discarded.

## Configuration

Configuration is strict YAML: unknown fields fail startup instead of being
ignored. The main sections are:

| Section | Controls |
| --- | --- |
| `server` | Listen address, body limit, concurrency limit |
| `ingest` | Bearer token, required IDs, batch size, timestamp skew, event/property limits |
| `consent` | Mode (`legacy`/`canonical`), purposes, default policy (`deny`/`allow`), store TTL and capacity, vendor and revalidation options |
| `minimization` | Pseudonymization salt, drop/allowlist, property/depth/string caps, IP forwarding |
| `transforms` | Ordered `rename` / `drop` / `set` / `map` rules with optional match clauses |
| `attribution` | Preserve click IDs (`gclid`, `fbclid`, `msclkid`, `ttclid`, …) into canonical keys |
| `destinations` | PostHog, GA4, Meta Conversions API, server-side GTM, webhook, PyCustomerHub or log |
| `routes` | Event-name wildcards and property matching; maps events to destinations |
| `delivery` | Queue capacity, timeout, attempts, backoff and log capacity |

A destination is only dispatched when a route matched **and** the destination is
enabled **and** its required purpose is granted. The delivery worker checks
consent again before every attempt, including retries: if consent was withdrawn
after the event was queued, the delivery is recorded as `suppressed` and not sent.

### Canonical consent

The CMP decides consent; PyTagShield enforces a copy of its decision. In
canonical mode the copy is the shared `consent.v1` record from
[pyconsent](https://github.com/Mullassery/PyConsent) (the stack's shared consent contract), and routing uses a Rust
port of pyconsent's `evaluate()`. It passes the same conformance vectors
(`crates/pytagshield-core/tests/fixtures/consent-vectors.v1.json`).

```yaml
consent:
  mode: canonical
  purposes: [analytics, advertising]   # must be pyconsent taxonomy purposes
  require_vendor_consent: true          # default; a vendor not in the record is UNKNOWN
  current_policy_version: "2026.1"      # optional; older records need revalidation
  max_record_age_secs: 86400            # optional; older copies need revalidation

destinations:
  - name: meta
    type: meta
    purpose: advertising
    vendor: meta                        # checked against the record's vendors
```

Store records from your CMP's webhook (or a reconciliation job):

```bash
curl -X POST localhost:8080/api/v1/consent/records \
  -H 'authorization: Bearer $TOKEN' -H 'content-type: application/json' \
  -d @consent-record.json
```

| Response | When |
| --- | --- |
| `200 {"result": "applied"}` | New subject, or a higher `consent_revision` |
| `200 {"result": "duplicate"}` | Same revision, same content |
| `409 {"error": "stale_revision"}` | Older revision, or same revision with different content |
| `400` | Not a valid `consent.v1` record, or the server is not in canonical mode |

Per destination, the outcome is one of:

| Skip reason | Meaning |
| --- | --- |
| `consent_denied:<purpose>:<reason>` | Purpose or vendor denied, record withdrawn, or the event itself withdrew the purpose (`event_denied`) |
| `consent_unknown:<purpose>:<reason>` | No record, purpose or vendor not collected, record not yet effective |
| `consent_revalidation:<purpose>:<reason>` | Expired, invalidated, collected under another policy version, or an older copy than `max_record_age_secs` allows |

Purposes whose legal basis is not consent (`essential`, `transactional`) are
not gated by the record. Consent on the event can still narrow a granted purpose
but cannot grant one. Records are kept in memory, keyed by a keyed hash of the
subject id (the key is random per process), up to `store_max_entries`; an
evicted or restarted store means "no record", so nothing is sent until the CMP
record is stored again.

Metrics: `pytagshield_consent_unknown_destinations`,
`pytagshield_suppressed_at_delivery`, `pytagshield_consent_records_stale`.

Outbound webhook events carry the versioned `pytagshield.consent.v1` block:
granted purposes (`consent`), the full decision map (`consent_decisions`), and
provenance (`consent_source`: `event`, `stored`, or `default`). Consent attaches
to events, never to CRM records; see
[docs/squid-crm-consent-contract.md](docs/squid-crm-consent-contract.md).

### Erasure (PyDSR)

People erased through [PyDSR](https://github.com/Mullassery/PyDSR) are dropped
at collection. PyTagShield reads the registry's JSON export, which holds only
keyed fingerprints, never identifiers:

```bash
pydsr tombstones --erasure erasure.db > /etc/pytagshield/erased.json
```

```yaml
erasure:
  registry: /etc/pytagshield/erased.json
  identifiers:                 # PyDSR identifier kind -> event field
    subject_id: distinct_id
    email: properties.email
  key_env: PYDSR_ERASURE_KEY   # default; the HMAC key PyDSR uses
  reload_secs: 30              # how often the file is checked for changes
```

- The event's identifiers are fingerprinted before minimization, from the raw
  values. A match ends processing: nothing is routed, the ingest `status` is
  `suppressed`, and `pytagshield_events_erased` counts it.
- The fingerprints, not the raw values, travel with each queued delivery. A
  person erased while their event waits in a queue or between retries is
  suppressed before the next attempt (`erased_subject` in the delivery log).
- The server refuses to start when `erasure` is configured but the key is not
  set or the registry cannot be read. A later unreadable file keeps the last
  good set, so tombstones are never lifted by a bad write.
- **Not covered:** this is a collection gate. Consent records PyTagShield holds
  in memory are keyed by a per-process hash of the subject id and disappear on
  restart. Events already delivered to a destination have to be erased there.

## Destinations

| Type | Protocol |
| --- | --- |
| `posthog` | PostHog `/capture/` |
| `ga4` | GA4 Measurement Protocol `/mp/collect` |
| `meta` | Meta Conversions API `/{pixel_id}/events` |
| `sgtm` | Server-side GTM-style `/g/collect` endpoint |
| `webhook` | JSON delivery to your own endpoint with custom headers |
| `pycustomerhub` | Segment-shaped `track` call to PyCustomerHub's `/v1/track` (write-key auth) |
| `log` | Local, side-effect-free routing diagnostics |

Credentials are configuration values, not command-line arguments. Keep them in a
secret manager or environment-substituted config, and never commit them.

### Hand-off to PyCustomerHub

```yaml
destinations:
  - name: cdp
    type: pycustomerhub
    purpose: analytics
    pycustomerhub:
      url: https://cdp.example.com     # PyCustomerHub API base URL
      write_key: "${PCH_WRITE_KEY}"    # a key from PYCUSTOMERHUB_HTTP_WRITE_KEYS
      identity_field: anonymous_id     # or user_id for un-pseudonymized customer ids
```

- `distinct_id` becomes `anonymousId` by default. With pseudonymization on, it is
  a `sha256:` value, so PyCustomerHub keeps an anonymous profile. Use `user_id`
  only when the id is a stable customer id you are allowed to send.
- `messageId` is the PyTagShield event id. PyCustomerHub uses a UUID `messageId`
  as its own event id, so retries land on the same CDP event.
- The consent decision travels in `context.consent` (`pytagshield.consent.v1`).
  PyTagShield decides consent; PyCustomerHub records it.
- PyCustomerHub's tracking source publishes to Kafka. Without a broker it answers
  `503`; PyTagShield retries with backoff and records `failed` in
  `/api/v1/deliveries` once the retry budget is spent.

### Event ids and correlation

Send `event_id` (a UUID; PostHog's `uuid` is accepted as an alias) and PyTagShield
keeps it as the event's id instead of minting a new one. It appears in the ingest
response, the webhook envelope and as PyCustomerHub's `messageId`, so one logical
event dedupes on every hop. An `x-correlation-id` request header is carried in
`context.correlation_id` and forwarded as a header to PyCustomerHub.

**Purchases at Meta** are the exception. Meta counts events with the same name and
`event_id` once, so PyTagShield sends the order number as `event_id` of a
`Purchase`. A server or [PyCustomerHub](https://github.com/Mullassery/PyCustomerHub)
that reports the order too sends the same one. It is taken from `order_id`,
`orderId`, `transaction_id` or `transactionId`; without one, the event's id is
used. Give the browser pixel the order number as well:

```js
fbq("track", "Purchase", { value: 90, currency: "EUR" }, { eventID: "1001" });
```

If your pixel already sends the event's id as `eventID`, change it, or set
`purchase_event_id: event` under `meta`. Otherwise Meta counts those purchases twice.

## Auditing server-side GTM

PyTagShield reads a server-side GTM container export (Admin > Export Container) and
lists each server tag's GA4 measurement ids, Meta pixel ids and the events its triggers
accept. A tag whose id comes from a variable (forwarding the browser hit's id) is marked
`ids_from_variables` and not compared.

**Browser and server, checked together.** PyTagManager lists the web container's tags that
send straight to the vendor (`pytagmanager.client_tags.v1`); PyTagShield lists the server
tags (`pytagshield.destinations.v1`, no credentials or URLs). The same rules run in both
tools, with shared vectors in `tests/fixtures/overlap-vectors.v1.json`:

```bash
pytagshield-server --manifest --sgtm server-container.json > server-tags.json
pytagshield-server --check-overlap client-tags.json --sgtm server-container.json   # exits 1 on a high finding
pytagmanager overlap --gtm web-container.json --server-tags server-tags.json        # the same check from PyTagManager
```

| Rule | Severity | When |
| --- | --- | --- |
| `overlap.double_count` | high | The browser sends a GA4 id directly and a server tag sends the same events to it again. GA4 does not deduplicate |
| `overlap.meta_without_event_id` | medium | Browser pixel and Conversions API both send, but the browser sends no `eventID` |
| `overlap.no_server_path` | info | A tag is sent only from the browser, so visits where an ad blocker stops it are not counted |

`--config config.yaml` adds PyTagShield's own destinations to the server side. From Python:
`pytagshield.server_manifest(config=None, sgtm=None)` and
`pytagshield.check_overlap(manifest, client_tags)`.

**Lint the server container.** Configuration mistakes that are wrong on sight:

```bash
pytagshield-server --lint-sgtm server-container.json   # JSON findings; exits 1 on a high finding
```

| Rule | Severity | When |
| --- | --- | --- |
| `sgtm.no_client` | high | No client: no request is claimed, so no tag fires |
| `sgtm.duplicate_tag` | high | Two enabled tags send the same GA4 id or Meta pixel for the same events |
| `sgtm.tag_without_trigger` | medium | An enabled tag that can never fire |
| `sgtm.no_consent_check` | medium | A GA4 / Meta tag with no consent setting and no consent condition in its triggers |
| `sgtm.unused_trigger`, `sgtm.unused_variable` | low | Leftovers nothing uses |
| `sgtm.paused_tag` | info | Paused tags |

From Python: `pytagshield.sgtm_lint(export)`. PyTagManager's `site-audit --sgtm-container
server.json` runs it and puts the findings in the same report as the browser audit.

**Site lookups (optional, `pip install pytagshield[web]`).** The container says what
server tags do; the live site says which pages reach them. Both lookups keep their
history, so re-running an audit is cheap and says what changed:

```python
from pytagshield import web

# MudFish crawls the site: which pages load tags through the server container,
# which bypass it, and (with a snapshot store) what changed since the last audit.
coverage = web.sgtm_coverage("https://shop.example", sgtm_hosts=["sgtm.shop.example"],
                             snapshot_store="./audits")

# QuillSift reads the privacy policy: is every vendor a server tag sends to named?
disclosure = web.policy_disclosure("https://shop.example/privacy", server_tags,
                                   snapshot_store="./policy", cache="./extractions",
                                   model="llama3.1", provider="ollama",
                                   base_url="http://localhost:11434", allow_private=True)
```

- `sgtm_coverage` marks each page `server_container`, `direct`, `mixed` or `no_tag`, and lists
  Meta pixels initialised in the page. A page that loads Google tags directly
  (`sgtm.page_bypasses_server_container`) is invisible to every server tag. On a rerun, each
  page carries its `change` (`new_page`, `content_changed`, `redirected`, ...). Unchanged pages
  are revalidated (`304`) rather than downloaded, and `pages_gone` lists URLs that disappeared.
- `policy_disclosure` reports `disclosure.vendor_not_named` for each vendor a server tag sends
  to that the policy does not name. The model is called again only when the policy text
  changed. The policy text goes to the model you configure, so prefer a local one.

### Ingest status

| `status` | Meaning |
| --- | --- |
| `accepted` | Processed. Enqueued to every allowed destination, or every destination was skipped by consent (see `skipped`) |
| `partially_accepted` | Some destination queues rejected the event |
| `backpressure` | Every queue was full (HTTP 429); retry later |
| `rejected` | Enqueue failed for another reason |
| `unrouted` | No route matched, so the event went nowhere. A configuration gap, not a delivery |
| `suppressed` | The person was erased through PyDSR; nothing was routed (see [Erasure](#erasure-pydsr)) |

## Privacy model

| Concern | Default behaviour |
| --- | --- |
| Consent | `deny` unless a purpose is explicitly granted; the browser cannot widen stored consent |
| Consent store | Keyed by a per-process keyed hash of the subject id, not the raw id |
| Queued events | Consent re-checked before every delivery attempt |
| Erased people | Dropped at collection and before every delivery attempt when a PyDSR registry is configured |
| Identifier egress | `distinct_id` pseudonymized with SHA-256 + salt |
| PII properties | Common email/phone/name/address/IP keys dropped |
| Client IP | Cleared before egress unless `forward_ip` is enabled |
| Event size | Property count, nesting depth and string length capped |
| Destination consent | Per-destination `purpose` required before dispatch |
| Attribution | Click-ID preservation is opt-in and can require consent |

This is not a compliance certificate. It is a small, auditable data plane that
makes the privacy-preserving path the default path. Review the configuration and
your legal basis before production use.

## Python API

| Object | Members |
| --- | --- |
| `Config` | `from_yaml`, `from_path`, `purposes`, `default_policy`, `destinations_manifest` |
| Functions | `server_manifest(config=None, sgtm=None)`, `check_overlap(manifest, client_tags)` |
| `pytagshield.web` (optional) | `sgtm_coverage`, `policy_disclosure`, `page_routing` |
| `Pipeline` | `process`, `set_consent`, `get_consent`, `put_consent_record`, `consent_entries`, `metrics` |
| Errors | `ValidationError` (with `.errors`), `ConfigError` |

`process(payload, ip=None, user_agent=None)` returns a dict with the normalized
`event`, resolved `consent`, `routing`, `transforms`, `attribution` and
`minimization` reports.

`pytagshield._core` is the internal Rust extension; the public names above are
re-exported by the Python wrapper.

## Development

```bash
git clone ../PyTagShield
cd PyTagShield

cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Build and install the Python wrapper from source:

```bash
uv sync --extra dev
uv run pytest tests/
# or, with pip from the ~/Desktop/Projects workspace:
python -m venv .venv && source .venv/bin/activate
pip install -e PyTagShield pytest
cd PyTagShield && pytest tests/
```

| Crate | Responsibility |
| --- | --- |
| `pytagshield-core` | Validation, consent, transforms, minimization, routing, delivery |
| `pytagshield-python` | PyO3 bindings published as `pytagshield` |
| `pytagshield-server` | Runnable Axum ingest server: config validation, delivery workers, auth, health, metrics, graceful shutdown |

## Status and roadmap

- [x] Core pipeline: validation, consent, transforms, minimization, routing
- [x] Destinations: PostHog, GA4, Meta CAPI, sGTM, webhook, PyCustomerHub, log
- [x] Bounded delivery workers with retries and exponential backoff
- [x] Python bindings and PyPI package
- [x] Click-ID preservation and Prometheus metrics
- [x] Wire the HTTP server binary
- [x] Canonical `consent.v1` enforcement with vendor checks and delivery-time re-check
- [ ] Publish container images
- [x] Build Linux and Windows wheels
- [ ] Pluggable persistent consent store (Redis/Postgres)
- [ ] Additional destinations and configurable schemas
- [ ] Benchmarks and a documented performance envelope

## What is tested

**Well**: automated tests run the real code, including failures, against the real database or service it needs. **Partly**: only some paths are tested, or a local stand-in replaces the outside service. **No**: no automated test runs it. Try anything not marked **Well** with your own setup before you rely on it.

| Area | Tested | How | Not tested |
|---|---|---|---|
| Consent, per purpose and vendor | **Well** | 139 tests in the core, and PyConsent's shared examples | A restart: consent is kept in memory. With `legacy` consent, a withdrawal is forgotten and the event's own consent counts again |
| Removing personal data, scrambling ids | **Well** | Unit tests | Finding personal data under field names it does not know |
| Erasure from PyDSR | **Well** | The real PyDSR list, at collection and before each attempt | What a destination already received |
| Server and webhook delivery | **Partly** | The real server with PyOutreach and PyCustomerHub; retries and full queues | Stopping it: events still waiting are lost, also on a normal stop. The same `event_id` sent twice is delivered twice |
| GA4, Meta, PostHog, server-side GTM | **Partly** | The shape of each request, and the order number that Meta recognizes a purchase by | The real services |
| Python package | **Partly** | Its own tests on macOS and Linux; each release's wheels are installed and imported on Linux, macOS and Windows | Its tests on Windows |

Last checked: 2026-12-27.

## Contributing

Contributions are welcome: new destinations, privacy-focused tests, fuzz targets
for the event parser and config loader, and documentation. Open an issue with the
use case before large changes.

If PyTagShield is useful to you, **star the repo** — it helps other teams find a
consent-first alternative to collect-now-filter-later pipelines.

## Privacy declaration

[`privacy/processing.yaml`](privacy/processing.yaml) declares what this software
does with personal data, in [PyPrivacyCore](https://github.com/Mullassery/PyPrivacyCore)
format: data categories, purposes, sources, destinations and the legal basis
the code enforces. Decisions that belong to whoever deploys it (controller,
assessments, processors, transfer mechanisms) are left as `TODO`. CI runs
`pyprivacycore validate privacy/` on every push. A deployment fills the
`TODO`s and runs `pyprivacycore validate --deployment`.
[PyDSR](https://github.com/Mullassery/PyDSR) reads the same file
(`pydsr new --registry`) to decide which systems a data-subject request must
reach.

## License

Apache-2.0 — see [`LICENSE`](./LICENSE).
