<p align="center">
  <img src="docs/assets/pytagshield-banner.svg" alt="PyTagShield — consent-aware, privacy-minimizing analytics events" width="100%" />
</p>

<div align="center">

# PyTagShield

**Consent-aware, privacy-minimizing analytics events — with a Rust core and a Python API.**

Validate → resolve consent → transform → minimize → route → deliver.  
Fail closed by default. Pseudonymize before egress. No vendor lock-in.

[![CI](../PyTagShield/actions/workflows/ci.yml/badge.svg)](../PyTagShield/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pytagshield.svg)](https://pypi.org/project/pytagshield/)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://pypi.org/project/pytagshield/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.75%2B-orange.svg)](https://www.rust-lang.org/)
[![Status](https://img.shields.io/badge/status-alpha-orange.svg)](#status-and-roadmap)

[Quick start](#quick-start) · [Configuration](#configuration) · [Destinations](#destinations) · [Privacy model](#privacy-model) · [Python API](#python-api) · [Contributing](#contributing)

</div>

---

> **Status: alpha.** The Rust core and Python bindings are implemented and
> tested (113 tests in the workspace). PyPI wheels currently target CPython
> 3.10+ on macOS arm64; other platforms build from source. The HTTP server is
> runnable: it loads validated YAML, starts bounded delivery workers, and shuts
> down gracefully on SIGINT/SIGTERM.

## Why PyTagShield

Most analytics stacks collect first, then ask questions about consent and PII
later. That is backwards: by the time an event reaches GA4, Meta or PostHog, the
data has already left your boundary.

PyTagShield runs the privacy-sensitive stages **before** egress:

- **Consent is a gate, not a report.** A destination receives an event only when
  its required purpose is granted. The default policy is `deny`, and precedence
  is explicit: event payload → stored consent → configured default.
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

Current release: **0.4.0**. Requires CPython 3.10+. The published wheel is
cp310-abi3 (macOS arm64 today); other platforms install from source with
Rust 1.75+ (see [Development](#development)).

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
print(pipeline.metrics())  # Prometheus text
```

Run the HTTP server from the same validated YAML:

```bash
cargo run -p pytagshield-server -- config.yaml
# or
PYTAGSHIELD_CONFIG=config.yaml cargo run -p pytagshield-server
```

The server exposes `/api/v1/event`, `/api/v1/batch`, `/api/v1/consent`,
`/healthz`, and Prometheus `/metrics`, with optional bearer-token auth,
bounded queues, and graceful SIGINT/SIGTERM shutdown.

## How the pipeline works

```mermaid
flowchart LR
    In[Raw event] --> V[Validate<br/>types · limits · clock skew]
    V --> C[Resolve consent<br/>event → stored → default]
    C --> T[Transform<br/>rename · drop · map · gated set]
    T --> M[Minimize<br/>PII · depth · size · pseudonymize]
    M --> R[Route<br/>rules + purpose gates]
    R --> Q[Bounded queues]
    Q --> D[Deliver<br/>retry · backoff · logs]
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
| `consent` | Purposes, default policy (`deny`/`allow`), store TTL and capacity |
| `minimization` | Pseudonymization salt, drop/allowlist, property/depth/string caps, IP forwarding |
| `transforms` | Ordered `rename` / `drop` / `set` / `map` rules with optional match clauses |
| `attribution` | Preserve click IDs (`gclid`, `fbclid`, `msclkid`, `ttclid`, …) into canonical keys |
| `destinations` | PostHog, GA4, Meta Conversions API, server-side GTM, webhook, PyCustomerHub or log |
| `routes` | Event-name wildcards and property matching; maps events to destinations |
| `delivery` | Queue capacity, timeout, attempts, backoff and log capacity |

A destination is only dispatched when a route matched **and** the destination is
enabled **and** its required purpose is granted.

Outbound webhook events carry the versioned `pytagshield.consent.v1` block:
granted purposes (`consent`), the full decision map (`consent_decisions`), and
provenance (`consent_source`: `event`, `stored`, or `default`). Consent attaches
to events, never to CRM records; see
[docs/squid-consent-contract.md](docs/squid-consent-contract.md).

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

### Ingest status

| `status` | Meaning |
| --- | --- |
| `accepted` | Processed. Enqueued to every allowed destination, or every destination was skipped by consent (see `skipped`) |
| `partially_accepted` | Some destination queues rejected the event |
| `backpressure` | Every queue was full (HTTP 429); retry later |
| `rejected` | Enqueue failed for another reason |
| `unrouted` | No route matched, so the event went nowhere. A configuration gap, not a delivery |

## Privacy model

| Concern | Default behaviour |
| --- | --- |
| Consent | `deny` unless a purpose is explicitly granted |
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
| `Config` | `from_yaml`, `from_path`, `purposes`, `default_policy` |
| `Pipeline` | `process`, `set_consent`, `get_consent`, `consent_entries`, `metrics` |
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
- [ ] Publish container images
- [ ] Publish Linux and Windows wheels
- [ ] Pluggable persistent consent store (Redis/Postgres)
- [ ] Additional destinations and configurable schemas
- [ ] Benchmarks and a documented performance envelope

## Contributing

Contributions are welcome: new destinations, privacy-focused tests, fuzz targets
for the event parser and config loader, and documentation. Open an issue with the
use case before large changes.

If PyTagShield is useful to you, **star the repo** — it helps other teams find a
consent-first alternative to collect-now-filter-later pipelines.

## License

Apache-2.0 — see [`LICENSE`](./LICENSE).
