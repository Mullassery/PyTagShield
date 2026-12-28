# Policy checks: gaps found and what now covers them (2026-12-13)

| # | Risk area | Gap in the previous checks | New check |
|---|-----------|----------------------------|-----------|
| 1 | PII blind spots | Drop list matched top-level keys only; `{"user":{"email":..}}` and `items[1].phone` leaked | `pii.nested_key` (enforce: drop) |
| 2 | PII blind spots | Exact key names only; `customerEmail`, `billing_phone` passed | `pii.sensitive_key` (observe by default; enforce drops) |
| 3 | PII blind spots | Values never inspected | `pii.email`, `pii.card_number` (Luhn + network digit), `pii.phone` (observe), `secret.jwt`, `secret.bearer_token` |
| 4 | PII blind spots | Query strings, percent-encoding and redirect/chained URLs not decoded | `secret.query_param` (also finds nested URLs), percent-decode pass |
| 5 | PII blind spots | Event name never checked | Event name scanned and redacted |
| 6 | Consent bypass | Legacy mode: with no stored consent, the event's own consent could grant any purpose | `consent.event_consent: narrow_only` + lint `consent.event_can_grant` |
| 7 | Consent bypass | Destination without `purpose` skipped consent silently | lint `consent.destination_without_purpose` |
| 8 | Consent bypass | Undeclared purposes in event consent silently ignored | `consent.undeclared_purpose` finding |
| 9 | False positives | No dry run; every rule acted immediately | `policy.mode: observe`, per-rule `off/observe/enforce`, `exempt_paths`, allowlist respected |
| 10 | Verdicts | Only counts (`properties_dropped: 1`), pass/fail | `PolicyReport`: verdict `allow/warn/redact/block`, findings with rule id, severity, action, location, sanitized evidence, remediation, fingerprint |
| 11 | Drift | No policy version or environment; nothing tied an outcome to a config | `policy.version`, `policy.environment`, config fingerprint on every outcome |
| 12 | Drift / secrets | Docs promised env substitution that did not exist | `${VAR}` / `${VAR:-default}` substitution; an unset variable fails the load |
| 13 | Config safety | Configs that work but leak went unchecked | `Config::lint()`: 21 rules (public bind with no token, http egress, weak salt, rename past the drop list, PII in `set`, ungated click ids, debug flags in prod, inline credentials, ...) |
| 14 | CI gates | No gate | `pytagshield-server --check cfg.yaml [--format text\|json\|sarif] [--fail-on high]`; prod configs fail to load on high findings by default |
| 15 | Reporting | No per-rule metrics; batch summary counted `suppressed` as partial | `pytagshield_events_blocked`, `_policy_findings`, `_policy_redactions`, `_policy_observed`; batch `suppressed`/`blocked` buckets |
| 16 | Tests | No fixture harness for policy | `tests/fixtures/policy-vectors.v1.json`: 23 runtime + 12 lint golden vectors |

## Known residual gaps
- Base64-encoded or double-encoded payloads are not decoded.
- Phone detection covers international `+` format only.
- Runtime findings are in the ingest response, `process()` and metrics, but are not yet pushed to a findings webhook such as Squid-CRM.
- Server-side items from `AUDIT_FINDINGS.md` are still open: unauthenticated GET routes and unconditional trust of proxy headers.
