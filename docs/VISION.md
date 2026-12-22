# PyTagShield — Product Vision

## What PyTagShield is

Its job is to put clear server-side tagging issues in front of the people who
fix them: missing, duplicated, conflicting or misconfigured server tags.


PyTagShield is an **audit tool for server-side tagging**. It is to server-side
Google Tag Manager what PyTagManager is to the web container: it reads what the
server side is configured to send, checks it against what the browser sends and
what the site discloses, and explains each problem with evidence and a fix.

It answers:

> What does our server-side tagging send, to which vendors, for which events, and
> does it duplicate, contradict or leak past what the browser and our policies say?

## What it is not

- **Not a replacement for server-side GTM.** Server-side GTM stays the server
  container; PyTagShield audits it.
- **Not a crawler or extractor.** URLs and page content come from MudFish and
  QuillSift.
- **Not a source of legal compliance claims.** Disclosure and consent checks are
  technical evidence.

## Its place in the family

```
MudFish      ->  QuillSift   ->  PyTagManager       ->  PyTagShield            (+ Lighthouse CI)
URLs             content         browser tagging        server-side tagging       performance
```

| Tool | Answers |
| --- | --- |
| MudFish | Which URLs exist, and what changed since the last audit |
| QuillSift (optional) | What a page (or the privacy policy) says |
| PyTagManager | What the browser fires, in what order, with which values, by which path |
| PyTagShield | What server-side GTM sends, and whether it duplicates the browser |
| OmniPilot (optional) | The same journeys in the Android and iOS apps |

Each tool works on its own and hands off through versioned files:

- `pytagshield.destinations.v1`: the server tags (GA4 ids, Meta pixels, the events
  their triggers accept), without credentials or endpoint URLs.
- `pytagmanager.client_tags.v1`: the browser tags that send straight to the vendor.
- `tests/fixtures/overlap-vectors.v1.json`: the overlap rules' shared test vectors,
  run by both PyTagShield and PyTagManager so they always agree.
- MudFish's snapshot store and QuillSift's extraction store, for audit history.

## What it audits

1. **The server-side GTM container.** Each server tag's ids and trigger events;
   tags that forward the browser hit's own id are recognised as forwarding, not
   duplicating. A lint flags what is wrong on sight: no client, duplicate tags,
   tags that never fire, tags without a consent check, leftovers.
2. **Browser and server together.** An ad blocker can stop a browser tag while the
   server tag still fires, so a server tag is often a deliberate fallback. When
   the browser also sends the same id directly, every event is counted twice
   (`overlap.double_count`); Meta pixel + Conversions API need a shared event id
   (`overlap.meta_without_event_id`); browser-only tags lose ad-blocked visits
   (`overlap.no_server_path`).
3. **Coverage on the live site** (with MudFish): which pages load their tags
   through the server container and which bypass it.
4. **Disclosure** (with QuillSift): whether the privacy policy names every vendor
   a server tag sends to.
5. **Its own policy**, where a deployment routes events through PyTagShield:
   consent per purpose and vendor, minimization, and the configuration lint.

## Built for re-running

Audits repeat after every release and container publish. With a snapshot store,
MudFish revalidates unchanged pages and reports what changed (new, removed,
redirected, content changed); QuillSift calls the model again only when the policy
text changed. A rerun is cheap, and its report says what is different.

## Principles

1. **Evidence before conclusion.** Every finding names its rule, the tag, the
   evidence and the fix.
2. **Explain server-side GTM in its own terms:** tags, triggers, clients.
3. **Same rules on both sides.** PyTagShield and PyTagManager run identical overlap
   rules over the same vectors.
4. **Optional by default.** The container audit needs nothing else; MudFish and
   QuillSift come with `pytagshield[web]`.
5. **No secrets in what it publishes.** Manifests carry ids and event names, never
   credentials or endpoint URLs.

## Success criteria

A developer can:

1. export the server-side GTM container and see every server tag's ids and events;
2. check it against the web container or a live page and learn which events are
   counted twice, and why;
3. see which pages bypass the server container, and which vendors the privacy
   policy does not name;
4. re-run the audit after a change and see only what changed.
