---
id: web.ssrf
layer: hunt
title: Server-side request forgery
summary: Detect SSRF by making the server initiate a request to an attacker-chosen destination, confirmed out-of-band, with cloud-metadata ranges gated.
audience: [finder, suite]
triggers:
  keywords: [ssrf, server-side request forgery, url fetch, webhook, metadata, imds, internal, callback, open redirect to internal, pdf render, image proxy]
  techniques: ["web.ssrf", "web.ssrf.*", "cloud.ssrf.metadata"]
  asset_types: [url, api]
severity_hint: high
references:
  - title: OWASP Top 10 2021 — A10 Server-Side Request Forgery
    url: https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/
  - title: PortSwigger — SSRF
    url: https://portswigger.net/web-security/ssrf
  - title: CWE-918 Server-Side Request Forgery
    url: https://cwe.mitre.org/data/definitions/918.html
---
# SSRF — detection methodology

SSRF exists when the server can be induced to make a request to a destination the attacker
chooses. Confirm it by **observing the server reach a destination you control**, not by
pointing it at sensitive internal services on a live target.

## Where it lives
Any feature that takes a URL, host, or reference the server then fetches: webhooks, link
previews, PDF/HTML renderers, image proxies, import-from-URL, SSO metadata URLs, XML parsers
(via external entities), and open redirects used as a pivot.

## Hypothesis → signal
*"Parameter X is fetched server-side and I can redirect it to an arbitrary destination."*
The clean confirming signal is an **out-of-band callback to a collaborator you own** inside
the engagement's range — a DNS or HTTP hit proves server-initiated egress. Blind SSRF is
confirmed this way even with no response body.

## Method (safety-gated)
1. Point the parameter at a benign in-range collaborator and watch for the callback.
2. Map what the server-side fetcher allows: schemes, redirects, DNS rebinding, IPv6, encodings.
3. **Internal reachability** (does it reach private ranges?) is where impact lives but also
   where harm lives. The scope guard **denies cloud-metadata and link-local destinations
   unless explicitly in scope**, and `web.ssrf.cloud-metadata` may be denied outright by the
   manifest. On the emulator you may probe internal reachability freely; on a **live** target,
   treat reaching internal services as `unknown` impact (human approval) and prove reachability
   with the least sensitive internal endpoint, never by reading credentials.

## Chain
SSRF is a classic chain root: → cloud instance-metadata credentials → cloud IAM; → internal
admin panels; → secrets endpoints. Record the reachable internal surface for the attack-chain
graph rather than exploiting each hop on a live system.

## Not a finding if
The destination is validated against a strict allowlist and redirects/DNS are re-checked at
fetch time. Verify the allowlist is enforced server-side, not merely client-side.
