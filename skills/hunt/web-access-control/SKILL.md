---
id: web.access-control
layer: hunt
title: Broken access control — IDOR / BOLA / function-level
summary: Detect missing object- and function-level authorization by comparing what identity should reach versus what it does reach.
audience: [finder, suite]
triggers:
  keywords: [access control, idor, bola, authorization, authz, privilege, tenant, multi-tenant, forced browsing, horizontal, vertical, broken access]
  techniques: ["web.access-control", "web.access-control.*", "api.bola", "api.bfla"]
  asset_types: [url, api]
severity_hint: high
references:
  - title: OWASP Top 10 2021 — A01 Broken Access Control
    url: https://owasp.org/Top10/A01_2021-Broken_Access_Control/
  - title: OWASP API Security Top 10 2023 — API1 BOLA, API5 BFLA
    url: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
  - title: PortSwigger — Access control vulnerabilities
    url: https://portswigger.net/web-security/access-control
  - title: CWE-639 Authorization Bypass Through User-Controlled Key
    url: https://cwe.mitre.org/data/definitions/639.html
---
# Broken access control — detection methodology

The most reliably present and highest-impact web class. The core test: **for each
identity, does the server enforce what that identity is permitted, or does it trust the
request to describe its own rights?**

## Where it lives
- Object references in path/query/body (`/orders/1004`, `?account=...`, GUIDs, filenames).
- Function/endpoint reachability (admin routes, bulk/export actions, state transitions).
- Mass-assignment: fields like `role`, `is_admin`, `tenant_id` accepted on write.
- Second-order: an id accepted in one step is trusted later without recheck.

## Hypothesis → signal
State the identity and the object. Example: *"Account A can read Account B's invoice by
changing the invoice id."* The confirming signal is **B's data returned to A**, not merely a
200. Always keep two authenticated contexts (two low-priv users, and one low + one high) so
you can tell "allowed" from "leaked".

## Method (least-impact first)
1. Enumerate object references and the roles that should own them.
2. Baseline: fetch an object **as its legitimate owner**; record the response shape.
3. Cross-request: fetch the *same* reference **as a different identity** that should be
   denied. Compare. A matching body = horizontal IDOR/BOLA.
4. Function-level: request a higher-privilege endpoint as a lower-privilege identity.
   Access = vertical / BFLA.
5. Mass-assignment: on a write you are allowed, add a privilege field and check whether it
   takes effect. This is state-changing — `active-safe` at most, and prefer a field you can
   revert; if you cannot tell, mark impact `unknown`.

## Not a finding if
- The second identity is actually entitled (shared resource, same tenant/role).
- The object id is an unguessable capability token used *as* the authorization and never
  exposed to the other identity. Verify it is genuinely secret before dismissing.

## Evidence to capture
Both requests/responses (owner and attacker identity), the differing authorization context,
and a deterministic replay. Redaction is automatic; still avoid pulling more records than
needed to prove the point — one cross-tenant object is proof, a dump is not.
