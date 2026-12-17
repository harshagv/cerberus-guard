---
id: web.xss
layer: hunt
title: Cross-site scripting — reflected / stored / DOM
summary: Detect XSS by tracing untrusted input into an HTML/JS sink and confirming script context with a benign, controlled marker.
audience: [finder, suite]
triggers:
  keywords: [xss, cross-site scripting, reflected, stored, dom, html injection, sink, csp, output encoding, javascript injection]
  techniques: ["web.xss", "web.xss.*"]
  asset_types: [url, api]
severity_hint: medium
references:
  - title: OWASP WSTG — Testing for Cross Site Scripting
    url: https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting
  - title: PortSwigger — Cross-site scripting
    url: https://portswigger.net/web-security/cross-site-scripting
  - title: CWE-79 Improper Neutralization of Input During Web Page Generation
    url: https://cwe.mitre.org/data/definitions/79.html
---
# XSS — detection methodology

XSS exists when untrusted input reaches an HTML or JavaScript execution context without
correct context-aware encoding. Confirm with a **benign controlled marker**, not a payload
that acts on a visitor.

## The three contexts
- **Reflected**: input echoed in the immediate response.
- **Stored**: input persisted and rendered later, possibly to other users — higher impact,
  and note the audience it would reach.
- **DOM-based**: a client-side script passes a source (`location`, `postMessage`, …) to a
  dangerous sink (`innerHTML`, `eval`, framework bypass) with no server round-trip.

## Hypothesis → signal
Trace a specific input to a specific sink and ask what context it lands in. Confirm execution
with something harmless and unambiguous — a unique token you can detect being *executed*
(e.g. a marker that only runs as script, surfaced via a benign callback you observe), never
an action affecting a real user, cookie theft, or redirection.

## Method
1. Inject a unique, inert probe string and find exactly where and how it is reflected/stored.
2. Determine the output context (HTML body, attribute, JS string, URL, template).
3. Establish whether context-appropriate encoding is applied. If the probe survives into an
   executable position, confirm with the minimal benign execution marker for that context.
4. For stored XSS, record who would render it and whether it crosses a privilege boundary
   (e.g. a low-priv user's input rendered in an admin view) — that raises severity.

## Reduce false positives
- Reflection without execution (properly encoded) is **not** XSS.
- A strict, correctly-configured CSP may neutralize it — verify rather than assume; a bypassable
  or `unsafe-inline` policy does not count as mitigation.

## Evidence
The input, the exact sink and context, the benign execution proof, and a deterministic replay.
Never use a visitor-affecting payload to demonstrate impact; describe it instead.
