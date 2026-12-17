---
id: web.injection
layer: hunt
title: Injection — SQL / NoSQL / command / template
summary: Detect injection by making untrusted input cross into an interpreter, confirmed by a controlled, observable, reversible signal.
audience: [finder, suite]
triggers:
  keywords: [sql, sqli, injection, nosql, command injection, rce, ssti, template injection, orm, query, interpreter, database error]
  techniques: ["web.injection", "web.injection.*", "web.sqli", "web.sqli.*", "web.ssti", "api.injection"]
  asset_types: [url, api]
severity_hint: critical
references:
  - title: OWASP Top 10 2021 — A03 Injection
    url: https://owasp.org/Top10/A03_2021-Injection/
  - title: OWASP WSTG — Testing for SQL Injection
    url: https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection
  - title: PortSwigger — SQL injection
    url: https://portswigger.net/web-security/sql-injection
  - title: CWE-89 SQL Injection / CWE-94 Code Injection / CWE-1336 SSTI
    url: https://cwe.mitre.org/data/definitions/89.html
---
# Injection — detection methodology

Injection exists when untrusted input changes the *structure* of something an interpreter
executes (SQL, a shell, a template, an ORM query, a NoSQL filter). The job is to prove the
boundary is crossed with the **smallest, most observable, reversible** signal — never with a
destructive or data-exfiltrating payload.

## Confirm the crossing, don't just trigger an error
A database error on a quote is a *hint*, not proof, and can be a false positive. Prefer
signals you control:

- **Differential / boolean**: a true condition and a false condition that produce two
  distinguishable responses. If `… AND 1=1` and `… AND 1=2` diverge, input reaches the query
  parser. This reads only; it changes nothing.
- **Time-based** (only when differential is unavailable): a conditional delay you dialled in,
  confirmed by response latency. Keep delays short and bounded so you never approach DoS —
  the control plane rate-limits regardless.
- **Out-of-band**: a lookup to a range-controlled collaborator you own, for blind cases.

For SSTI, confirm with a reversible arithmetic marker that only a template engine would
evaluate (a product of two numbers appearing rendered), then stop — do not proceed to code
execution on a live target without an explicit destructive-mode approval.

## Method
1. For each parameter, establish a clean baseline response.
2. Introduce a single structural perturbation and look for the controlled signal above.
3. If it fires, identify the interpreter and the minimal proof of context (which query/clause).
4. Record the injection point, the discriminating pair of requests, and the deterministic
   replay. **Do not** read out table contents, run OS commands, or write data to prove impact
   beyond the minimum; describe the reachable impact instead and let validation score it.

## Severity and chaining
Rank by what the interpreter can reach (authn tables, secrets, file read, command exec) and
whether it is pre-auth. Note chain potential to `cloud.ssrf.metadata`, credential theft, or
lateral movement for the attack-chain graph.
