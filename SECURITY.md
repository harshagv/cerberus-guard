# Security

## Reporting a vulnerability in Cerberus Warden

Please report vulnerabilities privately through GitHub Security Advisories on
`github.com/harshagv/cerberus-warden` ("Report a vulnerability"). Do not open public
issues for security bugs. We aim to acknowledge within 3 business days.

The most important classes for this project are, in order:

1. **Scope or authorization bypass**: any way to act on a target that is not in a signed,
   current scope, to get past an approval gate, or to keep acting after the kill switch.
2. **Audit evasion**: any action that runs without an audit entry, or a log edit that
   `audit verify` does not detect (other than tail truncation; see below).
3. **Prompt injection to action**: target-controlled content that makes an agent take an
   action the control plane allows but the operator did not intend.
4. **Secret/PII leakage** into logs, reports, or model prompts.

## Design guardrails (enforced in code)

| Guardrail | Where |
|---|---|
| Fail closed: unverifiable scope, DNS failure, unknown target form, or audit write failure → stop | `governance/engagement.py`, `guard.py`, `controlplane.py` |
| Scope guard wraps every tool call; `out_of_scope` wins; resolved IPs are rechecked | `governance/guard.py` |
| Cloud metadata / link-local addresses blocked unless explicitly in scope | `governance/guard.py` |
| Live assets that resolve to loopback are blocked (DNS tricks against the operator's host) | `governance/guard.py` |
| URL paths are decoded and normalized before matching (`/api/../admin` ≠ `/api`) | `governance/guard.py` |
| DoS, persistence, exfiltration techniques prohibited by code | `governance/guard.py` |
| Human approval for live promotion, destructive, and uncertain-impact actions; deny by default | `governance/approvals.py` |
| Per-asset rate limit, concurrency cap, total request budget | `governance/ratelimit.py` |
| Append-only, hash-chained, redacted audit log | `governance/audit.py` |
| Kill switch checked before and after every gate | `governance/killswitch.py` |
| Target output wrapped as untrusted data before it reaches a model | `governance/untrusted.py` |
| API keys only from environment variables; never in config files, logs, or reprs | `models/config.py`, `models/adapter.py` |
| Remote model endpoints must use HTTPS (plain HTTP only to loopback, e.g. Ollama) | `models/config.py` |

### Known limits (Phase 0)

- **DNS rebinding**: the guard resolves and checks IPs, and returns them in the decision.
  Tool adapters (Phase 1+) must connect to `decision.resolved_ips` instead of resolving again.
- **Tail truncation of `audit.log`** cannot be detected from the file alone. Record the head
  hash (`audit verify` prints it) somewhere external for engagements that need that guarantee.
- File locking for the audit log uses `fcntl`; Windows is not supported yet.

## Dependency policy

A security product must practice what it preaches.

- The runtime dependency set is three packages: `pydantic`, `PyYAML` (`safe_load` only),
  `cryptography`. Provider SDKs and LangGraph will be **optional extras**.
- **No LLM gateway or proxy** (LiteLLM or similar) in the runtime. The model layer is a thin
  in-process adapter over official SDKs and OpenAI-compatible endpoints. If a central
  gateway is ever needed for team key management, use a hardened one (e.g. Envoy AI Gateway)
  deployed outside this project.
- No dependency with an open critical CVE ships in a release. CI will run `pip-audit` (Phase 5).

## Data handling

Engagement folders (`engagements/<name>/`) hold raw evidence and audit logs. They are
git-ignored and never leave the operator's machine. Shared outputs (reports, digests,
scorecards) are redacted by default.
