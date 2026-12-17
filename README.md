# Cerberus Warden

> Three heads, one gate: emulate, exploit, remediate.

Cerberus Warden is a model-agnostic, authorization-first security-validation platform.
Three agent teams (Test-Suite, Finder, Fixer) stand up an emulated copy of a target, hunt
it, fix what they find, and re-test it. A deterministic control plane keeps every action
in scope and audited. It is for organizations testing **their own** assets under a signed
scope. It is not a tool for unauthorized access.

It runs on any capable LLM (Qwen, DeepSeek, GLM, OpenAI, Claude, or local models via
Ollama/vLLM) through a thin in-process provider adapter. An optional Claude Code profile
is one frontend, not the foundation.

## Status: Phase 0 (safety spine)

| Phase | Scope | State |
|---|---|---|
| 0 | Safety spine, repo scaffold, stub model layer | **done** |
| 1 | Provider adapters, LangGraph skeleton, skill router, Think/Hunt/Perimeter/Ship skills | next |
| 2 | Emulator ranges (web, API, identity, cloud-IaC, K8s, LLM app) | |
| 3 | Orchestrator + three teams, findings ledger, continuous loop | |
| 4 | FP gate, 7-Question Gate, repro harness, ATT&CK/D3FEND, detections, scorecard | |
| 5 | Research engine, Claude Code profile, CI, site | |

## Architecture

```
                ┌────────────────────── control plane (code, not an agent) ──────────────────────┐
 any tool call →│ kill switch → scope guard → audit → human approvals → deconfliction → rate limit │→ tool
                └────────────────────────────────────────────────────────────────────────────────┘
                       ▲                         ▲                          ▲
                 Test-Suite team            Finder team                Fixer team
            (range, suite, research)    (recon / exploit)       (code fix / detection)
                       └────────────── shared findings ledger (Phase 3) ──────┘
```

- Exactly three teams. Governance is code in the orchestrator, not a team.
- The research / threat-intel loop is a subsystem that feeds the Test-Suite team.
- The model per role comes from `models.yaml`. Roles that run tool loops require a model
  rated `reliable`, so small models can only fill read-only roles.

## Quickstart (Phase 0)

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

```bash
.venv/bin/cerberus models check
```

```bash
.venv/bin/cerberus keys generate --key-id me-2026 --owner-email you@example.com --trust
```

```bash
.venv/bin/cerberus engagement new demo
```

Edit `engagements/demo/scope.yaml` (set the owner to `you@example.com`), then sign and verify it:

```bash
.venv/bin/cerberus scope sign engagements/demo --key-id me-2026
```

```bash
.venv/bin/cerberus scope verify engagements/demo
```

Other commands: `cerberus kill [--engagement DIR] --reason ...`, `cerberus status`,
`cerberus audit verify DIR`, `cerberus scope schema`.

## Layout

```
src/cerberus_warden/
  governance/      scope schema, signing, scope guard, audit log, kill switch,
                   approvals, rate limits, redaction, untrusted-content wrapper,
                   and the ControlPlane that composes them
  models/          models.yaml config + provider adapter (Phase 0: mock + stubs)
  cli.py
schemas/scope.schema.json   generated from the pydantic model
models.yaml                 role → model wiring
engagements/_template/      scope.yaml + findings/ evidence/ fixes/ reports/
skills/ emulator/ research/ rules/ scorecard/   (filled in Phases 1–5)
profiles/claude-code/       optional Claude Code frontend (Phase 5)
```

See [AUTHORIZATION.md](AUTHORIZATION.md) for how scope and signing work, and
[SECURITY.md](SECURITY.md) for the guardrails, known limits, and dependency policy.

## License

MIT
