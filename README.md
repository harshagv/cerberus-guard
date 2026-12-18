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

## Status: v1 complete (all phases shipped)

| Phase | Scope | State |
|---|---|---|
| 0 | Safety spine, repo scaffold, stub model layer | **done** |
| 1 | Provider adapters, graph skeleton, skill router, Think/Hunt/Perimeter/Ship skills | **done** |
| 2 | Emulator ranges (web, API, identity, cloud-IaC, K8s, LLM app), one-command up/down | **done** |
| 3 | Orchestrator + three teams, shared findings ledger, continuous loop with re-test on fix | **done** |
| 4 | FP + 7-Question gate, business-impact severity, ATT&CK/D3FEND, attack-chain graph, detections, scorecard | **done** |
| 5 | Research engine, Claude Code profile, GitHub Actions CI, static site | **done** |

**Definition of Done** (checked in CI by [`scripts/ci_full_loop.py`](scripts/ci_full_loop.py)): a clean
environment stands up the bundled emulator, finds and confirms vulnerabilities, deploys fixes, re-test-verifies
every fix, and emits an evidence pack, detections, and a posture scorecard — with an intact audit chain.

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

Explore the skill library and the topic-based router:

```bash
.venv/bin/cerberus skills list
```

```bash
.venv/bin/cerberus skills match "the orders API leaks other tenants' records" --asset-type api
```

Other commands: `cerberus kill [--engagement DIR] --reason ...`, `cerberus status`,
`cerberus audit verify DIR`, `cerberus scope schema`.

Provider SDKs are optional extras, imported only when a real model is called:

```bash
.venv/bin/pip install -e '.[openai]'    # Qwen/DashScope, DeepSeek, GLM, vLLM, Ollama
```

Stand up a disposable, loopback-only range (the `web` and `llm-app` ranges need only Python):

```bash
.venv/bin/cerberus emulate up web
```

```bash
.venv/bin/cerberus emulate status web
```

```bash
.venv/bin/cerberus emulate down web
```

See [emulator/README.md](emulator/README.md) for all six ranges and their provisioners.

Run the whole loop against a range, under a signed scope (emulate → find → fix → re-test →
score), writing an evidence pack to the engagement folder:

```bash
.venv/bin/cerberus run engagements/demo --range web
```

Every request the teams make is scope-checked and audited; a fix is deployed to the emulated
copy and accepted only when its probe stops firing. The default strategy is a deterministic
suite "playbook" (no model needed); the model-driven agent loop (`teams/agent.py`) plugs into
the same team-node seam.

Each confirmed finding passes a 7-Question / false-positive gate, gets a business-impact risk
score, and ships with auto-authored Sigma/Semgrep/YARA detections and ATT&CK/D3FEND tags. See
the posture scorecard and its run-over-run trend:

```bash
.venv/bin/cerberus score engagements/demo
```

## Layout

```
src/cerberus_warden/
  governance/      scope schema, signing, scope guard, audit log, kill switch,
                   approvals, rate limits, redaction, untrusted-content wrapper,
                   and the ControlPlane that composes them
  models/          models.yaml config + provider adapter (mock, Anthropic, OpenAI-compatible)
  skills/          skill schema, frontmatter loader, topic-based router
  orchestration/   LangGraph-shaped graph engine, run state + findings ledger, three-team loop
  emulator/        range schema (loopback-enforced), provisioners, bundled vulnerable targets
  teams/           Test-Suite/Finder/Fixer nodes, probe suite, HTTP tool, agent loop, orchestrator
  assurance/       7-Question/FP gate, severity, ATT&CK/D3FEND, attack-chain graph, detections, scorecard
  research/        ingest (cited feeds) → synthesize → validate-in-range → promote → digest
  cli.py
schemas/scope.schema.json   generated from the pydantic model
models.yaml                 role → model wiring
skills/<layer>/<id>/SKILL.md  provider-neutral skills (think/hunt/perimeter/ship authored)
emulator/<id>/range.yaml      disposable ranges (web, api, identity, cloud-iac, k8s, llm-app)
engagements/_template/      scope.yaml + findings/ evidence/ fixes/ reports/
research/ingest/            drop cited JSON feeds here (knowledge-base/, digests/ generated)
profiles/claude-code/       optional Claude Code frontend: scope-guard hook, agents, commands
scripts/ci_full_loop.py     end-to-end Definition-of-Done check (run in CI)
site/index.html             static project site
.github/workflows/ci.yml    tests (3.11–3.13), full-loop smoke, dependency audit
```

## Research engine

The research subsystem turns disclosed threat intel into cited, range-validated skills that
feed the Test-Suite — it is a subsystem, not a fourth team. Promotion into the live library is
gated on human review.

```bash
.venv/bin/cerberus research cycle --sources research/ingest            # dry run: ingest → synthesize → validate → digest
.venv/bin/cerberus research cycle --sources research/ingest --promote  # merge validated candidates (after review)
```

A candidate is trusted only if it is cited and **reproduces in a range**; anything else is
quarantined. See [research/README.md](research/README.md).

See [AUTHORIZATION.md](AUTHORIZATION.md) for how scope and signing work, and
[SECURITY.md](SECURITY.md) for the guardrails, known limits, and dependency policy.

## License

MIT
