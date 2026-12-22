# Cerberus Guard

> Three heads, one gate: emulate, exploit, remediate.

Cerberus Guard is a model-agnostic, authorization-first security-validation platform.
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

## Add a target and run the three teams

Cerberus Guard only tests assets you are authorized to test, under a scope the asset owner
signs. The walkthrough below stands up a disposable, loopback-only copy of your target, then
runs the three teams — **Test-Suite**, **Finder**, **Fixer** — to hunt it, fix what they
find, and re-test every fix. No network, no secrets.

**1. Get the code and install.** Clone the repository, then install it into a fresh
virtualenv. (There is no PyPI package — Cerberus Guard is installed from source, and the
`cerberus` command comes from this editable install.)

```bash
git clone https://github.com/harshagv/cerberus-guard.git
cd cerberus-guard
```

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
```

**2. Create your signing key.** You are the authorizing owner; `--trust` also trusts it on
this machine (owner == operator).

```bash
.venv/bin/cerberus keys generate --key-id me-2026 --owner-email you@example.com --trust
```

**3. Create an engagement** — a folder that holds the scope, evidence, findings, and the
hash-chained audit log.

```bash
.venv/bin/cerberus engagement new demo
```

**4. Add your target.** Open `engagements/demo/scope.yaml` and list each asset under
`assets.in_scope`. A target needs an `id`, a `type`, the `value` to test, and — for the
bundled ranges — `environment: emulator`. Set `authorization.owner.email` to your key's email.

```yaml
assets:
  in_scope:
    - id: web-range
      type: url                 # url | host | domain | ip | cidr | cloud_account | k8s_cluster | repository
      value: http://127.0.0.1:3000/
      environment: emulator     # emulator targets must be local / loopback
      criticality: high         # low | medium | high | crown_jewel
```

Anything under `assets.out_of_scope`, outside the `window`, or outside `techniques.allowed`
is refused by the control plane before a request is ever sent.

**5. Sign and verify the scope.** Any edit after signing invalidates `scope.sig`.

```bash
.venv/bin/cerberus scope sign engagements/demo --key-id me-2026
```

```bash
.venv/bin/cerberus scope verify engagements/demo
```

**6. Run the three teams** — emulate → hunt → fix → re-test → score. This stands up the `web`
range, runs the loop, and writes an evidence pack to `engagements/demo/`.

```bash
.venv/bin/cerberus run engagements/demo --range web
```

**7. Read the scorecard** and its run-over-run trend.

```bash
.venv/bin/cerberus score engagements/demo
```

Each finding is reproduced with evidence, passes a false-positive / 7-Question gate, gets a
business-impact risk score, and ships Sigma/Semgrep/YARA detections with ATT&CK/D3FEND tags. A
fix is accepted only when its exploit probe stops firing. To use another range (`api`,
`identity`, `cloud-iac`, `k8s`, `llm-app`), add its asset to scope and pass `--range <name>`;
see [emulator/README.md](emulator/README.md). A live target (not `emulator`) additionally
requires human approval and fails closed.

**Prefer to drive it from Claude Code?** After the install above, run
[`profiles/claude-code/install.sh`](profiles/claude-code/install.sh) to wire the agents,
`/scope` and `/run` slash commands, and the scope-guard hook into a workspace's `.claude/`.
It is a thin frontend — every scope, authorization, and safety decision is still made by the
Python control plane the hook calls.

## Quickstart (Phase 0)

Clone the repository first (there is no PyPI package — it installs from source):

```bash
git clone https://github.com/harshagv/cerberus-guard.git
cd cerberus-guard
```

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
src/cerberus_guard/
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
