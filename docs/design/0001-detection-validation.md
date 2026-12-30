# Design note 0001: Detection validation ("prove the signature fires")

- **Status:** proposed
- **Date:** 2026-12-30
- **Area:** `assurance/` (detections, scorecard), `teams/` (orchestrator), emulator ranges
- **Related:** the find -> fix -> retest loop ([teams/playbook.py](../../src/cerberus_guard/teams/playbook.py)), detection emission ([assurance/detections.py](../../src/cerberus_guard/assurance/detections.py)), the live-target path ([teams/orchestrator.py](../../src/cerberus_guard/teams/orchestrator.py) `_run_live`)

## 1. Problem

Cerberus Guard already does detection engineering by default: for every confirmed finding it
emits a Sigma rule (log signature), a Semgrep rule (vulnerable code pattern), and where useful
a YARA rule (payload bytes), written under the engagement's `rules/` tree by
`write_detections()`. That is real blue-team value, but today those rules are **emitted and
never tested**. Each one is stamped `status: experimental` with the note "tune before
production", which is honest: we hand a SOC a signature we have not proven detects anything.

The product's whole credibility bar is *proof, not assertion*: "a finding is real only when its
probe reproduces deterministically" and "a fix is accepted only when its exploit probe stops
firing." The detections are the one artifact that escapes that bar. We can only say "ships
detections", not "ships **validated** detections."

This note proposes closing that gap by extending the loop with a **detect -> verify** step that
proves each emitted signature fires on the exploit we just reproduced and stays quiet on benign
traffic, using the evidence we already captured. The retest gate already proves the *fix*
works; this proves the *detection* works.

## 2. Inspiration and what we deliberately do not copy

The idea is adapted from the "attack -> defend -> verify" cycle (Decepticon's "Offensive
Vaccine"): turn a finding into a defensive improvement and then verify the improvement. We take
only that verification idea.

We explicitly do **not** adopt the offensive machinery that idea travels with in that project
(live C2 such as Sliver, Metasploit / `msfconsole`, `evil-winrm`, persistent interactive
exploitation, privilege-escalation and lateral-movement chains against real hosts, or
agent-spawned offensive containers). Those are contrary to Cerberus Guard's authorization-first,
zero-blast-radius, no-persistence design and the control plane refuses them in code. Detection
validation is purely defensive and runs offline on artifacts we already hold.

## 3. Goals and non-goals

**Goals**

- Prove each emitted Sigma / Semgrep / YARA rule is a **true positive** on the reproduced
  exploit and a **true negative** on a benign baseline.
- Add no required runtime dependency: ship minimal, deterministic, offline evaluators for the
  exact template subset we generate.
- Record a per-rule validation result, roll it into the scorecard, and surface a "detections
  validated: N/M" number in `cerberus score`, the run output, and the DoD check.
- Fail closed: a rule is reported as **unvalidated** unless it is positively proven, and a rule
  that misfires (misses the exploit, or fires on benign traffic) is flagged, not silently
  shipped.
- Work on both the emulator path and the live-target path (where it is the main blue-team
  deliverable, since no fix is deployed on a live asset).

**Non-goals**

- Replacing real Sigma / Semgrep / YARA engines. We validate the templates we author, at the
  fidelity our evaluators support; a production SOC still runs the real engines.
- Tuning rules to a customer's log schema. Output stays `experimental`.
- Any new network traffic to a target. Validation consumes captured evidence and (for
  emulator ranges) the range's own source, nothing else.

## 4. The extended loop

Today:

```
emulate -> find -> fix -> retest -> score
                          (exploit gone?)
```

Proposed (the detect/verify step runs in the assurance pass, after retest):

```
emulate -> find -> fix -> retest -> [ detect -> verify ] -> score
                          exploit    emit rules   signature
                          gone?      per finding  fires on exploit,
                                                  quiet on benign?
```

`verify` produces, per finding, a `DetectionValidation` record (below) and a rollup. The loop
topology does not change; this lands inside `_assurance_pass()` in
[teams/orchestrator.py](../../src/cerberus_guard/teams/orchestrator.py), right after
`write_detections()` already runs, so it reuses the rules we just wrote.

## 5. What "validated" means, per engine

Each rule is checked against two inputs derived from data we already have: a **positive sample**
(the exploit) and a **negative sample** (benign baseline). A rule passes only if it matches the
positive and does not match the negative.

### Sigma (log signature)

- **Positive sample:** a synthetic web-access log event built from the probe's captured
  evidence. `ProbeSignal.evidence` already holds redacted request/response summaries
  (`url`, `status`, `method`, and probe-specific fields). We render those into the fields the
  Sigma template selects on (`cs-uri-query`, `cs-uri-stem`, `cs-method`, `sc-status`, etc.).
- **Negative sample:** the probe's benign baseline request (for example the SQLi probe already
  issues `q=Widget` as its baseline; XSS/BOLA get a clean request with no payload).
- **Evaluator:** a minimal, pure-Python Sigma matcher covering exactly the operators our
  templates emit: field equality, `|contains` (list OR), `|re` (regex), and the one aggregation
  form we generate (`count(...) by field > N`, validated against a small synthetic burst).
  Anything outside that subset returns `unsupported` -> the rule is reported unvalidated, never
  falsely "passed" (fail closed).

### YARA (payload bytes)

- **Positive sample:** the exploit payload bytes (the request query/body that carried
  `' OR '1'='1`, `<script>...`, the injection marker, etc.), taken from evidence.
- **Negative sample:** the benign baseline bytes.
- **Evaluator:** a minimal matcher for the subset our templates generate: literal `$sN`
  strings plus `condition: any of them`. Unsupported constructs -> unvalidated.

### Semgrep (vulnerable code pattern)

- **Scope:** emulator ranges only, because Semgrep needs source and a live target has none we
  own. For a live finding, Semgrep validation is reported as `skipped: no source` and the
  Sigma/YARA results carry the blue-team value.
- **Positive sample:** the range's own vulnerable source
  ([emulator/targets/webapp.py](../../src/cerberus_guard/emulator/targets/webapp.py) and
  friends). The rule should flag the vulnerable line.
- **Negative sample:** the hardened/patched form of the same handler (the webapp already has a
  `_admin/harden` seam that toggles the secure path; validation scans the secure variant and
  asserts the rule does **not** flag it).
- **Evaluator:** shell out to the real `semgrep` binary **if present** (optional, discovered at
  runtime). If `semgrep` is not installed, the result is `skipped: semgrep unavailable` rather
  than a failure, so the core stays dependency-free and CI without Semgrep still passes. (We do
  not hand-roll a Semgrep engine; its pattern language is too large to fake safely.)

## 6. Constraints honored

- **Tiny runtime surface.** Sigma and YARA validation use built-in evaluators (no new
  dependency). Semgrep is optional and shelled out only when present. This matches the
  three-runtime-dependency posture in [SECURITY.md](../../SECURITY.md).
- **Deterministic and offline.** Inputs are captured evidence and local source; no clock, no
  network, no model. Re-running yields identical results, so a validation result is as auditable
  as a finding.
- **Fail closed.** `supported && positive_hit && !negative_hit` is the only path to
  `validated: true`. Every other outcome (`unsupported`, `missed_exploit`, `fired_on_benign`,
  `skipped`) is non-validating and surfaced.
- **Redaction preserved.** Samples are built from already-redacted evidence and written through
  the same `ctx.write()` redaction path; no secrets or PII enter the validation records.
- **Governance unchanged.** Validation touches no target and requests no approval; it is a
  local assurance computation. The kill switch and scope guard are not involved because nothing
  reaches out.

## 7. Data model and artifacts

New record (proposed in `assurance/detect_validate.py`):

```python
@dataclass(frozen=True)
class DetectionValidation:
    finding_id: str
    engine: str            # sigma | semgrep | yara
    rule_ref: str          # path under rules/, as already stored in detection_refs
    validated: bool
    outcome: str           # validated | unsupported | missed_exploit | fired_on_benign | skipped:<why>
    positive_hit: bool
    negative_hit: bool
    note: str = ""
```

- Written under `engagements/<id>/rules/validation/<finding>-<engine>.json` (redacted), beside
  the rules themselves.
- `orchestration/state.Finding` gains an optional `detection_validation: list[dict]` (default
  empty) so `summarize()` can surface per-finding results without reshaping the ledger.
- No change to `detection_refs` (the rule paths stay as they are).

## 8. Scorecard and reporting

- `assurance/scorecard.py`: add `detections_emitted` and `detections_validated` counts to
  `Scorecard` and the history row, plus a `detection_coverage` = validated / emitted. This sits
  next to the existing `verified_fixes` and `coverage_*` fields and gets a run-over-run trend
  for free.
- `cerberus score` prints a line: `detections: M emitted, N validated (N/M)`.
- `cerberus run` output gains the same summary line.
- A new DoD check in [scripts/ci_full_loop.py](../../scripts/ci_full_loop.py):
  `[PASS] every emitted detection validated` (TP on exploit, TN on benign), so the end-to-end
  smoke proves it, not just unit tests.

**Claim upgrade.** Once this lands, the README and site can change "ships Sigma/Semgrep/YARA
detections" to "ships **validated** Sigma/Semgrep/YARA detections, each proven to fire on the
exploit and stay quiet on benign traffic", and the scorecard's board-readable line gains a real
detection-coverage number. This is the point of the whole note: it moves the detections inside
the product's own proof-not-assertion bar.

## 9. Code touchpoints

| File | Change |
|------|--------|
| `src/cerberus_guard/assurance/detect_validate.py` | **new**: minimal Sigma + YARA evaluators, optional Semgrep runner, sample builders, `validate_detections(finding, probe, rules_root)` |
| `src/cerberus_guard/assurance/detections.py` | unchanged (already emits the rules); evaluators import the same technique->template mapping to build positive samples |
| `src/cerberus_guard/teams/orchestrator.py` | in `_assurance_pass()`, after `write_detections()`, call the validator per reportable finding and attach results |
| `src/cerberus_guard/orchestration/state.py` | `Finding` gains `detection_validation: list[dict]` |
| `src/cerberus_guard/teams/orchestrator.py` (`summarize`) | surface per-finding validation in the run summary |
| `src/cerberus_guard/assurance/scorecard.py` | add `detections_emitted` / `detections_validated` / trend |
| `src/cerberus_guard/cli.py` | `cmd_score` / `cmd_run` print the detection line |
| `src/cerberus_guard/teams/probes.py` | expose each probe's benign-baseline request so the validator can build the negative sample deterministically (today the baseline lives inside `confirm()`; lift it to a small `baseline` field or helper) |
| `scripts/ci_full_loop.py` | add the "every emitted detection validated" DoD check |

## 10. The minimal evaluator subset (precise scope)

To keep the built-in evaluators safe and deterministic, they support **only** what our own
templates emit, and treat everything else as `unsupported` (non-validating):

- **Sigma:** a single `selection` plus `condition: selection`, or the one
  `count(field) by field > N` aggregation. Operators: bare equality, `|contains` (list = OR),
  `|re`. Log model: a flat dict of fields (`cs-uri-query`, `cs-uri-stem`, `cs-method`,
  `sc-status`, `prompt`, `src_ip`). No `AND`/`OR` of multiple selections, no timeframes.
- **YARA:** `strings` of literal `$sN = "..."` plus `condition: any of them`. No regex strings,
  no `all of them`, no offsets.

If a future template grows past this subset, the validator reports `unsupported` for that rule
(so we never claim a rule is validated when we did not actually evaluate it), and the subset is
widened deliberately.

## 11. Testing and Definition of Done

- **Unit (`tests/test_detect_validate.py`):** for each template class (sqli, xss, bola, ssrf,
  prompt-injection), assert the emitted rule validates against its TP sample and does not fire on
  its TN sample. Add a deliberately-wrong rule and assert it is reported `missed_exploit` or
  `fired_on_benign` (the validator must be able to fail). Assert `unsupported` for a rule using
  an operator outside the subset. Assert Semgrep returns `skipped: semgrep unavailable` when the
  binary is absent.
- **End-to-end:** extend the existing full-loop test and `ci_full_loop.py` to assert every
  reportable finding has at least one `validated: true` detection, and that the scorecard's
  `detections_validated` equals `detections_emitted` on the clean DoD run.
- **Live path:** extend the live test to assert Sigma/YARA validate against the captured
  evidence while Semgrep is `skipped: no source`.

## 12. Rollout

1. **Phase 1:** built-in Sigma + YARA evaluators, sample builders, per-finding records,
   `summarize()` surfacing. No scorecard/claim change yet.
2. **Phase 2:** optional Semgrep runner (present-only), live-path handling.
3. **Phase 3:** scorecard rollup + trend, `cerberus score` / `run` output, DoD check, and the
   README/site claim upgrade to "validated detections".
4. **Later (optional):** if the Neo4j knowledge-graph extra lands, persist validation results on
   the finding nodes so detection coverage is queryable across engagements.

## 13. Open questions

- **Negative sample for BOLA/authz Sigma.** The access-control Sigma rule is a volumetric
  `count > 50` heuristic, which is a weak signature. Validation will likely mark it
  `unsupported`/weak honestly, which is itself useful signal (it tells us that template needs a
  better field-level signature). Do we (a) accept the honest "unvalidated" result, or (b)
  improve the authz template first so it has a field-level selection we can validate? Leaning
  (a) for phase 1, (b) as a follow-up.
- **Semgrep in CI.** Install `semgrep` in one CI job so Phase 2 is actually exercised there,
  while keeping the default install dependency-free. The `full-loop` job already installs extra
  tooling (`pip-audit` lives in a sibling job), so this is a precedent, not a new pattern.
- **Where live-target evidence comes from.** On the live path the Finder captures the same
  `ProbeSignal.evidence`, so Sigma/YARA samples are available; confirm the redaction leaves
  enough of the payload intact to validate the signature (it should, since the payloads are our
  own benign markers, not secrets).

## 14. Out of scope (restated)

Live C2, Metasploit, `evil-winrm`, persistent interactive exploitation, privilege escalation,
lateral movement, persistence, and agent-spawned offensive containers. If any attacker
technique from such tools is worth covering, it enters Cerberus Guard as **emulated range
content a probe hunts in a disposable copy**, never as a live capability, and its detection is
then validated by this same loop.
