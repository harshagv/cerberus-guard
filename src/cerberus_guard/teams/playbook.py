"""Playbook strategy: the three teams driven by the Test-Suite's validated probe suite.

Deterministic and offline — no model required — so the full emulate → find → fix → retest
→ score loop runs on a bare Python install. The model-driven strategy (agent.py) plugs into
the same team-node seam for intelligent hunting.

  Test-Suite team  — owns the suite; verifies the range is in scope; readies the loop.
  Finder team      — runs each probe (recon→exploit), records confirmed findings + evidence.
  Fixer team       — authors a fix + detections, deploys the fix to the emulated copy.
  retest (code)    — re-runs each probe; a fix is accepted ONLY when its probe stops firing.
"""

from __future__ import annotations

from ..assurance import gate
from ..assurance.severity import score_finding
from ..governance import Action, Impact, ScopeViolation
from ..governance.errors import ApprovalDenied, KillSwitchEngaged
from ..orchestration.state import Finding, FindingStatus, Phase, RunState
from .context import TeamContext


def _existing_by_probe(state: RunState) -> dict[str, Finding]:
    return {f.repro_id: f for f in state.ledger.findings if f.repro_id}


def make_nodes(ctx: TeamContext):
    def suite(state: RunState) -> RunState:
        # Verify the base URL is in scope before anything touches it (fail closed).
        probe = ctx.probes[0] if ctx.probes else None
        if probe is not None:
            action = Action(
                tool="http.request", target=ctx.base_url, technique=probe.technique,
                impact=Impact.PASSIVE, team="suite", description="scope preflight")
            if ctx.live:
                # A live asset needs explicit human LIVE_PROMOTION approval. Force that gate up
                # front (it is cached per asset for the rest of the run) and stop cleanly if it
                # is refused, so the loop never fires a probe at an unapproved live target.
                try:
                    decision = ctx.control_plane.execute(action, lambda d: d)
                except (ApprovalDenied, ScopeViolation, KillSwitchEngaged) as exc:
                    state.phase = Phase.DONE
                    state.note(f"[suite] live target {ctx.range_id} NOT cleared: {exc}")
                    state.emulator_ready = False
                    return state
            else:
                decision = ctx.control_plane.check(action)
                if not decision.allowed:
                    state.phase = Phase.DONE
                    state.note(f"[suite] range {ctx.range_id} is NOT in scope: {decision.reason}")
                    state.emulator_ready = False
                    return state
        state.emulator_ready = True
        state.phase = Phase.FIND
        where = "live target" if ctx.live else "range"
        state.note(f"[suite] {where} {ctx.range_id} ready; {len(ctx.probes)} probes in the suite")
        return state

    def find(state: RunState) -> RunState:
        # If the suite preflight did not clear (out of scope, or live approval refused), run no
        # probes: just advance so the loop can finish cleanly.
        if not state.emulator_ready:
            state.note("[find] target not cleared; no probes run")
            state.phase = Phase.FIX
            return state
        tool = ctx.tool("finder")
        seen = _existing_by_probe(state)
        criticality = ctx.asset_criticality()
        for probe in ctx.probes:
            if probe.id in seen:
                continue
            try:
                signal = probe.confirm(tool)
            except (ScopeViolation, ApprovalDenied) as exc:
                state.note(f"[find] {probe.id} blocked by control plane: {exc}")
                continue
            state.coverage.append({"technique": probe.technique, "present": signal.present})
            if not signal.present:
                state.note(f"[find] {probe.id}: hypothesis refuted (coverage recorded)")
                continue

            # Reproducibility for the gate: re-run the exact probe (deterministic harness).
            reconfirmed = probe.confirm(tool).present
            risk = score_finding(severity=probe.severity, technique=probe.technique,
                                 asset_criticality=criticality, reproducible=reconfirmed)
            result = gate.evaluate(gate.GateInput(
                technique=probe.technique, severity=probe.severity, reconfirmed=reconfirmed,
                controlled_signal=True, in_scope=True, evidence_count=len(signal.evidence),
                duplicate=False, already_handled=False))
            ev = ctx.write("evidence", f"{probe.id}-find", {
                "probe": probe.id, "hypothesis": probe.hypothesis, "signal": signal.detail,
                "evidence": signal.evidence, "risk": risk.explain(),
                "gate": {"passed": result.passed, "answers": result.answers}})
            f = Finding(title=probe.title, technique=probe.technique, asset_id=ctx.range_id,
                        severity=probe.severity, risk_score=risk.score, risk_band=risk.band,
                        hypothesis=probe.hypothesis, evidence_refs=[ev], repro_id=probe.id,
                        attack_techniques=list(probe.attack_techniques))
            state.ledger.add(f)
            if result.false_positive:
                f.transition(FindingStatus.FALSE_POSITIVE, "gate: did not reproduce / signal unreliable")
                state.note(f"[find] {probe.id}: FALSE POSITIVE")
            elif result.passed:
                f.transition(FindingStatus.CONFIRMED, f"7-question gate passed; risk {risk.band} ({risk.score})")
                state.note(f"[find] {probe.id}: CONFIRMED risk={risk.band}({risk.score})")
            else:
                state.note(f"[find] {probe.id}: gate held ({', '.join(result.failed_questions)})")
        state.phase = Phase.FIX
        return state

    def fix(state: RunState) -> RunState:
        tool = ctx.tool("fixer")
        by_probe = {p.id: p for p in ctx.probes}
        for finding in state.ledger.by_status(FindingStatus.CONFIRMED):
            probe = by_probe.get(finding.repro_id)
            if probe is None:
                continue
            fix_ref = ctx.write("fixes", f"{probe.id}-fix", {
                "finding": finding.id, "remediation": probe.remediation,
                "fix_technique": probe.fix_technique, "detections": list(probe.detections),
                "deployed": not ctx.live})
            if ctx.live:
                # We do not control a live target, so we never deploy a patch to it: record the
                # remediation guidance + detections and leave the finding open (CONFIRMED). The
                # owner applies and re-tests the fix on their side.
                finding.fix_refs.append(fix_ref)
                finding.detection_refs = list(probe.detections)
                finding.transition(FindingStatus.CONFIRMED,
                                   "remediation recommended (not deployed: live target)")
                state.note(f"[fix] {probe.id}: remediation recommended (live target, not deployed)")
                continue
            # Emulator: deploy the fix to the disposable copy (range-management action, scope-gated).
            try:
                tool.post("/_admin/harden", technique="remediate.deploy", impact=Impact.ACTIVE_SAFE,
                          json_body={"technique": probe.fix_technique},
                          description=f"deploy fix for {probe.id} to the emulated copy")
            except ScopeViolation as exc:
                finding.transition(FindingStatus.CONFIRMED, f"fix deploy blocked by scope: {exc}")
                continue
            finding.fix_refs.append(fix_ref)
            finding.detection_refs = list(probe.detections)
            finding.transition(FindingStatus.FIX_PROPOSED, "fix deployed to emulated copy")
            state.note(f"[fix] {probe.id}: fix deployed, awaiting re-test")
        state.phase = Phase.RETEST
        return state

    def retest(state: RunState) -> RunState:
        tool = ctx.tool("suite")
        by_probe = {p.id: p for p in ctx.probes}
        for finding in state.ledger.by_status(FindingStatus.FIX_PROPOSED):
            probe = by_probe.get(finding.repro_id)
            if probe is None:
                continue
            signal = probe.confirm(tool)   # the exact same code path used to find it
            if signal.present:
                finding.history.append({"to": "fix_proposed", "note": "retest: signal STILL present"})
                state.note(f"[retest] {probe.id}: fix NOT verified (signal still present)")
            else:
                finding.transition(FindingStatus.FIX_VERIFIED, "retest: signal gone, fix accepted")
                state.note(f"[retest] {probe.id}: FIX VERIFIED")
        state.phase = Phase.SCORE
        return state

    def score(state: RunState) -> RunState:
        # Phase 4 formalizes the scorecard; here we record a simple tally.
        counts: dict[str, int] = {}
        for f in state.ledger.findings:
            counts[f.status.value] = counts.get(f.status.value, 0) + 1
        state.note(f"[score] {counts}")
        state.phase = Phase.SCORE
        return state

    return {"emulate": suite, "find": find, "fix": fix, "retest": retest, "score": score}
