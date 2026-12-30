"""The orchestrator: run the three-team loop under the control plane and write an evidence
pack to the engagement folder.

This is the one command behind `cerberus run`. Against an emulator range it:
  1. opens the engagement (verifies signed, current authorization),
  2. brings the range up (loopback only, by default),
  3. checks the range is in the signed scope,
  4. runs emulate → find → fix → retest → score with the shared ledger,
  5. writes findings / evidence / fixes / a run summary, and tears the range down.

Against a real in-scope `live` asset (`live_asset_id`, see `_run_live`) it stands up no range:
the Finder confirms vulnerabilities on the target, the Fixer records remediation guidance +
detections but never deploys to a system we do not control, and nothing is re-tested or
auto-closed. A live asset is gated by the human LIVE_PROMOTION approval (default: denied).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import emulator
from ..assurance import attack, chaingraph, scorecard as scorecard_mod
from ..assurance.detect_validate import validate_detections
from ..assurance.detections import write_detections
from ..governance import ControlPlane
from ..governance.approvals import Approver
from ..governance.guard import Resolver, system_resolver
from ..governance.signing import TrustStore
from ..orchestration import RunState, build_loop
from ..orchestration.state import FindingStatus
from .context import TeamContext
from .playbook import make_nodes
from .probes import probes_for


@dataclass
class RunResult:
    state: RunState
    summary: dict
    range_status: str


def _base_url(handle) -> str | None:
    for a in handle.assets:
        if a.get("type") == "url":
            return a["value"]
    return None


def summarize(state: RunState) -> dict[str, Any]:
    counts: dict[str, int] = {}
    findings = []
    for f in state.ledger.findings:
        counts[f.status.value] = counts.get(f.status.value, 0) + 1
        findings.append({
            "id": f.id, "title": f.title, "technique": f.technique, "severity": f.severity,
            "risk_score": f.risk_score, "risk_band": f.risk_band,
            "status": f.status.value, "fix_verified": f.status is FindingStatus.FIX_VERIFIED,
            "attack_techniques": f.attack_techniques, "detections": f.detection_refs,
            "detection_validation": f.detection_validation,
            "evidence": f.evidence_refs, "fixes": f.fix_refs,
        })
    return {
        "engagement": state.engagement_id, "iterations": state.iteration,
        "counts": counts, "findings": findings, "trace": state.notes,
    }


def _assurance_pass(state: RunState, ctx: TeamContext) -> dict[str, Any]:
    """Post-loop assurance + scoring: ATT&CK/D3FEND rollup, attack-chain graph, detection
    emission, and the posture scorecard (with run-over-run trend)."""
    reportable = [f for f in state.ledger.findings
                  if f.status in (FindingStatus.CONFIRMED, FindingStatus.FIX_PROPOSED,
                                  FindingStatus.FIX_VERIFIED)]

    # Detection engineering by default: emit Sigma/Semgrep/YARA per reportable finding, then
    # prove each emitted rule fires on the exploit and stays quiet on benign traffic.
    by_probe = {p.id: p for p in ctx.probes}
    val_validated = val_total = 0
    for f in reportable:
        paths = write_detections(f.id, f.technique, f.title, ctx.engagement_dir / "rules")
        f.detection_refs = [str(Path(p).relative_to(ctx.engagement_dir)) for p in paths]

        probe = by_probe.get(f.repro_id)
        vals = validate_detections(f.id, f.technique, f.title,
                                   probe.detection_sample if probe else None)
        f.detection_validation = [v.to_dict() for v in vals]
        val_validated += sum(1 for v in vals if v.validated)
        val_total += len(vals)
        ctx.write("rules/validation", f.id, {
            "finding": f.id, "technique": f.technique,
            "validated": sum(1 for v in vals if v.validated), "total": len(vals),
            "validations": f.detection_validation,
        })

    roll = attack.rollup(reportable, state.coverage)

    scope_assets = {a.id: a.criticality.value for a in ctx.control_plane.engagement.manifest.assets.in_scope}
    scope_assets.setdefault(ctx.range_id, ctx.asset_criticality())
    graph = chaingraph.from_findings(reportable, scope_assets)

    scored = {f.id: {"risk": f.risk_score or 0, "band": f.risk_band or "info"} for f in state.ledger.findings}
    card = scorecard_mod.build_scorecard(state, scored)
    scorecard_mod.append_history(ctx.engagement_dir, card)
    tr = scorecard_mod.trend(ctx.engagement_dir)

    return {
        "attack": {"techniques": roll.attack, "d3fend": roll.d3fend,
                   "coverage_tested": roll.techniques_tested, "coverage_confirmed": roll.techniques_confirmed},
        "attack_chains": [c.summary() for c in graph.chains()[:10]],
        "critical_chains": [c.summary() for c in graph.critical_chains()],
        "scorecard": card.to_dict(),
        "trend": tr.to_dict() if tr else None,
        "detection_validation": {"validated": val_validated, "total": val_total},
    }


def _finish(cp: ControlPlane, ctx: TeamContext, state: RunState, status: str, *, mode: str) -> RunResult:
    """Post-loop assurance + scoring + evidence pack, shared by the emulator and live paths."""
    summary = summarize(state)
    summary["mode"] = mode
    summary["assurance"] = _assurance_pass(state, ctx)
    # re-summarize so detection refs populated during the assurance pass are included
    summary["findings"] = summarize(state)["findings"]
    ctx.write("reports", "run-summary", summary)
    cp.close()
    return RunResult(state, summary, status)


def _run_live(
    cp: ControlPlane,
    engagement_dir: Path,
    asset_id: str,
    *,
    suite_id: str,
) -> RunResult:
    """Run the three teams against a real in-scope `live` asset — no emulator range.

    The live asset needs explicit LIVE_PROMOTION approval (forced in the suite preflight), and
    the Fixer never deploys to it: findings are confirmed and remediation is recommended, but
    nothing is re-tested or auto-closed on a system we do not control. One authorized pass.
    """
    from ..governance.scope import AssetType, Environment

    asset = cp.engagement.manifest.asset(asset_id)
    if asset is None:
        msg = f"no in-scope asset with id {asset_id!r}"
    elif asset.environment is not Environment.LIVE:
        msg = f"asset {asset_id!r} is {asset.environment.value}, not live; use --range for emulator ranges"
    elif asset.type is not AssetType.URL:
        msg = f"live asset {asset_id!r} is a {asset.type.value} asset; the team loop needs a url asset"
    else:
        msg = None
    if msg is not None:
        cp.audit.append("run.live_rejected", asset=asset_id, message=msg)
        cp.close()
        return RunResult(RunState(engagement_id=cp.engagement.id), {"error": msg, "mode": "live"}, "live-rejected")

    ctx = TeamContext(cp, asset.id, asset.value, probes_for(suite_id), engagement_dir, live=True)
    nodes = make_nodes(ctx)
    loop = build_loop(emulate=nodes["emulate"], find=nodes["find"], fix=nodes["fix"],
                      retest_node=nodes["retest"], score=nodes["score"])
    # One pass: there is no deploy-and-retest cycle on a live target, so looping buys nothing.
    state = loop.invoke(RunState(engagement_id=cp.engagement.id, max_iterations=1))
    status = "live" if state.emulator_ready else "not-approved"
    return _finish(cp, ctx, state, status, mode="live")


def run_engagement(
    engagement_dir: Path | str,
    range_id: str = "web",
    *,
    live_asset_id: str | None = None,
    trust: TrustStore | None = None,
    approver: Approver | None = None,
    resolver: Resolver = system_resolver,
    max_iterations: int = 3,
    port: int | None = None,
    keep_range: bool = False,
    library_root: Path | str | None = None,
    runtime_root: Path | str | None = None,
) -> RunResult:
    engagement_dir = Path(engagement_dir)
    cp = ControlPlane.open(engagement_dir, trust=trust, approver=approver, resolver=resolver)
    if live_asset_id is not None:
        # Live target: no emulator range, approval-gated, find-and-recommend only.
        try:
            return _run_live(cp, engagement_dir, live_asset_id, suite_id=range_id)
        except BaseException:
            cp.close()
            raise
    handle = emulator.up(range_id, port=port, library_root=library_root, runtime_root=runtime_root)
    try:
        if handle.status != "running":
            cp.audit.append("run.range_failed", range_id=range_id, message=handle.message)
            cp.close()
            return RunResult(RunState(engagement_id=cp.engagement.id), {"error": handle.message}, handle.status)

        base_url = _base_url(handle)
        if base_url is None:
            raise RuntimeError(f"range {range_id!r} exposes no URL asset to test")

        ctx = TeamContext(cp, range_id, base_url, probes_for(range_id), engagement_dir)
        nodes = make_nodes(ctx)
        loop = build_loop(emulate=nodes["emulate"], find=nodes["find"], fix=nodes["fix"],
                          retest_node=nodes["retest"], score=nodes["score"])
        state = loop.invoke(RunState(engagement_id=cp.engagement.id, max_iterations=max_iterations))
        return _finish(cp, ctx, state, handle.status, mode="emulator")
    finally:
        if not keep_range:
            emulator.down(range_id, runtime_root=runtime_root)
