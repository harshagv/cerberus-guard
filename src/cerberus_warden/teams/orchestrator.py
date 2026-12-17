"""The orchestrator: run the three-team loop against an emulator range, under the control
plane, and write an evidence pack to the engagement folder.

This is the one command behind `cerberus run`. It:
  1. opens the engagement (verifies signed, current authorization),
  2. brings the range up (loopback only, by default),
  3. checks the range is in the signed scope,
  4. runs emulate → find → fix → retest → score with the shared ledger,
  5. writes findings / evidence / fixes / a run summary, and tears the range down.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import emulator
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
            "status": f.status.value, "fix_verified": f.status is FindingStatus.FIX_VERIFIED,
            "attack_techniques": f.attack_techniques,
            "evidence": f.evidence_refs, "fixes": f.fix_refs, "detections": f.detection_refs,
        })
    return {
        "engagement": state.engagement_id, "iterations": state.iteration,
        "counts": counts, "findings": findings, "trace": state.notes,
    }


def run_engagement(
    engagement_dir: Path | str,
    range_id: str = "web",
    *,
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

        summary = summarize(state)
        ctx.write("reports", "run-summary", summary)
        cp.close()
        return RunResult(state, summary, handle.status)
    finally:
        if not keep_range:
            emulator.down(range_id, runtime_root=runtime_root)
