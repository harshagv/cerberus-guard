"""Posture scorecard over time.

Rolls one run into board-readable metrics (open criticals/highs, a single prioritized risk
number, mean-time-to-remediate within the run, and coverage), appends them to an append-only
history, and computes the trend against the previous run so an organization can see posture
improving.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..orchestration.state import FindingStatus

# Statuses that still represent exposure (not yet verified-fixed or accepted/false-positive).
_OPEN = {FindingStatus.PROPOSED, FindingStatus.CONFIRMED, FindingStatus.FIX_PROPOSED}


@dataclass
class Scorecard:
    engagement: str
    at: str
    counts: dict[str, int]
    open_critical: int
    open_high: int
    total_findings: int
    verified_fixes: int
    risk_number: int                 # single prioritized business-risk number (0–100)
    mttr_seconds: float | None       # mean time-to-remediate for fixes verified this run
    coverage_tested: int
    coverage_confirmed: int
    top_risks: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _mttr(findings) -> float | None:
    durations = []
    for f in findings:
        if f.status is FindingStatus.FIX_VERIFIED:
            verified_at = next((h["at"] for h in reversed(f.history)
                                if h.get("to") == "fix_verified" and "at" in h), None)
            if verified_at:
                try:
                    durations.append((dt.datetime.fromisoformat(verified_at) - f.created_at).total_seconds())
                except (ValueError, TypeError):
                    pass
    return round(sum(durations) / len(durations), 3) if durations else None


def build_scorecard(state, scored: dict[str, dict]) -> Scorecard:
    """state: RunState; scored: finding_id -> {"risk": int, "band": str} from severity scoring."""
    findings = state.ledger.findings
    counts: dict[str, int] = {}
    open_crit = open_high = 0
    risks: list[dict] = []
    for f in findings:
        counts[f.status.value] = counts.get(f.status.value, 0) + 1
        s = scored.get(f.id, {})
        band = s.get("band", f.severity)
        if f.status in _OPEN:
            open_crit += band == "critical"
            open_high += band == "high"
        risks.append({"id": f.id, "title": f.title, "technique": f.technique,
                      "risk": s.get("risk", 0), "band": band, "status": f.status.value})
    risks.sort(key=lambda r: -r["risk"])
    # The single number: the highest open risk (what a board should act on first); 0 if none open.
    open_risks = [r["risk"] for r in risks if r["status"] in {s.value for s in _OPEN}]
    risk_number = max(open_risks) if open_risks else 0
    verified = counts.get(FindingStatus.FIX_VERIFIED.value, 0)
    return Scorecard(
        engagement=state.engagement_id, at=dt.datetime.now(dt.UTC).isoformat(),
        counts=counts, open_critical=open_crit, open_high=open_high,
        total_findings=len(findings), verified_fixes=verified, risk_number=risk_number,
        mttr_seconds=_mttr(findings), coverage_tested=len(state.coverage),
        coverage_confirmed=sum(1 for c in state.coverage if c.get("present")),
        top_risks=risks[:10],
    )


@dataclass
class Trend:
    risk_number: int          # negative = improved (risk went down)
    open_critical: int
    open_high: int
    verified_fixes: int
    direction: str            # improving | flat | regressing

    def to_dict(self) -> dict:
        return asdict(self)


def history_path(engagement_dir: Path | str) -> Path:
    return Path(engagement_dir) / "scorecard" / "history.jsonl"


def append_history(engagement_dir: Path | str, card: Scorecard) -> Path:
    path = history_path(engagement_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as fh:
        fh.write(json.dumps(card.to_dict()) + "\n")
    return path


def load_history(engagement_dir: Path | str) -> list[dict]:
    path = history_path(engagement_dir)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def trend(engagement_dir: Path | str) -> Trend | None:
    hist = load_history(engagement_dir)
    if len(hist) < 2:
        return None
    cur, prev = hist[-1], hist[-2]
    d_risk = cur["risk_number"] - prev["risk_number"]
    d_crit = cur["open_critical"] - prev["open_critical"]
    d_high = cur["open_high"] - prev["open_high"]
    if d_risk < 0 or d_crit < 0 or d_high < 0:
        direction = "improving"
    elif d_risk > 0 or d_crit > 0 or d_high > 0:
        direction = "regressing"
    else:
        direction = "flat"
    return Trend(risk_number=d_risk, open_critical=d_crit, open_high=d_high,
                 verified_fixes=cur["verified_fixes"] - prev["verified_fixes"], direction=direction)
