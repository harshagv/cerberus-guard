"""Assurance + scoring: the false-positive / 7-Question gate, business-impact severity,
ATT&CK/D3FEND mapping, the attack-chain graph, detection emitters, and the posture
scorecard. All deterministic and offline."""

from . import attack, chaingraph, detections, gate, scorecard, severity
from .attack import CoverageRollup, attack_name, defenses_for, rollup
from .chaingraph import Chain, ChainGraph, from_findings
from .detections import Detection, emit_for_finding, write_detections
from .gate import GateInput, GateResult, evaluate
from .scorecard import Scorecard, Trend, append_history, build_scorecard, load_history, trend
from .severity import RiskScore, score_finding

__all__ = [
    "Chain", "ChainGraph", "CoverageRollup", "Detection", "GateInput", "GateResult", "RiskScore",
    "Scorecard", "Trend", "append_history", "attack", "attack_name", "build_scorecard", "chaingraph",
    "defenses_for", "detections", "emit_for_finding", "evaluate", "from_findings", "gate",
    "load_history", "rollup", "score_finding", "scorecard", "severity", "trend", "write_detections",
]
