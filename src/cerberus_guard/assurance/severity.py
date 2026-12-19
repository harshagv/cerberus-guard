"""Business-impact severity: one board-readable risk number per finding.

Blends a technical base severity (a CVSS-style band) with a VRT-style class priority, the
criticality of the affected asset, and an exploitability factor — rather than reporting a
wall of raw CVSS scores. Deterministic and explainable: every score carries the factors that
produced it.
"""

from __future__ import annotations

from dataclasses import dataclass

# Technical base by declared severity band (CVSS-style 0–100).
_BASE = {"info": 5, "low": 20, "medium": 45, "high": 75, "critical": 92}

# VRT-style priority by technique class (prefix match): how much the class usually matters.
_CLASS_WEIGHT = {
    "web.injection": 1.15,
    "web.access-control": 1.10,
    "web.ssrf": 1.10,
    "perimeter": 1.15,
    "cloud.iam": 1.15,
    "llm.prompt-injection": 1.05,
    "web.xss": 1.0,
}

# Asset criticality multiplier.
_CRIT = {"low": 0.8, "medium": 1.0, "high": 1.15, "crown_jewel": 1.3}

BANDS = (("critical", 85), ("high", 65), ("medium", 40), ("low", 15), ("info", 0))


def band_for(score: float) -> str:
    for name, floor in BANDS:
        if score >= floor:
            return name
    return "info"


def _class_weight(technique: str) -> float:
    best = 1.0
    for prefix, w in _CLASS_WEIGHT.items():
        if technique == prefix or technique.startswith(prefix + "."):
            best = max(best, w)
    return best


@dataclass(frozen=True)
class RiskScore:
    score: int                 # 0–100 business risk
    band: str                  # info | low | medium | high | critical
    base: int
    class_weight: float
    criticality: str
    criticality_factor: float
    exploitability: float
    factors: dict

    def explain(self) -> str:
        return (f"base {self.base} × class {self.class_weight} × asset {self.criticality_factor} "
                f"({self.criticality}) × exploitability {self.exploitability} = {self.score} ({self.band})")


def score_finding(*, severity: str, technique: str, asset_criticality: str = "medium",
                  pre_auth: bool = True, reproducible: bool = True) -> RiskScore:
    base = _BASE.get(severity, 45)
    cw = _class_weight(technique)
    cf = _CRIT.get(asset_criticality, 1.0)
    # Exploitability: a reliable, pre-auth, deterministically-reproducible issue is worth more.
    expl = 1.0
    expl *= 1.1 if pre_auth else 0.85
    expl *= 1.0 if reproducible else 0.7
    raw = min(100.0, base * cw * cf * expl)
    score = int(round(raw))
    return RiskScore(score=score, band=band_for(score), base=base, class_weight=round(cw, 3),
                     criticality=asset_criticality, criticality_factor=cf,
                     exploitability=round(expl, 3),
                     factors={"pre_auth": pre_auth, "reproducible": reproducible})
