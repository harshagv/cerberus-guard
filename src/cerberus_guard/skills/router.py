"""Topic-based skill router.

Reproduces Claude Code's "describe what you are testing and the right skill loads"
behaviour on any model: given a free-text context and optional structured hints
(technique id, asset type, team), score every skill and return the best matches.

Scoring is deterministic and explainable (every match records why it fired), so a run's
skill selection is auditable. It is intentionally simple — keyword and glob matching, no
embeddings — so it has no extra dependencies and behaves identically offline.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from .schema import Skill

_WORD = re.compile(r"[a-z0-9]+(?:[./+-][a-z0-9]+)*")

# Weights: an explicit technique match is strongest, then asset type, then keywords.
W_TECHNIQUE = 10.0
W_ASSET = 3.0
W_KEYWORD = 2.0
W_TITLE = 1.0


def _tokens(text: str) -> set[str]:
    return set(_WORD.findall(text.lower()))


@dataclass(frozen=True)
class Match:
    skill: Skill
    score: float
    reasons: tuple[str, ...]


@dataclass
class RouteQuery:
    text: str = ""
    technique: str | None = None
    asset_type: str | None = None
    team: str | None = None
    layers: tuple[str, ...] = ()  # restrict to these layers if set


class SkillRouter:
    def __init__(self, skills: list[Skill]):
        self.skills = skills

    def _score(self, skill: Skill, query: RouteQuery, tokens: set[str]) -> Match | None:
        m = skill.meta
        if query.layers and m.layer.value not in query.layers:
            return None
        if query.team and m.audience and query.team not in m.audience:
            return None

        score = 0.0
        reasons: list[str] = []

        if query.technique:
            tech = query.technique.lower()
            hits = [g for g in m.triggers.techniques if fnmatchcase(tech, g) or fnmatchcase(g, tech)]
            if hits:
                score += W_TECHNIQUE
                reasons.append(f"technique {tech!r} ~ {hits[0]!r}")
            elif m.triggers.techniques:
                # A skill that declares techniques but matches none is probably off-topic.
                return None

        if query.asset_type and query.asset_type in m.triggers.asset_types:
            score += W_ASSET
            reasons.append(f"asset_type {query.asset_type!r}")

        kw_hits = sorted(k for k in m.triggers.keywords if _tokens(k) <= tokens)
        if kw_hits:
            score += W_KEYWORD * len(kw_hits)
            reasons.append("keywords: " + ", ".join(kw_hits[:5]))

        title_hits = _tokens(m.title) & tokens
        if title_hits:
            score += W_TITLE
            reasons.append("title: " + ", ".join(sorted(title_hits)[:5]))

        if score <= 0:
            return None
        return Match(skill=skill, score=score, reasons=tuple(reasons))

    def match(self, query: RouteQuery, limit: int = 5) -> list[Match]:
        tokens = _tokens(query.text)
        scored = [m for s in self.skills if (m := self._score(s, query, tokens))]
        scored.sort(key=lambda m: (-m.score, m.skill.id))
        return scored[:limit]

    def match_text(self, text: str, **kw) -> list[Match]:
        return self.match(RouteQuery(text=text, **{k: v for k, v in kw.items() if k != "limit"}),
                           limit=kw.get("limit", 5))
