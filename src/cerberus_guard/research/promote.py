"""Promote: merge validated candidates into the live skill library.

Promotion is a human-reviewed step by design — this module performs the merge, but the engine
only calls it when the operator passes `--promote`. A candidate is written as a real
`skills/<layer>/<id>/SKILL.md` only if it is VALIDATED and no curated skill already owns that
id (curated skills are never overwritten). Everything else is written to a quarantine
directory with the reason, so an analyst can review and hand-promote.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from ..skills.loader import load_skills
from .schema import Candidate, CandidateStatus


def _frontmatter(candidate: Candidate) -> str:
    meta = {
        "id": candidate.id,
        "layer": candidate.layer,
        "title": candidate.title,
        "summary": candidate.summary,
        "audience": ["finder"],
        "triggers": {"techniques": [candidate.technique],
                     "keywords": candidate.keywords or [candidate.id]},
        "references": [{"title": r["title"], "url": r["url"]} for r in candidate.references],
    }
    return yaml.safe_dump(meta, sort_keys=False).strip()


def to_skill_markdown(candidate: Candidate) -> str:
    return f"---\n{_frontmatter(candidate)}\n---\n{candidate.body}\n"


def _existing_ids(skills_root: Path) -> set[str]:
    if not skills_root.exists():
        return set()
    try:
        return {s.id for s in load_skills(skills_root)}
    except Exception:
        # A malformed library should not silently let a new skill overwrite; be conservative.
        return {p.parent.name for p in skills_root.rglob("SKILL.md")}


def promote(candidates: list[Candidate], *, skills_root: Path | str,
            quarantine_dir: Path | str) -> tuple[list[Candidate], list[Candidate]]:
    """Returns (promoted, quarantined)."""
    skills_root = Path(skills_root)
    quarantine = Path(quarantine_dir)
    quarantine.mkdir(parents=True, exist_ok=True)
    existing = _existing_ids(skills_root)

    promoted: list[Candidate] = []
    quarantined: list[Candidate] = []
    for c in candidates:
        if c.status is not CandidateStatus.VALIDATED:
            _quarantine(c, quarantine)
            quarantined.append(c)
            continue
        if c.id in existing:
            c.status = CandidateStatus.QUARANTINED
            c.notes = "a curated skill already owns this id; left for analyst review"
            _quarantine(c, quarantine)
            quarantined.append(c)
            continue
        dest = skills_root / c.layer / c.id / "SKILL.md"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(to_skill_markdown(c))
        existing.add(c.id)
        promoted.append(c)
    return promoted, quarantined


def _quarantine(c: Candidate, quarantine: Path) -> None:
    (quarantine / f"{c.id}.md").write_text(
        f"<!-- quarantined: {c.notes or c.status.value} -->\n" + to_skill_markdown(c))
