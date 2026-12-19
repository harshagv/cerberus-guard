"""Validate: a candidate is trusted only if it (a) is well-formed as a skill, (b) is cited,
and (c) reproduces in a range.

Reproduction is the point of the whole platform's authorization-first stance: we do not add a
technique to the live library on the strength of a blog post — we reproduce it against a
disposable vulnerable build first. The reproduction check is injected so the engine stays
deterministic and offline in tests; the default check ties a candidate to the Test-Suite's
probe registry — i.e. "we have a probe that reproduces this technique family against a
bundled range". A richer check would stand a range up and run the probe live.
"""

from __future__ import annotations

from typing import Callable

from .schema import Candidate, CandidateStatus

ReproCheck = Callable[[Candidate], bool]


def probe_backed_check(candidate: Candidate) -> bool:
    """Default: does the Test-Suite have a probe whose technique matches this candidate's
    family? If so, the platform can reproduce the class deterministically in a range."""
    from ..teams.probes import REGISTRY

    fam = candidate.technique.split(".")
    for probes in REGISTRY.values():
        for probe in probes:
            pt = probe.technique.split(".")
            # family match: candidate web.injection matches probe web.injection.sqli.boolean
            if pt[: len(fam)] == fam or fam[: len(pt)] == pt:
                return True
    return False


def _well_formed(candidate: Candidate) -> tuple[bool, str]:
    from ..skills.schema import SkillMeta

    if not candidate.references:
        return False, "no citation"
    meta = {
        "id": candidate.id,
        "title": candidate.title,
        "summary": candidate.summary,
        "layer": candidate.layer,
        "audience": ["finder"],
        "triggers": {"techniques": [candidate.technique], "keywords": candidate.keywords or [candidate.id]},
        "references": [{"title": r["title"], "url": r["url"]} for r in candidate.references],
    }
    try:
        SkillMeta.model_validate(meta)
    except Exception as exc:  # pydantic ValidationError or similar
        return False, f"schema: {type(exc).__name__}"
    return True, "ok"


def validate(candidate: Candidate, repro_check: ReproCheck = probe_backed_check) -> Candidate:
    ok, why = _well_formed(candidate)
    if not ok:
        candidate.status = CandidateStatus.QUARANTINED
        candidate.notes = f"malformed: {why}"
        return candidate
    if not repro_check(candidate):
        candidate.status = CandidateStatus.QUARANTINED
        candidate.notes = "did not reproduce in a range; no backing probe for this technique"
        return candidate
    candidate.status = CandidateStatus.VALIDATED
    candidate.notes = "reproduced; eligible for human promotion"
    return candidate


def validate_all(candidates: list[Candidate], repro_check: ReproCheck = probe_backed_check) -> list[Candidate]:
    return [validate(c, repro_check) for c in candidates]
