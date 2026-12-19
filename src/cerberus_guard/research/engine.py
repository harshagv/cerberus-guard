"""The research cycle: ingest -> synthesize -> validate -> (promote) -> digest.

This is a subsystem that feeds the Test-Suite team, not a fourth team: it produces cited,
range-validated skills the suite can later turn into probes. Promotion into the live library
is gated on an explicit flag so a human stays in the loop.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import digest as digest_mod
from . import ingest as ingest_mod
from . import promote as promote_mod
from . import synthesize as synth_mod
from . import validate as validate_mod
from .ingest import Source
from .schema import Candidate, RawItem
from .validate import ReproCheck, probe_backed_check


@dataclass
class ResearchPaths:
    """Where the engine reads and writes. Defaults sit under a research root."""

    root: Path
    skills_root: Path

    @property
    def knowledge_base(self) -> Path:
        return self.root / "knowledge-base"

    @property
    def quarantine(self) -> Path:
        return self.root / "quarantine"

    @property
    def digests(self) -> Path:
        return self.root / "digests"

    @classmethod
    def under(cls, root: Path | str, skills_root: Path | str) -> "ResearchPaths":
        return cls(root=Path(root), skills_root=Path(skills_root))


@dataclass
class CycleResult:
    ingested: list[RawItem] = field(default_factory=list)
    candidates: list[Candidate] = field(default_factory=list)
    promoted: list[Candidate] = field(default_factory=list)
    quarantined: list[Candidate] = field(default_factory=list)
    digest_path: Path | None = None
    dry_run: bool = True

    def summary(self) -> dict:
        return {
            "ingested": len(self.ingested),
            "candidates": len(self.candidates),
            "promoted": [c.id for c in self.promoted],
            "quarantined": [{"id": c.id, "reason": c.notes} for c in self.quarantined],
            "digest": str(self.digest_path) if self.digest_path else None,
            "dry_run": self.dry_run,
        }


def run_cycle(sources: list[Source], paths: ResearchPaths, *, promote: bool = False,
              repro_check: ReproCheck = probe_backed_check) -> CycleResult:
    items = ingest_mod.ingest(sources, paths.knowledge_base)
    candidates = validate_mod.validate_all(synth_mod.synthesize(items), repro_check)

    if promote:
        promoted, quarantined = promote_mod.promote(
            candidates, skills_root=paths.skills_root, quarantine_dir=paths.quarantine)
    else:
        # Dry run: nothing merged; validated candidates are proposals, the rest quarantined.
        from .schema import CandidateStatus
        promoted = []
        quarantined = list(candidates)
        for c in candidates:
            if c.status is CandidateStatus.VALIDATED:
                c.notes = "validated; awaiting --promote (human review)"

    content = digest_mod.render(items, promoted,
                                [c for c in candidates if c not in promoted],
                                dry_run=not promote)
    digest_path = digest_mod.write(paths.digests, content)
    return CycleResult(ingested=items, candidates=candidates, promoted=promoted,
                       quarantined=quarantined, digest_path=digest_path, dry_run=not promote)
