"""Data models for the research engine.

Everything the engine ingests must be cited (carry a source URL), so every pattern the
platform learns can be traced back to a disclosed report, advisory, or standard. Items
without a citation are dropped at ingest — that is a hard requirement, not a warning.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass, field
from enum import Enum


class ItemKind(str, Enum):
    CVE = "cve"
    ADVISORY = "advisory"
    REPORT = "report"       # disclosed vulnerability report
    TECHNIQUE = "technique"  # ATT&CK or similar


@dataclass(frozen=True)
class RawItem:
    id: str
    source: str             # which source produced it (e.g. "file:feeds/2026-12.json")
    kind: ItemKind
    title: str
    url: str                # the citation; required
    summary: str = ""
    published: str | None = None        # ISO date
    technique_hint: str | None = None   # dotted technique id, if the source suggests one
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["kind"] = self.kind.value
        return d


class CandidateStatus(str, Enum):
    DRAFT = "draft"
    VALIDATED = "validated"       # reproduced in the range
    QUARANTINED = "quarantined"   # did not reproduce, or cannot be trusted yet


@dataclass
class Candidate:
    """A synthesized, not-yet-trusted skill drafted from clustered raw items."""

    id: str                       # the skill id it would become, e.g. "web.new-pattern"
    layer: str                    # think | hunt | perimeter | cloud | llm | ...
    title: str
    summary: str
    technique: str                # representative dotted technique
    keywords: list[str]
    references: list[dict]        # [{title, url, note}]
    body: str
    source_ids: list[str]
    status: CandidateStatus = CandidateStatus.DRAFT
    notes: str = ""
    created_at: str = field(default_factory=lambda: dt.datetime.now(dt.UTC).isoformat())

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d
