"""Shared state for one orchestration run: the findings ledger and loop bookkeeping.

The ledger is the single artifact the three teams share (Finder appends, Fixer updates,
Test-Suite re-tests). Phase 1 defines its shape; Phase 3 fills in the agent logic that
writes to it and Phase 4 adds scoring.
"""

from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Phase(str, Enum):
    EMULATE = "emulate"
    FIND = "find"
    FIX = "fix"
    RETEST = "retest"
    SCORE = "score"
    DONE = "done"


class FindingStatus(str, Enum):
    PROPOSED = "proposed"      # finder has a hypothesis + evidence, not yet validated
    CONFIRMED = "confirmed"    # passed the validation gate with a deterministic repro
    FALSE_POSITIVE = "false_positive"
    FIX_PROPOSED = "fix_proposed"
    FIX_VERIFIED = "fix_verified"  # the repro now fails against the fix
    ACCEPTED_RISK = "accepted_risk"


@dataclass
class Finding:
    title: str
    technique: str
    asset_id: str
    status: FindingStatus = FindingStatus.PROPOSED
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    severity: str | None = None
    risk_score: int | None = None     # business-impact score (0–100), set by assurance
    risk_band: str | None = None
    hypothesis: str = ""
    evidence_refs: list[str] = field(default_factory=list)
    repro_id: str | None = None
    fix_refs: list[str] = field(default_factory=list)
    detection_refs: list[str] = field(default_factory=list)
    detection_validation: list[dict[str, Any]] = field(default_factory=list)  # per-rule firing proof
    attack_techniques: list[str] = field(default_factory=list)  # ATT&CK ids
    history: list[dict[str, Any]] = field(default_factory=list)
    created_at: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.UTC))

    def transition(self, status: FindingStatus, note: str = "") -> None:
        self.history.append({"at": dt.datetime.now(dt.UTC).isoformat(), "from": self.status.value,
                             "to": status.value, "note": note})
        self.status = status


@dataclass
class Ledger:
    findings: list[Finding] = field(default_factory=list)

    def add(self, finding: Finding) -> Finding:
        self.findings.append(finding)
        return finding

    def by_status(self, *statuses: FindingStatus) -> list[Finding]:
        return [f for f in self.findings if f.status in statuses]

    @property
    def open_for_fix(self) -> list[Finding]:
        return self.by_status(FindingStatus.CONFIRMED, FindingStatus.FIX_PROPOSED)


@dataclass
class RunState:
    engagement_id: str
    phase: Phase = Phase.EMULATE
    ledger: Ledger = field(default_factory=Ledger)
    iteration: int = 0
    max_iterations: int = 3
    emulator_ready: bool = False
    notes: list[str] = field(default_factory=list)
    # Hypothesis-driven coverage: one entry per probe executed, present or refuted.
    coverage: list[dict[str, Any]] = field(default_factory=list)

    def note(self, text: str) -> None:
        self.notes.append(text)
