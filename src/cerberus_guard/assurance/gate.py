"""The 7-Question Gate and false-positive filter.

Every proposed finding must pass seven questions before it is reported as confirmed. The
gate is deterministic: it inspects the finding, the re-confirmation signal, and the scope
decision, and answers each question with a reason. Anything that fails the reproducibility
or signal-quality questions is marked a false positive, not a finding.

The seven questions (adapted from the claude-bughunter 7-Question Gate):
  Q1 Reproducible?        the probe re-confirms deterministically
  Q2 In scope?            the affected asset is in the signed scope
  Q3 Real signal?         a controlled/differential signal, not a bare error or guess
  Q4 Demonstrated impact? a stated, non-trivial impact (severity above info)
  Q5 Not a duplicate?     no existing confirmed finding for the same probe/asset
  Q6 Not already handled? not already mitigated or accepted as risk
  Q7 Evidence sufficient? redacted evidence is attached
"""

from __future__ import annotations

from dataclasses import dataclass

QUESTIONS = (
    "reproducible", "in_scope", "real_signal", "demonstrated_impact",
    "not_duplicate", "not_already_handled", "evidence_sufficient",
)


@dataclass(frozen=True)
class GateResult:
    passed: bool
    answers: dict[str, bool]
    reasons: dict[str, str]
    false_positive: bool

    @property
    def failed_questions(self) -> list[str]:
        return [q for q, ok in self.answers.items() if not ok]


@dataclass(frozen=True)
class GateInput:
    technique: str
    severity: str
    reconfirmed: bool          # the probe fired again on a second run
    controlled_signal: bool    # signal is differential/controlled, not a bare error
    in_scope: bool
    evidence_count: int
    duplicate: bool
    already_handled: bool


def evaluate(gi: GateInput) -> GateResult:
    answers: dict[str, bool] = {}
    reasons: dict[str, str] = {}

    answers["reproducible"] = gi.reconfirmed
    reasons["reproducible"] = "probe re-confirmed" if gi.reconfirmed else "did not reproduce on re-run"

    answers["in_scope"] = gi.in_scope
    reasons["in_scope"] = "asset in signed scope" if gi.in_scope else "asset not in scope"

    answers["real_signal"] = gi.controlled_signal
    reasons["real_signal"] = ("controlled/differential signal" if gi.controlled_signal
                              else "signal looks like an artifact or bare error")

    answers["demonstrated_impact"] = gi.severity != "info"
    reasons["demonstrated_impact"] = f"severity {gi.severity}"

    answers["not_duplicate"] = not gi.duplicate
    reasons["not_duplicate"] = "duplicate of an existing finding" if gi.duplicate else "unique"

    answers["not_already_handled"] = not gi.already_handled
    reasons["not_already_handled"] = "already mitigated/accepted" if gi.already_handled else "open"

    answers["evidence_sufficient"] = gi.evidence_count > 0
    reasons["evidence_sufficient"] = f"{gi.evidence_count} evidence item(s)"

    passed = all(answers.values())
    # A finding that cannot reproduce or has no real signal is a false positive, not merely
    # a gate failure (vs. e.g. a duplicate, which is a real issue already known).
    false_positive = not (gi.reconfirmed and gi.controlled_signal)
    return GateResult(passed=passed, answers=answers, reasons=reasons, false_positive=false_positive)
