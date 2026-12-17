---
id: ship.reporting
layer: ship
title: Finding reports and executive posture scorecard
summary: Structure each finding for action and roll findings into a board-readable posture scorecard.
audience: [ship, fixer, suite]
triggers:
  keywords: [report, write up, deliverable, executive summary, scorecard, severity, remediation, disclosure, finding, posture]
references:
  - title: FIRST CVSS v4.0 specification
    url: https://www.first.org/cvss/v4-0/
  - title: Bugcrowd Vulnerability Rating Taxonomy (VRT)
    url: https://bugcrowd.com/vulnerability-rating-taxonomy
---
# Reporting

A finding is finished when a reader can **understand, reproduce, judge, and fix** it without
asking you a question.

## Per-finding structure
- **Title** — the weakness and where, in one line.
- **Severity** — CVSS v4.0 vector *and* a business-impact rating (asset criticality ×
  exploitability), not CVSS alone. See `validate.scoring`.
- **Affected asset(s)** — exactly, as scoped ids.
- **Narrative** — the hypothesis, what you did, what the signal was. Plain enough for an
  engineer unfamiliar with the class.
- **Reproduction** — the deterministic steps / harness id so anyone can replay it.
- **Evidence** — minimal, redacted request/response pairs. One cross-tenant object, not a dump.
- **Impact** — what an attacker reaches, including chain potential.
- **Remediation** — the specific fix (links to `remediate`) and the detection
  (Sigma/YARA/Semgrep id from the fixer team).
- **References** — the cited pattern(s) the finding was found under.

## Executive posture scorecard
Roll findings into numbers leadership can track across runs:
- Open criticals/highs, and the single prioritized business-risk number.
- Mean-time-to-remediate and the trend across runs.
- Coverage: hypotheses tested (including refuted) mapped to ATT&CK, and the gaps.
Keep it short, comparable run-over-run, and free of raw evidence.

## Hygiene
See `ship.evidence-hygiene`. Shared artifacts are redacted by default; raw captures stay in
the engagement folder and never go in a shareable report. Keep out-of-scope observations in a
clearly-labelled rebuttal section rather than acting on them.
