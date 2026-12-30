"""Detection validation: prove each emitted Sigma/YARA rule fires on the exploit and stays
quiet on benign traffic, using the request the probe reproduced.

Deterministic, offline, fail closed: a rule is reported `validated` only when it hits the
positive (exploit) sample and misses the negative (benign) sample; every other outcome
(`unsupported`, `missed_exploit`, `fired_on_benign`, `skipped:*`) is non-validating and
surfaced. No network, no model, no new runtime dependency: the matchers below cover exactly
the template subset `assurance.detections` emits.

Phase 1 (see docs/design/0001-detection-validation.md): built-in Sigma + YARA evaluators.
Semgrep validation is Phase 2 and is reported `skipped:phase-2` here.
"""

from __future__ import annotations

import re
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass

import yaml

from .detections import emit_for_finding


@dataclass(frozen=True)
class ReqSample:
    """One HTTP request, as a method plus a path (with its query inline). The query may be
    written literally (e.g. `q=' OR '1'='1`); the validator url-decodes before matching."""

    method: str
    path: str


@dataclass(frozen=True)
class DetectionSample:
    """A probe's canonical exploit request and a benign counterpart. The detections authored
    for that probe's finding must fire on `exploit` and stay quiet on `benign`."""

    exploit: ReqSample
    benign: ReqSample


@dataclass(frozen=True)
class DetectionValidation:
    finding_id: str
    engine: str          # sigma | semgrep | yara
    rule_ref: str        # the emitted rule's filename, as stored in detection_refs
    validated: bool
    outcome: str         # validated | unsupported:* | missed_exploit | fired_on_benign | skipped:*
    positive_hit: bool
    negative_hit: bool

    def to_dict(self) -> dict:
        return {
            "engine": self.engine, "rule": self.rule_ref, "validated": self.validated,
            "outcome": self.outcome, "positive_hit": self.positive_hit,
            "negative_hit": self.negative_hit,
        }


class _Unsupported(Exception):
    """The rule uses a construct outside the validated subset: report it, never pass it."""


# -- synthetic web-access-log event from a request -----------------------------------

def _event(method: str, path: str) -> dict:
    stem, _, query = path.partition("?")
    decoded = urllib.parse.unquote(query)
    return {
        "cs-method": method, "cs-uri-stem": stem, "cs-uri-query": decoded,
        "sc-status": 200, "prompt": decoded, "src_ip": "10.0.0.5",
    }


# -- minimal Sigma evaluator (only the operators our templates emit) ------------------

def _match_selection(selection: dict, event: dict) -> bool:
    for key, spec in selection.items():
        field_name, _, op = key.partition("|")
        val = str(event.get(field_name, ""))
        opts = spec if isinstance(spec, list) else [spec]
        if op == "":
            ok = any(str(o) == val for o in opts)
        elif op == "contains":
            ok = any(str(o) in val for o in opts)
        elif op == "re":
            ok = any(re.search(str(o), val) for o in opts)
        else:
            raise _Unsupported(f"operator |{op}")
        if not ok:
            return False
    return True


_COUNT_RE = re.compile(r"selection\s*\|\s*count\(([^)]+)\)\s*by\s*(\S+)\s*>\s*(\d+)")


def _sigma_fires(rule: dict, events: list[dict]) -> bool:
    det = rule.get("detection", {})
    cond = str(det.get("condition", "selection")).strip()
    selection = det.get("selection", {})
    if not isinstance(selection, dict):
        raise _Unsupported("non-dict selection")
    matching = [e for e in events if _match_selection(selection, e)]
    if cond == "selection":
        return len(matching) > 0
    m = _COUNT_RE.fullmatch(cond)
    if m:
        count_field, group_field, n = m.group(1).strip(), m.group(2).strip(), int(m.group(3))
        groups: dict[str, set] = defaultdict(set)
        for e in matching:
            groups[str(e.get(group_field))].add(str(e.get(count_field)))
        return any(len(v) > n for v in groups.values())
    raise _Unsupported(f"condition {cond!r}")


def _validate_sigma(content: str, sample: DetectionSample) -> tuple[bool, str, bool, bool]:
    rule = yaml.safe_load(content)
    cond = str(rule.get("detection", {}).get("condition", "selection")).strip()
    try:
        if _COUNT_RE.fullmatch(cond):
            # Volumetric rule: fire on an enumeration burst, stay quiet on a single read.
            pos = [_event(sample.exploit.method, f"{sample.exploit.path}-{i}") for i in range(70)]
            neg = [_event(sample.benign.method, sample.benign.path)]
        else:
            pos = [_event(sample.exploit.method, sample.exploit.path)]
            neg = [_event(sample.benign.method, sample.benign.path)]
        pos_hit = _sigma_fires(rule, pos)
        neg_hit = _sigma_fires(rule, neg)
    except _Unsupported as exc:
        return False, f"unsupported:{exc}", False, False
    return _verdict(pos_hit, neg_hit)


# -- minimal YARA evaluator (literal strings + `any of them`) -------------------------

_YARA_STR = re.compile(r'\$s\d+\s*=\s*"([^"]*)"')


def _validate_yara(content: str, sample: DetectionSample) -> tuple[bool, str, bool, bool]:
    if "any of them" not in content:
        return False, "unsupported:condition", False, False
    strings = _YARA_STR.findall(content)
    if not strings:
        return False, "unsupported:no-strings", False, False
    pos_payload = urllib.parse.unquote(sample.exploit.path)
    neg_payload = urllib.parse.unquote(sample.benign.path)
    pos_hit = any(s in pos_payload for s in strings)
    neg_hit = any(s in neg_payload for s in strings)
    return _verdict(pos_hit, neg_hit)


def _verdict(pos_hit: bool, neg_hit: bool) -> tuple[bool, str, bool, bool]:
    validated = pos_hit and not neg_hit
    if validated:
        outcome = "validated"
    elif not pos_hit:
        outcome = "missed_exploit"
    else:
        outcome = "fired_on_benign"
    return validated, outcome, pos_hit, neg_hit


# -- entry point ----------------------------------------------------------------------

def validate_detections(
    finding_id: str, technique: str, title: str, sample: DetectionSample | None,
) -> list[DetectionValidation]:
    """Validate every detection `assurance.detections` would emit for this finding."""
    results: list[DetectionValidation] = []
    for det in emit_for_finding(finding_id, technique, title):
        if sample is None:
            v, o, p, n = False, "skipped:no-sample", False, False
        elif det.engine == "sigma":
            v, o, p, n = _validate_sigma(det.content, sample)
        elif det.engine == "yara":
            v, o, p, n = _validate_yara(det.content, sample)
        else:  # semgrep: validated against source in Phase 2
            v, o, p, n = False, "skipped:phase-2", False, False
        results.append(DetectionValidation(finding_id, det.engine, det.filename, v, o, p, n))
    return results
