"""The detection-validation loop: emitted Sigma/YARA rules must be proven to fire on the
exploit and stay quiet on benign traffic, fail-closed (docs/design/0001-detection-validation.md).
"""

import pytest

from cerberus_guard.assurance.detect_validate import (
    DetectionSample,
    ReqSample,
    _validate_sigma,
    validate_detections,
)
from cerberus_guard.teams.probes import WEB_PROBES

WEB = {p.id: p for p in WEB_PROBES}
_SENTINEL = object()


def _vals(probe, sample=_SENTINEL):
    sample = probe.detection_sample if sample is _SENTINEL else sample
    fid = "f" + probe.id.replace(".", "")
    return {v.engine: v for v in validate_detections(fid, probe.technique, probe.title, sample)}


@pytest.mark.parametrize("pid", ["web.sqli", "web.xss", "web.bola"])
def test_emitted_sigma_validates(pid):
    by_engine = _vals(WEB[pid])
    assert by_engine["sigma"].outcome == "validated"
    assert by_engine["sigma"].validated
    assert by_engine["sigma"].positive_hit and not by_engine["sigma"].negative_hit
    # Semgrep is source-pattern validation, deferred to phase 2 (reported, never passed).
    assert by_engine["semgrep"].outcome == "skipped:phase-2"
    assert not by_engine["semgrep"].validated


@pytest.mark.parametrize("pid", ["web.sqli", "web.xss"])
def test_yara_validates_for_payload_classes(pid):
    yara = _vals(WEB[pid])["yara"]
    assert yara.validated and yara.outcome == "validated"


def test_bola_is_volumetric_and_has_no_yara():
    # access-control fires on an enumeration burst, not on a single legitimate read, and has
    # no payload bytes to YARA-match.
    by_engine = _vals(WEB["web.bola"])
    assert set(by_engine) == {"sigma", "semgrep"}
    assert by_engine["sigma"].validated  # separated by volume, same request either way


def test_fail_closed_when_exploit_sample_is_benign():
    # An "exploit" that carries no attack payload must never be reported validated.
    sample = DetectionSample(exploit=ReqSample("GET", "/api/search?q=Widget"),
                             benign=ReqSample("GET", "/api/search?q=Gadget"))
    by_engine = _vals(WEB["web.sqli"], sample)
    assert by_engine["sigma"].outcome == "missed_exploit" and not by_engine["sigma"].validated
    assert by_engine["yara"].outcome == "missed_exploit" and not by_engine["yara"].validated


def test_fail_closed_when_rule_fires_on_benign():
    # If benign traffic also trips the rule, it is too broad: reported, not validated.
    payload = "/api/search?q=' OR '1'='1"
    sample = DetectionSample(exploit=ReqSample("GET", payload), benign=ReqSample("GET", payload))
    sigma = _vals(WEB["web.sqli"], sample)["sigma"]
    assert sigma.outcome == "fired_on_benign" and not sigma.validated


def test_no_sample_is_skipped_never_validated():
    vals = _vals(WEB["web.sqli"], None)
    assert vals and all(not v.validated for v in vals.values())
    assert all(v.outcome == "skipped:no-sample" for v in vals.values())


def test_unsupported_construct_is_reported_not_passed():
    rule = ("title: t\ndetection:\n  selection:\n    cs-uri-query|endswith: ['x']\n"
            "  condition: selection\n")
    sample = DetectionSample(ReqSample("GET", "/a?q=x"), ReqSample("GET", "/a?q=y"))
    validated, outcome, pos, neg = _validate_sigma(rule, sample)
    assert not validated and outcome.startswith("unsupported") and not (pos or neg)
