import yaml

import pytest

from cerberus_warden.assurance import (
    attack,
    chaingraph,
    detections,
    gate,
    scorecard,
    severity,
)
from cerberus_warden.orchestration.state import Finding, FindingStatus, Ledger, RunState


# -- severity ------------------------------------------------------------------------

def test_criticality_raises_score():
    low = severity.score_finding(severity="high", technique="web.injection", asset_criticality="low")
    cj = severity.score_finding(severity="high", technique="web.injection", asset_criticality="crown_jewel")
    assert cj.score > low.score
    assert cj.band in ("high", "critical")


def test_unreliable_and_postauth_lower_score():
    base = severity.score_finding(severity="high", technique="web.xss", pre_auth=True, reproducible=True)
    worse = severity.score_finding(severity="high", technique="web.xss", pre_auth=False, reproducible=False)
    assert worse.score < base.score


@pytest.mark.parametrize("score,band", [(90, "critical"), (70, "high"), (45, "medium"), (16, "low"), (3, "info")])
def test_bands(score, band):
    assert severity.band_for(score) == band


# -- 7-question gate -----------------------------------------------------------------

def _gi(**over):
    base = dict(technique="web.injection", severity="high", reconfirmed=True, controlled_signal=True,
                in_scope=True, evidence_count=2, duplicate=False, already_handled=False)
    base.update(over)
    return gate.GateInput(**base)


def test_clean_finding_passes():
    r = gate.evaluate(_gi())
    assert r.passed and not r.false_positive and r.failed_questions == []


def test_non_reproducible_is_false_positive():
    r = gate.evaluate(_gi(reconfirmed=False))
    assert not r.passed and r.false_positive and "reproducible" in r.failed_questions


def test_uncontrolled_signal_is_false_positive():
    r = gate.evaluate(_gi(controlled_signal=False))
    assert r.false_positive


def test_duplicate_fails_but_not_false_positive():
    r = gate.evaluate(_gi(duplicate=True))
    assert not r.passed and not r.false_positive and "not_duplicate" in r.failed_questions


def test_out_of_scope_and_no_evidence_fail():
    assert not gate.evaluate(_gi(in_scope=False)).passed
    assert not gate.evaluate(_gi(evidence_count=0)).passed


# -- attack / d3fend -----------------------------------------------------------------

def test_attack_rollup_counts_and_defenses():
    findings = [
        Finding("a", "web.injection.sqli.boolean", "web", attack_techniques=["T1190"]),
        Finding("b", "web.access-control.bola", "web", attack_techniques=["T1190"]),
        Finding("c", "web.xss.reflected", "web", attack_techniques=["T1059.007"]),
    ]
    coverage = [{"technique": "web.injection", "present": True}, {"technique": "web.ssrf", "present": False}]
    roll = attack.rollup(findings, coverage)
    assert roll.attack["T1190"]["count"] == 2
    assert roll.attack["T1190"]["name"] == "Exploit Public-Facing Application"
    assert any("D3-" in d for d in roll.d3fend)
    assert roll.techniques_tested == 2 and roll.techniques_confirmed == 1


def test_defenses_prefix_match():
    assert attack.defenses_for("web.injection.sqli.boolean")  # matches web.injection
    assert attack.defenses_for("unknown.thing") == []


# -- attack-chain graph --------------------------------------------------------------

def test_low_plus_low_composes_to_critical_chain():
    g = chaingraph.ChainGraph()
    g.add_asset("edge", "low")
    g.add_asset("crown", "crown_jewel")
    # externally reachable low finding grants a foothold; a second low finding on the crown
    # jewel requires that foothold -> together they form a critical escalation path.
    g.add_finding("f1", "edge", "web.ssrf", "low", grants=("foothold",))
    g.add_finding("f2", "crown", "cloud.iam", "low", requires=("foothold",), grants=("admin",))
    crit = g.critical_chains()
    assert crit, "expected a multi-step chain reaching the crown jewel"
    best = crit[0]
    assert best.terminal_asset == "crown" and best.length == 2


def test_requirements_block_unreachable_findings():
    g = chaingraph.ChainGraph()
    g.add_asset("crown", "crown_jewel")
    g.add_finding("f", "crown", "cloud.iam", "high", requires=("nonexistent",))
    # f requires a capability nothing grants, so it is never reachable.
    assert all("f" not in [s.finding_id for s in c.steps] for c in g.chains())


def test_from_findings_single_asset():
    findings = [Finding("x", "web.injection.sqli.boolean", "web", severity="critical")]
    g = chaingraph.from_findings(findings, {"web": "high"})
    chains = g.chains()
    assert chains and chains[0].steps[0].finding_id == findings[0].id


# -- detections ----------------------------------------------------------------------

def test_emits_valid_sigma_and_semgrep():
    for technique in ("web.injection.sqli.boolean", "web.access-control.bola", "web.xss.reflected"):
        dets = {d.engine: d for d in detections.emit_for_finding("abc123", technique, "T")}
        assert yaml.safe_load(dets["sigma"].content)["id"] == "cw-abc123"
        assert yaml.safe_load(dets["semgrep"].content)["rules"][0]["severity"] in ("ERROR", "WARNING")


def test_yara_only_for_payload_classes():
    assert any(d.engine == "yara" for d in detections.emit_for_finding("x", "web.injection.sqli.boolean", "T"))
    assert not any(d.engine == "yara" for d in detections.emit_for_finding("x", "web.access-control.bola", "T"))


def test_write_detections_to_disk(tmp_path):
    paths = detections.write_detections("f1", "web.injection.sqli.boolean", "SQLi", tmp_path)
    assert (tmp_path / "sigma" / "cw-f1.yml").exists()
    assert (tmp_path / "semgrep" / "cw-f1.yml").exists()
    assert (tmp_path / "yara" / "cw-f1.yar").exists()
    assert len(paths) == 3


# -- scorecard + trend ---------------------------------------------------------------

def _state_with(*findings) -> RunState:
    st = RunState(engagement_id="e", ledger=Ledger(list(findings)))
    st.coverage = [{"technique": "web.injection", "present": True},
                   {"technique": "web.ssrf", "present": False}]
    return st


def test_scorecard_open_risk_number():
    open_f = Finding("t", "web.injection", "web", status=FindingStatus.CONFIRMED, risk_score=92, risk_band="critical")
    st = _state_with(open_f)
    card = scorecard.build_scorecard(st, {open_f.id: {"risk": 92, "band": "critical"}})
    assert card.risk_number == 92 and card.open_critical == 1
    assert card.coverage_tested == 2 and card.coverage_confirmed == 1


def test_verified_fix_is_not_open():
    f = Finding("t", "web.injection", "web", risk_score=92, risk_band="critical")
    f.transition(FindingStatus.FIX_VERIFIED, "done")
    st = _state_with(f)
    card = scorecard.build_scorecard(st, {f.id: {"risk": 92, "band": "critical"}})
    assert card.risk_number == 0 and card.open_critical == 0 and card.verified_fixes == 1


def test_history_and_trend_improving(tmp_path):
    f_open = Finding("t", "web.injection", "web", status=FindingStatus.CONFIRMED, risk_score=92, risk_band="critical")
    card1 = scorecard.build_scorecard(_state_with(f_open), {f_open.id: {"risk": 92, "band": "critical"}})
    scorecard.append_history(tmp_path, card1)
    f_fixed = Finding("t", "web.injection", "web", risk_score=92, risk_band="critical")
    f_fixed.transition(FindingStatus.FIX_VERIFIED, "done")
    card2 = scorecard.build_scorecard(_state_with(f_fixed), {f_fixed.id: {"risk": 92, "band": "critical"}})
    scorecard.append_history(tmp_path, card2)
    tr = scorecard.trend(tmp_path)
    assert tr.direction == "improving" and tr.risk_number < 0


def test_trend_none_with_single_run(tmp_path):
    card = scorecard.build_scorecard(_state_with(), {})
    scorecard.append_history(tmp_path, card)
    assert scorecard.trend(tmp_path) is None
