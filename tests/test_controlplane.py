import json

import pytest

from conftest import fake_resolver, manifest_dict

from cerberus_warden.governance import (
    Action,
    ApprovalDecision,
    ApprovalDenied,
    AuditError,
    AuthorizationError,
    ControlPlane,
    Impact,
    KillSwitchEngaged,
    ScopeViolation,
    verify_log,
)
from cerberus_warden.governance import killswitch as ks
from cerberus_warden.governance.errors import BudgetExceeded


class RecordingApprover:
    def __init__(self, answer=True):
        self.answer = answer
        self.requests = []

    def request(self, req):
        self.requests.append(req)
        return ApprovalDecision(self.answer, "human:tester")


def events(path):
    return [json.loads(line)["event"] for line in (path / "audit.log").read_text().splitlines()]


def act(target="http://127.0.0.1:3000/", impact=Impact.ACTIVE_SAFE, technique="web.xss.reflected"):
    return Action(tool="http.request", target=target, technique=technique, impact=impact, team="finder")


@pytest.fixture
def plane(make_engagement):
    def _open(data=None, **kw):
        path = make_engagement(data)
        kw.setdefault("resolver", fake_resolver)
        return path, ControlPlane.open(path, **kw)
    return _open


def test_happy_path_is_fully_audited(plane):
    path, cp = plane()
    assert cp.execute(act(), lambda d: "ok") == "ok"
    cp.close()
    assert events(path) == ["run.start", "action.decision", "deconfliction", "action.start", "action.complete", "run.end"]
    assert verify_log(path / "audit.log").ok


def test_passive_actions_skip_deconfliction(plane):
    path, cp = plane()
    cp.execute(act(impact=Impact.PASSIVE, technique="recon.passive"), lambda d: None)
    assert "deconfliction" not in events(path)


def test_deconfliction_recorded_before_action_runs(plane):
    path, cp = plane()
    seen = {}
    cp.execute(act(), lambda d: seen.setdefault("events", events(path)))
    assert seen["events"][-2:] == ["deconfliction", "action.start"]
    entry = json.loads((path / "audit.log").read_text().splitlines()[2])
    assert entry["data"]["asset"] == "web"
    assert entry["data"]["authorizing_owner"] == "Olive Owner"
    assert entry["data"]["technique"] == "web.xss.reflected"


def test_out_of_scope_blocked_and_logged(plane):
    path, cp = plane()
    ran = []
    with pytest.raises(ScopeViolation):
        cp.execute(act("https://payroll.corp.example.com/"), lambda d: ran.append(1))
    assert not ran
    assert events(path)[-1] == "action.decision"


def test_open_refuses_unsigned_and_logs(make_engagement):
    path = make_engagement(sign=False)
    with pytest.raises(AuthorizationError):
        ControlPlane.open(path)
    assert events(path) == ["run.refused"]


def test_live_target_denied_by_default(plane):
    path, cp = plane()  # default approver is DenyAll
    ran = []
    with pytest.raises(ApprovalDenied):
        cp.execute(act("https://app.corp.example.com/"), lambda d: ran.append(1))
    assert not ran
    assert "approval.decision" in events(path)


def test_live_promotion_asked_once_per_asset(plane):
    approver = RecordingApprover()
    _, cp = plane(approver=approver)
    for _ in range(3):
        cp.execute(act("https://app.corp.example.com/"), lambda d: None)
    assert len(approver.requests) == 1


def test_destructive_asked_every_time(plane):
    approver = RecordingApprover()
    _, cp = plane(manifest_dict(mode="active-destructive"), approver=approver)
    for _ in range(3):
        cp.execute(act(impact=Impact.ACTIVE_DESTRUCTIVE), lambda d: None)
    assert len(approver.requests) == 3


def test_uncertain_blast_radius_needs_yes(plane):
    _, cp = plane(manifest_dict(mode="active-destructive"), approver=RecordingApprover(answer=False))
    with pytest.raises(ApprovalDenied):
        cp.execute(act(impact=Impact.UNKNOWN), lambda d: None)


def test_approver_crash_is_a_no(plane):
    class Crashing:
        def request(self, req):
            raise RuntimeError("tty gone")
    _, cp = plane(approver=Crashing())
    with pytest.raises(ApprovalDenied):
        cp.execute(act("https://app.corp.example.com/"), lambda d: None)


def test_in_process_kill_halts_all_teams(plane):
    path, cp = plane()
    cp.kill("operator pressed stop")
    for team in ("suite", "finder", "fixer"):
        a = Action("http.request", "http://127.0.0.1:3000/", "web.xss", Impact.PASSIVE, team)
        with pytest.raises(KillSwitchEngaged):
            cp.execute(a, lambda d: None)
    assert events(path).count("action.blocked") == 3


def test_engagement_kill_file_halts_running_plane(plane):
    path, cp = plane()
    ks.engage(path / "KILL", "client called", "tester")
    with pytest.raises(KillSwitchEngaged, match="client called"):
        cp.execute(act(), lambda d: None)


def test_global_kill_blocks_open(make_engagement, isolated_home):
    ks.engage(isolated_home / "KILL", "global stop", "tester")
    with pytest.raises(KillSwitchEngaged):
        ControlPlane.open(make_engagement())


def test_env_kill(plane, monkeypatch):
    _, cp = plane()
    monkeypatch.setenv("CW_KILL", "1")
    with pytest.raises(KillSwitchEngaged):
        cp.execute(act(), lambda d: None)


def test_kill_during_approval_wait_stops_action(plane):
    path, holder = None, {}

    class KillingApprover:
        def request(self, req):
            holder["cp"].kill("stopped while waiting")
            return ApprovalDecision(True, "human:tester")

    path, cp = plane(approver=KillingApprover())
    holder["cp"] = cp
    ran = []
    with pytest.raises(KillSwitchEngaged):
        cp.execute(act("https://app.corp.example.com/"), lambda d: ran.append(1))
    assert not ran


def test_audit_failure_blocks_action(plane):
    _, cp = plane()

    class BrokenAudit:
        def append(self, *a, **k):
            raise AuditError("disk full")

    cp.audit = BrokenAudit()
    ran = []
    with pytest.raises(AuditError):
        cp.execute(act(), lambda d: ran.append(1))
    assert not ran


def test_tool_errors_are_audited_and_reraised(plane):
    path, cp = plane()
    with pytest.raises(ZeroDivisionError):
        cp.execute(act(), lambda d: 1 / 0)
    assert events(path)[-1] == "action.error"


def test_total_budget_enforced(plane):
    _, cp = plane(manifest_dict(limits={"max_requests_per_second": 100, "max_concurrency": 1, "max_total_requests": 2}))
    cp.execute(act(), lambda d: None)
    cp.execute(act(), lambda d: None)
    with pytest.raises(BudgetExceeded):
        cp.execute(act(), lambda d: None)


def test_secrets_never_reach_audit_log(plane):
    path, cp = plane()
    a = Action("http.request", "http://127.0.0.1:3000/login", "web.auth.bruteforce-check", Impact.ACTIVE_SAFE, "finder",
               params={"password": "hunter2", "headers": {"Authorization": "Bearer abc.def.ghi"},
                       "note": "found AKIAABCDEFGHIJKLMNOP in .env"})
    cp.execute(a, lambda d: None)
    log = (path / "audit.log").read_text()
    for secret in ("hunter2", "abc.def.ghi", "AKIAABCDEFGHIJKLMNOP"):
        assert secret not in log
