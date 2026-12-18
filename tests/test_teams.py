import json
import threading
from pathlib import Path

import pytest

from conftest import OWNER, manifest_dict

from cerberus_warden.emulator.targets import webapp
from cerberus_warden.governance import ControlPlane, Impact
from cerberus_warden.governance.approvals import ApprovalDecision
from cerberus_warden.models import ChatRequest, Message, MockProvider, ModelGateway, ModelsConfig, ToolCall, ToolSpec
from cerberus_warden.orchestration.state import FindingStatus
from cerberus_warden.teams import AgentRunner, ToolImpl, run_engagement, summarize
from cerberus_warden.teams.tools import HttpTool


@pytest.fixture
def web_server():
    httpd = webapp.make_server("127.0.0.1", 0)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield httpd, f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def emulator_scope(**over):
    d = manifest_dict()
    d["assets"]["in_scope"] = [{"id": "web-range", "type": "ip", "value": "127.0.0.1",
                                "environment": "emulator", "criticality": "high"}]
    d["assets"]["out_of_scope"] = []
    d["techniques"] = {"allowed": ["recon.*", "web.*", "remediate.*"], "denied": []}
    d["engagement"] = {"id": "demo", "name": "D", "client": "E"}
    for k, v in over.items():
        d[k] = v
    return d


# -- the bundled range's remediation seam --------------------------------------------

def test_harden_toggles_secure_path(web_server):
    import urllib.request
    _, base = web_server
    urllib.request.urlopen(urllib.request.Request(base + "/_admin/harden", method="POST",
        data=json.dumps({"technique": "web.xss"}).encode(),
        headers={"Content-Type": "application/json"}), timeout=3)
    body = urllib.request.urlopen(base + "/greet?name=%3Cscript%3E", timeout=3).read().decode()
    assert "<script>" not in body and "&lt;script&gt;" in body


# -- HttpTool goes through the control plane -----------------------------------------

def test_http_tool_is_scope_checked(make_engagement, web_server):
    _, base = web_server
    cp = ControlPlane.open(make_engagement(emulator_scope()))
    tool = HttpTool(cp, base, "finder")
    r = tool.get("/healthz", technique="recon.enum")
    assert r.status == 200 and r.json()["status"] == "ok"


def test_http_tool_blocks_denied_technique(make_engagement, web_server):
    from cerberus_warden.governance import ScopeViolation
    _, base = web_server
    cp = ControlPlane.open(make_engagement(emulator_scope(techniques={"allowed": ["recon.*"], "denied": []})))
    tool = HttpTool(cp, base, "finder")
    with pytest.raises(ScopeViolation):
        tool.get("/api/search?q=x", technique="web.injection.sqli.boolean")


# -- the full loop against the live range --------------------------------------------

def test_full_loop_finds_fixes_and_verifies(make_engagement, tmp_path):
    path = make_engagement(emulator_scope())
    result = run_engagement(path, "web", port=0, runtime_root=tmp_path / "rt")
    assert result.range_status == "running"
    statuses = {f["technique"]: f["status"] for f in result.summary["findings"]}
    assert statuses == {
        "web.access-control.bola": "fix_verified",
        "web.injection.sqli.boolean": "fix_verified",
        "web.xss.reflected": "fix_verified",
    }
    assert result.summary["iterations"] == 1  # all fixes verified first pass


def test_loop_writes_evidence_pack(make_engagement, tmp_path):
    path = make_engagement(emulator_scope())
    run_engagement(path, "web", port=0, runtime_root=tmp_path / "rt")
    assert (path / "reports" / "run-summary.json").exists()
    assert len(list((path / "evidence").glob("*.json"))) == 3
    assert len(list((path / "fixes").glob("*.json"))) == 3
    # every probe request was audited
    events = [json.loads(l)["event"] for l in (path / "audit.log").read_text().splitlines()]
    assert events.count("deconfliction") >= 7 and "run.end" in events


def test_run_produces_assurance_pack(make_engagement, tmp_path):
    path = make_engagement(emulator_scope())
    result = run_engagement(path, "web", port=0, runtime_root=tmp_path / "rt")
    a = result.summary["assurance"]
    # every confirmed finding is scored and carries ATT&CK + detections
    assert all(f["risk_band"] for f in result.summary["findings"])
    assert "T1190" in a["attack"]["techniques"]
    assert a["attack"]["coverage_tested"] == 3
    assert (path / "scorecard" / "history.jsonl").exists()
    assert list((path / "rules" / "sigma").glob("*.yml"))
    # all fixes verified => zero open risk
    assert a["scorecard"]["risk_number"] == 0


def test_scorecard_trend_improves_after_fixes(make_engagement, tmp_path):
    # First run with remediate denied: findings stay open (high risk). Then allow it: fixed.
    rt = tmp_path / "rt"
    p1 = make_engagement(emulator_scope(techniques={"allowed": ["recon.*", "web.*"], "denied": []}), name="demo")
    run_engagement(p1, "web", port=0, max_iterations=1, runtime_root=rt)
    from cerberus_warden.assurance import scorecard as sc
    assert sc.load_history(p1)[-1]["risk_number"] > 0  # open exposure recorded

    # Re-sign the same engagement folder with remediate allowed and run again.
    import yaml as y
    data = y.safe_load((p1 / "scope.yaml").read_text())
    data["techniques"]["allowed"].append("remediate.*")
    (p1 / "scope.yaml").write_text(y.safe_dump(data))
    from cerberus_warden.governance.scope import ScopeManifest
    from cerberus_warden.governance.signing import load_private_key, sign_manifest
    m = ScopeManifest.model_validate(data)
    (p1 / "scope.sig").write_text(y.safe_dump(sign_manifest(m, load_private_key("owner-key"), "owner-key").model_dump(mode="json")))
    run_engagement(p1, "web", port=0, max_iterations=1, runtime_root=rt)
    tr = sc.trend(p1)
    assert tr.direction == "improving" and tr.risk_number < 0


def test_evidence_is_redacted(make_engagement, tmp_path):
    path = make_engagement(emulator_scope())
    run_engagement(path, "web", port=0, runtime_root=tmp_path / "rt")
    blob = (path / "evidence" / "web.bola-find.json").read_text()
    assert "Demo Buyer" not in blob or "[REDACTED" in blob  # customer names not surfaced raw


def test_range_out_of_scope_halts_before_testing(make_engagement, tmp_path):
    # Scope points only at a different loopback asset shape that won't match the range URL.
    scope = emulator_scope()
    scope["assets"]["in_scope"] = [{"id": "other", "type": "url", "value": "http://app.test/",
                                    "environment": "emulator"}]
    path = make_engagement(scope)
    result = run_engagement(path, "web", port=0, runtime_root=tmp_path / "rt")
    # suite preflight finds the range not in scope; no findings, loop ends immediately
    assert result.summary["findings"] == []
    assert any("NOT in scope" in n for n in result.state.notes)


def test_fix_not_verified_when_deploy_blocked(make_engagement, tmp_path):
    # Deny remediate.* so the fixer cannot deploy; findings stay unverified, loop hits the cap.
    scope = emulator_scope(techniques={"allowed": ["recon.*", "web.*"], "denied": []})
    path = make_engagement(scope)
    result = run_engagement(path, "web", port=0, max_iterations=2, runtime_root=tmp_path / "rt")
    statuses = {f["status"] for f in result.summary["findings"]}
    assert statuses == {"confirmed"}  # confirmed but never fix-verified
    assert result.summary["iterations"] == 2


# -- model-driven agent seam (mock provider) -----------------------------------------

def _gateway_with(script):
    from test_models import repo_config
    d = repo_config()
    for role in d["roles"]:
        d["roles"][role] = {"model": "mock-reliable"}
    return ModelGateway(ModelsConfig.model_validate(d), providers={"mock": MockProvider(script=script)})


def test_agent_runner_executes_tool_then_finishes():
    calls = {}

    def http_get(args):
        calls["args"] = args
        return "HTTP 200: {\"ok\": true}"

    tool = ToolImpl(ToolSpec("http_get", "fetch a path", {"type": "object",
                    "properties": {"path": {"type": "string"}}}), http_get)
    gw = _gateway_with([
        Message("assistant", "", (ToolCall("c1", "http_get", {"path": "/healthz"}),)),
        Message("assistant", "The endpoint is healthy; no finding."),
    ])
    runner = AgentRunner(gw, "finder.recon", "You are a recon agent.", [tool])
    result = runner.run("check health")
    assert result.tool_calls == ["http_get"]
    assert calls["args"] == {"path": "/healthz"}
    assert result.stop_reason == "end"
    assert "healthy" in result.final_text


def test_agent_runner_reports_tool_errors_to_model():
    def boom(args):
        raise RuntimeError("nope")

    tool = ToolImpl(ToolSpec("t", "d", {"type": "object"}), boom)
    gw = _gateway_with([
        Message("assistant", "", (ToolCall("c1", "t", {}),)),
        Message("assistant", "done"),
    ])
    result = AgentRunner(gw, "finder.recon", "sys", [tool]).run("go")
    tool_msg = [m for m in result.messages if m.role == "tool"][0]
    assert "error: RuntimeError: nope" in tool_msg.content


def test_agent_runner_respects_step_cap():
    tool = ToolImpl(ToolSpec("t", "d", {"type": "object"}), lambda a: "ok")
    # Always ask for a tool call => never finishes on its own.
    script = [Message("assistant", "", (ToolCall(f"c{i}", "t", {}),)) for i in range(20)]
    result = AgentRunner(_gateway_with(script), "finder.recon", "sys", [tool], max_steps=3).run("go")
    assert result.stop_reason == "max_steps" and result.steps == 3
