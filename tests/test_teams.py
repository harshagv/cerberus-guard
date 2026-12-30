import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import OWNER, fake_resolver, manifest_dict

from cerberus_guard.emulator.targets import webapp
from cerberus_guard.governance import ControlPlane, Impact, netutil
from cerberus_guard.governance.approvals import ApprovalDecision, DenyAllApprover
from cerberus_guard.models import ChatRequest, Message, MockProvider, ModelGateway, ModelsConfig, ToolCall, ToolSpec
from cerberus_guard.orchestration.state import FindingStatus
from cerberus_guard.teams import AgentRunner, ToolImpl, run_engagement, summarize
from cerberus_guard.teams.tools import HttpTool


@pytest.fixture
def web_server():
    httpd = webapp.make_server("127.0.0.1", 0)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield httpd, f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def _candidate_ipv4s() -> list[str]:
    """Local, non-loopback IPv4s that could host a live target, best candidates first."""
    cands: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            cands.append(info[4][0])
    except OSError:
        pass
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        cands.append(s.getsockname()[0])
    except OSError:
        pass
    finally:
        s.close()
    out: list[str] = []
    for ip in cands:
        addr = netutil.parse_ip(ip)
        if addr is None or ip in out:
            continue
        if netutil.in_networks(addr, netutil.LOOPBACK_NETWORKS) \
                or netutil.in_networks(addr, netutil.SENSITIVE_NETWORKS):
            continue
        out.append(ip)
    return out


def _serve_on(ip: str):
    """Bind the vulnerable stand-in to `ip` and confirm it's reachable there; None if not."""
    try:
        httpd = ThreadingHTTPServer((ip, 0), _LiveVulnApp)
    except OSError:
        return None
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    probe = socket.socket()
    probe.settimeout(2)
    try:
        probe.connect((ip, port))
    except OSError:
        httpd.shutdown()
        return None
    finally:
        probe.close()
    return httpd, port


LIVE_HOST = "app.live.example"


class _LiveVulnApp(BaseHTTPRequestHandler):
    """A throwaway, deliberately-vulnerable stand-in for a *customer's* live app, reproducing
    exactly the three web probes' signals. Unlike the bundled training range (loopback only),
    this binds to any interface so the guard sees a real non-loopback live target in a test."""

    def log_message(self, *a):  # keep the test output quiet
        pass

    def _send(self, code, body, ctype):
        payload = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        if parts.path.startswith("/api/invoices/"):            # BOLA: no ownership check
            caller = self.headers.get("X-Tenant", "")
            self._send(200, json.dumps({"id": parts.path.rsplit("/", 1)[-1],
                       "tenant": "t2", "caller_tenant": caller, "amount": 999}), "application/json")
        elif parts.path == "/api/search":                      # SQLi: a quote returns every row
            q = (qs.get("q") or [""])[0]
            rows = ["Widget", "Gadget", "Gizmo"] if "'" in q else ["Widget"]
            self._send(200, json.dumps({"results": rows}), "application/json")
        elif parts.path == "/greet":                           # reflected XSS: name is not encoded
            name = (qs.get("name") or [""])[0]
            self._send(200, f"<html><body>Hello {name}</body></html>", "text/html")
        else:
            self._send(404, "not found", "text/plain")


@pytest.fixture
def live_web_server():
    """Serve the vulnerable stand-in on a NON-loopback address so the guard treats it as live.

    The guard forbids a `live` asset that resolves to loopback, so we bind to the machine's own
    routable IPv4 and reach it there. Where that is not possible (no routable IP, or the host
    cannot talk to its own LAN address), we skip."""
    served = ip = None
    for candidate in _candidate_ipv4s():
        served = _serve_on(candidate)
        if served is not None:
            ip = candidate
            break
    if served is None:
        pytest.skip("no reachable non-loopback IPv4 to host a live target")
    httpd, port = served

    def resolver(host: str) -> list[str]:
        return [ip] if host == LIVE_HOST else fake_resolver(host)

    yield f"http://{LIVE_HOST}:{port}/", resolver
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


def live_scope(url: str, **over):
    d = manifest_dict()
    d["assets"]["in_scope"] = [{"id": "web-live", "type": "url", "value": url,
                                "environment": "live", "criticality": "high"}]
    d["assets"]["out_of_scope"] = []
    d["techniques"] = {"allowed": ["recon.*", "web.*", "remediate.*"], "denied": []}
    d["engagement"] = {"id": "demo", "name": "D", "client": "E"}
    for k, v in over.items():
        d[k] = v
    return d


class _YesApprover:
    def request(self, req):
        return ApprovalDecision(True, "human:test", "yes")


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
    from cerberus_guard.governance import ScopeViolation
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


def test_detections_are_validated(make_engagement, tmp_path):
    path = make_engagement(emulator_scope())
    result = run_engagement(path, "web", port=0, runtime_root=tmp_path / "rt")
    # Every reportable finding has at least one rule proven to fire on its exploit.
    v = result.summary["assurance"]["detection_validation"]
    assert v["validated"] >= 3 and v["total"] >= v["validated"]
    for f in result.summary["findings"]:
        assert f["detection_validation"]
        assert any(d["engine"] == "sigma" and d["validated"] for d in f["detection_validation"])
    # The per-finding proof is persisted alongside the emitted rules.
    assert list((path / "rules" / "validation").glob("*.json"))


def test_scorecard_trend_improves_after_fixes(make_engagement, tmp_path):
    # First run with remediate denied: findings stay open (high risk). Then allow it: fixed.
    rt = tmp_path / "rt"
    p1 = make_engagement(emulator_scope(techniques={"allowed": ["recon.*", "web.*"], "denied": []}), name="demo")
    run_engagement(p1, "web", port=0, max_iterations=1, runtime_root=rt)
    from cerberus_guard.assurance import scorecard as sc
    assert sc.load_history(p1)[-1]["risk_number"] > 0  # open exposure recorded

    # Re-sign the same engagement folder with remediate allowed and run again.
    import yaml as y
    data = y.safe_load((p1 / "scope.yaml").read_text())
    data["techniques"]["allowed"].append("remediate.*")
    (p1 / "scope.yaml").write_text(y.safe_dump(data))
    from cerberus_guard.governance.scope import ScopeManifest
    from cerberus_guard.governance.signing import load_private_key, sign_manifest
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


# -- the full loop against a LIVE target (no emulator range) --------------------------

def test_live_run_denied_without_approval(make_engagement):
    # A live asset needs human LIVE_PROMOTION approval. With the default deny-all approver the
    # run stops in the suite preflight: no probe is ever fired at the target.
    path = make_engagement(live_scope("http://app.corp.example.com/"))
    result = run_engagement(path, "web", live_asset_id="web-live",
                            resolver=fake_resolver, approver=DenyAllApprover())
    assert result.range_status == "not-approved"
    assert result.summary["findings"] == []
    events = [json.loads(line)["event"] for line in (path / "audit.log").read_text().splitlines()]
    assert "approval.decision" in events          # the gate was asked
    assert "deconfliction" not in events          # nothing was executed against the target


def test_live_run_rejects_non_live_asset(make_engagement):
    # Pointing --live at an emulator asset is refused before anything runs.
    scope = live_scope("http://app.corp.example.com/")
    scope["assets"]["in_scope"].append(
        {"id": "emu", "type": "ip", "value": "127.0.0.1", "environment": "emulator"})
    path = make_engagement(scope)
    result = run_engagement(path, "web", live_asset_id="emu",
                            resolver=fake_resolver, approver=_YesApprover())
    assert result.range_status == "live-rejected"
    assert "not live" in result.summary["error"]


def test_live_run_finds_and_recommends_without_deploying(make_engagement, live_web_server):
    url, resolver = live_web_server
    path = make_engagement(live_scope(url))
    result = run_engagement(path, "web", live_asset_id="web-live",
                            resolver=resolver, approver=_YesApprover())

    assert result.range_status == "live"
    assert result.summary["mode"] == "live"
    assert result.summary["iterations"] == 1              # one authorized pass, no retest loop

    statuses = {f["technique"]: f["status"] for f in result.summary["findings"]}
    assert statuses == {
        "web.access-control.bola": "confirmed",
        "web.injection.sqli.boolean": "confirmed",
        "web.xss.reflected": "confirmed",
    }
    # Nothing is auto-closed on a system we do not control.
    assert all(not f["fix_verified"] for f in result.summary["findings"])
    # But every finding still ships remediation guidance + detections (blue-team value).
    assert all(f["fixes"] and f["detections"] for f in result.summary["findings"])
    fix_doc = json.loads((path / result.summary["findings"][0]["fixes"][0]).read_text())
    assert fix_doc["deployed"] is False

    # The fixer never deployed a patch to the live target.
    audit = (path / "audit.log").read_text()
    assert "remediate.deploy" not in audit and "/_admin/harden" not in audit

    # Open risk is reported, not zeroed out (findings remain open).
    assert result.summary["assurance"]["scorecard"]["risk_number"] > 0
    assert list((path / "rules" / "sigma").glob("*.yml"))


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
