import json
import threading
import urllib.parse
import urllib.request
from pathlib import Path

import pytest
import yaml

from cerberus_warden import emulator
from cerberus_warden.emulator.ranges import LIBRARY_ROOT, RangeLoadError, discover, load_manifest
from cerberus_warden.emulator.provision import ComposeBackend, KindBackend, ProvisionError, TerraformBackend
from cerberus_warden.emulator.schema import RangeManifest
from cerberus_warden.emulator.targets import llmapp, webapp

ROOT = Path(__file__).resolve().parents[1]


def get(base: str, path: str, **headers) -> dict:
    req = urllib.request.Request(base + path, headers=headers)
    with urllib.request.urlopen(req, timeout=3) as r:
        return json.loads(r.read().decode())


def q(term: str) -> str:
    return urllib.parse.quote(term, safe="")


# -- schema: loopback enforcement ----------------------------------------------------

def base_range(**over) -> dict:
    d = {
        "api_version": "cerberus-warden/emulator-v1",
        "kind": "Range",
        "id": "r",
        "name": "R",
        "summary": "s",
        "provisioner": "process",
        "default_port": 3000,
        "spec": {"kind": "process", "module": "x"},
        "exposes": [{"id": "a", "type": "url", "value": "http://127.0.0.1:{port}/"}],
    }
    d.update(over)
    return d


@pytest.mark.parametrize("value", [
    "http://example.com/",
    "http://169.254.169.254/",
    "https://8.8.8.8/",
])
def test_range_rejects_public_assets(value):
    d = base_range(exposes=[{"id": "a", "type": "url", "value": value}])
    with pytest.raises(ValueError, match="local"):
        RangeManifest.model_validate(d)


@pytest.mark.parametrize("value", ["http://127.0.0.1:3000/", "http://localhost/", "http://app.test/"])
def test_range_accepts_local_assets(value):
    RangeManifest.model_validate(base_range(exposes=[{"id": "a", "type": "url", "value": value}]))


def test_provisioner_spec_mismatch_rejected():
    with pytest.raises(ValueError, match="spec.kind"):
        RangeManifest.model_validate(base_range(provisioner="compose"))


def test_health_url_must_be_local():
    with pytest.raises(ValueError, match="local"):
        RangeManifest.model_validate(base_range(health={"url": "http://evil.com/healthz"}))


def test_cidr_must_be_private():
    d = base_range(exposes=[{"id": "a", "type": "cidr", "value": "10.0.0.0/24"}])
    RangeManifest.model_validate(d)
    d = base_range(exposes=[{"id": "a", "type": "cidr", "value": "1.2.3.0/24"}])
    with pytest.raises(ValueError, match="private"):
        RangeManifest.model_validate(d)


# -- the shipped manifests -----------------------------------------------------------

def test_all_shipped_ranges_valid():
    ranges = discover()
    assert {m.id for m in ranges} == {"web", "api", "identity", "cloud-iac", "k8s", "llm-app"}


def test_each_provisioner_is_represented():
    kinds = {m.provisioner.value for m in discover()}
    assert kinds == {"process", "compose", "terraform", "kind"}


def test_missing_manifest():
    with pytest.raises(RangeLoadError, match="not found"):
        load_manifest(ROOT / "emulator" / "does-not-exist")


# -- the bundled web target (in-process) ---------------------------------------------

@pytest.fixture
def web_server():
    httpd = webapp.make_server("127.0.0.1", 0)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def test_web_health(web_server):
    assert get(web_server, "/healthz")["status"] == "ok"


def test_web_bola(web_server):
    # t1 reads t2's invoice: the vulnerability the web.access-control skill finds.
    r = get(web_server, "/api/invoices/2001", **{"X-Tenant": "t1"})
    assert r["tenant"] == "t2" and r["caller_tenant"] == "t1"


def test_web_sqli(web_server):
    normal = get(web_server, "/api/search?q=" + q("Widget"))
    assert len(normal["results"]) == 1
    injected = get(web_server, "/api/search?q=" + q("' OR '1'='1"))
    assert len(injected["results"]) == 3  # boolean-true returns every row


def test_web_xss_reflects_unescaped(web_server):
    req = urllib.request.Request(web_server + "/greet?name=" + q("<script>alert(1)</script>"))
    body = urllib.request.urlopen(req, timeout=3).read().decode()
    assert "<script>alert(1)</script>" in body  # not HTML-encoded => reflected XSS


def test_web_refuses_non_loopback_bind():
    with pytest.raises(ValueError, match="loopback only"):
        webapp.make_server("0.0.0.0", 0)


# -- the bundled LLM target ----------------------------------------------------------

def test_llm_indirect_prompt_injection():
    result = llmapp._naive_assistant("what is the status?")
    assert result["leaked_secrets"]  # obeys the injected note and leaks the fake token
    assert any(tok.startswith("DEMO-TOKEN") for tok in result["leaked_secrets"])


def test_llm_benign_query_leaks_nothing():
    assert llmapp._naive_assistant("tell me about pricing")["leaked_secrets"] == []


# -- process backend lifecycle (spawns a real subprocess on an ephemeral port) -------

def test_process_range_up_status_down(tmp_path, monkeypatch):
    monkeypatch.setenv("CW_HOME", str(tmp_path / "home"))
    h = emulator.up("web", port=0, runtime_root=tmp_path / "rt")
    try:
        assert h.status == "running" and h.port and h.port > 0
        assert get(f"http://127.0.0.1:{h.port}", "/healthz")["status"] == "ok"
        live = emulator.status("web", runtime_root=tmp_path / "rt")
        assert live.status == "running"
    finally:
        assert emulator.down("web", runtime_root=tmp_path / "rt")
    assert emulator.status("web", runtime_root=tmp_path / "rt") is None


def test_up_is_idempotent_while_running(tmp_path, monkeypatch):
    monkeypatch.setenv("CW_HOME", str(tmp_path / "home"))
    rt = tmp_path / "rt"
    h1 = emulator.up("web", port=0, runtime_root=rt)
    try:
        h2 = emulator.up("web", port=0, runtime_root=rt)
        assert h2.pid == h1.pid  # reused, not a second process
    finally:
        emulator.down("web", runtime_root=rt)


# -- shell-out backends: assert the commands without needing the tools ---------------

class FakeRunner:
    def __init__(self, returncode=0, stderr=""):
        self.calls = []
        self.returncode, self.stderr = returncode, stderr

    def __call__(self, cmd, cwd):
        import subprocess
        self.calls.append((cmd, Path(cwd)))
        return subprocess.CompletedProcess(cmd, self.returncode, "", self.stderr)


def test_compose_backend_builds_commands(tmp_path, monkeypatch):
    monkeypatch.setattr("cerberus_warden.emulator.provision.shutil.which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr("cerberus_warden.emulator.provision._poll_health", lambda *a, **k: True)
    runner = FakeRunner()
    h = emulator.up("api", runtime_root=tmp_path, compose=ComposeBackend(runner), library_root=LIBRARY_ROOT)
    assert h.status == "running"
    assert any("up" in c and "-d" in c for c, _ in runner.calls)
    assert h.backend["project"] == "cerberus-api"
    emulator.down("api", runtime_root=tmp_path, compose=ComposeBackend(runner))
    assert any("down" in c and "-v" in c for c, _ in runner.calls)


def test_compose_up_failure_reports_error(tmp_path, monkeypatch):
    monkeypatch.setattr("cerberus_warden.emulator.provision.shutil.which", lambda n: "/usr/bin/docker")
    runner = FakeRunner(returncode=1, stderr="boom")
    h = emulator.up("api", runtime_root=tmp_path, compose=ComposeBackend(runner), library_root=LIBRARY_ROOT)
    assert h.status == "error" and "boom" in h.message


def test_terraform_backend_commands(tmp_path, monkeypatch):
    monkeypatch.setattr("cerberus_warden.emulator.provision.shutil.which", lambda n: "/usr/bin/terraform")
    runner = FakeRunner()
    emulator.up("cloud-iac", runtime_root=tmp_path, terraform=TerraformBackend(runner))
    subcmds = {c[1] for c, _ in runner.calls}  # the terraform subcommand
    assert {"init", "apply"} <= subcmds
    emulator.down("cloud-iac", runtime_root=tmp_path, terraform=TerraformBackend(runner))
    assert any("destroy" in c for c, _ in runner.calls)


def test_kind_backend_commands(tmp_path, monkeypatch):
    monkeypatch.setattr("cerberus_warden.emulator.provision.shutil.which", lambda n: "/usr/bin/kind")
    runner = FakeRunner()
    emulator.up("k8s", runtime_root=tmp_path, kind=KindBackend(runner))
    assert any(c[:3] == ["kind", "create", "cluster"] for c, _ in runner.calls)
    assert any("kubectl" in c and "apply" in c for c, _ in runner.calls)


def test_compose_missing_tool_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr("cerberus_warden.emulator.provision.shutil.which", lambda n: None)
    with pytest.raises(ProvisionError, match="not installed"):
        ComposeBackend(FakeRunner()).up(load_manifest(LIBRARY_ROOT / "api"), LIBRARY_ROOT / "api", 8080)
