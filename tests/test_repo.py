"""Repository-level invariants: committed artifacts stay in sync and safe."""

import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import yaml

from cerberus_warden.governance.scope import ScopeManifest, json_schema

ROOT = Path(__file__).resolve().parents[1]


def test_committed_schema_is_current():
    committed = json.loads((ROOT / "schemas" / "scope.schema.json").read_text())
    assert committed == json.loads(json.dumps(json_schema())), "run: python -m cerberus_warden scope schema --out schemas/scope.schema.json"


def test_template_is_valid_apart_from_id():
    data = yaml.safe_load((ROOT / "engagements" / "_template" / "scope.yaml").read_text())
    assert data["engagement"]["id"] == "change-me"
    ScopeManifest.model_validate(data)


def test_template_targets_only_emulator():
    data = yaml.safe_load((ROOT / "engagements" / "_template" / "scope.yaml").read_text())
    assert {a["environment"] for a in data["assets"]["in_scope"]} == {"emulator"}


def test_no_gateway_proxy_dependencies():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    deps = [*project["dependencies"], *sum(project.get("optional-dependencies", {}).values(), [])]
    names = {re.split(r"[<>=!~\[ ]", d)[0].lower() for d in deps}
    assert names.isdisjoint({"litellm", "litellm-proxy"})
    assert len(project["dependencies"]) <= 3, "runtime dependencies need a SECURITY.md justification"


def test_engagement_data_is_gitignored():
    ignore = (ROOT / ".gitignore").read_text()
    assert "engagements/*" in ignore and "*.key" in ignore and "KILL" in ignore


def test_no_secrets_in_models_yaml():
    text = (ROOT / "models.yaml").read_text()
    assert not re.search(r"^\s*api_key\s*:", text, re.M)
    assert not re.search(r"sk-[A-Za-z0-9]{10,}", text)


def test_cli_end_to_end(tmp_path):
    env = {"CW_HOME": str(tmp_path / "home"), "PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"}
    run = lambda *a: subprocess.run([sys.executable, "-m", "cerberus_warden", *a], env=env, capture_output=True, text=True)
    assert run("models", "check").returncode == 0
    out = run("keys", "generate", "--key-id", "k", "--owner-email", "jane.owner@example.com", "--trust")
    assert out.returncode == 0, out.stderr
    assert run("scope", "verify", str(ROOT / "engagements" / "_template")).returncode == 1
    kill = tmp_path / "eng"
    kill.mkdir()
    assert run("kill", "--engagement", str(kill), "--reason", "test").returncode == 0
    assert (kill / "KILL").exists()
    assert "ENGAGED" in run("status", "--engagement", str(kill)).stdout
    # unkill refuses without a TTY
    assert run("unkill", "--engagement", str(kill)).returncode == 1
    assert (kill / "KILL").exists()
    assert run("audit", "verify", str(kill)).returncode == 0
