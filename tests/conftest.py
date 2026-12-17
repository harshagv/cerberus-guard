from __future__ import annotations

import copy
import datetime as dt
from pathlib import Path
from typing import Any

import pytest
import yaml

from cerberus_warden.governance.scope import ScopeManifest
from cerberus_warden.governance.signing import TrustStore, generate_key, load_private_key, sign_manifest

OWNER = "owner@example.com"
NOW = dt.datetime.now(dt.UTC).replace(microsecond=0)


def _iso(t: dt.datetime) -> str:
    return t.isoformat().replace("+00:00", "Z")


BASE: dict[str, Any] = {
    "api_version": "cerberus-warden/v1",
    "kind": "ScopeManifest",
    "engagement": {"id": "demo", "name": "Demo", "client": "Example Corp"},
    "authorization": {
        "owner": {"name": "Olive Owner", "email": OWNER},
        "authorized_at": _iso(NOW - dt.timedelta(days=1)),
        "statement": "I am authorized to approve testing of the assets below.",
    },
    "window": {"not_before": _iso(NOW - dt.timedelta(days=1)), "not_after": _iso(NOW + dt.timedelta(days=7))},
    "mode": "active-safe",
    "assets": {
        "in_scope": [
            {"id": "web", "type": "url", "value": "http://127.0.0.1:3000/", "environment": "emulator"},
            {"id": "api", "type": "url", "value": "http://api.range.test:8080/v1", "environment": "emulator"},
            {"id": "corp", "type": "domain", "value": "*.corp.example.com", "environment": "live", "criticality": "high"},
            {"id": "dc-net", "type": "cidr", "value": "10.20.0.0/24", "environment": "live"},
            {"id": "aws-prod", "type": "cloud_account", "value": "123456789012", "environment": "live"},
        ],
        "out_of_scope": [
            {"type": "url", "value": "http://127.0.0.1:3000/admin", "reason": "admin excluded"},
            {"type": "host", "value": "payroll.corp.example.com", "reason": "third-party hosted"},
            {"type": "ip", "value": "10.20.0.99", "reason": "shared printer"},
        ],
    },
    "techniques": {"allowed": ["recon.*", "web.*", "cloud.*"], "denied": ["web.ssrf.metadata"]},
    "limits": {"max_requests_per_second": 50, "max_concurrency": 2, "max_total_requests": 1000},
    "contacts": {"emergency": [{"name": "Olive Owner", "email": OWNER}]},
}

DNS = {
    "api.range.test": ["127.0.0.1"],
    "app.corp.example.com": ["203.0.113.10"],
    "payroll.corp.example.com": ["203.0.113.20"],
    "sneaky.corp.example.com": ["169.254.169.254"],
    "loop.corp.example.com": ["127.0.0.1"],
    "printer-alias.corp.example.com": ["10.20.0.99"],
    "db.internal-dns.example": ["10.20.0.5"],
    "evil.range.test": ["93.184.216.34"],
}


def fake_resolver(host: str) -> list[str]:
    if host not in DNS:
        raise OSError(f"NXDOMAIN {host}")
    return DNS[host]


def manifest_dict(**overrides: Any) -> dict[str, Any]:
    d = copy.deepcopy(BASE)
    for dotted, value in overrides.items():
        node = d
        keys = dotted.split("__")
        for k in keys[:-1]:
            node = node[k]
        node[keys[-1]] = value
    return d


def manifest(**overrides: Any) -> ScopeManifest:
    return ScopeManifest.model_validate(manifest_dict(**overrides))


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "cw-home"
    monkeypatch.setenv("CW_HOME", str(home))
    monkeypatch.delenv("CW_KILL", raising=False)
    return home


@pytest.fixture
def signer(isolated_home: Path) -> str:
    _, pub = generate_key("owner-key")
    TrustStore().add("owner-key", pub, OWNER)
    return "owner-key"


@pytest.fixture
def make_engagement(tmp_path: Path, signer: str):
    def _make(data: dict[str, Any] | None = None, *, sign: bool = True, name: str = "demo") -> Path:
        data = data or manifest_dict()
        path = tmp_path / "engagements" / name
        path.mkdir(parents=True, exist_ok=True)
        (path / "scope.yaml").write_text(yaml.safe_dump(data))
        if sign:
            m = ScopeManifest.model_validate(data)
            sig = sign_manifest(m, load_private_key(signer), signer)
            (path / "scope.sig").write_text(yaml.safe_dump(sig.model_dump(mode="json")))
        return path

    return _make
