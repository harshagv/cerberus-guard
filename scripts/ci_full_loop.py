#!/usr/bin/env python3
"""End-to-end smoke / Definition-of-Done check.

Bootstraps a signed, authorized demo engagement against the bundled loopback emulator, runs
the full emulate -> find -> fix -> retest -> score loop, and asserts the Definition of Done:
a clean environment produces findings, deploys fixes, re-test-verifies every fix, emits an
evidence pack + detections + scorecard, and leaves an intact audit chain.

No secrets and no network: the demo's authorizing owner is a locally generated key, trusted in
a throwaway CW_HOME. Run from a checkout with the package importable (pip install -e .).

    python scripts/ci_full_loop.py
"""

from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
from pathlib import Path


def _iso(t: dt.datetime) -> str:
    return t.isoformat().replace("+00:00", "Z")


def main() -> int:
    from cerberus_warden.governance.audit import verify_log
    from cerberus_warden.governance.scope import ScopeManifest
    from cerberus_warden.governance.signing import (
        generate_key,
        load_private_key,
        sign_manifest,
        TrustStore,
    )
    from cerberus_warden.teams import run_engagement

    tmp = Path(tempfile.mkdtemp(prefix="cw-ci-"))
    import os

    os.environ["CW_HOME"] = str(tmp / "home")

    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    owner = "owner@demo.invalid"
    scope = {
        "api_version": "cerberus-warden/v1",
        "kind": "ScopeManifest",
        "engagement": {"id": "demo", "name": "CI demo", "client": "Cerberus Warden CI"},
        "authorization": {
            "owner": {"name": "Demo Owner", "email": owner},
            "authorized_at": _iso(now - dt.timedelta(days=1)),
            "statement": "I authorize testing of the assets below.",
        },
        "window": {"not_before": _iso(now - dt.timedelta(days=1)), "not_after": _iso(now + dt.timedelta(days=7))},
        "mode": "active-safe",
        "assets": {"in_scope": [
            {"id": "web", "type": "ip", "value": "127.0.0.1", "environment": "emulator", "criticality": "high"}]},
        "techniques": {"allowed": ["recon.*", "web.*", "api.*", "remediate.*"]},
        "limits": {"max_requests_per_second": 50, "max_concurrency": 2, "max_total_requests": 5000},
        "contacts": {"emergency": [{"name": "Demo Owner", "email": owner}]},
    }

    eng = tmp / "engagements" / "demo"
    eng.mkdir(parents=True)
    import yaml

    (eng / "scope.yaml").write_text(yaml.safe_dump(scope))
    _, pub = generate_key("ci-key")
    TrustStore().add("ci-key", pub, owner)
    manifest = ScopeManifest.model_validate(scope)
    sig = sign_manifest(manifest, load_private_key("ci-key"), "ci-key")
    (eng / "scope.sig").write_text(yaml.safe_dump(sig.model_dump(mode="json")))

    result = run_engagement(eng, "web", port=0, runtime_root=tmp / "rt")
    summary = result.summary
    assurance = summary["assurance"]

    findings = summary["findings"]
    verified = [f for f in findings if f["fix_verified"]]
    checks = {
        "found at least 3 findings": len(findings) >= 3,
        "every finding risk-scored": all(f["risk_band"] for f in findings),
        "every finding re-test-verified": len(verified) == len(findings) and findings,
        "ATT&CK mapped": bool(assurance["attack"]["techniques"]),
        "coverage recorded": assurance["attack"]["coverage_tested"] >= 3,
        "scorecard zero open risk after fixes": assurance["scorecard"]["risk_number"] == 0,
        "evidence pack written": (eng / "reports" / "run-summary.json").exists(),
        "detections emitted": any((eng / "rules").rglob("*")),
        "scorecard history written": (eng / "scorecard" / "history.jsonl").exists(),
    }
    audit = verify_log(eng / "audit.log")
    checks["audit chain intact"] = audit.ok

    print("\nDefinition-of-Done checks:")
    ok = True
    for name, passed in checks.items():
        print(f"  [{'PASS' if passed else 'FAIL'}] {name}")
        ok = ok and passed

    print("\nScorecard:")
    sc = assurance["scorecard"]
    print(f"  risk number {sc['risk_number']} | open crit {sc['open_critical']} | "
          f"verified fixes {sc['verified_fixes']} | coverage {sc['coverage_confirmed']}/{sc['coverage_tested']}")
    print(f"  findings: " + ", ".join(f"{f['technique']}={f['risk_band']}" for f in findings))

    if not ok:
        print("\nDoD FAILED", file=sys.stderr)
        print(json.dumps(summary, indent=2)[:4000], file=sys.stderr)
        return 1
    print("\nDoD PASSED: clean environment -> findings -> verified fixes -> scorecard.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
