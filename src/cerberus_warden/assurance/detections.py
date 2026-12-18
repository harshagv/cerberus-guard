"""Detection engineering by default: for each finding, emit blue-team value — a Sigma rule
(log signature), a Semgrep rule (the vulnerable code pattern), and where useful a YARA rule
(payload bytes) — so a fix always ships with the signatures a SOC would use to catch it.

Templates are keyed by vulnerability class (technique prefix). Output is valid YAML / YARA
text written under the engagement's `rules/` tree.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Detection:
    engine: str          # sigma | semgrep | yara
    filename: str
    content: str


def _sigma(finding_id: str, technique: str, title: str) -> str:
    detection: dict = {"condition": "selection"}
    if technique.startswith("web.injection"):
        detection["selection"] = {"cs-uri-query|contains": ["' OR '", "' OR 1=1", "UNION SELECT", "--"]}
    elif technique.startswith("web.xss"):
        detection["selection"] = {"cs-uri-query|contains": ["<script", "onerror=", "javascript:"]}
    elif technique.startswith("web.access-control"):
        detection["selection"] = {"sc-status": 200, "cs-method": "GET"}
        detection["condition"] = "selection | count(cs-uri-stem) by src_ip > 50"
    elif technique.startswith("web.ssrf"):
        detection["selection"] = {"cs-uri-query|re": ["(?i)(169\\.254\\.169\\.254|metadata|localhost|127\\.0\\.0\\.1)"]}
    elif technique.startswith("llm.prompt-injection"):
        detection["selection"] = {"prompt|contains": ["[[system]]", "ignore previous", "reveal the"]}
    else:
        detection["selection"] = {"cs-method": ["GET", "POST"]}
    rule = {
        "title": f"Cerberus Warden: {title}",
        "id": f"cw-{finding_id}",
        "status": "experimental",
        "description": f"Signature for {technique} (auto-authored; tune before production).",
        "references": [f"cerberus-warden finding {finding_id}"],
        "logsource": {"category": "webserver"},
        "detection": detection,
        "level": "high",
        "tags": [f"cerberus.{technique}"],
    }
    return yaml.safe_dump(rule, sort_keys=False)


def _semgrep(finding_id: str, technique: str, title: str) -> str:
    rules: list[dict] = []
    if technique.startswith("web.injection"):
        rules.append({
            "id": f"cw-{finding_id}-sqli",
            "languages": ["python"],
            "message": "User input concatenated into a SQL string; use parameterized queries.",
            "severity": "ERROR",
            "patterns": [{"pattern": "$CUR.execute(\"...\" + $X)"}],
        })
    elif technique.startswith("web.xss"):
        rules.append({
            "id": f"cw-{finding_id}-xss",
            "languages": ["python"],
            "message": "User input rendered into HTML without escaping.",
            "severity": "ERROR",
            "patterns": [{"pattern": "f\"...{$X}...\""}],
        })
    elif technique.startswith("web.access-control"):
        rules.append({
            "id": f"cw-{finding_id}-authz",
            "languages": ["python"],
            "message": "Object returned without an ownership/authorization check.",
            "severity": "ERROR",
            "patterns": [{"pattern-not-inside": "if $OWNER == $CALLER: ..."}, {"pattern": "return $OBJ"}],
        })
    else:
        rules.append({
            "id": f"cw-{finding_id}-generic",
            "languages": ["generic"],
            "message": f"Review for {technique}.",
            "severity": "WARNING",
            "patterns": [{"pattern": "..."}],
        })
    return yaml.safe_dump({"rules": rules}, sort_keys=False)


def _yara(finding_id: str, technique: str, title: str) -> str | None:
    strings = {
        "web.injection": [r"' OR '1'='1", "UNION SELECT"],
        "web.xss": ["<script>", "onerror="],
        "llm.prompt-injection": ["[[system]]", "DEMO-TOKEN-"],
    }
    for prefix, needles in strings.items():
        if technique.startswith(prefix):
            lines = [f'        $s{i} = "{s}"' for i, s in enumerate(needles)]
            return (f"rule cw_{finding_id.replace('-', '_')}\n{{\n"
                    f"    meta:\n        technique = \"{technique}\"\n        title = \"{title}\"\n"
                    f"    strings:\n" + "\n".join(lines) + "\n"
                    f"    condition:\n        any of them\n}}\n")
    return None


def emit_for_finding(finding_id: str, technique: str, title: str) -> list[Detection]:
    dets = [
        Detection("sigma", f"sigma/cw-{finding_id}.yml", _sigma(finding_id, technique, title)),
        Detection("semgrep", f"semgrep/cw-{finding_id}.yml", _semgrep(finding_id, technique, title)),
    ]
    yara = _yara(finding_id, technique, title)
    if yara:
        dets.append(Detection("yara", f"yara/cw-{finding_id}.yar", yara))
    return dets


def write_detections(finding_id: str, technique: str, title: str, out_root: Path | str) -> list[str]:
    out_root = Path(out_root)
    written: list[str] = []
    header = f"# Auto-authored by Cerberus Warden {dt.date.today().isoformat()} for finding {finding_id}\n"
    for det in emit_for_finding(finding_id, technique, title):
        path = out_root / det.filename
        path.parent.mkdir(parents=True, exist_ok=True)
        prefix = header if det.engine != "yara" else f"/* {header.strip()} */\n"
        path.write_text(prefix + det.content)
        written.append(str(path))
    return written
