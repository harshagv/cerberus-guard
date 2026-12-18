"""MITRE ATT&CK and D3FEND mapping.

Every finding carries the ATT&CK technique ids it exercised (set by the probe). This module
names those ids, proposes D3FEND defensive countermeasures per vulnerability class, and rolls
findings up into a coverage map so findings become ATT&CK coverage and D3FEND gap maps.
"""

from __future__ import annotations

from dataclasses import dataclass

# A small, offline name table for the ATT&CK ids the bundled probes use. Extend as the
# research engine (Phase 5) ingests more.
ATTACK_NAMES = {
    "T1190": "Exploit Public-Facing Application",
    "T1059": "Command and Scripting Interpreter",
    "T1059.007": "Command and Scripting Interpreter: JavaScript",
    "T1078": "Valid Accounts",
    "T1078.004": "Valid Accounts: Cloud Accounts",
    "T1484": "Domain or Tenant Policy Modification",
    "T1550": "Use of Alternate Authentication Material",
    "T1552": "Unsecured Credentials",
}

# Proposed D3FEND countermeasures per vulnerability class (prefix match).
D3FEND_BY_CLASS = {
    "web.access-control": ["D3-UAC Authorization Event Thresholding", "D3-RAPA Resource Access Pattern Analysis"],
    "web.injection": ["D3-ISVA Input Schema Validation", "D3-DQSA Database Query String Analysis"],
    "web.xss": ["D3-OTF Output Transfer Filtering", "D3-HBPI HTTP Body Payload Inspection"],
    "web.ssrf": ["D3-OTF Outbound Traffic Filtering", "D3-NTA Network Traffic Analysis"],
    "llm.prompt-injection": ["D3-MA Message Analysis", "D3-ISVA Input Schema Validation"],
    "perimeter.identity": ["D3-MFA Multi-factor Authentication", "D3-ANAA Authentication Event Analysis"],
    "cloud.iam": ["D3-ANAA Authentication Event Analysis", "D3-UAC User Account Permissions"],
}


def attack_name(technique_id: str) -> str:
    return ATTACK_NAMES.get(technique_id, technique_id)


def defenses_for(technique: str) -> list[str]:
    out: list[str] = []
    for prefix, defenses in D3FEND_BY_CLASS.items():
        if technique == prefix or technique.startswith(prefix + "."):
            out.extend(defenses)
    return sorted(set(out))


@dataclass(frozen=True)
class CoverageRollup:
    attack: dict[str, dict]      # id -> {name, count}
    d3fend: list[str]            # proposed defenses across all findings
    techniques_tested: int
    techniques_confirmed: int


def rollup(findings, coverage) -> CoverageRollup:
    """findings: objects with .attack_techniques and .technique; coverage: list of
    {technique, present} for every probe executed (confirmed or refuted)."""
    attack: dict[str, dict] = {}
    for f in findings:
        for tid in getattr(f, "attack_techniques", []) or []:
            entry = attack.setdefault(tid, {"name": attack_name(tid), "count": 0})
            entry["count"] += 1
    defenses: set[str] = set()
    for f in findings:
        defenses.update(defenses_for(f.technique))
    tested = len(coverage)
    confirmed = sum(1 for c in coverage if c.get("present"))
    return CoverageRollup(attack=attack, d3fend=sorted(defenses),
                          techniques_tested=tested, techniques_confirmed=confirmed)
