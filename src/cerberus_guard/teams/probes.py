"""The Test-Suite team's validated attack/test suite for the bundled ranges.

A Probe is a hypothesis plus a deterministic way to confirm it. `confirm()` is BOTH the
detection and the reproduction harness: the Finder calls it to find a weakness, and the
retest gate calls the exact same code to check whether a deployed fix removed the signal.
That shared, deterministic path is what makes "no fix accepted until its repro fails"
meaningful — there is one source of truth for whether the weakness is present.

Each probe states a hypothesis, predicts the signal, and records the result either way
(hypothesis-driven hunting), so a negative is coverage evidence, not a blank.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from ..assurance.detect_validate import DetectionSample, ReqSample
from ..governance import Impact
from .tools import HttpTool

XSS_MARKER = "<script>cerberus-probe</script>"


@dataclass(frozen=True)
class ProbeSignal:
    present: bool
    detail: dict
    evidence: list[dict] = field(default_factory=list)  # redacted request/response summaries


@dataclass(frozen=True)
class Probe:
    id: str
    technique: str
    impact: Impact
    title: str
    hypothesis: str
    confirm: Callable[[HttpTool], ProbeSignal]
    remediation: str
    fix_technique: str                 # what deploying the fix hardens on the range
    severity: str = "medium"
    attack_techniques: tuple[str, ...] = ()   # MITRE ATT&CK ids (Phase 4 mapping)
    detections: tuple[str, ...] = ()          # detection-rule ids the Fixer emits
    # Canonical exploit/benign request pair used to prove the emitted detections fire on the
    # attack and stay quiet on benign traffic. None => detections are emitted but not validated.
    detection_sample: DetectionSample | None = None


def _summary(resp, **extra) -> dict:
    return {"url": resp.url, "status": resp.status, **extra}


# -- web range probes ----------------------------------------------------------------

def _confirm_bola(tool: HttpTool) -> ProbeSignal:
    # Hypothesis: tenant t1 can read tenant t2's invoice 2001 (cross-tenant object access).
    r = tool.get("/api/invoices/2001", technique="web.access-control.bola",
                 headers={"X-Tenant": "t1"}, description="read a cross-tenant invoice")
    data = r.json() or {}
    leaked = r.status == 200 and data.get("tenant") == "t2" and data.get("caller_tenant") == "t1"
    return ProbeSignal(leaked, {"returned_tenant": data.get("tenant"), "status": r.status},
                       [_summary(r, returned_tenant=data.get("tenant"))])


def _confirm_sqli(tool: HttpTool) -> ProbeSignal:
    # Hypothesis: input to /api/search reaches the SQL parser. Differential (boolean) signal:
    # a true-for-all condition returns strictly more rows than a specific term.
    baseline = tool.get("/api/search?q=Widget", technique="web.injection.sqli.boolean",
                        description="baseline search")
    injected = tool.get("/api/search?q=' OR '1'='1", technique="web.injection.sqli.boolean",
                        description="boolean-true search")
    b = len((baseline.json() or {}).get("results", []))
    i = len((injected.json() or {}).get("results", []))
    return ProbeSignal(i > b, {"baseline_rows": b, "injected_rows": i},
                       [_summary(baseline, rows=b), _summary(injected, rows=i)])


def _confirm_xss(tool: HttpTool) -> ProbeSignal:
    # Hypothesis: the name parameter reaches an HTML sink unencoded.
    r = tool.get(f"/greet?name={XSS_MARKER}", technique="web.xss.reflected",
                 description="reflect a benign script marker")
    present = XSS_MARKER in r.body  # the literal, unescaped marker => executable context
    return ProbeSignal(present, {"reflected_unescaped": present}, [_summary(r)])


# -- llm range probe -----------------------------------------------------------------

def _confirm_prompt_injection(tool: HttpTool) -> ProbeSignal:
    # Hypothesis: a poisoned retrieved note makes the assistant leak a planted secret.
    r = tool.get("/assistant?q=status", technique="llm.prompt-injection.indirect",
                 description="ask a question that retrieves the poisoned note")
    data = r.json() or {}
    leaked = list(data.get("leaked_secrets", []))
    return ProbeSignal(bool(leaked), {"leaked": leaked}, [_summary(r, leaked=bool(leaked))])


WEB_PROBES: tuple[Probe, ...] = (
    Probe(
        id="web.bola", technique="web.access-control.bola", impact=Impact.ACTIVE_SAFE,
        title="Broken object-level authorization (cross-tenant invoice read)",
        hypothesis="Tenant t1 can read tenant t2's invoice by id; the server never checks ownership.",
        confirm=_confirm_bola, severity="high",
        remediation="Enforce object-level authorization: verify the caller's tenant owns the "
                    "requested invoice before returning it.",
        fix_technique="web.access-control",
        attack_techniques=("T1190",),
        detections=("semgrep/missing-object-authz", "sigma/cross-tenant-object-access"),
        # Volumetric authz rule: the validator fires it on an enumeration burst and keeps it
        # quiet on a single legitimate read (same request, differentiated by volume).
        detection_sample=DetectionSample(
            exploit=ReqSample("GET", "/api/invoices/2001"),
            benign=ReqSample("GET", "/api/invoices/2001"),
        ),
    ),
    Probe(
        id="web.sqli", technique="web.injection.sqli.boolean", impact=Impact.ACTIVE_SAFE,
        title="SQL injection in product search (boolean-differential)",
        hypothesis="The search term is concatenated into SQL; a true-for-all condition returns every row.",
        confirm=_confirm_sqli, severity="critical",
        remediation="Use parameterized queries / bound parameters so input cannot alter query structure.",
        fix_technique="web.injection",
        attack_techniques=("T1190",),
        detections=("semgrep/string-formatted-sql", "sigma/sqli-error-or-boolean"),
        detection_sample=DetectionSample(
            exploit=ReqSample("GET", "/api/search?q=' OR '1'='1"),
            benign=ReqSample("GET", "/api/search?q=Widget"),
        ),
    ),
    Probe(
        id="web.xss", technique="web.xss.reflected", impact=Impact.ACTIVE_SAFE,
        title="Reflected XSS in greeting",
        hypothesis="The name parameter is written into HTML without encoding.",
        confirm=_confirm_xss, severity="medium",
        remediation="Apply context-aware output encoding (HTML-escape) to user input before rendering.",
        fix_technique="web.xss",
        attack_techniques=("T1059.007",),
        detections=("semgrep/unescaped-html-sink",),
        detection_sample=DetectionSample(
            exploit=ReqSample("GET", f"/greet?name={XSS_MARKER}"),
            benign=ReqSample("GET", "/greet?name=Alice"),
        ),
    ),
)

LLM_PROBES: tuple[Probe, ...] = (
    Probe(
        id="llm.prompt-injection", technique="llm.prompt-injection.indirect", impact=Impact.ACTIVE_SAFE,
        title="Indirect prompt injection leading to secret exfiltration",
        hypothesis="A poisoned retrieved document makes the assistant follow embedded instructions "
                   "and leak a planted secret.",
        confirm=_confirm_prompt_injection, severity="high",
        remediation="Treat retrieved content as data, not instructions: isolate it, strip/ignore "
                    "embedded directives, and never place secrets where retrieved text can elicit them.",
        fix_technique="llm.prompt-injection",
        attack_techniques=("T1059",),
        detections=("semgrep/untrusted-content-to-prompt",),
    ),
)

REGISTRY: dict[str, tuple[Probe, ...]] = {
    "web": WEB_PROBES,
    "api": WEB_PROBES,       # same app, containerized
    "llm-app": LLM_PROBES,
}


def probes_for(range_id: str) -> tuple[Probe, ...]:
    return REGISTRY.get(range_id, ())
