"""`cerberus` / `python -m cerberus_guard`: operator CLI for the Phase 0 safety spine."""

from __future__ import annotations

import argparse
import datetime as dt
import getpass
import json
import re
import shutil
import sys
from pathlib import Path

import yaml
from pydantic import ValidationError

from .governance import killswitch as ks
from .governance.audit import AuditLog, verify_log
from .governance.engagement import SIGNATURE_FILE, load_engagement, load_manifest
from .governance.errors import CerberusError
from .governance.scope import json_schema
from .governance.signing import TrustStore, cw_home, generate_key, load_private_key, sign_manifest
from . import emulator
from .emulator.ranges import RangeLoadError, discover
from .models.config import load_models_config
from .skills import LIBRARY_ROOT, RouteQuery, load_skills
from .skills.router import SkillRouter

REPO_ROOT = Path(__file__).resolve().parents[2]
SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")


def _ok(msg: str) -> int:
    print(f"OK  {msg}")
    return 0


def _fail(msg: str) -> int:
    print(f"FAIL {msg}", file=sys.stderr)
    return 1


def _confirm(prompt: str) -> bool:
    if not sys.stdin.isatty():
        print("refusing: this needs an interactive terminal", file=sys.stderr)
        return False
    return input(f"{prompt} Type 'yes' to continue: ").strip() == "yes"


# -- scope ---------------------------------------------------------------------------

def cmd_scope_schema(a: argparse.Namespace) -> int:
    text = json.dumps(json_schema(), indent=2, sort_keys=True) + "\n"
    if a.out:
        Path(a.out).write_text(text)
        return _ok(f"wrote {a.out}")
    sys.stdout.write(text)
    return 0


def cmd_scope_validate(a: argparse.Namespace) -> int:
    m = load_manifest(Path(a.engagement))
    return _ok(f"{m.engagement.id}: schema valid ({len(m.assets.in_scope)} in-scope assets, mode {m.mode.value}); "
               "signature and window not checked, use `scope verify`")


def cmd_scope_verify(a: argparse.Namespace) -> int:
    e = load_engagement(Path(a.engagement))
    w = e.manifest.window
    return _ok(f"{e.id}: authorized by {e.manifest.authorization.owner.email} (key {e.signer.key_id}), "
               f"window {w.not_before.isoformat()} → {w.not_after.isoformat()}")


def cmd_scope_sign(a: argparse.Namespace) -> int:
    path = Path(a.engagement)
    manifest = load_manifest(path)
    trusted = TrustStore().get(a.key_id)
    owner = manifest.authorization.owner.email.lower()
    if trusted is None or trusted.owner_email != owner:
        return _fail(f"key {a.key_id!r} is not registered to the authorizing owner {owner} in the trust store")
    print(yaml.safe_dump(manifest.model_dump(mode="json"), sort_keys=False))
    if not _confirm(f"You are signing the scope above as {owner}."):
        return _fail("not signed")
    sig = sign_manifest(manifest, load_private_key(a.key_id), a.key_id)
    (path / SIGNATURE_FILE).write_text(yaml.safe_dump(sig.model_dump(mode="json"), sort_keys=False))
    return _ok(f"wrote {path / SIGNATURE_FILE}")


# -- keys ----------------------------------------------------------------------------

def cmd_keys_generate(a: argparse.Namespace) -> int:
    path, pub = generate_key(a.key_id)
    print(f"private key: {path}  (keep it secret; never commit it)")
    print(f"public key:  {pub}")
    if a.trust:
        TrustStore().add(a.key_id, pub, a.owner_email)
        print(f"trusted locally for {a.owner_email}")
    return 0


def cmd_keys_trust(a: argparse.Namespace) -> int:
    TrustStore().add(a.key_id, a.public_key, a.owner_email)
    return _ok(f"trusted {a.key_id} for {a.owner_email}")


# -- engagement ----------------------------------------------------------------------

def cmd_engagement_new(a: argparse.Namespace) -> int:
    if not SLUG.match(a.name):
        return _fail("engagement id must match ^[a-z0-9][a-z0-9._-]{0,62}$")
    src = REPO_ROOT / "engagements" / "_template"
    dst = REPO_ROOT / "engagements" / a.name
    if dst.exists():
        return _fail(f"{dst} already exists")
    shutil.copytree(src, dst)
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    text = (dst / "scope.yaml").read_text()
    text = text.replace("id: change-me ", f"id: {a.name} ")
    text = re.sub(r"authorized_at: \S+", f"authorized_at: {now.isoformat().replace('+00:00', 'Z')}", text)
    text = re.sub(r"not_before: \S+", f"not_before: {now.isoformat().replace('+00:00', 'Z')}", text)
    end = now + dt.timedelta(days=30)
    text = re.sub(r"not_after: \S+", f"not_after: {end.isoformat().replace('+00:00', 'Z')}", text)
    (dst / "scope.yaml").write_text(text)
    return _ok(f"created {dst}; edit scope.yaml, then have the owner run `scope sign`")


# -- kill switch ---------------------------------------------------------------------

def _sentinel(a: argparse.Namespace) -> Path:
    return Path(a.engagement) / ks.SENTINEL if a.engagement else ks.global_sentinel()


def cmd_kill(a: argparse.Namespace) -> int:
    path = _sentinel(a)
    ks.engage(path, a.reason, getpass.getuser())
    if a.engagement:
        AuditLog(Path(a.engagement) / "audit.log").append("killswitch.engaged", reason=a.reason, actor=getpass.getuser())
    return _ok(f"kill switch engaged: {path}")


def cmd_unkill(a: argparse.Namespace) -> int:
    path = _sentinel(a)
    if not path.exists():
        return _ok("kill switch was not engaged")
    if not _confirm(f"Release kill switch {path}?"):
        return _fail("kill switch left engaged")
    ks.release(path)
    if a.engagement:
        AuditLog(Path(a.engagement) / "audit.log").append("killswitch.released", actor=getpass.getuser())
    return _ok(f"released {path}")


def cmd_status(a: argparse.Namespace) -> int:
    reason = ks.KillSwitch(Path(a.engagement) if a.engagement else None).engaged()
    print(f"CW_HOME:     {cw_home()}")
    print(f"kill switch: {'ENGAGED - ' + reason if reason else 'clear'}")
    if a.engagement:
        try:
            e = load_engagement(Path(a.engagement))
            print(f"scope:       authorized ({e.id}, mode {e.manifest.mode.value})")
        except CerberusError as exc:
            print(f"scope:       NOT AUTHORIZED - {exc}")
        r = verify_log(Path(a.engagement) / "audit.log")
        print(f"audit log:   {'intact' if r.ok else 'BROKEN - ' + str(r.error)} ({r.entries} entries)")
    return 0


# -- audit / models ------------------------------------------------------------------

def cmd_audit_verify(a: argparse.Namespace) -> int:
    r = verify_log(Path(a.engagement) / "audit.log")
    if not r.ok:
        return _fail(f"audit log tampered or corrupt after {r.entries} entries: {r.error}")
    return _ok(f"{r.entries} entries, chain intact; head {r.head}")


def cmd_models_check(a: argparse.Namespace) -> int:
    cfg = load_models_config(a.config)
    for role in sorted(cfg.roles):
        chain = " → ".join(f"{n} ({m.provider}:{m.model})" for n, m, _ in cfg.for_role(role))
        print(f"  {role:16} {chain}")
    return _ok(f"{a.config}: {len(cfg.roles)} roles wired, capability requirements met")


def cmd_skills_list(a: argparse.Namespace) -> int:
    skills = load_skills(a.dir or LIBRARY_ROOT)
    for s in sorted(skills, key=lambda s: (s.meta.layer.value, s.id)):
        cites = f"  [{len(s.meta.references)} refs]" if s.meta.references else ""
        print(f"  {s.meta.layer.value:10} {s.id:24} {s.meta.title}{cites}")
    return _ok(f"{len(skills)} skills in {a.dir or LIBRARY_ROOT}")


def cmd_skills_match(a: argparse.Namespace) -> int:
    router = SkillRouter(load_skills(a.dir or LIBRARY_ROOT))
    matches = router.match(RouteQuery(text=a.text or "", technique=a.technique, asset_type=a.asset_type,
                                      team=a.team), limit=a.limit)
    if not matches:
        return _fail("no skill matched")
    for m in matches:
        print(f"  {m.score:6.1f}  {m.skill.id:24} {m.skill.meta.title}")
        print(f"          └ {'; '.join(m.reasons)}")
    return 0


def cmd_research_cycle(a: argparse.Namespace) -> int:
    from .research import FileSource, ResearchPaths, run_cycle

    sources = [FileSource(a.sources)]
    paths = ResearchPaths.under(a.research_root, a.skills or LIBRARY_ROOT)
    result = run_cycle(sources, paths, promote=a.promote)
    s = result.summary()
    mode = "PROMOTE (library updated)" if a.promote else "dry run (no library changes)"
    print(f"  mode:        {mode}")
    print(f"  ingested:    {s['ingested']} cited item(s) -> {paths.knowledge_base}")
    print(f"  candidates:  {s['candidates']}")
    if s["promoted"]:
        print(f"  promoted:    {', '.join(s['promoted'])}")
    for q in s["quarantined"]:
        print(f"  quarantined: {q['id']} — {q['reason']}")
    print(f"  digest:      {s['digest']}")
    if not a.promote and any(c.status.value == "validated" for c in result.candidates):
        print("\n  validated candidates are ready; re-run with --promote (human review) to merge.")
    return _ok("research cycle complete")


def cmd_research_digest(a: argparse.Namespace) -> int:
    digests = sorted(Path(a.research_root).glob("digests/digest-*.md"))
    if not digests:
        return _fail(f"no digests under {Path(a.research_root) / 'digests'}; run `research cycle` first")
    print(digests[-1].read_text())
    return _ok(f"latest digest: {digests[-1]}")


def _print_handle(h) -> None:
    print(f"  range:   {h.range_id} ({h.provisioner})")
    print(f"  status:  {h.status}" + (f" — {h.message}" if h.message else ""))
    if h.port:
        print(f"  port:    {h.port}")
    for a in h.assets:
        print(f"  asset:   {a['id']}  {a['value']}")


def cmd_emulate_list(a: argparse.Namespace) -> int:
    try:
        ranges = discover()
    except RangeLoadError as exc:
        return _fail(str(exc))
    for m in ranges:
        runs = "runs out of the box" if m.provisioner.value == "process" else f"needs {m.provisioner.value}"
        print(f"  {m.id:12} {m.provisioner.value:10} {m.name}  ({runs})")
    return _ok(f"{len(ranges)} ranges")


def cmd_emulate_up(a: argparse.Namespace) -> int:
    h = emulator.up(a.range, port=a.port)
    _print_handle(h)
    if h.status != "running":
        return _fail(f"range {a.range} did not come up: {h.message}")
    return _ok(f"{a.range} is up")


def cmd_emulate_status(a: argparse.Namespace) -> int:
    if a.range:
        h = emulator.status(a.range)
        if h is None:
            return _fail(f"{a.range} is not running")
        _print_handle(h)
        return 0
    handles = emulator.running()
    if not handles:
        return _ok("no ranges running")
    for h in handles:
        print(f"  {h.range_id:12} {h.status:10} {h.provisioner}")
    return 0


def cmd_emulate_down(a: argparse.Namespace) -> int:
    if emulator.down(a.range):
        return _ok(f"{a.range} torn down (data removed)")
    return _ok(f"{a.range} was not running")


def cmd_run(a: argparse.Namespace) -> int:
    from .governance.approvals import ConsoleApprover, DenyAllApprover
    from .teams import run_engagement

    approver = ConsoleApprover() if a.approve else DenyAllApprover()
    live = getattr(a, "live", None)
    if live and not a.approve:
        print("  note: a live target needs human approval; re-run with --approve on a terminal.")
    if live:
        result = run_engagement(Path(a.engagement), a.range, live_asset_id=live,
                                approver=approver)
    else:
        result = run_engagement(Path(a.engagement), a.range, approver=approver,
                                max_iterations=a.iterations, port=a.port, keep_range=a.keep_range)
    if "error" in result.summary:
        what = f"live asset rejected: {result.summary['error']}" if live else f"range did not come up: {result.summary['error']}"
        return _fail(what)
    if result.range_status == "not-approved":
        return _fail("live target not approved; no probes were run (re-run with --approve on a terminal)")
    if live:
        print(f"  mode: LIVE target {live} (no fix deployed; remediation recommended)")
    c = result.summary["counts"]
    for f in result.summary["findings"]:
        mark = "✓ fixed" if f["fix_verified"] else f["status"]
        risk = f.get("risk_band") or "-"
        print(f"  [{risk:8} {str(f.get('risk_score') or ''):>3}] {f['technique']:28} {mark}")
    sc = result.summary.get("assurance", {}).get("scorecard", {})
    verified = c.get("fix_verified", 0)
    print(f"\n  iterations: {result.summary['iterations']}  findings: {len(result.summary['findings'])}  "
          f"fixes verified: {verified}")
    if sc:
        print(f"  risk number: {sc['risk_number']}  open critical: {sc['open_critical']}  "
              f"open high: {sc['open_high']}  coverage: {sc['coverage_confirmed']}/{sc['coverage_tested']}")
    return _ok(f"run complete; evidence pack in {Path(a.engagement) / 'reports'}")


def cmd_score(a: argparse.Namespace) -> int:
    from .assurance import scorecard as sc
    history = sc.load_history(Path(a.engagement))
    if not history:
        return _fail("no scorecard history; run the engagement first")
    latest = history[-1]
    print(f"  engagement:   {latest['engagement']}")
    print(f"  risk number:  {latest['risk_number']} / 100")
    print(f"  open:         {latest['open_critical']} critical, {latest['open_high']} high")
    print(f"  findings:     {latest['total_findings']} total, {latest['verified_fixes']} fixes verified")
    print(f"  coverage:     {latest['coverage_confirmed']}/{latest['coverage_tested']} hypotheses confirmed")
    if latest.get("mttr_seconds") is not None:
        print(f"  MTTR:         {latest['mttr_seconds']:.3f}s (this run)")
    tr = sc.trend(Path(a.engagement))
    if tr:
        arrow = {"improving": "↓ improving", "regressing": "↑ regressing", "flat": "→ flat"}[tr.direction]
        print(f"  trend:        {arrow} (Δrisk {tr.risk_number:+d}, Δcritical {tr.open_critical:+d}) over {len(history)} runs")
    else:
        print(f"  trend:        (needs a second run; {len(history)} recorded)")
    for r in latest.get("top_risks", [])[:5]:
        print(f"    [{r['band']:8} {r['risk']:>3}] {r['technique']:28} {r['status']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cerberus", description="Cerberus Guard operator CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    scope = sub.add_parser("scope", help="scope manifests").add_subparsers(dest="sub", required=True)
    s = scope.add_parser("schema", help="print/write the JSON Schema")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_scope_schema)
    for name, fn, hlp in (("validate", cmd_scope_validate, "schema check only"),
                          ("verify", cmd_scope_verify, "full authorization check")):
        s = scope.add_parser(name, help=hlp)
        s.add_argument("engagement")
        s.set_defaults(fn=fn)
    s = scope.add_parser("sign", help="sign scope.yaml as the authorizing owner")
    s.add_argument("engagement")
    s.add_argument("--key-id", required=True)
    s.set_defaults(fn=cmd_scope_sign)

    keys = sub.add_parser("keys", help="signing keys and trust store").add_subparsers(dest="sub", required=True)
    s = keys.add_parser("generate")
    s.add_argument("--key-id", required=True)
    s.add_argument("--owner-email", required=True)
    s.add_argument("--trust", action="store_true", help="also trust it locally (owner == operator)")
    s.set_defaults(fn=cmd_keys_generate)
    s = keys.add_parser("trust")
    s.add_argument("--key-id", required=True)
    s.add_argument("--owner-email", required=True)
    s.add_argument("--public-key", required=True)
    s.set_defaults(fn=cmd_keys_trust)

    eng = sub.add_parser("engagement").add_subparsers(dest="sub", required=True)
    s = eng.add_parser("new")
    s.add_argument("name")
    s.set_defaults(fn=cmd_engagement_new)

    for name, fn in (("kill", cmd_kill), ("unkill", cmd_unkill), ("status", cmd_status)):
        s = sub.add_parser(name)
        s.add_argument("--engagement")
        if name == "kill":
            s.add_argument("--reason", required=True)
        s.set_defaults(fn=fn)

    audit = sub.add_parser("audit").add_subparsers(dest="sub", required=True)
    s = audit.add_parser("verify")
    s.add_argument("engagement")
    s.set_defaults(fn=cmd_audit_verify)

    models = sub.add_parser("models").add_subparsers(dest="sub", required=True)
    s = models.add_parser("check")
    s.add_argument("--config", default=str(REPO_ROOT / "models.yaml"))
    s.set_defaults(fn=cmd_models_check)

    skills = sub.add_parser("skills", help="the provider-neutral skill library").add_subparsers(dest="sub", required=True)
    s = skills.add_parser("list")
    s.add_argument("--dir")
    s.set_defaults(fn=cmd_skills_list)
    s = skills.add_parser("match", help="which skills a description would load")
    s.add_argument("text", nargs="?", default="")
    s.add_argument("--technique")
    s.add_argument("--asset-type")
    s.add_argument("--team")
    s.add_argument("--dir")
    s.add_argument("--limit", type=int, default=5)
    s.set_defaults(fn=cmd_skills_match)

    research = sub.add_parser("research", help="threat-intel research engine (feeds the Test-Suite)")
    research_sub = research.add_subparsers(dest="sub", required=True)
    s = research_sub.add_parser("cycle", help="ingest -> synthesize -> validate -> digest (promote is opt-in)")
    s.add_argument("--sources", default="research/ingest", help="directory of JSON feed files")
    s.add_argument("--research-root", default="research", help="where the knowledge base, quarantine and digests live")
    s.add_argument("--skills", help="skill library to promote into (default: bundled library)")
    s.add_argument("--promote", action="store_true", help="merge validated candidates into the library (human review)")
    s.set_defaults(fn=cmd_research_cycle)
    s = research_sub.add_parser("digest", help="print the latest research digest")
    s.add_argument("--research-root", default="research")
    s.set_defaults(fn=cmd_research_digest)

    s = sub.add_parser("run", help="run the full emulate -> find -> fix -> retest -> score loop")
    s.add_argument("engagement")
    s.add_argument("--range", default="web", help="emulator range to stand up, or the probe suite to use with --live")
    s.add_argument("--live", metavar="ASSET_ID",
                   help="test a real in-scope `live` asset by id instead of an emulator range "
                        "(no fix is deployed; needs --approve for the human live-promotion gate)")
    s.add_argument("--iterations", type=int, default=3)
    s.add_argument("--port", type=int)
    s.add_argument("--keep-range", action="store_true", help="leave the range up after the run")
    s.add_argument("--approve", action="store_true", help="prompt for human approval gates on a TTY")
    s.set_defaults(fn=cmd_run)

    s = sub.add_parser("score", help="show the posture scorecard and trend for an engagement")
    s.add_argument("engagement")
    s.set_defaults(fn=cmd_score)

    emu = sub.add_parser("emulate", help="disposable emulator ranges").add_subparsers(dest="sub", required=True)
    emu.add_parser("list").set_defaults(fn=cmd_emulate_list)
    s = emu.add_parser("up")
    s.add_argument("range")
    s.add_argument("--port", type=int)
    s.set_defaults(fn=cmd_emulate_up)
    s = emu.add_parser("status")
    s.add_argument("range", nargs="?")
    s.set_defaults(fn=cmd_emulate_status)
    s = emu.add_parser("down")
    s.add_argument("range")
    s.set_defaults(fn=cmd_emulate_down)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (CerberusError, ValidationError, RangeLoadError, FileNotFoundError, FileExistsError, ValueError) as exc:
        return _fail(str(exc))
