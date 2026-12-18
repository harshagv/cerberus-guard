#!/usr/bin/env python3
"""Claude Code PreToolUse hook: route every tool call through the Cerberus Warden control
plane before it runs.

This is what makes the Claude Code profile a *frontend* and not a second source of truth: the
deterministic Python guard (scope, window, kill switch, prohibited techniques) decides, and
Claude Code only renders the decision. The hook fails closed — if there is no authorized
engagement, if the kill switch is engaged, or if anything goes wrong, the call is denied.

Wiring (see profiles/claude-code/settings.json): registered as a PreToolUse hook. It reads the
hook payload as JSON on stdin and writes a PreToolUse permission decision as JSON on stdout.

Environment:
  CW_ENGAGEMENT  path to the engagement directory (with scope.yaml + scope.sig). Required.
  CW_TEAM        suite | finder | fixer | research (default: finder)
  CW_TECHNIQUE   dotted technique for scope matching (default: recon.scope-check)
"""

from __future__ import annotations

import json
import os
import re
import sys

_URL_RE = re.compile(r"https?://[^\s'\"|>)]+", re.IGNORECASE)


def _extract_target(tool_input: dict) -> str | None:
    """Pull a network target (URL/host) out of a tool call, if any. Local-only calls (no
    target) are allowed by the hook; the guard governs anything that reaches out."""
    for key in ("url", "target", "host", "endpoint"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    # Bash / shell commands: find the first URL in the command string.
    for key in ("command", "cmd", "script"):
        val = tool_input.get(key)
        if isinstance(val, str):
            m = _URL_RE.search(val)
            if m:
                return m.group(0)
    return None


def decide(payload: dict, *, env: dict | None = None) -> dict:
    """Pure decision function. Returns {"decision": "allow"|"deny", "reason": str}."""
    env = env if env is not None else os.environ

    # Import lazily so the hook can emit a clean deny if the package is not importable.
    try:
        from pathlib import Path

        from cerberus_warden.governance.engagement import load_engagement
        from cerberus_warden.governance.guard import Action, Impact, ScopeGuard
        from cerberus_warden.governance.killswitch import KillSwitch
    except Exception as exc:  # pragma: no cover - import environment issue
        return {"decision": "deny", "reason": f"control plane unavailable ({exc}); failing closed"}

    engagement_dir = env.get("CW_ENGAGEMENT")
    if not engagement_dir:
        return {"decision": "deny", "reason": "no CW_ENGAGEMENT set; no authorized scope (fail closed)"}

    reason = KillSwitch(engagement_dir=Path(engagement_dir)).engaged()
    if reason:
        return {"decision": "deny", "reason": f"kill switch engaged ({reason}); all tool calls halted"}

    try:
        engagement = load_engagement(engagement_dir)
    except Exception as exc:
        return {"decision": "deny", "reason": f"engagement not authorized: {exc}"}

    tool_input = payload.get("tool_input") or payload.get("toolInput") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    target = _extract_target(tool_input)
    if target is None:
        return {"decision": "allow", "reason": "no network target; local action (kill switch clear)"}

    action = Action(
        tool=str(payload.get("tool_name") or payload.get("toolName") or "unknown"),
        target=target,
        technique=env.get("CW_TECHNIQUE", "recon.scope-check"),
        impact=Impact.ACTIVE_SAFE,
        team=env.get("CW_TEAM", "finder"),
        description="Claude Code tool call (PreToolUse hook)",
    )
    d = ScopeGuard(engagement.manifest).evaluate(action)
    return {"decision": "allow" if d.allowed else "deny", "reason": d.reason}


def _emit(decision: dict) -> int:
    out = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision["decision"],
            "permissionDecisionReason": f"[cerberus-warden] {decision['reason']}",
        }
    }
    print(json.dumps(out))
    # Non-zero exit also blocks, as a belt-and-braces fallback for older Claude Code.
    return 0 if decision["decision"] == "allow" else 2


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return _emit({"decision": "deny", "reason": "unreadable hook payload; failing closed"})
    if not isinstance(payload, dict):
        return _emit({"decision": "deny", "reason": "unexpected hook payload; failing closed"})
    return _emit(decide(payload))


if __name__ == "__main__":
    raise SystemExit(main())
