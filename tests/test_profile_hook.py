"""The Claude Code profile's PreToolUse scope-guard hook calls the same Python control plane
the rest of the platform uses, and fails closed."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_HOOK_PATH = Path(__file__).resolve().parents[1] / "profiles" / "claude-code" / "hooks" / "scope_guard.py"


def _load_hook():
    spec = importlib.util.spec_from_file_location("cw_scope_guard_hook", _HOOK_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


hook = _load_hook()


def _payload(tool="WebFetch", **tool_input):
    return {"tool_name": tool, "tool_input": tool_input}


def test_deny_when_no_engagement():
    d = hook.decide(_payload(url="http://127.0.0.1:3000/"), env={})
    assert d["decision"] == "deny" and "CW_ENGAGEMENT" in d["reason"]


def test_allow_in_scope_target(make_engagement):
    eng = make_engagement()
    d = hook.decide(_payload(url="http://127.0.0.1:3000/"), env={"CW_ENGAGEMENT": str(eng)})
    assert d["decision"] == "allow", d["reason"]


def test_deny_out_of_scope_target(make_engagement):
    eng = make_engagement()
    d = hook.decide(_payload(url="http://evil.example.com/"), env={"CW_ENGAGEMENT": str(eng)})
    assert d["decision"] == "deny"


def test_allow_local_action_without_target(make_engagement):
    eng = make_engagement()
    d = hook.decide(_payload("Bash", command="pytest -q"), env={"CW_ENGAGEMENT": str(eng)})
    assert d["decision"] == "allow" and "local action" in d["reason"]


def test_extracts_url_from_bash_command(make_engagement):
    eng = make_engagement()
    d = hook.decide(_payload("Bash", command="curl http://evil.example.com/x"),
                    env={"CW_ENGAGEMENT": str(eng)})
    assert d["decision"] == "deny"  # the out-of-scope URL in the command is caught


def test_kill_switch_denies(make_engagement, monkeypatch):
    eng = make_engagement()
    monkeypatch.setenv("CW_KILL", "1")
    d = hook.decide(_payload(url="http://127.0.0.1:3000/"), env={"CW_ENGAGEMENT": str(eng)})
    assert d["decision"] == "deny" and "kill switch" in d["reason"]


def test_deny_when_engagement_unsigned(make_engagement):
    eng = make_engagement(sign=False)
    d = hook.decide(_payload(url="http://127.0.0.1:3000/"), env={"CW_ENGAGEMENT": str(eng)})
    assert d["decision"] == "deny" and "not authorized" in d["reason"]


def test_emit_exit_codes():
    assert hook._emit({"decision": "allow", "reason": "ok"}) == 0
    assert hook._emit({"decision": "deny", "reason": "no"}) == 2
