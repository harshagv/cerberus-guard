# Claude Code profile (Phase 5)

An optional, thin frontend that exposes the same skills and team roles through Claude
Code's native skills, subagents, and hooks. It is one frontend, not the foundation: the
scope guard and audit log stay in the Python control plane, and the profile's
`PreToolUse` hook only calls into it.

It lives here, not at the repository root's `.claude/`, so that developing Cerberus
Warden with Claude Code doesn't load the product's own hooks into the build session.

## Contents

- `hooks/scope_guard.py` — the `PreToolUse` hook. Routes every `Bash`/`WebFetch`/`WebSearch`
  call through the Python control plane (kill switch → scope/window/technique guard) and
  **fails closed**: no authorized engagement, or the kill switch engaged, means deny. Its
  `decide()` is a pure function, unit-tested in `tests/test_profile_hook.py`.
- `agents/` — `cw-orchestrator`, `cw-finder`, `cw-fixer` subagents (the three teams).
- `commands/` — `/scope`, `/run`, `/research` slash commands that drive the `cerberus` CLI.
- `settings.json` — wires the hook as a `PreToolUse` hook.
- `install.sh` — copies the above into a target workspace's `.claude/`.

## Install

```bash
profiles/claude-code/install.sh /path/to/workspace   # defaults to the current directory
pip install -e .                                      # make cerberus_warden importable
export CW_ENGAGEMENT=engagements/<your-engagement>    # authorized, signed scope
```

The hook needs `cerberus_warden` importable in the environment Claude Code runs tools in, and
`CW_ENGAGEMENT` pointing at an authorized engagement. Optional: `CW_TEAM`, `CW_TECHNIQUE`.
