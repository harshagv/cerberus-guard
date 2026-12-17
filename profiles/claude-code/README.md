# Claude Code profile (Phase 5)

An optional, thin frontend that exposes the same skills and team roles through Claude
Code's native skills, subagents, and hooks. It is one frontend, not the foundation: the
scope guard and audit log stay in the Python control plane, and the profile's
`PreToolUse` hook only calls into it.

It lives here, not at the repository root's `.claude/`, so that developing Cerberus
Warden with Claude Code doesn't load the product's own hooks into the build session.
An install step (Phase 5) will copy or symlink it into a target workspace's `.claude/`.
