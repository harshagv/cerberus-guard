#!/usr/bin/env bash
# Install the Cerberus Warden Claude Code profile into a workspace.
#
# Usage:  profiles/claude-code/install.sh [TARGET_WORKSPACE]
#
# Copies the agents, slash commands, the scope-guard hook, and settings.json into
# TARGET_WORKSPACE/.claude/ (default: the current directory). The profile is a thin frontend:
# all scope, authorization, and safety decisions are made by the Python control plane the hook
# calls. Cerberus Warden must be importable (`pip install -e .`) in the environment Claude Code
# runs tools in, and CW_ENGAGEMENT must point at an authorized engagement directory.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
target="${1:-$PWD}"
dest="$target/.claude"

echo "Installing Cerberus Warden Claude Code profile into $dest"
mkdir -p "$dest/agents" "$dest/commands" "$dest/hooks"
cp "$here"/agents/*.md        "$dest/agents/"
cp "$here"/commands/*.md      "$dest/commands/"
cp "$here"/hooks/scope_guard.py "$dest/hooks/"
chmod +x "$dest/hooks/scope_guard.py"

if [ -e "$dest/settings.json" ]; then
  echo "note: $dest/settings.json already exists — not overwritten."
  echo "      Merge the PreToolUse hook from $here/settings.json yourself."
else
  cp "$here/settings.json" "$dest/settings.json"
fi

cat <<'EOF'

Installed. Next:
  1. pip install -e .            # make `cerberus` and the cerberus_warden package available
  2. export CW_ENGAGEMENT=engagements/<your-engagement>   # authorized, signed scope
  3. In Claude Code: /scope <engagement>   then   /run <engagement> [range]

The PreToolUse hook fails closed: without an authorized engagement, or with the kill switch
engaged, tool calls that reach a target are denied.
EOF
