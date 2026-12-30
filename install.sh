#!/usr/bin/env bash
# Install secret-guard into a DeepSeek Harness (dsh) profile.
#
# Usage:
#   ./install.sh [profile]        # default profile: web
#
# Environment:
#   DSH_HOME   defaults to ~/.dsh
#   NODE_BIN   defaults to $(command -v node)
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DSH_HOME="${DSH_HOME:-$HOME/.dsh}"
PROFILE="${1:-web}"
NODE_BIN="${NODE_BIN:-$(command -v node || true)}"

if [ -z "$NODE_BIN" ]; then
  echo "secret-guard: node not found on PATH (set NODE_BIN=/path/to/node)" >&2
  exit 1
fi

if [ ! -d "$DSH_HOME/profiles/$PROFILE" ]; then
  echo "secret-guard: profile '$PROFILE' not found under $DSH_HOME/profiles." >&2
  echo "             Start dsh once with '--profile $PROFILE' or pass an existing profile name." >&2
  exit 1
fi

mkdir -p "$DSH_HOME"
cp "$REPO_DIR/secret-guard.js" "$DSH_HOME/secret-guard.js"
chmod +x "$DSH_HOME/secret-guard.js"

# Render hooks.json with the absolute node path so the hook also works when the
# agent's shell PATH does not include node.
"$NODE_BIN" -e '
const fs = require("fs");
const [src, dst, nodeBin] = process.argv.slice(1);
const data = JSON.parse(fs.readFileSync(src, "utf8"));
for (const event of Object.keys(data)) {
  for (const group of data[event]) {
    for (const hook of group.hooks || []) {
      if (typeof hook.command === "string" && hook.command.startsWith("node ")) {
        hook.command = JSON.stringify(nodeBin).slice(1, -1) + " " + hook.command.slice(5);
      }
    }
  }
}
fs.writeFileSync(dst, JSON.stringify(data, null, 2) + "\n");
' "$REPO_DIR/hooks.json" "$DSH_HOME/hooks.json" "$NODE_BIN"

echo "secret-guard: installed script and hooks.json under $DSH_HOME"

# The hook bridge is an external dependency of the profile (not a bundle).
if command -v dsh >/dev/null 2>&1; then
  echo "secret-guard: installing @deepseek-ai/dsh-hooks-claude-code (matching your dsh version)..."
  dsh plugin --profile "$PROFILE" add @deepseek-ai/dsh-hooks-claude-code || {
    echo "secret-guard: could not install the hook bridge automatically." >&2
    echo "             Run: dsh plugin --profile $PROFILE add @deepseek-ai/dsh-hooks-claude-code" >&2
  }
else
  echo "secret-guard: 'dsh' not found on PATH; install the hook bridge manually (see README)." >&2
fi

PATCH_FILE="$DSH_HOME/profiles/$PROFILE/cordis.patch.yml"
if [ -f "$PATCH_FILE" ] && grep -q "hooks-secret-guard" "$PATCH_FILE" 2>/dev/null; then
  echo "secret-guard: $PATCH_FILE already references hooks-secret-guard; leaving it untouched"
else
  cat >> "$PATCH_FILE" <<EOF

# secret-guard hook bridge (installed from $REPO_DIR)
- insert:
    - id: hooks-secret-guard
      name: '@deepseek-ai/dsh-hooks-claude-code'
      config:
        configPath: $DSH_HOME/hooks.json
        defaultTimeoutMs: 30000
EOF
  echo "secret-guard: added hooks-secret-guard to $PATCH_FILE"
fi

cat <<EOF

Done. Restart dsh if it is already running, then verify:

  echo '{"tool_name":"bash","tool_input":{"command":"printenv"},"cwd":"."}' \\
    | $NODE_BIN "$DSH_HOME/secret-guard.js" pre

Expected output: a PreToolUse denial with permissionDecision "deny".
EOF
