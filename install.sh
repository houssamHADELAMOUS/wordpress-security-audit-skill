#!/usr/bin/env sh
# Install the wp-security-audit skill for one or more AI coding agents (macOS / Linux / Git Bash).
#
#   ./install.sh                 # all agents below
#   ./install.sh claude codex    # only some
#   ./install.sh --project DIR   # into DIR/.claude/skills, DIR/.agents/skills, DIR/.github/skills (per-project)
#
# Agents read skills from different folders; check your tool's docs if it isn't picked up.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$HERE/wp-security-audit"
NAME="wp-security-audit"

copy_to() {
  mkdir -p "$1"
  rm -rf "$1/$NAME"
  cp -R "$SRC" "$1/$NAME"
  echo "installed -> $1/$NAME"
}

if [ "$1" = "--project" ]; then
  DIR="${2:-.}"
  for d in .claude/skills .agents/skills .github/skills; do copy_to "$DIR/$d"; done
  exit 0
fi

AGENTS="${*:-claude codex agents gemini copilot}"
for a in $AGENTS; do
  case "$a" in
    claude)  copy_to "$HOME/.claude/skills" ;;
    codex)   copy_to "${CODEX_HOME:-$HOME/.codex}/skills" ;;
    agents)  copy_to "$HOME/.agents/skills" ;;
    gemini)  copy_to "$HOME/.gemini/skills" ;;
    copilot) copy_to "$HOME/.copilot/skills" ;;
    *) echo "unknown agent: $a (use claude, codex, agents, gemini, copilot)" ;;
  esac
done
echo "Done. Restart your agent so it picks up the skill."
