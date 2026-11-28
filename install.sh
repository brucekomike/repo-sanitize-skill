#!/usr/bin/env bash
# install.sh — install the repo-sanitize skill for Agent Skills-compatible clients.
# Installs to ~/.agents/skills/repo-sanitize and links ~/.claude/skills and ~/.qwen/skills.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
SRC="${SCRIPT_DIR}/.agents/skills"
DST="${HOME}/.agents/skills"
LINK_ROOTS=("${HOME}/.claude/skills" "${HOME}/.qwen/skills")

[[ -d "$SRC" ]] || { echo "no skills to install in ${SRC}" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || echo "warning: python3 not found; scan.py will not run" >&2
mkdir -p "$DST"
for skill in "$SRC"/*/; do
  name="$(basename "$skill")"
  rm -rf "${DST:?}/$name"
  cp -R "$skill" "$DST/$name"
  chmod 755 "$DST/$name/scripts/"*.sh "$DST/$name/scripts/"*.py 2>/dev/null || true
  for root in "${LINK_ROOTS[@]}"; do
    mkdir -p "$root"
    rm -rf "${root:?}/$name"
    ln -s "$DST/$name" "$root/$name"
  done
  printf '%-14s %s\n' "$name" "$([[ -f "$DST/$name/SKILL.md" ]] && echo OK || echo MISSING)"
done
command -v git-filter-repo >/dev/null 2>&1 \
  || echo "note: git-filter-repo not found; scanning works, history purge needs it (brew install git-filter-repo)"
