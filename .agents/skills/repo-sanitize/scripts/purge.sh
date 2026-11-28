#!/usr/bin/env bash
# purge.sh — rewrite git history to remove secrets or files. DRY RUN unless --apply.
#
#   purge.sh [--repo DIR] [--replace-file FILE] [--path P]... [--backup-dir DIR] [--apply]
#
#   --replace-file FILE  git-filter-repo replace-text literals (from scan.py --emit-replace)
#   --path P             delete this file/dir from ALL history (repeatable)
#   --apply              actually rewrite; without it, only print the plan
#
# Safety: needs git-filter-repo, a clean work tree, and a full mirror backup made first.
# It NEVER pushes. Rewriting history changes every commit id from the first affected
# commit on; the owner must approve and perform the force-push and any coordination.
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
die() { printf 'purge: %s\n' "$*" >&2; exit 2; }
say() { printf 'purge: %s\n' "$*"; }

REPO="."; REPLACE=""; BACKUP=""; APPLY=0; PATHS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO="${2:?}"; shift ;;
    --replace-file) REPLACE="${2:?}"; shift ;;
    --path) PATHS+=("${2:?}"); shift ;;
    --backup-dir) BACKUP="${2:?}"; shift ;;
    --apply) APPLY=1 ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
  shift
done

TOP="$(git -C "$REPO" rev-parse --show-toplevel 2>/dev/null)" || die "not a git repository: $REPO"
[ -n "$REPLACE" ] || [ ${#PATHS[@]} -gt 0 ] || die "give --replace-file and/or --path (nothing to do)"
if [ -n "$REPLACE" ]; then
  [ -f "$REPLACE" ] || die "no such replace file: $REPLACE"
  rp="$(cd "$(dirname "$REPLACE")" && pwd -P)/$(basename "$REPLACE")"
  case "$rp" in "$TOP"/*) die "replace file is inside the repository; keep it outside so it is never committed" ;; esac
  say "replace file: $REPLACE ($(grep -c '' "$REPLACE") literal line(s); contents not shown)"
fi
for p in "${PATHS[@]+"${PATHS[@]}"}"; do say "delete from history: $p"; done

name="$(basename "$TOP")"
[ -n "$BACKUP" ] || BACKUP="$(dirname "$TOP")/${name}-sanitize-backup-$(date +%Y%m%d-%H%M%S).git"

if [ "$APPLY" != 1 ]; then
  say "DRY RUN — nothing changed. With --apply it would:"
  say "  1. require git-filter-repo and a clean work tree"
  say "  2. mirror-backup the repo to $BACKUP"
  say "  3. rewrite every ref, then re-scan history and report what remains"
  say "  4. NOT push; the remote is removed by filter-repo and must be re-added by the owner"
  exit 0
fi

git filter-repo --version >/dev/null 2>&1 || die "git-filter-repo not found (macOS: brew install git-filter-repo)"
[ -z "$(git -C "$TOP" status --porcelain)" ] || die "work tree not clean — commit or stash first"
[ ! -e "$BACKUP" ] || die "backup path already exists: $BACKUP"
# git-filter-repo echoes the removed remote URL, so credentials in it would reach the terminal.
if git -C "$TOP" remote -v | grep -Eq '://[^/@]*:[^/@]*@'; then
  die "a remote URL embeds credentials; run: git remote set-url <name> <url-without-credentials> (and rotate them)"
fi

git clone --quiet --mirror "$TOP" "$BACKUP"
say "backup written: $BACKUP"
URL="$(git -C "$TOP" remote get-url origin 2>/dev/null | sed -E 's#(://)[^/@]*@#\1***@#' || true)"

cd "$TOP"
args=(--force)
[ -n "$REPLACE" ] && args+=(--replace-text "$REPLACE")
for p in "${PATHS[@]+"${PATHS[@]}"}"; do args+=(--invert-paths --path "$p"); done
git filter-repo "${args[@]}"
say "history rewritten"

echo; say "verifying — scanning rewritten history"
rc=0; python3 "$HERE/scan.py" --repo "$TOP" --history || rc=$?
echo
if [ "$rc" = 0 ]; then say "no known patterns remain"; else say "findings above remain; re-run with a new replace file or --path"; fi
cat <<EOF

NEXT STEPS (not done by this script):
  1. ROTATE every exposed credential now — removal from history does not un-leak it.
  2. Delete the replace file; it holds the secrets in clear text.
  3. Re-add the remote (was: ${URL:-none}) and, with owner approval, push the rewrite:
       git remote add origin <url> && git push --force-with-lease --all && git push --force --tags
  4. Collaborators must re-clone (or hard reset); old clones, forks, open PR refs and
     host caches can still hold the old commits — ask the host to purge if needed.
  5. Keep $BACKUP only until verified; it still contains the secrets.
EOF
