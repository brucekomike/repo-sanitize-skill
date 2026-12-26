---
name: repo-sanitize
description: Find and remove sensitive data (API keys, tokens, passwords, private keys, .env files, optionally emails/home paths/private IPs) from a git repository, in the working tree and in history. Use when the user asks to sanitize, scrub, clean, redact or "remove secrets/sensitive data/credentials" from a repo, before open-sourcing or publishing a repo, or after a secret was committed or leaked.
compatibility: Requires Bash, git and python3 (3.8+). History rewriting additionally needs git-filter-repo (brew install git-filter-repo / pip install git-filter-repo). No network access; nothing is uploaded or pushed.
---

# Repo sanitization

Resolve `<skill-dir>` from the path this `SKILL.md` was loaded from; do not assume the
current working directory. Work in the repository being sanitized.

```bash
python3 <skill-dir>/scripts/scan.py [--history] [--pii] [--repo DIR]
python3 <skill-dir>/scripts/scan.py --history --emit-replace <file-outside-repo>
<skill-dir>/scripts/purge.sh [--replace-file F] [--path P]... [--apply]
```

On Windows, run shell scripts in Git Bash (avoid WSL's `bash.exe`).

## Golden rules

1. **Never print, quote or paste a secret** — in your reply, a prompt, a commit message or a
   command line. The scanner shows only a masked value plus a fingerprint (`fp`);
   refer to findings by file, rule and `fp`. Do not `cat` a flagged file to "see" it.
2. **Rotation comes first.** Anything that was ever committed or pushed is compromised.
   Tell the user to revoke and reissue each credential; removal only stops further exposure.
3. **Scans are read-only. Rewrites are gated.** Steps 1–3 change nothing. Step 4 rewrites
   history and needs the user's explicit approval. Pushing the result needs separate approval.

## Procedure

1. **Scan.** `scan.py --history` (add `--pii` when the repo will be public or shared
   outside the owner). Exit 1 = findings. Summarize by rule and file, never by value.
   Findings marked `history` are no longer in the working tree but remain in git.
2. **Triage with the user.** Classify each as real or false positive. Suppress false
   positives with `sanitize:ignore` on the line or a `.sanitizeignore` entry
   (`glob` or `rule:glob`) — ask before adding either.
3. **Fix the working tree.** Replace each real value with an environment variable or
   config lookup and add a placeholder file (`.env.example`); untrack and `.gitignore` files such
   as `.env`, keys and `*.tfvars` (`git rm --cached`). Make these ordinary reviewable edits.
   Commit only if the user asked.
4. **Purge history** (only if step 1 showed `history` findings and the user approves):
   - `scan.py --history --emit-replace <path outside the repo>` writes the literals to a
     mode-600 file so they never pass through you. Private keys and sensitive files are
     not literals: pass them as `--path <file>` instead.
   - `purge.sh --replace-file F --path P` is a **dry run**; show the plan. After approval
     add `--apply`. It needs git-filter-repo and a clean tree, mirror-backs the repo up first,
     rewrites every ref, and re-scans.
   - It refuses to run while a remote URL embeds credentials (fix the URL first).
5. **Finish.** Re-run `scan.py --history`; expect `scan: clean`. Tell the user to delete the
   replace file and, once verified, the backup (both still contain the secrets), and to
   do the force-push themselves or explicitly approve it. See the notes below.

## What a history rewrite does not fix

- Credentials stay valid until rotated. Clones, forks, open pull requests, CI logs and the
  host's caches may still hold the old commits; collaborators must re-clone.
- It changes commit ids and breaks signatures and tags; open work needs rebasing.
- The scanner uses patterns, not proof. It misses obfuscated or unusual secrets and
  flags look-alikes; say that a clean result means "no known patterns", not "safe".

## Never

- Force-push, delete remote branches, or change a remote without explicit approval.
- Write secrets into a file inside the repository (the scanner refuses this).
- Echo the contents of a replace file, `.env`, or key files.
