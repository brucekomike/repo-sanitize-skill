# repo-sanitize-skill

Portable [Agent Skills](https://agentskills.io) package with one skill, `repo-sanitize`:
find sensitive data in a git repository and remove it from the working tree and history.

```bash
bash install.sh
python3 ~/.agents/skills/repo-sanitize/scripts/scan.py --history --pii       # read-only
python3 ~/.agents/skills/repo-sanitize/scripts/scan.py --history --emit-replace ~/secrets.txt
bash ~/.agents/skills/repo-sanitize/scripts/purge.sh --replace-file ~/secrets.txt   # dry run
```

- `scan.py` detects cloud/VCS/chat tokens, private-key blocks, JWTs, URL credentials,
  `password=`-style assignments and sensitive files (`.env`, keys, `*.tfvars`, …); `--pii`
  adds emails, home paths and private IPs. Output shows a **masked** value and a fingerprint,
  never the secret.
- `purge.sh` rewrites history with `git-filter-repo`. **Dry run by default**; `--apply`
  needs a clean tree, makes a mirror backup first, re-scans, and **never pushes**.
- Suppress false positives with `sanitize:ignore` on a line or `.sanitizeignore`.

A clean scan means "no known patterns", not "safe". Always rotate exposed credentials.

Requires Bash, git and python3; `git-filter-repo` only for the purge.
