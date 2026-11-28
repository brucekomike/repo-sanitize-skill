# repo-sanitize-skill

Provides the `repo-sanitize` Agent Skill (`.agents/skills/repo-sanitize/`), installed by
`install.sh` and bundled by bk-skills.

## Invariants when editing

- **Never print a secret.** Reports show masked values and fingerprints only; keep every
  new rule going through `mask()`/`fp()`. Test new rules by grepping output for the value.
- `scan.py` stays read-only except `--emit-replace`, which must refuse paths inside the
  repository and write mode 600.
- `purge.sh` stays dry-run by default, requires a backup before rewriting, and **never
  pushes or force-pushes**. Do not add a push option.
- No real credentials, tokens or private repo names in tests, docs or examples; build fake
  secrets at runtime when testing.

## Validation

`python3 -m py_compile scripts/scan.py`, `bash -n scripts/purge.sh`, then run against a
throwaway repo with fake secrets (working tree + history + purge in a venv with git-filter-repo).
