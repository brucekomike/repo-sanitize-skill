#!/usr/bin/env python3
"""scan.py — find secrets and personal data in a git repository, without printing them.

  scan.py [--repo DIR] [--history] [--pii] [--emit-replace FILE] [--limit N]

Scans tracked + untracked-but-not-ignored files (the working tree). --history also
scans every line ever added on any ref. Findings show a MASKED value and a short
fingerprint (sha256 prefix); the secret itself is never printed.

--emit-replace FILE writes the literal secrets to FILE in git-filter-repo
`--replace-text` format (mode 600, and refused inside the repo) so a history purge
never needs the secrets to pass through a terminal or a prompt.

Suppress a line with `sanitize:ignore` on it, or a path/rule with .sanitizeignore
(lines of `glob` or `rule:glob`, `#` comments).

Exit: 0 clean · 1 findings · 2 usage or environment error.
"""
import argparse, fnmatch, hashlib, os, re, subprocess, sys

MAX_FILE = 2 * 1024 * 1024
REPLACEMENT = "***REMOVED***"

# (rule, regex, secret-group)  — group 0 means the whole match
LINE_RULES = [
    ("aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0),
    ("github-token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b", 0),
    ("gitlab-token", r"\bglpat-[A-Za-z0-9_\-]{20,}", 0),
    ("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}", 0),
    ("google-api-key", r"\bAIza[0-9A-Za-z_\-]{35}\b", 0),
    ("stripe-key", r"\b[sr]k_live_[0-9A-Za-z]{20,}", 0),
    ("private-key", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----", 0),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", 0),
    ("url-credentials", r"\b[a-z][a-z0-9+.\-]*://[^\s/:@'\"]+:([^\s/@'\"]{3,})@", 1),
    ("secret-assignment",
     r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token)\w*"
     r"[\"']?\s*[:=]\s*[\"']([^\"'\s$<{][^\"'\s]{7,})[\"']", 1),
    ("env-secret",
     r"^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*="
     r"([^\s\"'#$<{][^\s#]{7,})", 1),
]
PII_RULES = [
    ("email", r"(?<![:/\w.%+\-])[A-Za-z0-9._%+\-]+@(?!(?:example\.(?:com|org|net)|users\.noreply\.github\.com)\b)"
              r"[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", 0),
    ("home-path", r"(?:/Users|/home)/(?!runner\b|user\b|you\b|<)[A-Za-z0-9._\-]{2,}/", 0),
    ("private-ip", r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b", 0),
]
PLACEHOLDER = re.compile(
    r"(?i)example|changeme|change_me|placeholder|your[_-]|<[^>]+>|xxx|\*\*\*|dummy|sample|"
    r"redacted|removed|\$\{|\{\{|process\.env|os\.environ|getenv|todo|fake|test[_-]?(?:token|key)")
SENSITIVE_FILES = [
    ".env", ".env.*", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "*.pem", "*.p12", "*.pfx",
    "*.keystore", "*.jks", "*.kdbx", ".npmrc", ".netrc", ".pypirc", "credentials",
    "terraform.tfstate", "terraform.tfstate.backup", "*.tfvars", "service-account*.json",
]
SAFE_SUFFIX = (".example", ".sample", ".template", ".dist", ".tmpl")

KNOWN_RULES = {r for r, _, _ in LINE_RULES + PII_RULES} | {"sensitive-file"}
COMPILED = [(r, re.compile(p), g) for r, p, g in LINE_RULES]
COMPILED_PII = [(r, re.compile(p), g) for r, p, g in PII_RULES]


def git(repo, *args, text=True, check=True):
    p = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=text)
    if check and p.returncode:
        sys.exit(f"scan: git {' '.join(args[:2])} failed: {p.stderr.strip()[:200]}")
    return p.stdout


def mask(v):
    return "***" if len(v) < 16 else f"{v[:4]}…({len(v)} chars)"


def fp(v):
    return hashlib.sha256(v.encode("utf-8", "replace")).hexdigest()[:10]


def is_sensitive_file(path):
    name = os.path.basename(path)
    if name.endswith(SAFE_SUFFIX):
        return False
    return any(fnmatch.fnmatch(name, g) for g in SENSITIVE_FILES)


class Allow:
    def __init__(self, repo):
        self.rules = []
        f = os.path.join(repo, ".sanitizeignore")
        if os.path.isfile(f):
            for line in open(f, encoding="utf-8", errors="replace"):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                rule, sep, glob = line.partition(":")
                if sep and rule in KNOWN_RULES:
                    self.rules.append((rule, glob.strip()))
                else:
                    self.rules.append(("", line))

    def skips(self, rule, path):
        return any((not r or r == rule) and fnmatch.fnmatch(path, g) for r, g in self.rules)


def scan_line(line, pii):
    if "sanitize:ignore" in line:
        return
    for rule, rx, grp in COMPILED + (COMPILED_PII if pii else []):
        for m in rx.finditer(line):
            val = m.group(grp)
            if rule in ("secret-assignment", "env-secret", "url-credentials") and PLACEHOLDER.search(val):
                continue
            yield rule, val


def looks_binary(b):
    return b"\0" in b[:8192]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=".")
    ap.add_argument("--history", action="store_true", help="also scan every line ever added")
    ap.add_argument("--pii", action="store_true", help="also report emails, home paths, private IPs")
    ap.add_argument("--emit-replace", metavar="FILE")
    ap.add_argument("--limit", type=int, default=200, help="max findings to print (default 200)")
    a = ap.parse_args()

    top = git(a.repo, "rev-parse", "--show-toplevel").strip()
    allow = Allow(top)
    findings, literals, seen = [], {}, set()

    def add(where, rule, val, at):
        key = (rule, fp(val))
        findings.append((rule, where, at, mask(val), key[1], val))

    # --- working tree -------------------------------------------------------------
    files = git(top, "ls-files", "-z", "--cached", "--others", "--exclude-standard", text=False).split(b"\0")
    head_fps = set()
    for raw in files:
        if not raw:
            continue
        path = raw.decode("utf-8", "replace")
        full = os.path.join(top, path)
        if not os.path.isfile(full) or os.path.islink(full):
            continue
        if is_sensitive_file(path) and not allow.skips("sensitive-file", path):
            add(path, "sensitive-file", path, "file")
        try:
            if os.path.getsize(full) > MAX_FILE:
                continue
            data = open(full, "rb").read()
        except OSError:
            continue
        if looks_binary(data):
            continue
        for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            for rule, val in scan_line(line, a.pii):
                if allow.skips(rule, path):
                    continue
                head_fps.add((rule, fp(val)))
                add(path, rule, val, f"line {n}")

    # --- history ------------------------------------------------------------------
    if a.history:
        log = subprocess.Popen(
            ["git", "-C", top, "log", "--all", "-p", "-U0", "--no-color", "--no-ext-diff",
             "--format=%x01%H"], stdout=subprocess.PIPE, text=True, errors="replace")
        commit = path = ""
        for line in log.stdout:
            if line.startswith("\x01"):
                commit = line[1:].strip()[:10]
                continue
            if line.startswith("+++ b/"):
                path = line[6:].rstrip("\n")
                continue
            if line.startswith("--- "):
                continue
            if line.startswith("diff --git"):
                p = line.rsplit(" b/", 1)[-1].strip()
                if is_sensitive_file(p) and not allow.skips("sensitive-file", p) and (p, "f") not in seen:
                    seen.add((p, "f"))
                    findings.append(("sensitive-file", f"{p} @ {commit}", "history", "file", fp(p), p))
                continue
            if not line.startswith("+") or allow.skips("", path):
                continue
            for rule, val in scan_line(line[1:], a.pii):
                if allow.skips(rule, path):
                    continue
                k = (rule, fp(val))
                if k in seen or k in head_fps:   # already reported from the working tree
                    seen.add(k)
                    continue
                seen.add(k)
                findings.append((rule, f"{path} @ {commit}", "history", mask(val), k[1], val))
        log.wait()

    # --- report ---------------------------------------------------------------------
    if not findings:
        print("scan: clean" + ("" if a.history else " (working tree only; add --history)"))
        return 0
    uniq, keyed = [], set()
    for f in findings:                      # one finding per value per place, first rule wins
        k = (f[4], f[1], f[2])
        if k not in keyed:
            keyed.add(k); uniq.append(f)
    findings = uniq
    findings.sort(key=lambda f: (f[2] == "history", f[0], f[1]))
    print(f"{'rule':<18} {'where (history: newest commit)':<44} {'at':<9} {'value (masked)':<24} fp")
    for rule, where, at, m, f, _ in findings[: a.limit]:
        print(f"{rule:<18} {where[:44]:<44} {at:<9} {m:<24} {f}")
    if len(findings) > a.limit:
        print(f"... {len(findings) - a.limit} more (raise --limit)")
    print(f"\nscan: {len(findings)} finding(s). Values are masked; fp = sha256 prefix.")

    if a.emit_replace:
        out = os.path.abspath(a.emit_replace)
        if os.path.commonpath([out, top]) == top:
            sys.exit("scan: refusing to write secrets inside the repository; choose a path outside it")
        lits = {}
        for rule, where, at, m, f, val in findings:
            if rule in ("private-key", "sensitive-file", "email", "home-path", "private-ip"):
                continue
            if "==>" in val or "\n" in val:
                continue
            lits[val] = f
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for v in sorted(lits):
                fh.write(f"{v}==>{REPLACEMENT}\n")
        print(f"scan: wrote {len(lits)} literal(s) to {out} (mode 600). Delete it after the purge.")
        print("scan: private keys / sensitive files are not literals — purge them by path.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
