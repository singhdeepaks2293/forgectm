#!/usr/bin/env python3
"""Minimal staged-file guard for ForgeCTM.

Usage:
  python3 scripts/hooks/check.py --staged   # scan git-staged files (pre-commit)
  python3 scripts/hooks/check.py FILE...    # scan named files

Blocks: credential-looking values, private keys, forbidden files
(.env, *.pem/*.key, databases, data dir, tfstate). Exit 1 on any hit.
Install: git config core.hooksPath scripts/hooks  (with a pre-commit shim
that runs this with --staged), or call it directly in CI.

This is a safety net, not a secret scanner: it catches accidents, not
adversaries. Never bypass it to land a real secret — remove the secret.
"""
import re
import subprocess
import sys

FORBIDDEN = [
    re.compile(r"(^|/)\.env($|\.)"),
    re.compile(r"\.(pem|key|p12|pfx)$"),
    re.compile(r"(^|/)(id_rsa|id_ed25519|id_ecdsa)($|\.)"),
    re.compile(r"\.(db|db-wal|db-shm|sqlite|sqlite3)$"),
    re.compile(r"(^|/)forgectm-data/"),
    re.compile(r"\.tfstate($|\.)"),
    re.compile(r"(^|/)credentials[^/]*$"),
]
# Allow-listed example/placeholder files (still content-scanned).
ALLOW_PATH = re.compile(r"(^|/)(\.env\.example|examples/[^/]+)$")

PATTERNS = [
    ("private key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("aws access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("generic bearer/token assignment",
     re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret|master[_-]?key)\b\s*[:=]\s*['\"][^'\"\s]{8,}['\"]")),
    ("forgectm admin password assignment",
     re.compile(r"FORGECTM_ADMIN_PASSWORD\s*=\s*(?!\s*$|\$\{|change-me|pick-|long-random)[^\s'\"]{8,}")),
]
PLACEHOLDER = re.compile(r"(?i)(change-?me|example|placeholder|changeme|your[-_]|xxxx|\$\{|<[^>]+>)")


def staged_files():
    out = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        capture_output=True, text=True, check=False,
    )
    return [l.strip() for l in out.stdout.splitlines() if l.strip()]


def staged_content(path):
    out = subprocess.run(["git", "show", f":{path}"],
                         capture_output=True, check=False)
    return out.stdout.decode("utf-8", "replace")


def check(path, content):
    problems = []
    if not ALLOW_PATH.search(path):
        for rx in FORBIDDEN:
            if rx.search(path):
                problems.append(f"{path}: forbidden file (matches {rx.pattern})")
                break
    for name, rx in PATTERNS:
        for m in rx.finditer(content):
            if PLACEHOLDER.search(m.group(0)):
                continue
            line = content[: m.start()].count("\n") + 1
            problems.append(f"{path}:{line}: possible {name} — remove it, use env/keystore")
    return problems


def include_str_audit():
    """Every include_str!/include_bytes! file must exist and be inside a
    Dockerfile COPY source (family rule; GUI Update build broke on this)."""
    import os
    problems = []
    docker = ""
    if os.path.exists("Dockerfile"):
        docker = open("Dockerfile").read()
    copies = [l.split()[1] for l in docker.splitlines()
              if l.startswith("COPY ") and "--from" not in l and len(l.split()) > 2]
    for root, _dirs, files in os.walk("src"):
        for f in files:
            if not f.endswith(".rs"):
                continue
            path = os.path.join(root, f)
            for m in re.finditer(r'include_(?:str|bytes)!\("([^"]+)"\)', open(path).read()):
                target = os.path.normpath(os.path.join(root, m.group(1)))
                if not os.path.exists(target):
                    problems.append(f"{path}: include target missing: {target}")
                elif copies and not any(target == c or target.startswith(c.rstrip("/") + "/")
                                        for c in copies):
                    problems.append(f"{path}: {target} not in Dockerfile COPY set {copies}")
    return problems


def main(argv):
    if "--staged" in argv:
        files = staged_files()
        items = [(f, staged_content(f)) for f in files]
    else:
        items = []
        for f in argv:
            try:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    items.append((f, fh.read()))
            except OSError as e:
                print(f"check.py: cannot read {f}: {e}", file=sys.stderr)
                return 2
    problems = [p for path, content in items for p in check(path, content)]
    problems += include_str_audit()
    if problems:
        print("check.py: BLOCKED — fix before committing:", file=sys.stderr)
        for p in problems:
            print(f"  {p}", file=sys.stderr)
        return 1
    print(f"check.py: ok ({len(items)} file(s) scanned)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
