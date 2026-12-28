#!/usr/bin/env python3
"""gitleaks-scan: the action contract, and real scans against throwaway repositories.

The behaviour half runs the real gitleaks. It uses one already on PATH, or on a
Linux runner installs it through the action's own install.sh — so the pinned
checksum is exercised too. Elsewhere, with no gitleaks on PATH, it is skipped.

The fake token is assembled at runtime from a seeded generator, so this file
never contains a secret-shaped literal for push protection or gitleaks to flag.
"""

from __future__ import annotations

import os
import platform
import random
import re
import shutil
import string
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
ACTION = ROOT / "gitleaks-scan"
BASH = shutil.which("bash") or "bash"
failures = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global failures
    print(
        f"  {'ok  ' if ok else 'FAIL'}  {name}"
        + (f"\n        {detail}" if detail and not ok else "")
    )
    failures += 0 if ok else 1


def fake_token() -> str:
    rng = random.Random(1234)
    body = "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(36))
    return "gh" + "p_" + body


def git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    return subprocess.run(
        ["git", *args], cwd=repo, env=env, check=True, capture_output=True, text=True
    ).stdout.strip()


def commit(repo: Path, name: str, text: str) -> str:
    (repo / name).write_text(text, encoding="utf-8")
    git(repo, "add", name)
    git(repo, "commit", "-q", "-m", f"add {name}")
    return git(repo, "rev-parse", "HEAD")


def scan(repo: Path, tmp: Path, base: str = "") -> tuple[int, str, str]:
    out = tmp / "github_output"
    out.write_text("", encoding="utf-8")
    env = {**os.environ, "BASE_SHA": base, "GITHUB_OUTPUT": str(out), "RUNNER_TEMP": str(tmp)}
    r = subprocess.run(
        [BASH, str(ACTION / "scan.sh")],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return r.returncode, r.stdout + r.stderr, out.read_text(encoding="utf-8")


def contract() -> None:
    spec = yaml.safe_load((ACTION / "action.yml").read_text(encoding="utf-8"))
    inputs = spec["inputs"]
    check(
        "version default is a plain version",
        bool(re.fullmatch(r"\d+\.\d+\.\d+", inputs["version"]["default"])),
    )
    check(
        "sha256 default is 64 hex characters",
        bool(re.fullmatch(r"[0-9a-f]{64}", inputs["sha256"]["default"])),
    )
    check("base-sha defaults to empty (full-history scan)", inputs["base-sha"]["default"] == "")
    runs = [s.get("run", "") for s in spec["runs"]["steps"]]
    check(
        "no ${{ }} expression inside any run block (template injection)",
        all("${{" not in r for r in runs),
    )
    check("scan output is redacted", "--redact" in (ACTION / "scan.sh").read_text("utf-8"))


def ensure_gitleaks(tmp: Path) -> bool:
    if shutil.which("gitleaks"):
        return True
    if platform.system() != "Linux":
        return False
    spec = yaml.safe_load((ACTION / "action.yml").read_text(encoding="utf-8"))
    path_file = tmp / "github_path"
    env = {
        **os.environ,
        "RUNNER_TEMP": str(tmp),
        "GITHUB_PATH": str(path_file),
        "GITLEAKS_VERSION": spec["inputs"]["version"]["default"],
        "GITLEAKS_SHA256": spec["inputs"]["sha256"]["default"],
    }
    r = subprocess.run([BASH, str(ACTION / "install.sh")], env=env, capture_output=True, text=True)
    check(
        "install.sh downloads and verifies the pinned release",
        r.returncode == 0,
        r.stdout + r.stderr,
    )
    bad = subprocess.run(
        [BASH, str(ACTION / "install.sh")],
        env={**env, "GITLEAKS_SHA256": "0" * 64, "RUNNER_TEMP": str(tmp / "bad")},
        capture_output=True,
        text=True,
    )
    check("install.sh refuses an archive whose checksum does not match", bad.returncode != 0)
    if r.returncode != 0:
        return False
    os.environ["PATH"] = (
        path_file.read_text().strip().splitlines()[-1] + os.pathsep + os.environ["PATH"]
    )
    return True


def behaviour(tmp: Path) -> None:
    token = fake_token()
    leak = f'GITHUB_TOKEN = "{token}"\n'

    def repo(name: str) -> Path:
        p = tmp / name
        p.mkdir()
        git(p, "init", "-q", "-b", "main")
        commit(p, "README.md", "hello\n")
        return p

    clean = repo("clean")
    rc, log, out = scan(clean, tmp)
    check("clean history passes", rc == 0 and "outcome=clean" in out, log)

    leaky = repo("leaky")
    commit(leaky, "config.py", leak)
    rc, log, out = scan(leaky, tmp)
    check("a committed token fails the scan", rc == 1 and "outcome=leaks" in out, log)
    check("the token value never appears in the log", token not in log)

    removed = repo("removed")
    commit(removed, "config.py", leak)
    commit(removed, "config.py", "GITHUB_TOKEN = os.environ['GITHUB_TOKEN']\n")
    rc, log, _ = scan(removed, tmp)
    check("a token deleted later still fails a full-history scan", rc == 1, log)

    pr_clean = repo("pr-clean")
    commit(pr_clean, "old.py", leak)
    base = git(pr_clean, "rev-parse", "HEAD")
    commit(pr_clean, "new.py", "x = 1\n")
    rc, log, _ = scan(pr_clean, tmp, base)
    check("a PR is not blocked by a leak already in its base", rc == 0, log)

    pr_leak = repo("pr-leak")
    base = git(pr_leak, "rev-parse", "HEAD")
    commit(pr_leak, "new.py", leak)
    rc, log, _ = scan(pr_leak, tmp, base)
    check("a PR that adds a token is blocked", rc == 1, log)

    rc, log, _ = scan(clean, tmp, "0" * 40)
    check("an unknown base commit is a tool failure, not a pass", rc == 2, log)

    shallow = tmp / "shallow"
    subprocess.run(["git", "clone", "-q", "--depth", "1", leaky.as_uri(), str(shallow)], check=True)
    rc, log, _ = scan(shallow, tmp)
    check("a shallow clone is refused rather than half-scanned", rc == 2, log)

    ignored = repo("ignored")
    commit(ignored, "config.py", leak)
    report = tmp / "gitleaks-report.json"
    scan(ignored, tmp)
    import json

    fps = [f["Fingerprint"] for f in json.loads(report.read_text("utf-8"))]
    commit(ignored, ".gitleaksignore", "".join(f"{fp}\n" for fp in fps))
    rc, log, _ = scan(ignored, tmp)
    check("a fingerprint in .gitleaksignore is honoured", rc == 0 and bool(fps), log)


def main() -> int:
    print("gitleaks-scan")
    contract()
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        if ensure_gitleaks(tmp):
            behaviour(tmp)
        else:
            print("  SKIP  behaviour: no gitleaks on PATH and not on Linux")
    print()
    if failures:
        print(f"{failures} gitleaks-scan check(s) failed")
        return 1
    print("all gitleaks-scan checks behaved as specified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
