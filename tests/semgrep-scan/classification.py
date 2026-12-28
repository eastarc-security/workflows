#!/usr/bin/env python3
"""Assert that a semgrep exit code produces the right outcome and build result.

Every case here is one that fails silently if it drifts:

  exit 1 vs 2-8   a finding and a scan that never ran arrive with the same
                  non-zero shape. Confusing them either reports a red build for
                  a scan nobody performed, or a green one for a repository
                  nobody scanned.
  exit 13         a token problem, whose remedy has nothing to do with rules or
                  configuration. Folded into the generic branch it sends people
                  to read rule files.
  the two flags   four real combinations across SAST and SCA, on pull requests
                  and on pushes, that do NOT reduce to one switch. Collapsing
                  them makes SAST block on its pre-existing backlog, or lets a
                  supply-chain scan that never ran pass.
  annotation level  a findings annotation is an error where it blocks and a
                  warning where it cannot. Always-error teaches people to
                  ignore red annotations on steps that never fail.
  always-loud failure  the tool-failure annotation is emitted even when the step
                  is configured not to fail. Fail-open is defensible only while
                  the failure is visible, so this is the assertion that keeps
                  that trade honest.

    python3 tests/semgrep-scan/classification.py
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

# The failure messages below contain em dashes, and a Windows console defaults to
# cp1252 — which turns a useful diagnostic into a UnicodeEncodeError traceback.
# Guarded by an isinstance check because stdout is only a TextIOWrapper when it
# has not been redirected or captured.
if isinstance(sys.stdout, io.TextIOWrapper):
    sys.stdout.reconfigure(encoding="utf-8")

# tests/<action-name>/<aspect>.py, where the directory name mirrors the action
# directory at the repository root.
ACTION = Path(__file__).resolve().parent.parent.parent / "semgrep-scan"
SCRIPT = ACTION / "classify.py"


def load_classifier():
    """Import the script by path — it lives beside an action, not on sys.path."""
    if not SCRIPT.exists():
        sys.exit(f"Classifier not found at {SCRIPT}")
    spec = importlib.util.spec_from_file_location("classify", SCRIPT)
    if spec is None or spec.loader is None:
        sys.exit(f"Could not build an import spec for {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_classify_mod = load_classifier()
CLEAN = _classify_mod.CLEAN
FINDINGS = _classify_mod.FINDINGS
INVALID_KEY = _classify_mod.INVALID_KEY
TOOL_FAILURE = _classify_mod.TOOL_FAILURE
classify = _classify_mod.classify
main = _classify_mod.main
should_fail = _classify_mod.should_fail

failures: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  {'OK  ' if ok else 'FAIL'}  {label}{'' if ok else f' — {detail}'}")
    if not ok:
        failures.append(label)


def run(**env: str) -> tuple[int, str, str]:
    """Run main() with a clean environment, returning (rc, stdout, summary)."""
    with tempfile.TemporaryDirectory() as tmp:
        summary = Path(tmp) / "summary.md"
        output = Path(tmp) / "output.txt"
        saved = dict(os.environ)
        for key in list(os.environ):
            if key.startswith(
                ("SEMGREP_", "SCAN_", "FAIL_", "FINDINGS_", "TOOL_", "INVALID_", "REQUIRE_")
            ):
                del os.environ[key]
        os.environ.update(env)
        os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
        os.environ["GITHUB_OUTPUT"] = str(output)
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                rc = main()
        finally:
            os.environ.clear()
            os.environ.update(saved)
        return rc, buf.getvalue(), summary.read_text() if summary.exists() else ""


# --- the exit-code table -----------------------------------------------------
for code, expected in (
    (0, CLEAN),
    (1, FINDINGS),
    (2, TOOL_FAILURE),
    (8, TOOL_FAILURE),
    (13, INVALID_KEY),
    (127, TOOL_FAILURE),
):
    check(f"exit {code} -> {expected}", classify(code) == expected, classify(code))

# --- the four real policy combinations ---------------------------------------
MATRIX = [
    # label,            findings?, toolerr?, outcome,       expect fail
    ("SAST pull request", True, False, FINDINGS, True),
    ("SAST pull request", True, False, TOOL_FAILURE, False),
    ("SAST push", False, False, FINDINGS, False),
    ("SCA pull request", True, True, FINDINGS, True),
    ("SCA pull request", True, True, TOOL_FAILURE, True),
    ("SCA push", False, True, FINDINGS, False),
    ("SCA push", False, True, TOOL_FAILURE, True),
    ("anything", True, True, CLEAN, False),
]
for label, fof, fote, outcome, expected in MATRIX:
    got = should_fail(outcome, fof, fote)
    check(f"{label}: {outcome} -> {'fail' if expected else 'pass'}", got == expected, str(got))

# --- end to end --------------------------------------------------------------
rc, out, summary = run(SEMGREP_EXIT_CODE="0", SCAN_LABEL="SAST")
check("clean exits 0", rc == 0, str(rc))
check("clean writes no summary", summary == "", repr(summary[:40]))
check("clean emits no annotation", "::" not in out, out.strip()[:60])

rc, out, summary = run(SEMGREP_EXIT_CODE="1", SCAN_LABEL="SAST", FAIL_ON_FINDINGS="true")
check("blocking findings exit 1", rc == 1, str(rc))
check("blocking findings annotate as error", "::error title=SAST::" in out, out.strip()[:70])

rc, out, summary = run(SEMGREP_EXIT_CODE="1", SCAN_LABEL="SAST", FAIL_ON_FINDINGS="false")
check("non-blocking findings exit 0", rc == 0, str(rc))
check(
    "non-blocking findings annotate as warning", "::warning title=SAST::" in out, out.strip()[:70]
)

rc, out, summary = run(
    SEMGREP_EXIT_CODE="13",
    SCAN_LABEL="SCA",
    FAIL_ON_TOOL_ERROR="true",
    INVALID_KEY_HINT="Supply Chain has no Community Edition fallback.",
)
check("exit 13 fails when closed", rc == 1, str(rc))
check("exit 13 uses its own hint", "no Community Edition fallback" in out, out.strip()[:80])
check("exit 13 says nothing was scanned", "Nothing was scanned" in summary, summary[:80])

# Fail-open still has to be loud. This is the assertion that keeps that honest.
rc, out, summary = run(SEMGREP_EXIT_CODE="7", SCAN_LABEL="SAST", FAIL_ON_TOOL_ERROR="false")
check("tool failure passes when open", rc == 0, str(rc))
check(
    "tool failure is STILL an error annotation",
    "::error title=SAST did not run::" in out,
    out.strip()[:70],
)

# A misspelled flag must fail closed, not silently disable the gate.
rc, _, _ = run(SEMGREP_EXIT_CODE="1", SCAN_LABEL="SAST", FAIL_ON_FINDINGS="yes-please")
check("unrecognised flag value fails closed", rc == 1, str(rc))

rc, out, _ = run(SEMGREP_EXIT_CODE="", SCAN_LABEL="SAST")
check("missing exit code is an error, not a pass", rc == 1, str(rc))

# --- resolution: the check an exit code cannot make --------------------------
# Semgrep exits 0 when a dependency source fails to resolve, so a supply chain
# scan that read nothing looks exactly like a clean one. Measured on a .NET
# project: `unresolved_reason: failed`, zero findings, exit 0, on ubuntu and on
# windows. These fixtures follow semgrep's cli_output_subproject_info schema.
RESOLVED = {
    "dependency_sources": ["src/App/packages.lock.json"],
    "resolved": True,
    "resolved_stats": {"resolution_method": "LockfileParsing", "dependency_count": 2},
}


def unresolved(reason, source="src/Legacy/Legacy.csproj"):
    return {"dependency_sources": [source], "resolved": False, "unresolved_reason": reason}


def resolution(doc, exit_code="0", **env):
    """Run main() with REQUIRE_RESOLUTION on and `doc` as semgrep's JSON output."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "semgrep.json"
        if doc is not None:
            path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
        base = {
            "SEMGREP_EXIT_CODE": exit_code,
            "SCAN_LABEL": "SCA",
            "REQUIRE_RESOLUTION": "true",
            "SEMGREP_JSON": str(path),
        }
        return run(**{**base, **env})


# Verbatim captures, not schema-derived: the invented fixtures above only agree
# with what this code already assumes. These are what semgrep actually wrote.
CAPTURED = json.loads(
    (Path(__file__).resolve().parent / "subprojects-captured.json").read_text(encoding="utf-8")
)
rc, out, _ = resolution({"results": [], "subprojects": CAPTURED["push"]})
check("captured push scan (resolved by local build) passes", rc == 0, out.strip()[:80])
rc, out, _ = resolution({"results": [], "subprojects": CAPTURED["pull_request"]})
check(
    "captured diff-aware PR scan (skipped: no dependency file changed) passes",
    rc == 0,
    out.strip()[:80],
)

rc, out, _ = resolution({"results": [], "subprojects": [RESOLVED]})
check("every source resolved -> clean", rc == 0, out.strip()[:80])

for reason in ("failed", "unsupported", "disabled", "something-new"):
    rc, out, summary = resolution({"results": [], "subprojects": [RESOLVED, unresolved(reason)]})
    check(f"an unresolved source ({reason}) fails, although semgrep exited 0", rc == 1, out[:80])
    check(
        f"  and names the source it did not scan ({reason})",
        "src/Legacy/Legacy.csproj" in out and "NOT scanned" in out,
        out[:120],
    )

rc, out, _ = resolution({"results": [], "subprojects": [RESOLVED, unresolved("skipped")]})
check(
    "a skipped source passes — diff-aware scans skip what a change did not touch",
    rc == 0,
    out.strip()[:80],
)

rc, out, _ = resolution({"results": []})
check("no subprojects data fails closed", rc == 1, out[:80])
rc, out, _ = resolution({"results": [], "subprojects": None})
check("subprojects: null fails closed", rc == 1, out[:80])
rc, out, _ = resolution(None)
check("no JSON file fails closed", rc == 1, out[:80])
# Pinned to its own message. Without the explicit guard the read raises and the
# generic "could not be read" path still fails closed — so the behaviour is
# safe either way, but "semgrep wrote nothing" and "semgrep wrote garbage" send
# people looking in different places.
check(
    "  and says semgrep wrote no output, not that it was unreadable",
    "wrote no JSON output" in out,
    out[:160],
)
rc, out, _ = resolution("{not json")
check("unreadable JSON fails closed", rc == 1, out[:80])

rc, out, _ = resolution({"results": [], "subprojects": []})
check(
    "no dependency sources at all passes, with a notice",
    rc == 0 and "::notice" in out,
    out.strip()[:80],
)

rc, out, _ = resolution(
    {"results": [], "subprojects": [unresolved("failed")]}, FAIL_ON_TOOL_ERROR="false"
)
check(
    "fail-open still reports an unresolved source loudly",
    rc == 0 and "::error" in out,
    out.strip()[:80],
)

# Findings AND an unresolved source: both must surface, and the findings
# annotation keeps the severity its own policy gives it.
rc, out, _ = resolution(
    {"results": [{}], "subprojects": [RESOLVED, unresolved("failed")]},
    exit_code="1",
    FAIL_ON_FINDINGS="false",
)
check("findings plus an unresolved source fails on the unresolved source", rc == 1, out[:80])
check(
    "  the non-blocking findings stay a warning, not an error",
    "::warning title=SCA::" in out,
    out[:160],
)
check("  and the unresolved source is still reported", "did not scan everything" in out, out[:160])

rc, out, _ = resolution(
    {"results": [], "subprojects": [unresolved("failed")]}, REQUIRE_RESOLUTION="false"
)
check("with require-resolution off, the JSON is ignored", rc == 0, out.strip()[:80])

# A broken scanner is reported once, as a broken scanner — not again as unresolved.
rc, out, _ = resolution(None, exit_code="2")
check(
    "a tool failure is not double-reported as unresolved",
    "did not scan everything" not in out and "did not run" in out,
    out[:160],
)

# The action must actually invoke this file by the path it uses.
check("classify.py sits beside action.yml", (ACTION / "classify.py").is_file())
action_text = (ACTION / "action.yml").read_text(encoding="utf-8")
check(
    "action.yml calls classify.py via GITHUB_ACTION_PATH",
    '"$GITHUB_ACTION_PATH/classify.py"' in action_text,
)

# Runnable as a script, which is how the action calls it.
proc = subprocess.run(
    [sys.executable, str(ACTION / "classify.py")],
    env={**os.environ, "SEMGREP_EXIT_CODE": "0", "SCAN_LABEL": "SAST"},
    capture_output=True,
    text=True,
)
check("runs as a standalone script", proc.returncode == 0, proc.stderr[:80])

print()
if failures:
    print(f"{len(failures)} case(s) failed:")
    for f in failures:
        print(f"  - {f}")
    sys.exit(1)
print("all scan-classification cases behaved as specified")
