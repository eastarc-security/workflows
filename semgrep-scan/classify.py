#!/usr/bin/env python3
"""Turn a `semgrep` exit code into an outcome, an annotation and a build result.

Semgrep reports a finding and a broken scanner with the same non-zero shape, and
telling them apart is the whole job:

    0        clean
    1        findings — the only code that is about the repository
    2-8      configuration, rule or registry failure; NOTHING was scanned
    13       invalid or expired API key; NOTHING was scanned

Getting this wrong is silent in the dangerous direction. A scan that never ran
exits non-zero and, treated as "findings", reports a red build someone waves
through; treated as success it reports green on a repository nobody scanned.

WHY THIS IS SHARED. Every caller repeats the same table with different wording,
and a second copy is a copy that drifts. One already has: a supply-chain scan
exited 0 on a tool failure in one branch of a workflow and 1 in another branch
of the same file, with a comment asserting the opposite.

WHAT THIS DOES NOT KNOW. Nothing about SAST, SCA, .NET, or which flags ran. The
caller names itself with SCAN_LABEL and supplies its own diagnostic text, so
adding a product or a language needs no change here.

Two policies, deliberately independent — the four real combinations do not
reduce to one switch:

    FAIL_ON_FINDINGS     a pull request blocks on what it introduces; the same
                         scan on a push reports the backlog and does not block
    FAIL_ON_TOOL_ERROR   a supply-chain scan that never ran must fail, because a
                         green check is indistinguishable from a clean one. A
                         SAST scan of the same shape fails OPEN, which is only
                         safe while the annotation below stays loud

RESOLUTION, when REQUIRE_RESOLUTION is set. Supply chain scanning resolves each
dependency source before matching it against advisories, and a source that
fails to resolve is simply not scanned — while semgrep still exits 0. Measured:
a .NET project whose packages Semgrep could not resolve reported zero findings
at exit 0 on both ubuntu and windows. The exit code alone cannot tell that from
a clean scan, so this reads semgrep's own per-subproject verdict from its JSON
output instead.

Configured by environment, because a composite action cannot pass arguments to a
script without going through the shell and reintroducing the quoting problems
this exists to remove.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

CLEAN = "clean"
FINDINGS = "findings"
INVALID_KEY = "invalid-key"
TOOL_FAILURE = "tool-failure"

INVALID_KEY_CODE = 13

# Semgrep's unresolved_reason values. Only `skipped` means nothing went wrong:
# "the dependency source was not relevant to the scanned targets", which a
# diff-aware scan produces for sources a change did not touch. `failed`,
# `unsupported` and `disabled` all mean a source was NOT scanned, and so does
# any value this code has never seen — an unknown reason fails closed.
SKIPPED = "skipped"


def classify(exit_code: int) -> str:
    """Map a semgrep exit code to an outcome name.

    13 is separated from the other failures because its remedy is completely
    different — a missing or expired token rather than a broken configuration —
    and a caller that cannot say so sends people to read rule files.
    """
    if exit_code == 0:
        return CLEAN
    if exit_code == 1:
        return FINDINGS
    if exit_code == INVALID_KEY_CODE:
        return INVALID_KEY
    return TOOL_FAILURE


def should_fail(outcome: str, fail_on_findings: bool, fail_on_tool_error: bool) -> bool:
    if outcome == CLEAN:
        return False
    if outcome == FINDINGS:
        return fail_on_findings
    return fail_on_tool_error


def _flag(name: str, default: bool = True) -> bool:
    """Read a boolean input.

    Once set, anything that is not exactly `false` is true, so a misspelled
    value fails CLOSED — the alternative is a typo silently disabling a gate.
    Unset takes the default: true for the failure policies, which are gates,
    false for REQUIRE_RESOLUTION, which a caller opts into. The action always
    passes every one of these explicitly.
    """
    raw = os.environ.get(name, "").strip().lower()
    return default if not raw else raw != "false"


def check_resolution(json_path: str) -> tuple[list[str], str]:
    """Dependency sources Semgrep did not resolve, and an optional notice.

    Reads the `subprojects` field of semgrep's CLI JSON: one entry per project
    it tried to resolve, with `resolved` and, when false, `unresolved_reason`.
    Every way of being unable to show that resolution happened is a problem —
    no file, an unreadable file, no `subprojects` data — because treating
    missing evidence as success is how a scan that read nothing reports clean.
    """
    path = Path(json_path) if json_path else None
    if path is None or not path.is_file():
        return [
            f"Semgrep wrote no JSON output ({json_path or 'no path given'}), "
            "so it cannot be shown that any dependencies were resolved."
        ], ""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return [
            f"Semgrep's JSON output could not be read ({error}), "
            "so it cannot be shown that any dependencies were resolved."
        ], ""

    subprojects = data.get("subprojects") if isinstance(data, dict) else None
    if subprojects is None:
        # The field is marked experimental upstream and only present when
        # logged in. Its disappearance must be loud: it is the only evidence.
        return [
            "Semgrep's output has no `subprojects` data, so it cannot be shown "
            "that any dependencies were resolved."
        ], ""
    if not subprojects:
        return [], "Semgrep found no dependency sources to resolve."

    problems = []
    for sub in subprojects:
        if sub.get("resolved"):
            continue
        reason = sub.get("unresolved_reason") or "unknown"
        if reason == SKIPPED:
            continue
        sources = ", ".join(sub.get("dependency_sources") or []) or "(no source recorded)"
        problems.append(f"{sources} — {reason}")
    return problems, ""


def _write(path_var: str, text: str) -> None:
    """Append to one of the runner's file-backed channels, if it is set.

    Unset outside Actions, and running without them is how this is tested, so a
    missing variable is not an error.
    """
    path = os.environ.get(path_var)
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(text if text.endswith("\n") else text + "\n")


def main() -> int:
    raw = os.environ.get("SEMGREP_EXIT_CODE", "").strip()
    try:
        exit_code = int(raw)
    except ValueError:
        # Not the scanner failing to report: the caller captured no exit code at
        # all, so no statement about the repository is possible either way.
        print(f"::error title=Scan classification::expected a numeric exit code, got {raw!r}")
        return 1

    label = os.environ.get("SCAN_LABEL", "").strip() or "Scan"
    fail_on_findings = _flag("FAIL_ON_FINDINGS")
    fail_on_tool_error = _flag("FAIL_ON_TOOL_ERROR")
    require_resolution = _flag("REQUIRE_RESOLUTION", default=False)

    outcome = classify(exit_code)
    failing = should_fail(outcome, fail_on_findings, fail_on_tool_error)

    # Checked only when the scan itself ran. When the exit code already says
    # the scanner failed, nothing was scanned and the tool-failure report below
    # says so; checking resolution too would report the same failure twice.
    problems: list[str] = []
    notice = ""
    if require_resolution and outcome in (CLEAN, FINDINGS):
        problems, notice = check_resolution(os.environ.get("SEMGREP_JSON", ""))

    _write(
        "GITHUB_OUTPUT",
        f"exit-code={exit_code}\noutcome={outcome}\nunresolved={len(problems)}",
    )

    if notice:
        print(f"::notice title={label}::{notice}")

    if problems:
        # Its own annotation, alongside whatever the exit code reports. A scan
        # can both find a vulnerability in one project and fail to resolve
        # another; reporting only one of those hides the other.
        hint = os.environ.get("TOOL_FAILURE_HINT", "").strip()
        listing = "; ".join(problems)
        print(
            f"::error title={label} did not scan everything::"
            f"{len(problems)} dependency source(s) were not resolved, so their "
            f"dependencies were NOT scanned: {listing}. {hint}".rstrip()
        )
        lines = "\n".join(f"- `{p}`" for p in problems)
        _write(
            "GITHUB_STEP_SUMMARY",
            f"### {label} — dependencies not scanned\n\n"
            f"Semgrep exited {exit_code}, but these dependency sources were not "
            f"resolved, so nothing in them was checked:\n\n{lines}\n\n{hint}\n",
        )
        failing = failing or fail_on_tool_error

    if outcome == CLEAN:
        if not problems:
            print(f"{label} completed. No findings.")
        return 1 if failing else 0

    if outcome == FINDINGS:
        # Error when findings block, warning when they do not — judged by the
        # findings policy alone. An unrelated resolution failure must not turn a
        # non-blocking backlog warning red; it has its own annotation above.
        level = "error" if should_fail(outcome, fail_on_findings, fail_on_tool_error) else "warning"
        detail = os.environ.get("FINDINGS_HINT", "").strip() or f"{label} reported findings."
        print(f"::{level} title={label}::{detail}")
        _write("GITHUB_STEP_SUMMARY", f"### {label}\n\n{detail}\n")
        return 1 if failing else 0

    if outcome == INVALID_KEY:
        detail = (
            os.environ.get("INVALID_KEY_HINT", "").strip()
            or "An invalid or expired API key. Nothing was scanned."
        )
    else:
        detail = (
            os.environ.get("TOOL_FAILURE_HINT", "").strip()
            or "A scanner failure rather than a finding. Nothing was scanned."
        )

    # Always an error annotation, even where the step is configured not to fail.
    # A fail-open policy is defensible only while the failure stays visible.
    print(f"::error title={label} did not run::Semgrep exited {exit_code}. {detail}")
    _write(
        "GITHUB_STEP_SUMMARY",
        f"### {label} — scan did not complete\n\n"
        f"Semgrep exited **{exit_code}**, which is a tool failure, not a finding.\n"
        f"**Nothing was scanned.**\n\n{detail}\n",
    )
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
