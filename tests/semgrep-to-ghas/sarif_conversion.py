#!/usr/bin/env python3
"""Assert that the Semgrep-to-SARIF converter maps findings the way GHAS reads them.

Every property checked here is one GitHub interprets rather than displays, and
each fails silently if it drifts:

  security-severity     drives the severity shown on an alert. GitHub ignores the
                        SARIF `level` for this, so getting `level` right and this
                        wrong produces alerts that all look medium.
  partialFingerprints   alert IDENTITY across commits. Wrong, and every upload
                        after a code move closes the old alerts and opens new
                        ones — the triage history goes with them.
  open-status filter    what is absent from an upload gets CLOSED. Including a
                        `fixed` finding keeps a resolved alert open forever;
                        excluding an `open` one silently marks it fixed.
  tool.driver.name      GitHub REJECTS third-party SARIF containing CodeQL
                        results while default setup is enabled.
  API error handling    a non-2xx must abort. Returning an empty list instead
                        uploads nothing, which closes every open alert.

Two fixtures, because they answer different questions:

  FIXTURE           invented, and covers the edges Semgrep has not handed us
                    yet — every status in both directions, a repeated rule, a
                    zero column. Waiting for a real payload to contain those
                    means waiting for the bug.
  api-response.json a verbatim API response. The converter indexes
                    `rule_name` and `match_based_id` directly, so a field
                    Semgrep renames is a KeyError at 06:00 on a schedule. Only
                    a real payload can catch that; an invented one just agrees
                    with whatever the converter already assumes.

Both conversions are validated against the SARIF schema, as is the empty
document — the upload that closes fixed alerts is the one carrying no results,
and a rejected upload closes nothing.

    python3 tests/semgrep-to-ghas/sarif_conversion.py
"""

from __future__ import annotations

import contextlib
import email.message
import importlib.util
import io
import json
import sys
import urllib.error
from pathlib import Path
from unittest import mock

import jsonschema
import yaml

# The failure messages below contain em dashes, and a Windows console defaults to
# cp1252 — which turns a useful diagnostic into a UnicodeEncodeError traceback.
# Guarded by an isinstance check because stdout is only a TextIOWrapper when it
# has not been redirected or captured.
if isinstance(sys.stdout, io.TextIOWrapper):
    sys.stdout.reconfigure(encoding="utf-8")

# tests/<action-name>/<aspect>.py, where the directory name mirrors the action
# directory at the repository root. Deriving the path from where this file sits
# rather than naming the action twice is what keeps the mirror honest: rename one
# side and this fails loudly instead of testing a stale copy.
TEST_DIR = Path(__file__).resolve().parent
REPO_ROOT = TEST_DIR.parents[1]
SCRIPT = REPO_ROOT / TEST_DIR.name / "semgrep_to_sarif.py"

API_RESPONSE = TEST_DIR / "api-response.json"
# A verbatim Supply Chain response. Separate from the Code one because the two
# products return DIFFERENT schemas — ListFindingsResponse_SastFindings and
# _ScaFindings — and the fields this converter depends on for supply chain
# (vulnerability_identifier, found_dependency, reachability) exist in neither
# the Code payload nor an invented one.
SCA_API_RESPONSE = TEST_DIR / "sca-api-response.json"

# The OASIS copy, retrieved 2026-09-17 from
# https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json
#
# Vendored rather than fetched, so CI needs no network and the check cannot
# start failing because somebody else edited a file. SARIF 2.1.0 is a finished
# standard, so there is nothing to keep up with.
#
# Deliberately NOT the schemastore copy that the converter's own `$schema`
# field points at: that one rejects `message.text` and
# `physicalLocation.artifactLocation`, both plainly valid, so validating
# against it would fail every correct document.
SCHEMA = TEST_DIR / "sarif-schema-2.1.0.json"


def load_converter():
    """Import the script by path — it lives beside an action, not on sys.path."""
    if not SCRIPT.exists():
        sys.exit(f"Converter not found at {SCRIPT.relative_to(REPO_ROOT)}")
    spec = importlib.util.spec_from_file_location("semgrep_to_sarif", SCRIPT)
    if spec is None or spec.loader is None:
        sys.exit(f"Could not build an import spec for {SCRIPT.relative_to(REPO_ROOT)}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def finding(rule, status, severity, line, match_id, *, end_line=None, column=1):
    return {
        "rule_name": rule,
        "status": status,
        "severity": severity,
        "match_based_id": match_id,
        "rule_message": f"{rule} message",
        "rule": {
            "cwe_names": ["CWE-89: SQL Injection"],
            "owasp_names": ["A03:2021 - Injection"],
            "vulnerability_classes": ["SQL Injection"],
            "confidence": "high",
        },
        "location": {
            "file_path": "src/app/queries.py",
            "line": line,
            "column": column,
            "end_line": end_line if end_line is not None else line,
            "end_column": 40,
        },
    }


# One of each status the API returns, so the open-set filter is exercised in
# both directions rather than only on the statuses we expect to keep.
FIXTURE = [
    finding("rule.open", "open", "high", 19, "aaaa1111"),
    finding("rule.reviewing", "reviewing", "medium", 30, "bbbb2222"),
    finding("rule.fixing", "fixing", "critical", 41, "cccc3333"),
    finding("rule.fixed", "fixed", "high", 52, "dddd4444"),
    finding("rule.ignored", "ignored", "high", 63, "eeee5555"),
    finding("rule.provisionally", "provisionally_ignored", "low", 74, "ffff6666"),
    # Same rule as the first, second occurrence: rules must be de-duplicated
    # into one entry while both results keep their own fingerprints.
    finding("rule.open", "open", "high", 85, "aaaa7777"),
    # A zero column. Real scanners emit these; SARIF requires >= 1, and one bad
    # value invalidates the WHOLE document, losing every finding over one.
    finding("rule.badcol", "open", "low", 96, "gggg8888", column=0),
]


CHECKS: list[tuple[str, str]] = []


def check(ok: bool, label: str, why: str) -> None:
    CHECKS.append((label, "" if ok else why))


def load_json(path: Path):
    if not path.exists():
        sys.exit(f"Missing fixture {path.relative_to(REPO_ROOT)}")
    return json.loads(path.read_text(encoding="utf-8"))


def load_yaml(path: Path):
    if not path.exists():
        sys.exit(f"Missing {path.relative_to(REPO_ROOT)}")
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def sarif_validator():
    """A validator for whichever draft the vendored schema declares."""
    schema = load_json(SCHEMA)
    return jsonschema.validators.validator_for(schema)(schema)


def check_schema_url_matches(converter) -> None:
    """The `$schema` the converter advertises is the one validated against here.

    Without this the two can drift: a document could pass every check below
    while telling its reader to validate against something else entirely. The
    schema declares its own address, so there is no third copy of the string.
    """
    schema = load_json(SCHEMA)
    # draft-04 spells it `id`; every later draft spells it `$id`.
    declared = schema.get("id") or schema.get("$id")
    check(
        declared == converter.SARIF_SCHEMA,
        "advertised $schema is the schema validated against",
        f"converter writes {converter.SARIF_SCHEMA!r}, vendored schema calls itself "
        f"{declared!r} — anyone validating an upload by hand would use the wrong document",
    )


def check_validates(validator, document: dict, label: str) -> None:
    """Report EVERY schema violation, not just the first.

    GitHub rejects the document as a whole, so a run that fixed one violation
    only to be rejected for the next is a wasted day.
    """
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    check(
        not errors,
        label,
        "; ".join(
            f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
            for e in errors[:5]
        ),
    )


# What the converter cannot do without. `rule_name` and `match_based_id` it
# subscripts outright, so their absence is an uncaught KeyError in a scheduled
# job; the rest it reads through .get(), where a rename is worse — the run stays
# green and every alert quietly loses its severity or its identity.
REQUIRED_FIELDS = ("rule_name", "match_based_id", "status", "severity", "location")
REQUIRED_LOCATION_FIELDS = ("file_path", "line", "column")


def check_real_payload(converter, validator) -> dict:
    """The fields a verbatim API response must still carry, and what it converts to."""
    payload = load_json(API_RESPONSE)
    findings = payload.get("findings")
    check(
        isinstance(findings, list) and bool(findings),
        "API response parses to a non-empty findings list",
        f"got {type(findings).__name__} — `fetch_findings` reads payload['findings'], and "
        f"anything else here means an empty upload that closes every open alert",
    )
    if not isinstance(findings, list) or not findings:
        return {}

    missing = {field for finding in findings for field in REQUIRED_FIELDS if field not in finding}
    missing |= {
        f"location.{field}"
        for finding in findings
        for field in REQUIRED_LOCATION_FIELDS
        if field not in finding.get("location", {})
    }
    check(
        not missing,
        "API response carries every field the converter reads",
        f"absent from at least one finding: {sorted(missing)} — Semgrep renamed or dropped "
        f"a field, and the converter indexes these directly",
    )
    if missing:
        # Stop here on purpose. Converting anyway raises the KeyError this check
        # just described, and a traceback would replace the report explaining it.
        return {}

    open_findings = [
        f for f in findings if (f.get("status") or "").lower() in converter.OPEN_STATUSES
    ]
    check(
        0 < len(open_findings) < len(findings),
        "real payload exercises the status filter in both directions",
        f"{len(open_findings)} of {len(findings)} findings are open — the fixture needs at "
        f"least one open and one closed finding to prove the filter does anything",
    )

    sarif = converter.build_sarif(open_findings)
    check_validates(validator, sarif, "real payload converts to valid SARIF")
    return sarif


def check_sca_payload(converter, validator) -> None:
    """What a Supply Chain finding must become, against a real payload.

    The trap this guards: ScaFinding carries rule_name, location and
    match_based_id, so the Code mapping runs against it WITHOUT erroring and
    produces alerts titled `ssc-5ddece75-6a4d-4392-a59a-82dfffb92e98` with no
    package, no version and no fix. It half-works, which is why every check here
    asserts the supply-chain mapping specifically rather than that conversion
    succeeded.
    """
    payload = load_json(SCA_API_RESPONSE)
    findings = payload.get("findings")
    check(
        isinstance(findings, list) and bool(findings),
        "SCA payload parses to a non-empty findings list",
        f"got {type(findings).__name__} — an empty list here would close every "
        f"supply-chain alert in code scanning",
    )
    if not isinstance(findings, list) or not findings:
        return

    needed = {"vulnerability_identifier", "found_dependency", "reachability", "severity"}
    missing = {f for finding in findings for f in needed if f not in finding}
    check(
        not missing,
        "SCA payload carries the supply-chain fields",
        f"absent: {sorted(missing)} — Semgrep renamed or dropped a field the "
        f"supply-chain mapping reads, and only a real payload can catch that",
    )
    if missing:
        return

    sarif = converter.build_sarif(findings, converter.SCA)
    check_validates(validator, sarif, "SCA payload converts to valid SARIF")

    run = sarif["runs"][0]
    rule = run["tool"]["driver"]["rules"][0]
    result = run["results"][0]
    first = findings[0]

    check(
        result["ruleId"] == first["vulnerability_identifier"],
        "SCA alerts are identified by the vulnerability, not the rule name",
        f"ruleId is {result['ruleId']!r} — Semgrep names supply-chain rules with an "
        f"opaque id ({first.get('rule_name')!r}), so reusing the Code path titles "
        f"every alert with a UUID",
    )

    dependency = first["found_dependency"]
    message = result["message"]["text"]
    for label, value in (("package", dependency["package"]), ("version", dependency["version"])):
        check(
            value in message,
            f"SCA message names the {label}",
            f"{value!r} absent from {message!r} — the alert would name a CVE and leave "
            f"the reader to find the dependency themselves",
        )
    fixes = [f["version"] for f in (first.get("fix_recommendations") or []) if f.get("version")]
    if fixes:
        check(
            fixes[0] in message,
            "SCA message names the fixed version",
            f"{fixes[0]!r} absent from {message!r} — the one thing the reader acts on",
        )

    tags = rule["properties"]["tags"]
    for key in ("ecosystem", "transitivity"):
        check(
            any(t.startswith(f"{key}:") for t in tags),
            f"SCA tags carry {key}",
            f"{key} missing from {tags} — a direct dependency is fixed today, a "
            f"transitive one waits upstream, and the tag is what distinguishes them",
        )
    check(
        any(t.startswith("reachability:") for t in tags),
        "SCA tags carry reachability",
        f"reachability missing from {tags} — an unreachable finding is triaged "
        f"differently from a reachable one",
    )

    identifier = first["vulnerability_identifier"]
    if identifier.startswith(("CVE-", "GHSA-")):
        check(
            rule.get("helpUri", "").endswith(identifier)
            and "semgrep.dev/r/" not in rule.get("helpUri", ""),
            "SCA alerts link to the advisory, not to a Semgrep rule page",
            f"helpUri is {rule.get('helpUri')!r} — semgrep.dev/r/<rule> is right for Code "
            f"rules and a dead link for supply chain, whose ids are not registry entries",
        )

    location = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    check(
        location == first["location"]["file_path"],
        "SCA alert points at the call site",
        f"located at {location!r}, expected {first['location']['file_path']!r} — the "
        f"API returns where the vulnerable API is USED, not the manifest",
    )

    # The whole reason the product is passed rather than sniffed.
    as_sast = converter.build_sarif(findings, converter.SAST)
    check(
        as_sast["runs"][0]["results"][0]["ruleId"] != result["ruleId"],
        "the Code mapping really does produce something worse",
        "converting the same payload as sast produced the same ruleId — then the "
        "supply-chain mapping is not doing anything and these checks are vacuous",
    )


def check_tag_limit(converter) -> None:
    """GitHub stores 10 tags per rule and warns on every upload that sends more.

    Seen on a real upload: CVE-2024-0056 carried 11 (five fixed supply-chain
    tags, then its CWE and OWASP names). The cap must hold, and must cut from the
    END, so the tags that change what a reviewer does survive it.
    """
    many = [f"CWE-{n}: invented" for n in range(1, 9)]
    owasp = [f"A0{n}:2021 - invented" for n in range(1, 9)]
    base = load_json(SCA_API_RESPONSE)["findings"][0]
    sca = json.loads(json.dumps(base))
    sca.setdefault("rule", {})["cwe_names"] = many
    sca["rule"]["owasp_names"] = owasp
    tags = converter.build_sca_rule(sca)["properties"]["tags"]
    check(len(tags) == 10, "SCA tags capped at 10", f"got {len(tags)} — GitHub warns above 10")
    for prefix in ("security", "supply-chain", "ecosystem:", "transitivity:", "reachability:"):
        check(
            any(t.startswith(prefix) for t in tags),
            f"SCA cap keeps {prefix.rstrip(':')}",
            f"{prefix} cut from {tags} — the cap must drop CWE/OWASP overflow, not these",
        )

    code = finding("rule.many", "open", "high", 1, "mid-many")
    code.setdefault("rule", {})["cwe_names"] = many
    code["rule"]["owasp_names"] = owasp
    tags = converter.build_rule(code)["properties"]["tags"]
    check(len(tags) == 10, "Code tags capped at 10", f"got {len(tags)} — GitHub warns above 10")
    check(
        tags[:2] == ["security", many[0]],
        "Code cap keeps security and the first CWE",
        f"got {tags}",
    )


def check_issue_type_is_sent(converter) -> None:
    """The product must be in the query, not left to the API's default.

    This is the original defect: the endpoint documents `issue_type` as
    defaulting to `sast`, so omitting it returns Code findings whatever the
    caller intended. Nothing about the run looked wrong — Supply Chain findings
    simply never appeared in GitHub.
    """
    seen: list[str] = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def read(self):
            return b'{"findings": []}'

    def capture(request, timeout=None):
        seen.append(request.full_url)
        return Response()

    with mock.patch("urllib.request.urlopen", capture):
        converter.fetch_findings("d", "t", "org/repo", "refs/heads/main", converter.SCA)
        converter.fetch_findings("d", "t", "org/repo", "refs/heads/main")

    check(
        "issue_type=sca" in seen[0],
        "the supply-chain query asks for supply-chain findings",
        f"requested {seen[0]!r} — without issue_type the API returns Code findings, "
        f"which is why none of these ever reached GitHub",
    )
    check(
        "issue_type=sast" in seen[1],
        "the default query is explicit rather than implied",
        f"requested {seen[1]!r} — relying on the API's default is what made the "
        f"original defect invisible",
    )
    for index, label in ((0, "supply-chain"), (1, "default")):
        check(
            "repos=org%2Frepo" in seen[index] and "ref=refs%2Fheads%2Fmain" in seen[index],
            f"the {label} query is scoped to one repository and one ref",
            f"requested {seen[index]!r} — an unscoped query would publish other "
            f"repositories' findings, or findings from a ref Semgrep never scanned",
        )


def check_stray_repository_aborts(converter) -> None:
    """A finding for another repository must abort, not be published here.

    The `repos` filter is applied by the SERVER. If it were ever renamed or
    stopped being honoured, the endpoint would return the whole deployment and
    every repository would publish every other one's findings — onto file paths
    it does not have, under its own security page, with a green run.

    Each finding carries the name in the same `owner/name` form the query uses,
    so this is checkable locally, and with two products importing it is twice as
    much to spill.
    """

    class Response:
        def __init__(self, body):
            self.body = body

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def read(self):
            return self.body

    for label, body in (
        (
            "another repository",
            b'{"findings": [{"repository": {"name": "org/somewhere-else"}}]}',
        ),
        ("no repository at all", b'{"findings": [{"rule_name": "x"}]}'),
    ):
        try:
            with (
                mock.patch("urllib.request.urlopen", lambda r, timeout=None, b=body: Response(b)),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                converter.fetch_findings("d", "t", "org/repo", "refs/heads/main")
        except SystemExit as exit_signal:
            check(
                exit_signal.code == 1,
                f"a finding from {label} aborts the run",
                f"exited with {exit_signal.code!r}, expected 1",
            )
        else:
            check(
                False,
                f"a finding from {label} aborts the run",
                "fetch_findings returned it — those alerts would be published against "
                "this repository, on files it does not contain",
            )


def check_action_defaults() -> None:
    """The action's defaults must preserve what existing callers already do.

    `category` is the dangerous one: code scanning closes any alert ABSENT from a
    later upload of the same category, so changing the default would close every
    existing alert and reopen it as new, losing triage history.
    """
    action = load_yaml(REPO_ROOT / "semgrep-to-ghas" / "action.yml")
    inputs = action.get("inputs", {})
    for name, expected in (("issue-type", "sast"), ("category", "semgrep-managed")):
        check(
            inputs.get(name, {}).get("default") == expected,
            f"`{name}` still defaults to {expected!r}",
            f"default is {inputs.get(name, {}).get('default')!r} — existing callers pass "
            f"neither input, so the default is what they get",
        )


def check_http_error_aborts(converter) -> None:
    """A non-2xx must abort the run, never return an empty list.

    This is the most dangerous failure mode in the converter. Closure works by
    absence, so an upload built from an empty list closes every open alert — a
    401 from an agent token swapped in for a Web API one would report the whole
    backlog as fixed, and nothing about the run would look wrong.
    """

    def raise_401(request, timeout=None):
        raise urllib.error.HTTPError(
            request.full_url, 401, "Unauthorized", email.message.Message(), None
        )

    try:
        # Swallow the converter's stderr. It writes a `::error` workflow command,
        # which GitHub would render as an error annotation on this passing job.
        with (
            mock.patch("urllib.request.urlopen", raise_401),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            converter.fetch_findings("deployment", "token", "org/repo", "refs/heads/main")
    except SystemExit as exit_signal:
        check(
            exit_signal.code == 1,
            "HTTP error aborts the run",
            f"exited with {exit_signal.code!r}, expected 1",
        )
    else:
        check(
            False,
            "HTTP error aborts the run",
            "fetch_findings returned instead of failing — the resulting empty upload "
            "would close every open alert in the repository",
        )


def main() -> int:
    converter = load_converter()
    validator = sarif_validator()

    open_findings = [
        f for f in FIXTURE if (f.get("status") or "").lower() in converter.OPEN_STATUSES
    ]
    sarif = converter.build_sarif(open_findings)
    run = sarif["runs"][0]
    results = run["results"]
    rules = run["tool"]["driver"]["rules"]

    kept = {f["rule_name"] for f in open_findings}
    check(
        kept == {"rule.open", "rule.reviewing", "rule.fixing", "rule.badcol"},
        "open-status filter",
        f"kept {sorted(kept)} — fixed/ignored findings must fall out so GHAS closes them, "
        f"and open/reviewing/fixing must stay so it does not",
    )

    check(len(results) == 5, "one result per open finding", f"got {len(results)}, expected 5")

    check(
        len(rules) == 4,
        "rules de-duplicated",
        f"got {len(rules)} rule entries for 4 distinct rules — a repeated rule must "
        f"produce one entry, not one per result",
    )

    fingerprints = [r["partialFingerprints"]["semgrepMatchBasedId/v1"] for r in results]
    check(
        len(set(fingerprints)) == len(fingerprints),
        "fingerprints distinct",
        "two results share a fingerprint — GitHub would treat them as one alert",
    )
    check(
        "aaaa1111" in fingerprints and "aaaa7777" in fingerprints,
        "fingerprints carry match_based_id",
        f"got {fingerprints} — this field is what keeps an alert's identity when its line moves",
    )

    severities = {rule["id"]: rule["properties"]["security-severity"] for rule in rules}
    check(
        severities["rule.fixing"] == "9.5" and severities["rule.open"] == "7.5",
        "security-severity mapping",
        f"got {severities} — GitHub reads this, NOT the SARIF level, for alert severity",
    )

    levels = {r["ruleId"]: r["level"] for r in results}
    check(levels["rule.badcol"] == "note", "level mapping", f"got {levels}")

    bad_col = next(r for r in results if r["ruleId"] == "rule.badcol")
    region = bad_col["locations"][0]["physicalLocation"]["region"]
    check(
        region["startColumn"] >= 1,
        "columns clamped to >= 1",
        f"startColumn is {region['startColumn']} — SARIF requires >= 1, and one "
        f"invalid region rejects the entire document",
    )

    check(
        run["tool"]["driver"]["name"] == "Semgrep",
        "tool is not CodeQL",
        "GitHub rejects third-party SARIF containing CodeQL results while default setup is on",
    )

    tags = rules[0]["properties"]["tags"]
    check(
        "security" in tags and any(t.startswith("CWE-") for t in tags),
        "CWE and security tags present",
        f"got {tags}",
    )
    check(len(tags) <= 10, "tag count within the limit", f"got {len(tags)} tags, GitHub stores 10")

    # The empty case is a valid upload, not a skip. Skipping would leave every
    # previously-open alert open forever, because closure depends on absence.
    empty = converter.build_sarif([])
    empty_runs = empty.get("runs") or []
    # Read defensively. A converter that short-circuits on the empty set returns
    # no runs at all, and indexing into that would abort this script with an
    # IndexError — a failure, but one that explains nothing about the cause.
    check(
        len(empty_runs) == 1 and empty_runs[0].get("results") == [] and "tool" in empty_runs[0],
        "empty set still produces a valid run",
        f"got {len(empty_runs)} run(s). An empty upload is what CLOSES fixed alerts, "
        f"so it must still be a well-formed single run — skipping it leaves every "
        f"previously-open alert open forever",
    )

    check_validates(validator, sarif, "invented fixture converts to valid SARIF")
    check_validates(validator, empty, "empty document is valid SARIF")
    check_schema_url_matches(converter)

    check_real_payload(converter, validator)
    check_sca_payload(converter, validator)
    check_tag_limit(converter)
    check_issue_type_is_sent(converter)
    check_stray_repository_aborts(converter)
    check_action_defaults()
    check_http_error_aborts(converter)

    failures = [(label, why) for label, why in CHECKS if why]
    for label, why in CHECKS:
        print(f"  {'FAIL' if why else 'ok  '}  {label}")
        if why:
            print(f"          {why}")

    print()
    if failures:
        print(f"{len(failures)} of {len(CHECKS)} checks failed")
        return 1
    print(f"all {len(CHECKS)} converter checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
