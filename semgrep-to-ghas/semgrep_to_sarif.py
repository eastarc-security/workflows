#!/usr/bin/env python3
"""Convert Semgrep Managed Scan findings into SARIF for GitHub code scanning.

Semgrep Managed Scans run on Semgrep's platform, so their findings never reach
GitHub on their own. This pulls them and hands them to code scanning, where they
sit under a category of their own alongside whatever else scans the repository.

Closing fixed alerts needs no deletion. GitHub closes any alert absent from a
later upload of the same category, so this uploads the currently-open set and
lets anything Semgrep now calls fixed fall out of it.

No third-party dependencies: it runs on a bare runner without a pip install.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import NoReturn

API = "https://semgrep.dev/api/v1"

# `issue_type` values this supports. The API also offers `ai_sast`, which no
# deployment here produces.
SAST = "sast"
SCA = "sca"

# The OASIS schema, not the schemastore copy of it. Nothing fetches this URL —
# GitHub validates server-side — but it is the address someone reaches for to
# debug a rejected upload, and the schemastore copy rejects `message.text` and
# `physicalLocation.artifactLocation`, both valid. Pointing there would send
# them after a defect that is not ours.
SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)

# The endpoint's maximum. It also doubles as the end-of-pagination test below: a
# page shorter than this is the last one.
PAGE_SIZE = 3000

# What counts as an open alert. `fixed`, `ignored` and `provisionally_ignored`
# are deliberately absent so GitHub closes them — Semgrep stays the system of
# record for triage. `reviewing` and `fixing` are included because a finding
# someone is working on is still a live vulnerability.
OPEN_STATUSES = {"open", "reviewing", "fixing"}

# GitHub derives the severity shown in the UI from `security-severity`, not from
# the SARIF `level`, so this mapping is what a reviewer actually sees.
SECURITY_SEVERITY = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.0"}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
# GitHub accepts up to 20 tags per rule but stores only the first 10, and warns
# on every upload that sends more. Each builder orders its tags most useful
# first, so capping here drops what GitHub would have dropped, without the noise.
MAX_TAGS = 10


def fail(message: str) -> NoReturn:
    print(f"::error title=Semgrep ingestion::{message}", file=sys.stderr)
    sys.exit(1)


def fetch_findings(
    slug: str, token: str, repo: str, ref: str, issue_type: str = SAST
) -> list[dict]:
    """Page through every finding of one product, for one repository, on one ref.

    `issue_type` is SENT rather than left to the default. The endpoint documents
    its default as `sast`, so omitting it silently returns Code findings only —
    which is why Supply Chain findings never reached GitHub at all until this
    parameter was added.

    Status is filtered client-side rather than in the query. The endpoint returns
    all statuses when none is given, and one documented parameter is easier to
    rely on than a guess at multi-value syntax.

    `repos` and `ref` are NOT product-specific: the API restricts only `policies`,
    `rules` and `categories` to `sast`, and this sends none of those.
    """
    findings: list[dict] = []
    page = 0

    while True:
        query = urllib.parse.urlencode(
            {
                "issue_type": issue_type,
                "repos": repo,
                "ref": ref,
                "page": page,
                "page_size": PAGE_SIZE,
            }
        )
        request = urllib.request.Request(
            f"{API}/deployments/{slug}/findings?{query}",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        )

        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                payload = json.load(response)
        except urllib.error.HTTPError as error:
            # Never fall through to an upload. An empty list produced by a 401
            # would close every alert in GitHub, silently marking real
            # vulnerabilities as fixed.
            fail(f"Semgrep API returned HTTP {error.code} for page {page}: {error.reason}")
        except urllib.error.URLError as error:
            fail(f"Could not reach the Semgrep API: {error.reason}")

        batch = payload.get("findings", [])

        # The repository filter is applied by the SERVER. If `repos` were ever
        # renamed or stopped being honoured, this would return the whole
        # deployment and every repository would publish every other one's
        # findings onto file paths it does not have — with a green run. Each
        # finding carries the name in the same `owner/name` form, so checking
        # costs nothing and the data was already here.
        # A finding with no repository name counts as a stray: it cannot be shown
        # to belong here, and "(missing)" in the message beats a TypeError from
        # sorting None alongside strings.
        strays = sorted(
            {str((f.get("repository") or {}).get("name") or "(missing)") for f in batch} - {repo}
        )
        if strays:
            fail(
                f"Semgrep returned findings for {len(strays)} other repository(ies) "
                f"— the `repos` filter is not being honoured: {strays}"
            )

        findings.extend(batch)
        if len(batch) < PAGE_SIZE:
            return findings
        page += 1


def rule_name(finding: dict) -> str:
    """The rule identifier, preferring the field that is not deprecated.

    The API marks top-level `rule_name` and `rule_message` as "deprecated in
    favor of rule.name / rule.message". Both are still populated today, and this
    module indexed the deprecated ones directly — so their eventual removal is a
    KeyError at 06:00 on a schedule, in a job nobody watches. Reading the new
    field first makes that a no-op instead.
    """
    return (finding.get("rule") or {}).get("name") or finding.get("rule_name") or ""


def rule_message(finding: dict) -> str:
    return (finding.get("rule") or {}).get("message") or finding.get("rule_message") or ""


def build_rule(finding: dict) -> dict:
    rule = finding.get("rule", {})
    rule_id = rule_name(finding)
    message = rule_message(finding)

    # CWE first: it is the identifier a reviewer is most likely to search on.
    tags = ["security"]
    tags += rule.get("cwe_names", [])
    tags += rule.get("vulnerability_classes", [])
    tags += rule.get("owasp_names", [])

    return {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": (rule.get("vulnerability_classes") or [rule_id])[0]},
        "fullDescription": {"text": message},
        "help": {"text": message},
        "helpUri": f"https://semgrep.dev/r/{rule_id}",
        "properties": {
            "tags": tags[:MAX_TAGS],
            "precision": rule.get("confidence", "medium"),
            "security-severity": SECURITY_SEVERITY.get(
                (finding.get("severity") or "medium").lower(), "5.0"
            ),
        },
    }


def sca_rule_id(finding: dict) -> str:
    """What a Supply Chain alert is called in GitHub.

    NOT `rule_name`. Semgrep names supply-chain rules with an opaque identifier —
    `ssc-5ddece75-6a4d-4392-a59a-82dfffb92e98` in the captured payload — so
    reusing the Code path would title every alert with a UUID. The vulnerability
    identifier is what a developer searches for and what an advisory is filed
    under, so that is the rule identity here.

    Falls back to the opaque name rather than failing: an unnamed vulnerability
    is still a finding, and a missing alert is worse than an ugly one.
    """
    return finding.get("vulnerability_identifier") or rule_name(finding)


def advisory_url(identifier: str) -> str:
    """Where to read about this vulnerability.

    `semgrep.dev/r/<rule>` is right for Code rules and a dead link for supply
    chain, whose rule identifiers are not registry entries. Constructed from the
    identifier's own prefix because the API returns no advisory URL of its own —
    checked against the captured payload, whose `rule` object carries only
    category, confidence, cwe_names, message, name, owasp_names, subcategories
    and vulnerability_classes.
    """
    if identifier.startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{identifier}"
    if identifier.startswith("GHSA-"):
        return f"https://github.com/advisories/{identifier}"
    return ""


def build_sca_rule(finding: dict) -> dict:
    rule = finding.get("rule") or {}
    rule_id = sca_rule_id(finding)
    message = rule_message(finding)
    dependency = finding.get("found_dependency") or {}

    # Ecosystem, transitivity and reachability are the three things that change
    # what a reviewer does about a finding, so they are tags rather than prose:
    # a direct, reachable dependency is fixed today; a transitive, unreachable
    # one waits for an upstream release.
    tags = ["security", "supply-chain"]
    for key in ("ecosystem", "transitivity"):
        if dependency.get(key):
            tags.append(f"{key}:{dependency[key]}")
    if finding.get("reachability"):
        tags.append(f"reachability:{finding['reachability']}")
    if finding.get("is_malicious"):
        # Not a vulnerability in a legitimate package: the package itself is
        # hostile, and the response is removal rather than an upgrade.
        tags.append("malicious-package")
    tags += rule.get("cwe_names", [])
    tags += rule.get("owasp_names", [])

    # `Other` is what Semgrep returns for a vulnerability class it does not
    # categorise, and it is the value in the captured payload. A CWE name says
    # more, so it is preferred when present.
    classes = [c for c in (rule.get("vulnerability_classes") or []) if c != "Other"]
    summary = (rule.get("cwe_names") or classes or [rule_id])[0]

    properties: dict = {
        "tags": tags[:MAX_TAGS],
        "precision": rule.get("confidence", "medium"),
        "security-severity": SECURITY_SEVERITY.get(
            (finding.get("severity") or "medium").lower(), "5.0"
        ),
    }
    # Kept out of the tags, which GitHub renders: EPSS is a probability worth
    # having in the document without crowding the three tags above.
    epss = finding.get("epss_score") or {}
    if epss.get("score") is not None:
        properties["epss-score"] = str(epss["score"])
        properties["epss-percentile"] = str(epss.get("percentile", ""))

    built = {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": summary},
        "fullDescription": {"text": message},
        "help": {"text": message},
        "properties": properties,
    }
    if url := advisory_url(rule_id):
        built["helpUri"] = url
    return built


def build_sca_result(finding: dict, rule_index: int) -> dict:
    """One alert, at the call site rather than the manifest.

    `location` on a supply-chain finding is where the vulnerable API is USED —
    ServiceInfo.cs:32 in the captured payload, not the .csproj — which is why
    the Code path's location handling is reused unchanged. The manifest is in
    `found_dependency.lockfile_line_url` for anyone who wants it.
    """
    dependency = finding.get("found_dependency") or {}
    package = dependency.get("package") or "unknown package"
    version = dependency.get("version") or "unknown version"

    # The message carries what the rule identity cannot: WHICH package, at which
    # version, and what to upgrade to. Without these an alert names a CVE and
    # leaves the reader to find the dependency themselves.
    parts = [f"{package} {version}"]
    if dependency.get("transitivity"):
        parts.append(f"({dependency['transitivity']})")
    parts.append(f"is affected by {sca_rule_id(finding)}.")
    if finding.get("reachability"):
        parts.append(f"Reachability: {finding['reachability']}.")
    fixes = [f["version"] for f in (finding.get("fix_recommendations") or []) if f.get("version")]
    if fixes:
        parts.append(f"Fixed in {', '.join(fixes)}.")

    result = build_result(finding, rule_index)
    result["ruleId"] = sca_rule_id(finding)
    result["message"] = {"text": " ".join(parts)}
    return result


def positive(value: object, default: int = 1) -> int:
    """SARIF requires line and column numbers of 1 or greater.

    Scanners do emit zero and negative columns — a real Snyk SARIF used while
    testing this had `startColumn: -28` — and one bad value invalidates the whole
    document, so every finding is rejected because of one. Clamping keeps the
    upload alive and costs only the precision of that single region.
    """
    if not isinstance(value, (int, str)):
        return default
    try:
        return max(1, int(value))
    except ValueError:
        return default


def build_result(finding: dict, rule_index: int) -> dict:
    location = finding.get("location", {})
    severity = (finding.get("severity") or "medium").lower()
    start_line = positive(location.get("line"))
    start_column = positive(location.get("column"))

    return {
        "ruleId": rule_name(finding),
        "ruleIndex": rule_index,
        "level": SARIF_LEVEL.get(severity, "warning"),
        "message": {"text": rule_message(finding)},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": location.get("file_path", "")},
                    "region": {
                        "startLine": start_line,
                        "startColumn": start_column,
                        "endLine": positive(location.get("end_line"), start_line),
                        "endColumn": positive(location.get("end_column"), start_column),
                    },
                }
            }
        ],
        "partialFingerprints": {"semgrepMatchBasedId/v1": finding["match_based_id"]},
    }


def build_sarif(findings: list[dict], issue_type: str = SAST) -> dict:
    """Build one SARIF document for one product.

    The product is TOLD, not inferred from the shape of a finding. Sniffing for
    `found_dependency` would silently fall back to the Code mapping on a payload
    that omitted it, producing alerts titled with an opaque `ssc-` identifier and
    no package name — a worse outcome than failing.
    """
    sca = issue_type == SCA
    make_rule = build_sca_rule if sca else build_rule
    make_result = build_sca_result if sca else build_result
    identify = sca_rule_id if sca else rule_name

    rules: list[dict] = []
    rule_index: dict[str, int] = {}
    results: list[dict] = []

    for finding in findings:
        rule_id = identify(finding)
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            rules.append(make_rule(finding))
        results.append(make_result(finding, rule_index[rule_id]))

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                # Must not name CodeQL. GitHub rejects third-party SARIF that
                # contains CodeQL results while default setup is enabled.
                "tool": {
                    "driver": {
                        "name": "Semgrep",
                        "informationUri": "https://semgrep.dev",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def required_env(*names: str) -> list[str]:
    """Read every required variable, reporting ALL missing ones in one message.

    One variable at a time would send someone round the loop of a failed run per
    missing value, and a run here is a scheduled job someone waits on.
    """
    values = [os.environ.get(name, "") for name in names]
    missing = [name for name, value in zip(names, values, strict=True) if not value]
    if missing:
        fail(f"Missing required environment: {', '.join(missing)}")
    return values


def main() -> int:
    slug, token, repo = required_env(
        "SEMGREP_DEPLOYMENT_SLUG", "SEMGREP_API_TOKEN", "GITHUB_REPOSITORY"
    )
    ref = os.environ.get("SEMGREP_REF", "refs/heads/main")
    output = os.environ.get("SARIF_OUTPUT", "semgrep.sarif")

    issue_type = (os.environ.get("SEMGREP_ISSUE_TYPE") or SAST).strip().lower()
    if issue_type not in (SAST, SCA):
        # Refuse rather than fall back to the default. A typo silently importing
        # Code findings under a Supply Chain category would close every alert in
        # that category on the first run.
        fail(f"issue-type must be {SAST!r} or {SCA!r}, got {issue_type!r}")

    every = fetch_findings(slug, token, repo, ref, issue_type)
    open_findings = [f for f in every if (f.get("status") or "").lower() in OPEN_STATUSES]

    counts: dict[str, int] = {}
    for finding in every:
        status = (finding.get("status") or "unknown").lower()
        counts[status] = counts.get(status, 0) + 1

    print(f"Semgrep returned {len(every)} {issue_type} finding(s) for {repo} on {ref}")
    for status in sorted(counts):
        marker = "->" if status in OPEN_STATUSES else "  "
        print(f"  {marker} {status}: {counts[status]}")

    # An empty set is a valid upload, not a reason to skip. Skipping would leave
    # previously-open alerts open forever, because closure depends on an alert
    # being absent from a later upload rather than on anything being deleted.
    with open(output, "w", encoding="utf-8") as handle:
        json.dump(build_sarif(open_findings, issue_type), handle, indent=2)

    print(f"Wrote {len(open_findings)} result(s) to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
