# Semgrep GHAS Importer

*Publishes Semgrep Code or Supply Chain findings to GitHub code scanning.*

[← back to the catalog](../README.md#catalog) · source: [`semgrep-to-ghas/`](../semgrep-to-ghas/)

---

Semgrep Managed Scans run on Semgrep's platform, so their findings never reach GitHub on their own.
This pulls the currently-open set, converts it to SARIF and uploads it to code scanning under the
`semgrep-managed` category.

It does **not** scan. It is a read-and-publish step that takes seconds, so it belongs on a schedule
rather than in CI, and it can never block a merge.

---

## Inputs

| Input | Required | Description |
| --- | --- | --- |
| `deployment-slug` | yes | The organization's identifier in the Semgrep console |
| `semgrep-api-token` | yes | A Semgrep token with **Web API** scope |
| `ref` | yes | Fully-qualified ref to pull findings for, e.g. `refs/heads/main` |
| `issue-type` | no, `sast` | `sast` (Code) or `sca` (Supply Chain) |
| `category` | no, `semgrep-managed` | SARIF category these alerts live under |

The token is not the one `semgrep ci` uses. An agent token has a different scope and returns 401
here, which the action fails on rather than treating as an empty result — see
[Why an empty result is dangerous](#why-an-empty-result-is-dangerous).

## Required permissions

Declared on the calling job:

| Scope | Why |
| --- | --- |
| `contents: read` | Download the action from this repository |
| `security-events: write` | Upload SARIF to code scanning |
| `actions: read` | Read the workflow run — required in a **private** repository |

---

## Example caller

```yaml
name: Semgrep findings to code scanning

on:
  schedule:
    - cron: '17 6 * * *'
  workflow_dispatch:

permissions: {}

jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
      actions: read
    steps:
      - uses: eastarc-security/workflows/semgrep-to-ghas@<sha> # v1.0.0
        with:
          deployment-slug: your-deployment
          semgrep-api-token: ${{ secrets.SEMGREP_API_TOKEN }}
          # The default branch, not github.ref: a workflow_dispatch from a topic
          # branch would otherwise pull findings for a ref Semgrep never scanned
          # and close every alert on main.
          ref: refs/heads/${{ github.event.repository.default_branch }}
```

There is no checkout, deliberately. The action's own files arrive at `$GITHUB_ACTION_PATH`, and the
action never reads the consuming repository's code.

---

## Constraints worth knowing before you adopt it

### One product per call, and the category must match it

`issue_type` defaults to `sast` **at the API**, not just here. Omitting it returns Code findings
whatever you meant — which is why Supply Chain findings did not reach GitHub at all until this input
existed, with nothing about the run looking wrong.

Each product needs its **own** `category`. Code scanning closes any alert absent from a later upload
of the same category, so two products sharing one would close each other's alerts on every run. Two
calls, two categories:

```yaml
- uses: eastarc-security/workflows/semgrep-to-ghas@<sha> # code
  with: { issue-type: sast, category: semgrep-managed, ... }

- uses: eastarc-security/workflows/semgrep-to-ghas@<sha> # supply chain
  with: { issue-type: sca, category: semgrep-supply-chain, ... }
```

Do not change a category an existing repository already uses. Its alerts would close and reopen as
new ones, losing every dismissal and triage note attached to them.

### Supply Chain alerts are named after the vulnerability

Semgrep names supply-chain rules with an opaque identifier — `ssc-5ddece75-…` — so these alerts use
`vulnerability_identifier` (`CVE-2024-21907`) as the rule instead, falling back to the opaque name
when a finding has none. The message carries what the identifier cannot: which package, at which
version, how it was reached, and what to upgrade to.

```
Newtonsoft.Json 12.0.2 (direct) is affected by CVE-2024-21907.
Reachability: reachable. Fixed in 13.0.1.
```

The alert is located at the **call site**, not the manifest — that is what the API returns, and it is
where the vulnerable API is actually used. `found_dependency.lockfile_line_url` has the manifest.

### A finding for another repository aborts the run

`repos` is applied by the server. If it were ever renamed or stopped being honoured, every repository
would publish every other one's findings under its own security page. Each finding carries its
repository name, so that is checked here rather than trusted.

### The category must be unique

Alerts are uploaded under `semgrep-managed`. Two tools sharing a category close each other's alerts
on every run, so if something else in your repository already uses that category, they will fight.

### Why an empty result is dangerous

Code scanning closes any alert that is *absent* from a later upload of the same category. That is how
fixed findings disappear without anything being deleted — and it is also why an API failure must abort
the run. A 401 that produced an empty list would upload nothing and silently mark every open
vulnerability as fixed. The action fails instead, and the behaviour is pinned by a test.

### The runner needs `python3` on PATH

So Linux or macOS. GitHub's ubuntu images ship it; a self-hosted runner may not, and Windows names
the interpreter `python`. Nothing about fetching JSON and writing SARIF follows a .NET build onto a
Windows runner, so pin the job to `ubuntu-latest` even when the rest of the repository builds
elsewhere.

---

## What counts as an open finding

Uploaded: `open`, `reviewing`, `fixing`. A finding someone is working on is still a live
vulnerability.

Not uploaded, and therefore closed in GitHub: `fixed`, `ignored`, `provisionally_ignored`. Semgrep
stays the system of record for triage — suppress a finding there and the GitHub alert follows on the
next run.

---

## Tests

[`tests/semgrep-to-ghas/sarif_conversion.py`](../tests/semgrep-to-ghas/sarif_conversion.py) covers
the mappings GitHub *interprets* rather than displays, each of which fails silently if it drifts:
`security-severity` (not the SARIF `level`) driving displayed severity, `partialFingerprints`
carrying alert identity across commits, the open-status filter in both directions, the tool name not
being CodeQL, and an API error aborting rather than returning an empty list.

It runs against two fixtures. An invented one covers edges Semgrep has not produced yet — every
status, a repeated rule, a zero column — because waiting for a real payload to contain those means
waiting for the bug. [`api-response.json`](../tests/semgrep-to-ghas/api-response.json) is a verbatim
API response, and pins the field names: the converter subscripts `rule_name` and `match_based_id`
directly, so a rename upstream is an uncaught `KeyError` at whatever hour the schedule runs.

Every conversion is validated against
[the SARIF 2.1.0 schema](../tests/semgrep-to-ghas/sarif-schema-2.1.0.json), vendored from OASIS so
the check needs no network. The empty document is validated too — the upload that closes fixed
alerts is the one carrying no results, and an upload GitHub rejects closes nothing.

A separate check asserts that the `$schema` URL the converter advertises is the schema it was
validated against, so the two cannot drift. Use that URL to validate an upload by hand; the
[schemastore](https://json.schemastore.org/sarif-2.1.0.json) copy of the same schema rejects
`message.text` and `physicalLocation.artifactLocation`, both valid.
