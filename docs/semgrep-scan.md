# Semgrep Scan

*Runs Semgrep at a pinned version and classifies its exit code into a build result.*

[← back to the catalog](../README.md#catalog) · source: [`semgrep-scan/`](../semgrep-scan/)

---

Semgrep reports a finding and a scanner that never ran with the same non-zero shape. Telling those
apart is the entire job of this action, and it is the part every caller was previously writing for
itself — in its own words, with its own copy of the exit-code table.

It is deliberately ignorant of what it is scanning. The caller passes the whole invocation, so the
same action serves SAST and supply chain, C# and anything else, with no change here.

It does **not** check out the repository and does **not** install a language toolchain. Both differ
per caller and must already be in place.

---

## Inputs

| Input | Required | Description |
| --- | --- | --- |
| `args` | yes | Everything after `semgrep`, e.g. `ci --code --no-suppress-errors` |
| `label` | yes | What the scan is called in annotations, e.g. `SAST` or `SCA` |
| `semgrep-app-token` | no | AppSec Platform token for `semgrep ci`. Omit for Community Edition |
| `fail-on-findings` | no, `true` | Fail when Semgrep reports findings |
| `fail-on-tool-error` | no, `true` | Fail when Semgrep could not scan at all |
| `findings-hint` | no | Replaces the generic findings message |
| `tool-failure-hint` | no | Replaces the generic tool-failure message |
| `invalid-key-hint` | no | Replaces the generic exit-13 message |
| `require-resolution` | no, `false` | Supply chain only: fail unless Semgrep reports every dependency source resolved |
| `version` | no, `1.178.0` | Semgrep version to install |

### Outputs

| Output | Description |
| --- | --- |
| `exit-code` | Semgrep's raw exit code |
| `outcome` | One of `clean`, `findings`, `invalid-key`, `tool-failure` |
| `unresolved` | Dependency sources Semgrep did not resolve; `0` unless `require-resolution` is set |

## Required permissions

None of its own. It reads a checkout the calling job already made, so the job needs whatever that
checkout required and nothing further.

## Example caller

```yaml
- name: Checkout
  uses: actions/checkout@<sha> # v7.0.1
  with:
    # `semgrep ci` runs its own git fetch for the baseline and fails without
    # credentials. A scan that does not diff does not need them.
    persist-credentials: true
    fetch-depth: 0

- name: Semgrep — diff-aware, blocking
  uses: eastarc-security/workflows/semgrep-scan@<sha> # v0.1.0
  with:
    label: SAST
    args: ci --code --no-suppress-errors --baseline-commit ${{ github.event.pull_request.base.sha }}
    semgrep-app-token: ${{ secrets.SEMGREP_APP_TOKEN }}
    fail-on-findings: 'true'
    # SAST fails OPEN on a broken scanner; see below.
    fail-on-tool-error: 'false'
    findings-hint: >-
      Semgrep found high-severity findings introduced by this pull request.
      Pre-existing findings never block.
```

---

## The exit-code table

| Exit | Outcome | Meaning |
| --- | --- | --- |
| 0 | `clean` | Scanned, nothing to report |
| 1 | `findings` | The only code that is about your repository |
| 2–8 | `tool-failure` | Configuration, rule or registry failure. **Nothing was scanned** |
| 13 | `invalid-key` | Invalid or expired API key. **Nothing was scanned** |

13 is separated from the rest because its remedy has nothing to do with rules or configuration. A
caller that cannot say so sends people to read rule files when the answer is a missing secret.

## Supply chain: exit 0 is not evidence of a scan

The exit-code table is enough for SAST. For supply chain it is not: Semgrep must first **resolve**
each dependency source — parse a lockfile, or drive the package manager to produce one — and a source
that fails to resolve is simply not scanned, **while Semgrep still exits 0**.

Measured on a non-SDK .NET project: `unresolved_reason: failed`, zero findings, exit 0, on both
ubuntu and windows runners. Without a further check that reports as a clean scan, and an SDK
repository whose restore breaks — an expired feed credential, a version that doesn't exist — would
look the same.

`require-resolution: 'true'` closes that. The action asks Semgrep for its JSON output and reads the
`subprojects` field, which carries Semgrep's own verdict for every dependency source:

| Semgrep reports | treated as |
| --- | --- |
| `resolved: true` | fine |
| `unresolved_reason: skipped` | fine — *"not relevant to the scanned targets"*, which diff-aware scans produce for what a change did not touch |
| `failed`, `unsupported`, `disabled`, or any reason not listed here | **not scanned** — a tool failure, under `fail-on-tool-error` |
| no `subprojects` field, no JSON file, or unreadable JSON | **cannot verify** — a tool failure; missing evidence is not treated as success |
| an empty list | fine, with a notice: nothing to resolve |

The field is marked experimental upstream and is only present when logged in, which `semgrep ci`
always is. If a Semgrep release drops or renames it, every scan with this set will fail loudly
rather than quietly lose the check — which is the intended direction.

It is reported **alongside** the exit-code outcome rather than replacing it. A scan can find a
vulnerability in one project and fail to resolve another; both are reported, and a non-blocking
findings warning stays a warning even when an unresolved source fails the step.

## Constraints worth knowing before you adopt it

### `args` reaches a command line

It is word-split by the shell, which is what lets a caller pass a real invocation. That makes it a
**Tier 3 input only** — it must never carry a value originating in a calling repository. It is passed
through the environment rather than interpolated into the run block, so a `${{ }}` expression cannot
be expanded into the script, but the word-splitting is still yours to respect.

### Two failure policies, not one

`fail-on-findings` and `fail-on-tool-error` are independent because the four real combinations do not
reduce to one switch:

| | findings | could not scan |
| --- | --- | --- |
| SAST, pull request | fail | pass — **fails open** |
| SAST, push | pass, warn | pass |
| Supply chain, pull request | fail | **fail** |
| Supply chain, push | pass, warn | **fail** |

A pull request blocks on what it introduces, never on the backlog, or a repository adopting a scanner
mid-life is unmergeable on day one. Supply chain fails closed on a broken scan because a green check
is otherwise indistinguishable from a clean one.

### Fail-open is only safe while the failure is loud

When `fail-on-tool-error` is `false` the step still emits an **error** annotation and a step summary
saying nothing was scanned. That is the whole basis for allowing it, and there is a test asserting it.
If those annotations are ever removed, revisit the policy with them.

### Findings annotate as a warning where they cannot block

An error annotation on a step that never fails teaches people to ignore error annotations. The level
follows `fail-on-findings` rather than being fixed.

### The runner needs `python3` on PATH

Linux or macOS. GitHub's ubuntu images ship it; a self-hosted runner may not. Windows names the
interpreter `python` and is not supported.

### Pinning Semgrep costs a second bump

The version lives here, and callers pin this action by SHA. A scanner bump is therefore an edit here
plus a release, then a pin bump in each consuming repository — which Dependabot rewrites. That is the
price of one source of truth, and it is paid deliberately: the alternative was the same version string
maintained in two files, where a bump that lands in one leaves the other on a different scanner.

## Tests

```bash
python3 tests/semgrep-scan/classification.py
```
