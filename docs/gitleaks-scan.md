# gitleaks-scan

Scans git history for committed secrets with [gitleaks](https://github.com/gitleaks/gitleaks) at a pinned
version, verified against the release checksum before anything is extracted.

**Why it exists:** private repositories on GitHub Free or Team have no GitHub secret scanning, and the
pre-commit gitleaks hook is skipped by `git commit --no-verify`. This is the secret check a developer cannot
skip. It uses the MIT-licensed CLI, not `gitleaks/gitleaks-action`, which needs a license key for
organization-owned repositories.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `base-sha` | `''` | On a pull request, pass the base commit: only commits after it are scanned, so a PR is blocked by what it adds, not by history. Empty scans the whole history. |
| `version` | `8.30.1` | gitleaks version |
| `sha256` | (pinned) | SHA-256 of `gitleaks_<version>_linux_x64.tar.gz`, from the release's `checksums.txt` |

Output `outcome`: `clean` or `leaks`. Exit codes: 0 clean, 1 secrets found, 2 could not scan (shallow clone,
unknown base commit, tool failure) — a scan that did not happen never passes.

## Permissions and requirements

`contents: read`. A Linux x64 runner. A checkout with **full history** (`fetch-depth: 0`); a shallow clone is
refused rather than half-scanned. The checkout does not need credentials.

## Example caller

```yaml
jobs:
  secrets:
    name: Secret scan
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          fetch-depth: 0
      - uses: eastarc-security/workflows/gitleaks-scan@<sha> # v1.1.0
        with:
          base-sha: ${{ github.event.pull_request.base.sha }}
```

`base-sha` is empty on push events, which is what makes those runs full-history scans.

## Constraints worth knowing

- **Findings are redacted in the log.** On a public repository the log is public.
- **A secret found means rotate it first.** Deleting it from the code leaves it in history, and the
  full-history scan on `main` keeps failing until it is rotated and the finding is acknowledged.
- **False positives** go in `.gitleaksignore` at the repository root, one fingerprint per line (from the
  JSON report, or `gitleaks git --verbose` locally), with a comment saying why. A `.gitleaks.toml` there is
  honoured too.
- **Not tracked by Dependabot.** The version and checksum are inputs, bumped by hand together: take both
  from the release's `gitleaks_<version>_checksums.txt`.
