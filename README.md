# workflows

*Composite GitHub Actions shared across EastArc Security and FlyS3c repositories.*

---

One place for the GitHub Actions logic that more than one of my repositories needs, so a fix lands
once instead of being copied between projects. Actions here are **language-agnostic** — anything that
only makes sense for .NET belongs in [`repo-template-dotnet`](https://github.com/eastarc-security/repo-template-dotnet).

Each action is a directory at the repository root. That path is part of how it is called, so directory
names are permanent:

```yaml
uses: eastarc-security/workflows/<action-name>@<sha> # vX.Y.Z
```

---

## Catalog

| Action | What it does | Needs |
|---|---|---|
| [`semgrep-scan`](docs/semgrep-scan.md) | Runs Semgrep at a pinned version and classifies its exit code (clean / findings / invalid key / tool failure) into a build result | Linux or macOS runner (`python3`) |
| [`gitleaks-scan`](docs/gitleaks-scan.md) | Scans git history for committed secrets with a pinned, checksum-verified gitleaks — the secret check private repositories otherwise lack | Linux x64 runner, full-history checkout |
| [`semgrep-to-ghas`](docs/semgrep-to-ghas.md) | Pulls Semgrep AppSec Platform findings and uploads them to GitHub code scanning as SARIF, so Semgrep and CodeQL alerts sit on one Security tab | Linux or macOS runner; the **calling repository must have code scanning** |

### When `semgrep-to-ghas` applies

GitHub code scanning (the Security → Code scanning page) is free for **public** repositories. For
**private** repositories it requires GitHub Code Security, which personal accounts cannot buy — so on a
private personal repository the upload is rejected. Use it only from public repositories (for example
`secarch-copilot`, which already has CodeQL there), or from private `eastarc-security` repositories if the
organization adds GitHub Code Security. Otherwise use `semgrep-scan` alone and read findings in the
Semgrep dashboard.

`semgrep-scan` works everywhere, with either a `SEMGREP_APP_TOKEN` (`semgrep ci`, AppSec Platform) or
no token at all (`semgrep scan --config …`, Community Edition).

---

## Consuming an action

**This repository is public**, so repositories in `eastarc-security` and personal FlyS3c repositories
can both call it. It holds no secrets — a caller passes its own `SEMGREP_APP_TOKEN` to the step that needs
it. Only organization members with write access can change it; `main` and release tags are protected by
rulesets; and callers pin a commit SHA, so no change reaches them until they choose to move the pin.

**Pin by SHA, with the version in a trailing comment.** A tag can be moved; a SHA cannot. The comment is
what makes the pin readable and what Dependabot rewrites when it bumps you.

```yaml
jobs:
  sast:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
      - uses: eastarc-security/workflows/semgrep-scan@<sha> # v1.0.0
        with:
          label: SAST
          args: ci --code --no-suppress-errors
          semgrep-app-token: ${{ secrets.SEMGREP_APP_TOKEN }}
```

The calling job needs `contents: read`, so the runner can download this repository.

### Coexisting with an existing Semgrep workflow

A repository that already runs `semgrep ci` in its own workflow (as `secarch-copilot` does) keeps working
unchanged; nothing here is applied automatically. To adopt `semgrep-scan`, replace the `semgrep ci` step
with the action and keep the same `SEMGREP_APP_TOKEN` secret and the same job name, so any required
status check still matches. Don't run both — they report the same findings twice.

---

## Versioning

Releases are semver tags — `v1.0.0` — cut from `main`. There is no moving `v1` tag, because callers pin
SHAs and a moving tag is a pin that lies. A change to an action's inputs, or to which findings it
publishes, is a major bump.

---

## Adding an action

1. A directory at the repository root named for the action.
2. `action.yml` beside whatever it runs. Pin every `uses:` inside it by SHA with a version comment.
3. A `directories:` entry for it in `.github/dependabot.yml`.
4. Behaviour tests in `tests/<action-name>/`. CI discovers every `tests/*/*.py` and fails if an action has
   no test directory.
5. A reference page at `docs/<action-name>.md`. CI fails if an action has no page.
6. A row in the catalog above.

---

## Development

```bash
python3 -m pip install -r requirements-dev.txt

ruff check .            # lint
ruff format --check .   # formatting
ty check                # types
zizmor --no-online-audits --persona=pedantic .

# One action's tests; CI discovers and runs every tests/*/*.py
python3 tests/semgrep-to-ghas/sarif_conversion.py
```

CI runs exactly these, plus `actionlint` over `.github/workflows/`.

---

## Repository layout

```
gitleaks-scan/action.yml         gitleaks-scan/install.sh, scan.sh
semgrep-scan/action.yml          semgrep-scan/classify.py
semgrep-to-ghas/action.yml       semgrep-to-ghas/semgrep_to_sarif.py
docs/<action-name>.md            reference page per action
tests/<action-name>/             behaviour tests per action
.github/workflows/ci.yml         this repository's own CI — not reusable
requirements-dev.txt             tooling pins, in a file so Dependabot can see them
```

---

## Origin

Adapted from an enterprise shared-actions repository. Actions tied to that environment (IIS deployment
over JEA, Delinea Secret Server) were removed.
