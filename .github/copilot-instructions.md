# Review guidance

## Project

Shared, versioned GitHub Actions (composite actions) for EastArc Security and FlyS3c repositories:
`semgrep-scan`, `semgrep-to-ghas`, `gitleaks-scan`. The repository is **public** and every consumer
pins an action by commit SHA, so a merged change ships to every repository at its next pin bump, and
anything printed in a log is world-readable. Reference: `README.md` and `docs/<action>.md`.

## What to prioritize

Report findings with a concrete failure scenario (the input or state that makes the code wrong).
In order:

1. **Fail closed.** A scan that did not run (tool missing, bad input, shallow clone, network or
   API error, unparseable output) must fail, never report success. Watch exit codes, `|| true`,
   unchecked `$?`, and `continue-on-error`.
2. **Script injection.** No `${{ ... }}` expressions inside `run:` blocks; inputs reach scripts
   through `env:` and are validated there. Flag any new interpolation of `github.event.*`,
   `inputs.*` or step outputs into shell.
3. **Secrets and logs.** Tokens are read from the environment only, never echoed, never put on a
   command line or in a URL. Findings that contain secret values stay redacted (`gitleaks --redact`).
   Remember logs are public.
4. **Supply chain.** Third-party actions pinned by full SHA with a version comment; downloaded
   binaries verified against a pinned SHA-256 **before** extraction or execution; `curl` uses
   `--fail --proto '=https'`.
5. **Contract changes.** Renaming or removing an input or output, changing a default, or changing
   what counts as blocking affects every consumer. It must be called out in the PR and documented in
   `docs/<action>.md`; a breaking change needs a major version.
6. **Tests.** A behaviour change needs a case in `tests/<action>/`; a fix for a failure path needs a
   test that fails without it. Test fixtures must not contain real secret-shaped literals (build them
   at runtime, as `tests/gitleaks-scan/` does).
7. Correctness bugs in the Python helpers (`classify.py`, the SARIF converter) and bash
   (`set -Eeuo pipefail`, quoting, word splitting).

## What to skip

Formatting and lint that ruff, ty, shellcheck, actionlint and zizmor (pedantic) already enforce in CI.
Do not suggest replacing the gitleaks CLI with `gitleaks/gitleaks-action` (it needs a license key for
organization repositories) or adding `secrets: inherit` anywhere.
