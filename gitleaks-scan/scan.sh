#!/usr/bin/env bash
# Runs gitleaks over git history. With BASE_SHA set, only BASE_SHA..HEAD.
# Honours the repository's own .gitleaks.toml and .gitleaksignore, which
# gitleaks reads from the scanned directory. Exit 1 on leaks, 2 on tool failure.
set -Eeuo pipefail

if [ "$(git rev-parse --is-shallow-repository)" = "true" ]; then
  echo "::error::shallow clone — check out with fetch-depth: 0 so history can be scanned"
  exit 2
fi

args=(git --redact --no-banner --exit-code 1 --log-level warn
      --report-format json --report-path "${RUNNER_TEMP:-/tmp}/gitleaks-report.json")
if [ -n "${BASE_SHA:-}" ]; then
  if ! git cat-file -e "${BASE_SHA}^{commit}" 2>/dev/null; then
    echo "::error::base commit ${BASE_SHA} is not in this checkout"
    exit 2
  fi
  args+=(--log-opts "${BASE_SHA}..HEAD")
  scope="commits added since ${BASE_SHA:0:7}"
else
  scope="the full history"
fi

set +e
gitleaks "${args[@]}" .
rc=$?
set -e

out="${GITHUB_OUTPUT:-/dev/null}"
case "$rc" in
  0)
    echo "outcome=clean" >> "$out"
    echo "gitleaks: no secrets found in $scope"
    ;;
  1)
    echo "outcome=leaks" >> "$out"
    echo "::error::gitleaks found secrets in $scope (values redacted above). Rotate the secret first — removing it from the code does not remove it from git history. A false positive goes in .gitleaksignore (its fingerprint) with a comment."
    exit 1
    ;;
  *)
    echo "::error::gitleaks failed to run (exit $rc) — nothing was scanned"
    exit 2
    ;;
esac
