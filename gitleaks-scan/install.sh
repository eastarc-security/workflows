#!/usr/bin/env bash
# Downloads gitleaks for Linux x64 into $RUNNER_TEMP and verifies its checksum
# before extracting anything. Puts it on PATH for later steps.
set -Eeuo pipefail

: "${GITLEAKS_VERSION:?}" "${GITLEAKS_SHA256:?}" "${RUNNER_TEMP:?}"

if [ "${RUNNER_OS:-Linux}" != "Linux" ] || [ "${RUNNER_ARCH:-X64}" != "X64" ]; then
  echo "::error::gitleaks-scan supports Linux x64 runners only (got ${RUNNER_OS:-?}/${RUNNER_ARCH:-?})"
  exit 1
fi

case "$GITLEAKS_VERSION" in
  *[!0-9.]* | '') echo "::error::version must look like 8.30.1, got '$GITLEAKS_VERSION'"; exit 1 ;;
esac

dir="$RUNNER_TEMP/gitleaks-$GITLEAKS_VERSION"
archive="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
mkdir -p "$dir"
curl --silent --show-error --fail --location --proto '=https' --tlsv1.2 \
  --output "$dir/$archive" \
  "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${archive}"
echo "${GITLEAKS_SHA256}  $dir/$archive" | sha256sum --check --strict
tar -xzf "$dir/$archive" -C "$dir" gitleaks
echo "$dir" >> "$GITHUB_PATH"
"$dir/gitleaks" version
