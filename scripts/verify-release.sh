#!/usr/bin/env bash
# Verify a published release end-to-end.
#
# Runs after `publish-pypi.yml` succeeds and the GitHub Release / PyPI /
# GHCR assets are all populated. Each step is independently
# verifiable; the script exits 0 only when every check passes.
#
# Usage:
#     bash scripts/verify-release.sh v1.1.0
#
# Requires on PATH:
#   - cosign         (https://github.com/sigstore/cosign)
#   - slsa-verifier  (https://github.com/slsa-framework/slsa-verifier)
#   - python (>= 3.12) for the fresh-venv smoke
#   - gh (optional, used to dump the run log on failure)
set -euo pipefail

TAG="${1:-}"
if [ -z "$TAG" ]; then
  echo "Usage: bash scripts/verify-release.sh <tag>" >&2
  exit 64
fi

OWNER="lucashgrifoni"
REPO="Secure-SDLC-Evidence-Collector"
PYPI_NAME="secure-sdlc-evidence-collector"
PKG_VERSION="${TAG#v}"
WHEEL="${PYPI_NAME//-/_}-${PKG_VERSION}-py3-none-any.whl"
SDIST="${PYPI_NAME//-/_}-${PKG_VERSION}.tar.gz"
BASE="https://github.com/${OWNER}/${REPO}/releases/download/${TAG}"
GHCR_IMAGE="ghcr.io/${OWNER,,}/${PYPI_NAME}:${TAG}"
REQUIREMENTS="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.github/requirements"

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
cd "$WORKDIR"

step() { printf '\n=== %s ===\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

step "Download release assets"
# checksums.txt names every signed release file, so the download list follows
# it instead of a fixed list that misses files added later (the SBOM). It is
# not verified yet, so a name must be a plain file name before it is fetched.
curl -fsSL "$BASE/checksums.txt" -o checksums.txt
SIGNED=()
while read -r _ name; do
  name="${name#\*}"
  [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] \
    || fail "unexpected file name in checksums.txt: $name"
  SIGNED+=("$name")
done < checksums.txt
[ "${#SIGNED[@]}" -gt 0 ] || fail "checksums.txt lists no files"
for blob in "${SIGNED[@]}"; do
  curl -fsSL "$BASE/$blob" -o "$blob"
  curl -fsSL "$BASE/$blob.sig" -o "$blob.sig"
  curl -fsSL "$BASE/$blob.pem" -o "$blob.pem"
done
for required in "$WHEEL" "$SDIST" bundle.json; do
  [ -f "$required" ] || fail "checksums.txt does not list $required"
done
ls -la

step "SHA-256 checksums match the published checksums.txt"
sha256sum --check checksums.txt || fail "checksum mismatch"

step "cosign verify-blob (every file in checksums.txt)"
COSIGN_IDENTITY_REGEX="https://github.com/${OWNER}/${REPO}"
COSIGN_OIDC_ISSUER="https://token.actions.githubusercontent.com"
for blob in "${SIGNED[@]}"; do
  cosign verify-blob \
    --certificate "$blob.pem" \
    --signature "$blob.sig" \
    --certificate-identity-regexp "$COSIGN_IDENTITY_REGEX" \
    --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" \
    "$blob" \
    || fail "cosign verify-blob failed for $blob"
done

step "SLSA verifier (provenance against wheel + sdist)"
# The SLSA generator produces one .intoto.jsonl with all subjects.
PROVENANCE="$(ls *.intoto.jsonl 2>/dev/null | head -n1 || true)"
if [ -z "$PROVENANCE" ]; then
  curl -fsSL "$BASE/multiple.intoto.jsonl" -o multiple.intoto.jsonl 2>/dev/null \
    || curl -fsSL "$BASE/${PYPI_NAME}-${PKG_VERSION}.intoto.jsonl" -o multiple.intoto.jsonl
  PROVENANCE=multiple.intoto.jsonl
fi
for artifact in "$WHEEL" "$SDIST"; do
  slsa-verifier verify-artifact "$artifact" \
    --provenance-path "$PROVENANCE" \
    --source-uri "github.com/${OWNER}/${REPO}" \
    --source-tag "$TAG" \
    || fail "slsa-verifier failed for $artifact"
done

step "cosign verify on GHCR image"
cosign verify "$GHCR_IMAGE" \
  --certificate-identity-regexp "$COSIGN_IDENTITY_REGEX" \
  --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" \
  > /dev/null \
  || fail "cosign verify failed for $GHCR_IMAGE"

step "cosign download attestation on GHCR image (SBOM)"
cosign download attestation "$GHCR_IMAGE" > attestations.jsonl \
  || fail "cosign download attestation failed for $GHCR_IMAGE"
test -s attestations.jsonl || fail "empty attestation payload"

step "Fresh venv install from PyPI (pinned to the verified wheel)"
# PyPI has to serve the exact bytes cosign and slsa-verifier accepted above:
# the package is installed with --require-hashes against the SHA-256 of the
# downloaded wheel, and --no-deps. Its dependencies come from this checkout's
# hash-locked runtime.txt; `pip check` fails if that lock does not satisfy the
# release being verified (expected when checking an old tag whose dependency
# ranges have since moved).
python -m venv venv
# Linux and macOS put the activate script in bin/, Windows (Git Bash) in Scripts/.
if [ -f venv/bin/activate ]; then
  # shellcheck disable=SC1091
  . venv/bin/activate
else
  # shellcheck disable=SC1091
  . venv/Scripts/activate
fi
python -m pip install --quiet --require-hashes -r "$REQUIREMENTS/pip.txt"
python -m pip install --quiet --require-hashes -r "$REQUIREMENTS/runtime.txt"
printf '%s==%s --hash=sha256:%s\n' "$PYPI_NAME" "$PKG_VERSION" \
  "$(sha256sum "$WHEEL" | cut -d' ' -f1)" > pypi-pin.txt
python -m pip install --quiet --no-deps --require-hashes -r pypi-pin.txt
python -m pip check
INSTALLED_VERSION="$(python -m evidence_collector.cli.main --version)"
test "$INSTALLED_VERSION" = "$PKG_VERSION" \
  || fail "expected version $PKG_VERSION, got $INSTALLED_VERSION"
deactivate

printf '\nAll checks passed for %s.\n' "$TAG"
