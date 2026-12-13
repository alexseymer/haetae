#!/usr/bin/env bash
# Verifies a published Haetae release: cosign keyless signature on the server
# image (digest), then SHA256SUMS for the GitHub Release binaries and tarballs.
# release.yml signs only the image; binaries are checksummed, not cosign-signed.
#
# Usage:
#   scripts/verify-release.sh <image@digest> <version>
#   echo '<image@digest> <version>' | scripts/verify-release.sh
#
# Text in, exit code out. Needs: cosign, gh, sha256sum. No secrets.
set -euo pipefail

COSIGN_OIDC_ISSUER='https://token.actions.githubusercontent.com'
REPO='alexseymer/haetae'

usage() {
  echo "usage: verify-release.sh <image@digest> <version>" >&2
  echo "   or: echo '<image@digest> <version>' | verify-release.sh" >&2
  exit 2
}

if [[ $# -eq 0 ]]; then
  if [[ -t 0 ]]; then
    usage
  fi
  read -r IMAGE VERSION || usage
elif [[ $# -eq 2 ]]; then
  IMAGE=$1
  VERSION=$2
else
  usage
fi

[[ -n "${IMAGE:-}" && -n "${VERSION:-}" ]] || usage

[[ "$IMAGE" =~ ^ghcr\.io/alexseymer/haetae-server@sha256:[0-9a-f]{64}$ ]] || {
  echo "image must be ghcr.io/alexseymer/haetae-server@sha256:<64 hex>" >&2
  exit 2
}
[[ "$VERSION" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || {
  echo "version must look like 1.2.3 or 1.2.3-rc1" >&2
  exit 2
}

# Strip a leading v from version if present; the release tag is always v*.
VERSION="${VERSION#v}"
TAG="v${VERSION}"

command -v cosign >/dev/null || { echo "cosign not found on PATH" >&2; exit 1; }
command -v gh >/dev/null || { echo "gh not found on PATH" >&2; exit 1; }

# The identity is the release workflow of THIS repository on exactly the tag being
# verified (anchored, dots escaped): the signature of another version does not pass.
TAG_RE=${TAG//./\\.}
COSIGN_CERT_IDENTITY_REGEXP="^https://github\\.com/alexseymer/haetae/\\.github/workflows/release\\.yml@refs/tags/${TAG_RE}\$"

echo "cosign verify ${IMAGE}"
cosign verify "$IMAGE" \
  --certificate-identity-regexp "$COSIGN_CERT_IDENTITY_REGEXP" \
  --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "download ${TAG} release assets (binaries, tarballs, SHA256SUMS)"
# release.yml attaches: haetae-*-linux-* and SHA256SUMS (same names as bin/release).
gh release download "$TAG" --repo "$REPO" \
  --pattern 'haetae-*-linux-*' \
  --pattern 'SHA256SUMS' \
  --dir "$TMP"

# The downloaded files and the files SHA256SUMS lists must be exactly the same set:
# an extra asset that nobody checksummed, or a shortened SHA256SUMS, is a failure.
listed=$(awk '{print $2}' "$TMP/SHA256SUMS" | sed 's/^\*//' | LC_ALL=C sort)
present=$(find "$TMP" -maxdepth 1 -type f ! -name SHA256SUMS -printf '%f\n' | LC_ALL=C sort)
if [[ "$listed" != "$present" ]]; then
  echo "assets and SHA256SUMS differ" >&2
  diff <(printf '%s\n' "$listed") <(printf '%s\n' "$present") >&2 || true
  exit 1
fi

echo "sha256sum -c SHA256SUMS"
(cd "$TMP" && sha256sum -c SHA256SUMS)
echo "note: SHA256SUMS proves integrity of the files against that list, not provenance;"
echo "      only the image is signed (see docs/contributors/release.md)."

echo "ok ${IMAGE} ${TAG}"
