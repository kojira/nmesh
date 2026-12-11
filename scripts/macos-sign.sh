#!/usr/bin/env bash
# Sign a macOS nmesh binary with the Developer ID Application identity and notarize it.
#
#   scripts/macos-sign.sh <binary>
#
# Expects the identity in the default keychain search list (release.yml imports it into a
# temporary keychain) and these env vars: APPLE_ID, APPLE_TEAM_ID, APPLE_APP_PASSWORD.
# A bare binary can't be stapled; Gatekeeper checks the notarization ticket online.
set -euo pipefail

bin=$1
: "${APPLE_ID:?}" "${APPLE_TEAM_ID:?}" "${APPLE_APP_PASSWORD:?}"

identity=$(security find-identity -v -p codesigning | awk -F'"' '/Developer ID Application/ {print $2; exit}')
if [ -z "$identity" ]; then
  echo "no Developer ID Application identity found" >&2
  exit 1
fi

codesign --force --options runtime --timestamp --sign "$identity" "$bin"
codesign --verify --strict --verbose=2 "$bin"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ditto -c -k --keepParent "$bin" "$tmp/nmesh.zip"
out=$(xcrun notarytool submit "$tmp/nmesh.zip" \
  --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" --password "$APPLE_APP_PASSWORD" \
  --wait --output-format json)
echo "$out"
status=$(printf '%s' "$out" | plutil -extract status raw -o - - 2>/dev/null || true)
if [ "$status" != Accepted ]; then
  echo "notarization failed: ${status:-unknown}" >&2
  exit 1
fi
