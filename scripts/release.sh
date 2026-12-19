#!/bin/bash
# Builds the release artifact: dist/SShailer-macos-arm64.zip + dist/SHA256SUMS.
# The asset name has no version so `releases/latest/download/<name>` keeps working on the website.
# Usage: scripts/release.sh [version]   (default: the latest git tag, else 0.1.0)
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${1:-$(git describe --tags --abbrev=0 2>/dev/null || true)}"
VERSION="${VERSION#v}"
VERSION="${VERSION:-0.1.0}"
BUILD="$(git rev-list --count HEAD 2>/dev/null || echo 1)"
DIST=dist
rm -rf "$DIST"
SSHAILER_VERSION="$VERSION" SSHAILER_BUILD="$BUILD" scripts/build-app.sh "$DIST/build"
ditto -c -k --sequesterRsrc --keepParent "$DIST/build/SShailer.app" "$DIST/SShailer-macos-arm64.zip"
rm -rf "$DIST/build"
(cd "$DIST" && shasum -a 256 SShailer-macos-arm64.zip > SHA256SUMS)
echo "Release $VERSION (build $BUILD): $(cat "$DIST/SHA256SUMS")"
