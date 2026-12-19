#!/bin/bash
# Builds SShailer as an .app bundle (ad-hoc signed, hardened runtime) and runs the A8 budgets:
# size ≤ 12 MB, links system libraries only, launches from Finder (LaunchServices) and paints its window.
# Usage: scripts/build-app.sh [output-dir]   (default: .build/app)
# Env:   SSHAILER_VERSION (CFBundleShortVersionString, default 0.1.0), SSHAILER_BUILD (CFBundleVersion, default 1)
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-.build/app}"
VERSION="${SSHAILER_VERSION:-0.1.0}"
BUILD="${SSHAILER_BUILD:-1}"
# A cold Clang module cache can make the first parallel build fail without a diagnostic (seen on
# 3-core CI runners); the second run has the cache warm and succeeds.
swift build -c release --product SShailer || swift build -c release --product SShailer
APP="$OUT/SShailer.app"
BIN="$APP/Contents/MacOS/SShailer"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
cp .build/release/SShailer "$BIN"
# Xcode's release default (Strip Style "Non-global Symbols"): keeps global names for crash reports,
# removes local symbols. 12.5 MB → 7.9 MB, which leaves room for SFTP, the Copilot panel and the rest.
strip -x "$BIN"
cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>SShailer</string>
  <key>CFBundleIdentifier</key><string>com.sshailer.sshailer</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>SShailer</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${BUILD}</string>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
EOF
codesign --force --sign - --options runtime "$APP"
codesign --verify --strict "$APP" && echo "✔ codesign --verify --strict"

fail=0
kb=$(du -sk "$APP" | cut -f1)
if [ "$kb" -le 12288 ]; then echo "✔ size ≤ 12 MB — $(du -sh "$APP" | cut -f1)"; else echo "✘ size ≤ 12 MB — ${kb} KB"; fail=1; fi
foreign=$(otool -L "$BIN" | tail -n +2 | awk '{print $1}' | grep -vE '^(/usr/lib/|/System/Library/)' || true)
if [ -z "$foreign" ]; then echo "✔ links system libraries only ($(otool -L "$BIN" | tail -n +2 | wc -l | tr -d ' '))"; else echo "✘ non-system links:"; echo "$foreign"; fail=1; fi
rm -f "$OUT/launch-stdout.txt" "$OUT/launch-stderr.txt"
open -W --stdout "$OUT/launch-stdout.txt" --stderr "$OUT/launch-stderr.txt" "$APP" --args --launch-check
cat "$OUT/launch-stdout.txt"; cat "$OUT/launch-stderr.txt" >&2
grep -q "A8 LAUNCH CHECK PASSED" "$OUT/launch-stdout.txt" || fail=1
if [ $fail -eq 0 ]; then echo "A8 PASSED"; else echo "A8 FAILED"; exit 1; fi
