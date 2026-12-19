#!/bin/bash
# Run the test suites.
#
# * With Xcode installed: plain `swift test`.
# * Command Line Tools only: the toolchain ships swift-testing but its
#   `swiftpm-testing-helper` is a dlopen stub that never runs the bundle, so
#   `swift test` builds everything and then prints nothing. In that case we
#   still build the test bundle (compile-level verification) and say so.
set -euo pipefail
cd "$(dirname "$0")/.."

if xcodebuild -version >/dev/null 2>&1; then
  exec swift test "$@"
fi

echo "Xcode not detected (Command Line Tools only): building test bundles to verify they compile."
echo "Executing tests locally needs Xcode; CI (GitHub macOS runners) runs them with 'swift test'."
swift build --build-tests
echo "Test bundles built OK: $(ls .build/arm64-apple-macosx/debug/*.xctest 2>/dev/null | xargs -n1 basename | tr '\n' ' ')"
