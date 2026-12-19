Download **SShailer-macos-arm64.zip** below (Apple Silicon, macOS 15 or later). Check the file against `SHA256SUMS`:

```sh
shasum -a 256 SShailer-macos-arm64.zip
```

## Install

1. Unzip and drag **SShailer.app** to `/Applications`.
2. The app is ad-hoc signed (no Apple Developer ID yet), so macOS blocks the first launch:
   try to open it, then go to **System Settings → Privacy & Security**, scroll to the
   "SShailer was blocked" message and click **Open Anyway**. This is needed once.
   Or run in Terminal: `xattr -dr com.apple.quarantine /Applications/SShailer.app`.
3. Optional: build it yourself — `git checkout` this tag and run `scripts/build-app.sh`.
   The same A8 checks run on every push in the Actions tab.

## What's in this build

See [CHANGELOG.md](https://github.com/zarigata/SShailer/blob/main/CHANGELOG.md). Website and
quick start: https://zarigata.github.io/SShailer/
