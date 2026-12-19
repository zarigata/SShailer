<div align="center">

# SShailer

**A free, native SSH client for Mac.** Terminal, SFTP, port forwarding, saved passwords and keys, and a
USB-portable encrypted vault — in one small Swift app. A PuTTY and Termora alternative for macOS.

[![Release](https://img.shields.io/github/v/release/zarigata/SShailer?display_name=tag&sort=semver&style=flat-square)](https://github.com/zarigata/SShailer/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/macOS%2015%2B-Apple%20Silicon-black?style=flat-square&logo=apple)](https://github.com/zarigata/SShailer/releases/latest)
[![Stars](https://img.shields.io/github/stars/zarigata/SShailer?style=flat-square)](https://github.com/zarigata/SShailer/stargazers)
[![Tests](https://img.shields.io/github/actions/workflow/status/zarigata/SShailer/release.yml?branch=main&style=flat-square&label=tests)](https://github.com/zarigata/SShailer/actions)

[Download for Mac](https://zarigata.github.io/SShailer/) · [Website](https://zarigata.github.io/SShailer/) · [Releases](https://github.com/zarigata/SShailer/releases/latest) · [Changelog](CHANGELOG.md)

</div>

---

SShailer is an SSH and SFTP client written in Swift with SwiftUI and AppKit — not a web app, not a
Java app, not an Electron shell. The download is one 8 MB `.app` that uses about 40–75 MB of memory
while you work. It speaks SSH through libssh2 1.11 and OpenSSL 3.6, keeps secrets in the macOS
Keychain, and can carry your hosts and keys on a USB stick inside an encrypted `.ssvlt` vault that
only this app can open.

> Status: **0.1 — early public build.** The core is solid and self-tested; the AI Copilot panel and
> the extra safety features are on the [roadmap](#roadmap). Follow the repo to hear about each release.

## Why SShailer

| | SShailer | PuTTY on Mac | Termora |
|---|---|---|---|
| Native macOS app (SwiftUI, AppKit) | ✅ | ❌ Windows app through XQuartz | ❌ Java UI |
| One small download, no runtime to install | ✅ 8 MB | ~5 MB + XQuartz (~100 MB) | Installer with bundled runtime |
| SFTP file browser built in | ✅ | ❌ separate command-line tools | ✅ |
| Saved passwords and passphrases | ✅ macOS Keychain | ✅ | ✅ |
| PuTTY `.ppk`, OpenSSH and PEM keys | ✅ | `.ppk` only | ✅ |
| Portable vault for USB drives (`.ssvlt`) | ✅ | ❌ | ❌ |
| Unlock a vault with a 24-word phrase instead of a password | ✅ | ❌ | ❌ |
| Local (`-L`) and SOCKS5 (`-D`) forwards per host, auto-reconnect | ✅ | ✅ (no reconnect) | ✅ |
| Zero telemetry | ✅ | ✅ | not documented |

## Features

### SSH terminal
- Tabs, themes, resize, colors, mouse reporting — a real terminal, not a text view.
- Password, keyboard-interactive, public-key and ssh-agent authentication.
- Host key fingerprints checked against `known_hosts`; unknown hosts get a trust-on-first-use prompt,
  changed keys are refused.
- Keep-alive: a dead connection is noticed within about 30 seconds, and SShailer reconnects port
  forwards by itself.

### Hosts, passwords and keys
- Host book with groups, tags and notes. One SSH connection per host is shared by every tab, the
  SFTP browser and the port forwards (a second tab costs a channel, not a handshake).
- Passwords and key passphrases live in the **macOS Keychain**, never in plain files.
- Generate Ed25519, RSA 4096 or ECDSA keys; import OpenSSH, PEM and **PuTTY `.ppk`** (v2 and v3);
  copy fingerprints; **deploy a public key** to the server you are connected to.

### Portable encrypted vault (`.ssvlt`)
- Put your hosts and keys in one file on a USB drive and open it on any Mac with SShailer.
- AES-256-GCM, Argon2id password (`fast` / `balanced` / `paranoid`) **or a 24-word BIP39 phrase** you
  can memorise.
- Copies merge (Lamport clocks, union by id, 30-day tombstones), writes are atomic with three
  rolling backups, and the vault locks itself when the drive is unmounted or the Mac sleeps
  (`⇧⌘L` locks on demand).

### SFTP browser
- Browse remote files in a window: navigate, upload (drag and drop too), download, open, rename,
  chmod, delete.

### Port forwarding
- Per host: local forwards (`ssh -L`) and SOCKS5 dynamic forwards (`ssh -D`), with the local port
  picked automatically when you leave it at 0.
- Listeners reconnect when the connection drops; the Forwards window shows every tunnel and copies
  the rules as `ssh_config` lines.

### Small and quiet
- About 8 MB on disk, 40–75 MB of memory in use.
- No account, no cloud, no analytics. The app only opens the connections you configure.

## Download and install

1. Download **SShailer-macos-arm64.zip** from the [website](https://zarigata.github.io/SShailer/)
   or the [latest release](https://github.com/zarigata/SShailer/releases/latest).
   Requires **macOS 15 or later on Apple Silicon**. Verify the file with `SHA256SUMS`:
   `shasum -a 256 SShailer-macos-arm64.zip`.
2. Unzip and drag **SShailer.app** to `/Applications`.
3. The build is ad-hoc signed (no Apple Developer ID yet), so macOS blocks the first launch:
   open it once, then go to **System Settings → Privacy & Security**, scroll to the "SShailer was
   blocked" message and click **Open Anyway**. You only do this once. Or, in Terminal:
   ```sh
   xattr -dr com.apple.quarantine /Applications/SShailer.app
   ```
4. Add a host (`⇧⌘N`), connect, accept the host key after checking its fingerprint.

## Build from source

You need the Xcode Command Line Tools (`xcode-select --install`) — about 5 minutes on an M-series Mac:

```sh
git clone https://github.com/zarigata/SShailer.git
cd SShailer
scripts/build-app.sh        # release build → .build/app/SShailer.app + size/launch checks
scripts/release.sh          # dist/SShailer-macos-arm64.zip + dist/SHA256SUMS
```

`swift test` runs the unit tests (needs full Xcode; with Command Line Tools only the test bundles
are compiled by `scripts/run-tests.sh`). End-to-end self-tests that spin up a throwaway `sshd`:
`scripts/spike-ssh.sh`, and `sshail vault|keys|keychain|forwards` from the `sshail` tool
(`swift build -c release --product sshail`). Memory budgets use `phys_footprint`, not `ps` RSS.

## Roadmap

- Remote forwards (`-R`), menu bar toggles, PAC export for the SOCKS proxy.
- **AI Copilot panel** — explain output, draft commands and troubleshoot with LM Studio, Ollama or
  any OpenAI-compatible endpoint; your data stays on your Mac.
- Paste Guard (confirm large or dangerous pastes), Session Timeline, Secret Masker, Key Health,
  Host Radar.
- Import from Termora, PuTTY sessions, `.ssh/config`.
- Notarized builds (waiting on a Developer ID).

## Security notes

- Secrets go to the Keychain; vaults are AES-256-GCM with the header as AAD and Argon2id or
  PBKDF2-HMAC-SHA512 key derivation. The file format is documented in `Sources/VaultCore/Vault.swift`.
- SShailer never phones home. AI features (when shipped) call only the endpoint you configure.
- Found a problem? Open an [issue](https://github.com/zarigata/SShailer/issues) or a pull request.

## Third-party components

libssh2 1.11.1 (BSD-3-Clause, vendored in `Vendor/libssh2` with its `COPYING`), OpenSSL 3.6 via
[openssl-spm](https://github.com/Lakr233/openssl-spm) (Apache-2.0), SwiftTerm (MIT),
argon2-swift (MIT, CC0-1.0 for the Argon2 reference code), swift-argument-parser and swift-png
(Apache-2.0).

## License

[MIT](LICENSE) © 2026 zarigata. PuTTY and Termora are trademarks of their owners; SShailer is not
affiliated with either project.

---

<div align="center">

If SShailer saves you time, [follow @zarigata on GitHub](https://github.com/zarigata) and
[★ star the repo](https://github.com/zarigata/SShailer/stargazers) — it is what makes the project
findable.

</div>
