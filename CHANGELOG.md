# Changelog

All notable changes to SShailer are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/).

## [0.1.0] - 2026-12-19

First public build. Everything is native Swift; the app is about 8 MB and sits
around 40–75 MB of memory with a few tabs open.

### Added

- Terminal tabs over SSH (libssh2 1.11 + OpenSSL 3.6): password,
  keyboard-interactive, public-key and ssh-agent authentication; host key
  fingerprint checking with known_hosts and a trust-on-first-use prompt;
  keep-alive so dead connections are noticed within about 30 seconds.
- Host book: profiles with groups, tags and notes; one connection per host is
  shared by every tab, the SFTP browser and port forwards.
- Passwords and key passphrases saved in the macOS Keychain
  (`com.sshailer.host`, `com.sshailer.key`), never in plain files.
- Keys: generate keys, import OpenSSH, PEM and PuTTY `.ppk` (v2 and v3)
  private keys, fingerprints, and deploy a public key to an open session.
- Portable vault `.ssvlt` for USB drives: hosts and keys in one AES-256-GCM
  file, unlocked with an Argon2id password or a 24-word BIP39 phrase; merges
  copies, keeps tombstones for 30 days, writes atomically with three rolling
  backups, auto-locks when the drive unmounts or the Mac sleeps.
- SFTP browser window: navigate, upload (drag and drop too), download, open,
  rename, chmod and delete.
- Port forwards per host: local (`ssh -L`) and SOCKS5 dynamic (`ssh -D`)
  listeners that reconnect by themselves; copy the rules as `ssh_config` lines.
- Self-tests for every subsystem (`sshail smoke|vault|keys|keychain|forwards`,
  `SShailer --self-test`).

### Not yet

- Remote forwards (`ssh -R`), menu bar toggles and PAC export.
- The AI Copilot panel, the differentiators (Paste Guard, Timeline, Secret
  Masker, Key Health, Host Radar) and importers from other clients.
- Notarized builds: the app is ad-hoc signed, so macOS asks once before the
  first launch.

[0.1.0]: https://github.com/zarigata/SShailer/releases/tag/v0.1.0
