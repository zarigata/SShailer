# Phase 0 spike results — SSH engine (plan Appendix A, A3 + the agent half of A4)

Date: 19 Dec 2026. Machine: Apple M5, 16 GB, macOS 26.6 (25G72).
Toolchain: Swift 6.3.3 with Command Line Tools only (no Xcode).
Engine: vendored libssh2 1.11.1 + OpenSSL 3.6.2 (static, `Lakr233/openssl-spm`) behind `SSHCore`.
Server: the system OpenSSH 10.3 `sshd`, run non-root on `127.0.0.1:2222` by `scripts/spike-ssh.sh`.

Reproduce with `./scripts/spike-ssh.sh` (release build; `SPIKE_CONFIG=debug` for debug,
`SPIKE_BIN=<path>` to run another binary such as an ASan build).
The script provisions fresh host/client keys, a private `ssh-agent`, writes `sshd_config`
(`AcceptEnv SSHAILER`, `LogLevel VERBOSE`), builds, runs every check and prints the sshd log tail.

## Result

**18/18 checks pass, `ALL CHECKS PASSED`, exit 0.**

| # | Check | Result |
|---|---|---|
| 1 | connect + public key auth (key from memory) + fingerprint verify | ✔ 48 ms (34–48 ms across runs) |
| 2 | agent auth through `SSH_AUTH_SOCK` (`libssh2_agent_*`) | ✔ `status=0` |
| 3 | exec without PTY | ✔ stdout + `$COLUMNS`/`uname` as expected |
| 4 | non-zero exit status propagates | ✔ `status=7` |
| 5 | shell + PTY 120x40 + `setenv` | ✔ `stty size` = `40 120`, `$SSHAILER` = `1` |
| 6 | three concurrent exec channels on one connection | ✔ interleaved, no deadlock |
| 7 | SFTP list / mkdir+stat / write+read / rename+chmod / 8 MB upload+download / remove+rmdir | ✔ 245 MB/s up, 413 MB/s down |
| 8 | direct-tcpip forwarding (tunnel to the sshd itself) | ✔ banner read |
| 9 | known_hosts write + re-check (libssh2 known-hosts API) | ✔ fingerprint equals `ssh-keygen -lf` |
| 10 | wrong host key rejected before credentials are sent | ✔ `hostKeyRejected` |
| 11 | wrong key → `authFailed(availableMethods:)` | ✔ `publickey` |
| 12 | connection refused → `.connect` | ✔ |
| 13 | exactly one TCP connection still open (`lsof -p`, closed ones gone) | ✔ `lsof: 1` |

### A3 acceptance criteria

| Criterion | Measured | Verdict |
|---|---|---|
| All channels interleave on one session without deadlock | shell, exec ×3, SFTP, direct-tcpip share one session | ✔ |
| Process RSS ≤ 40 MB during the transfer | peak `ru_maxrss` 28.8 MB for the whole run | ✔ |
| `lsof -p` shows exactly one TCP connection | 1 | ✔ |

### Other numbers

- Release `sshail` binary (CLI + `SSHCore` + libssh2 + libcrypto static): **3.60 MB**.
- `SSHCore`: 2,088 lines of Swift in 9 files; `sshail smoke`: 237 lines.
- Negotiated with OpenSSH 10.3: `curve25519-sha256` / `ssh-ed25519` / `chacha20-poly1305@openssh.com`.
- Debug + AddressSanitizer build: same 18/18, but ~80–110 MB/s SFTP and ~580 MB RSS (sanitizer overhead, not representative).

### Memory-safety evidence

- AddressSanitizer (`swift build -Xswiftc -sanitize=address --scratch-path .build/asan`): 18/18, no errors.
  LeakSanitizer is not available on macOS, so leaks were checked with the `leaks` tool instead.
- `leaks --atExit -- .build/release/sshail smoke`: **0 leaks for 0 total leaked bytes** after the
  whole run (three connections opened and closed, SFTP sessions, 18 channels).
- Known limit: `swift test` needs Xcode (the CLT testing helper is a stub), so locally the test
  target is only compiled (`swift build --build-tests`); `sshail smoke` is the executable verification.

## Bugs found by the spike and fixed in `SSHCore`

These are engine-level lessons that apply to every later feature (key import, agent, vault).

1. **`EAGAIN` reported as success.** The `Int32`-returning wrappers (`executeInt`, `channelPointer`)
   and every SFTP op wrapped the raw libssh2 code in `.success(rc)`. An operation therefore
   "completed" while libssh2 was still mid-request; the next operation resumed the previous
   request's state machine and read *its* reply. Symptoms: `stat` returned `flags=0`, `rmdir`
   never reached the server. Fix: `OpResult.code(_:)` / `OpResult.status(_:)` keep `EAGAIN`
   pending; everything else completes. Rule: never wrap a raw libssh2 code in `.success`.
2. **Double free in `libssh2_session_free`.** `libssh2_userauth_list` returns
   `session->userauth_list_data`, which libssh2 still owns and frees in `session_free`.
   Callers copy the string; they must not `libssh2_free` it. (ASan: "attempting double-free",
   `session.c:1060`.) This was the post-check-11 crash.
3. **Teardown could leak the whole session.** `libssh2_session_free` returns `EAGAIN` and frees
   nothing while a channel close still awaits the peer's `CHANNEL_CLOSE`. `Transport.close()` now
   shuts the socket down first (`tearDown`) so every pending close settles at once, then drives
   `session_free` to completion. Channel records freed by `finish()` are never passed to libssh2
   again (libssh2 never frees a channel implicitly), SFTP handles are shut down by `close()` even
   if the caller forgot, and the socket is closed when the loop never started.
4. **`channel-setenv` refused by the server.** OpenSSH only accepts names in `AcceptEnv`; a refused
   variable now logs and continues (same behaviour as the OpenSSH client) instead of failing
   the session.
5. **Unix agent backend was compiled out.** `agent.c` does `#ifdef HAVE_SYS_UN_H … #else #undef
   PF_UNIX`, and the define was missing from `Package.swift`, so `libssh2_agent_connect` returned
   `-1` with no error and agent auth could never work. Added `HAVE_SYS_UN_H` (and `HAVE_POLL`, so
   libssh2's blocking waits use `poll()` rather than `select()`, which is undefined for fd ≥ 1024).
6. **Spike script ran a stale binary.** It built debug but executed `.build/release/sshail`;
   it now builds and runs the same configuration.

## Not covered by this spike

- Password and keyboard-interactive auth against a live server (the spike sshd has both disabled).
- The first half of A4 (Secure Enclave key + `AgentKit` socket), A5–A8.
- Shell typeahead: the smoke test waits for the first output before typing because a login shell
  may discard input that arrives before its first prompt. A real terminal (SwiftTerm) waits for the
  prompt anyway, so no engine change is needed.
