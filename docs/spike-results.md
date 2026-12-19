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

---

# A1 spike results — Terminal (plan Appendix A, A1)

Date: 19 Dec 2026. Same machine and toolchain as above. SwiftTerm 1.99.6 (SPM, macOS target).

What was built: `TerminalKit` (`SSHTerminalSession`, 81 lines) glues a SwiftTerm `TerminalView` to
an `SSHChannel` shell from Phase 0; `Sources/SShailer/main.swift` (221 lines) is a minimal AppKit
`NSApplication` window with a `--self-test` mode. The plan asked for a local `/bin/zsh -l`; the spike
runs a live SSH shell through the real engine instead, which covers the local case and more.

Reproduce (after `scripts/spike-ssh.sh` has provisioned the keys and config in `$W`):

```
W=/private/var/folders/r9/v9c6g1r94hn61fjnsf_q_3440000gn/T/opencode/sshailer-spike
/usr/sbin/sshd -D -f "$W/sshd_config" -E "$W/sshd.log" &
FP=$(ssh-keygen -lf "$W/host_key.pub" | awk '{print $2}')
SPIKE_PORT=2222 SPIKE_USER=$(id -un) SPIKE_KEY="$W/client_key" SPIKE_FINGERPRINT="$FP" \
  .build/release/SShailer --self-test
```

`SPIKE_RSS_TRACE=1` prints RSS and footprint at each stage. The memory check samples footprint once a
second until two samples differ by less than 1 MB (settles in 3 s); `SPIKE_HOLD=<s>` adds a fixed wait first.

## Result

**5/5 checks pass, `A1 SELF-TEST PASSED`, exit 0** (release ×2, debug ×1 after the gate revision).

| # | Check | Result |
|---|---|---|
| 1 | shell output reaches the screen | ✔ prompt on a 125x40 terminal |
| 2 | typing works — `echo SPIKE_OK $((40+2)) size=$(stty size)` typed through the view's input path, Return through `keyDown` | ✔ `SPIKE_OK 42 size=40 125` on screen |
| 3 | window renders — `cacheDisplay` offscreen bitmap has more than one colour | ✔ |
| 4 | resize reaches the PTY — window 1000x640 → 700x420, then `stty size` | ✔ `125x40 → 87x26` |
| 5 | settled `phys_footprint` ≤ 80 MB (gate revised from `ps -o rss=`, see below) | ✔ 44.8 / 45.0 / 45.2 MB |

`ps -o rss=` for the same process is 89–91 MB (release), 93 MB (debug); it is printed, not gated.

Release binary: **9.2 MB** (SwiftTerm + AppKit + `SSHCore` + libssh2 + libcrypto, unstripped).

## Why the gate moved from RSS to footprint

RSS counts every resident page, including the pages of system frameworks (AppKit, CoreText, CoreUI,
SiriTTS, BiomeLibrary, Vision, CoreML …) that AppKit maps into any GUI process. Measured with a
minimal AppKit process (`floor.swift`: one empty 1000x640 window, no SwiftTerm, no SSH):

| Process | `ps -o rss=` | `phys_footprint` |
|---|---|---|
| empty AppKit window, nothing painted | 70.1 MB | 13 MB |
| A1 spike, release, connected shell on screen | 89–91 MB | 42–45 MB |
| Terminal.app on this machine | 100 MB | 88 MB |
| Finder | 78 MB | — |

Stage by stage (release, `SPIKE_RSS_TRACE=1`):

| Stage | RSS | Footprint | Delta |
|---|---|---|---|
| process start | 8.9 MB | 2.0 MB | |
| AppKit up, `TerminalView` built | 51.4 MB | 13.7 MB | AppKit + frameworks: +11.7 MB footprint, +42 MB shared pages |
| window on screen | 59.1 MB | 19.9 MB | +6.2 MB |
| SSH connected + shell open | 78.4 MB | 22.2 MB | **+2.3 MB for the whole SSH stack** (libssh2, libcrypto, `Transport`) |
| first prompt painted | 89.7 MB | 42.2 MB | **+20 MB `IOSurface`**: the window's backing store |

`vmmap --summary` confirms the last step: `IOSurface` dirty = 20.3 MB in the spike versus 128 KB in
the empty window. macOS 26 allocates the backing store of a painted 1000x672@2x window in-process
(2000x1344 px x 4 bytes, double-buffered). The empty-window floor never painted, so it never paid
this. Any AppKit or SwiftUI app that paints a window of this size therefore sits at ≈90 MB RSS
before its own code runs. Removing the layer backing from `TerminalView` was tried and rejected:
`IOSurface` did not change (it belongs to the window) and key input broke.

So the plan's memory budgets in RSS (A1 "≤ 80 MB", §2 "idle ≤ 60 MB RSS") were below the OS floor on
macOS 26 and no code change could reach them. The number that reflects what the app itself costs is
`phys_footprint` (Activity Monitor's Memory column): **45 MB settled**, of which 20 MB is the OS
window surface and 2.3 MB the SSH stack. Decision (user, 19 Dec 2026): all memory gates use
`phys_footprint` — A1 and the §2 idle budget are ≤ 80 MB (passes with 35 MB of headroom), the
per-session budget stays ≤ 10 MB. A3's "RSS ≤ 40 MB during transfer" is untouched: it passed at
28.8 MB and a CLI process has no GUI floor.

The footprint must be read settled: right after first paint it reads 101 MB, because CoreText, the
font registry and friends warm up on the first text draw and hand their pages back to the OS within
a few seconds. Sampling once a second until two samples differ by less than 1 MB converges in 3 s.

## Memory-safety evidence

- `leaks --atExit -- .build/release/SShailer --self-test`: 288 leaks for 18,816 bytes, every one a
  `ROOT CYCLE: <NSXPCConnection>` (AppKit's own XPC connections alive at `exit()`); none in
  `SSHCore`, `TerminalKit` or the spike. Phase 0's CLI process had 0 because it opens no window.
- Debug build: same 5/5, RSS 93 MB (unoptimised SwiftTerm), footprint 45 MB.

## Lessons for the product

1. Memory gates use `phys_footprint` (`task_info(TASK_VM_INFO)` from inside the process, or
   `footprint <pid>`), never `ps -o rss=`; `currentFootprintBytes()` in `main.swift` is the helper to
   move into the real app's budget check.
2. Read footprint only once settled: transient test work (polling `visibleRowsText`, the
   `cacheDisplay` bitmap) and first-paint warmup inflate it by 60–100 MB until the allocator returns
   pages. Sample per second until stable.
3. The self-test's input goes in through `terminal.inputSender.send` (the path `keyDown` uses) and a
   synthesised Return key event delivered to `keyDown`; no synthesized NSEvents for the text itself.
4. The first prompt must be on screen before typing (same typeahead rule as Phase 0).
5. `OPENSSL_init_crypto` now passes `OPENSSL_INIT_NO_LOAD_CONFIG` as well as `NO_ATEXIT`: libssh2 needs
   only built-in default-provider algorithms, so `openssl.cnf` and any provider/engine it pulls in
   are skipped.
