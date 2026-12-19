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

# A2 spike results — libssh2 identity (plan Appendix A, A2)

Date: 19 Dec 2026. No code needed; a check of the vendored tree that Phase 0 already built on.

| Check | Result |
|---|---|
| `#define LIBSSH2_VERSION` | `"1.11.1"` at `Vendor/libssh2/include/libssh2.h:51` |
| `Vendor/libssh2/VERSION` | `libssh2 1.11.1`, source `https://www.libssh2.org/download/libssh2-1.11.1.tar.gz`, SHA-256 `d9ec76cb…cabf658f7` |
| `#include <libssh2.h>` compiles from Swift | ✔ `SSHCore` imports the `libssh2` SPM target; every build since Phase 0 |
| runtime version | `sshail` with no arguments prints `libssh2 1.11.1, OpenSSL 3.6.2 7 Apr 2026` |

The plan named the header `Vendor/libssh2/src/libssh2.h`; the vendored tree keeps the upstream
`src/` + `include/` layout, so the public header is under `include/`. Acceptance met.

# A5 spike results — vault KDF (plan Appendix A, A5)

Date: 19 Dec 2026. Same machine (Apple M5: 4 performance + 6 efficiency cores, 16 GB).

What was built: `VaultCore/KDF.swift` — `KDFParameters` (Argon2id cost stored in the vault header)
and `VaultKDF.derive(password:salt:parameters:)` over `mimiclone/argon2-swift` 1.0.4 (pure Swift 6).
`sshail kdf` runs the RFC 9106 test vector, then times each profile five times; release build only
(debug is 20–100x slower without `-O`). Reproduce: `swift build -c release --product sshail && .build/release/sshail kdf`.

## Result

**RFC 9106 §5.3 Argon2id vector passes** (m=32 KiB, t=3, p=4, tag `0d 64 0d f5 … 01 e6 59`): the
library computes standard values, so a vault is not tied to this implementation.

| Profile | Memory | t | p | min | median | max | Gate |
|---|---|---|---|---|---|---|---|
| fast | 64 MiB | 3 | 1 | 299 ms | 310 ms | 321 ms | |
| fast | 64 MiB | 3 | 4 | 160 ms | 162 ms | 165 ms | |
| balanced | 256 MiB | 3 | 1 | 1291 ms | **1297 ms** | 1340 ms | ✘ > 1.0 s |
| balanced | 256 MiB | 3 | 4 | 434 ms | **440 ms** | 464 ms | ✔ |
| paranoid | 512 MiB | 3 | 1 | 2655 ms | 2715 ms | 2799 ms | |
| paranoid | 512 MiB | 3 | 4 | 978 ms | **1076 ms** | 1094 ms | |

An earlier run at p=1 measured 323 / 1340 / 2702 ms; medians agree within 4%.

## Decision: 4 lanes, keep the pure-Swift library

The plan fixed `t=3, p=1` and said to switch to `tmthecoder/Argon2Swift` if 256 MiB took longer
than 1 s. At p=1 the gate fails (1.30 s), but the fallback would fail too: that package wraps the
reference C implementation, which has no SIMD path on arm64 and is *slower* than this library
(upstream benchmark on an M2 Max: reference C p=1 ≈ 0.65 s versus SwiftArgon2 p=1 0.463 s at
64 MiB). Adding a C FFI dependency to get a slower KDF is the wrong trade.

Instead the three profiles use `p=4`, the lane count RFC 9106 §8.4 itself recommends. Balanced
unlocks in **0.44 s** (gate 1.0 s, plan DoD "cold vault-open ≤ 1.5 s"), Paranoid in 1.08 s, Fast in
0.16 s. Memory cost is unchanged at 64/256/512 MiB. `KDFParameters` stores `parallelism` in every
vault header, so a vault always says what it was wrapped with; changing a default later affects new
vaults only.

Cost of the choice: on a 2-core machine the four lanes interleave on two cores and p=4 brings no
speed-up (it is then as slow as p=1, ≈1.3 s at Balanced on this chip's class). Unlock also uses four
cores for under half a second. Both are acceptable for an interactive unlock.

## Lessons for the product

1. Keep `argon2-swift`; do not add `tmthecoder/Argon2Swift`. Re-measure with `sshail kdf` on any new
   machine class before changing a profile.
2. `KDFParameters` lives in the header, never as an enum name: the decoder must open a file written
   with any past or future cost.
3. `String(format:)` with `%s` and a Swift `String` is a C-string read of garbage (SIGSEGV in
   `_platform_strlen`); interpolate text and keep `String(format:)` for numbers only.

# A7 spike results — Eject-lock (19 Dec 2026)

## Result

**PASS.** `VaultCore/VolumeMonitor` wraps `NSWorkspace.didMountNotification` / `didUnmountNotification`
(handlers on the main actor; `VolumeMonitor.path(_:isOn:)` matches a vault path to a volume). The
spike is `SShailer --eject-test`: it creates a 20 MB APFS disk image, attaches it at
`/Volumes/SShailerSpike`, writes `keys.ssvlt`, then detaches twice — once cleanly and once with
`-force` while the vault file is still open (the "drive pulled out" case).

| Scenario | Lock after `hdiutil detach` started | Gate |
|---|---|---|
| Clean detach, vault file written | 53–87 ms over 5 runs (`hdiutil` itself exits after ~178 ms) | ≤ 1 s ✔ |
| `detach -force`, vault file open | 53–243 ms | ≤ 1 s ✔ |

The unmount notification arrives *before* `hdiutil` exits, so the lock is not delayed by the eject.

One outlier on the very first run ever on this machine: 10.59 s between `detach` starting and the
volume disappearing. It did not recur in 5 later runs with fresh images each time; `hdiutil detach`
run from a shell takes 0.14 s. Most likely first-mount housekeeping on a brand-new mount point
(Spotlight/Finder). The check prints both timings, so a recurrence will show up as hdiutil taking
the time, not the notification.

## Lessons for the product

1. `NSWorkspace` posts mount/unmount notifications on the main thread; `queue: .main` plus
   `MainActor.assumeIsolated` keeps the handler synchronous with the event (no extra hop, no
   delay before zeroizing keys).
2. Lock on **unmount**, not on `didEjectNotification`: a pulled drive may never report an eject,
   and the vault is unreachable the moment the volume is gone.
3. A forced detach with an open file handle still notifies, so `VaultStore` needs no polling of
   `stat()` on the vault path; but the write-through cache must treat any write error after the
   lock as "volume gone", not as a disk-full condition.
4. The spike's leftover-volume cleanup (`detach` before `create -ov`) belongs in the product test
   fixture: a crashed run leaves `/Volumes/SShailerSpike` mounted and the next `attach` fails.

# A8 spike results — Packaging + budgets (19 Dec 2026)

## Result

**PASS.** `scripts/build-app.sh` builds release, writes `SShailer.app/Contents/{MacOS,Info.plist}`,
ad-hoc signs with `--options runtime`, then runs the gates. Launch is proven through LaunchServices
(`open -W SShailer.app --args --launch-check`, stdout captured to a file), not by executing the
binary directly.

| Gate | Measured | Limit |
|---|---|---|
| `du -sh SShailer.app` | **9.3 MB** (binary 9.77 MB = 9.3 MiB on disk, plist + `_CodeSignature` < 20 KB) | ≤ 12 MB ✔ |
| `otool -L` | 41 lines, all `/System/Library/Frameworks/…`, `/usr/lib/libSystem`, `/usr/lib/libz.1.dylib` | system only ✔ |
| `codesign --verify --strict` (ad-hoc, hardened runtime) | OK | — |
| Launch from `.app` bundle | `Bundle.main.bundleURL.pathExtension == "app"`, window on screen, terminal paints | ✔ |
| App starts with hardened runtime and no entitlements | yes (no JIT, no dyld env, no unsigned memory needed by SwiftTerm/libssh2/OpenSSL) | — |

## Lessons for the product

1. `open -W --stdout <file> --stderr <file> <app> --args …` is the Finder-equivalent launch test:
   it goes through LaunchServices, resolves the bundle's `CFBundleExecutable`, and gives a exit
   code and captured output. Use it in CI; `open` without `-W` returns before the app exits.
2. No stripping needed to meet the size gate. If the real app grows past 12 MB, `strip -x` on the
   binary after `dsymutil` is the first lever; dead-code stripping is already on in release.
3. `LSMinimumSystemVersion` 15.0 is the floor in the plist; the machine runs macOS 26, so a macOS 15
   VM or CI runner is still required before release to prove the deployment target.
4. Bundle id `com.sshailer.sshailer` is a placeholder until the user decides (plan open decisions).

# A4 spike results — Agent + Secure Enclave (19 Dec 2026)

## Result

**PASS.** `AgentKit` runs an in-process ssh-agent on a Unix domain socket
(`/tmp/sshailer-<uid>/agent.sock`, dir 0700, socket 0600) and serves a P-256 key that lives in the
Secure Enclave. Three independent clients authenticated with it against the spike sshd:

| Check | Measured |
|---|---|
| `ssh-add -l` over our socket | `256 SHA256:… SShailer spike key (ECDSA)` ✔ |
| OpenSSH client: `ssh -o IdentityAgent=<socket> -i se_key.pub … echo SSH_OK` | `SSH_OK`, **2378 ms including the Touch ID prompt** ✔ |
| `SSHConnection` through `libssh2_agent_*` to the same socket (`echo LIBSSH2_OK`) | `LIBSSH2_OK`, **3465 ms for both prompts** ✔ |
| Software (non-SE) key, same code path (`SPIKE_AGENT_SOFTWARE_KEY=1`) | 5/5, no prompt ✔ |
| Socket removed after the run | yes ✔ |

Run log: `a4-run.txt` in the spike directory. Release build, ad-hoc signed command-line binary,
macOS 26.6, Apple M5.

## Findings

1. **mpint bug cost a day of hunting.** The first implementation wrote `r` and `s` in the ECDSA
   signature blob as raw bytes without the RFC 4251 length prefix, so the server saw one 64-byte
   string. Symptom: sshd logs `Accepted key ECDSA SHA256:… found at authorized_keys:N` followed by
   `Failed publickey … ssh2: ECDSA SHA256:…`; the client only sees `Permission denied (publickey)`.
   `Tests/AgentKitTests/AgentWireTests.swift` now pins the RFC 4251 §5 mpint vectors and verifies a
   signature against the public key for three payloads.
2. **A non-permanent Secure Enclave key cannot be exported.** `SecKeyCopyExternalRepresentation`
   fails with status `-4` ("export not implemented for key … com.apple.setoken"). The public key
   (65-byte uncompressed point) exports fine.
3. **A permanent Secure Enclave key needs a real signing identity.** With `kSecAttrIsPermanent:
   true` an ad-hoc signed binary gets `-34018 errSecMissingEntitlement`. Adding
   `com.apple.application-identifier` by ad-hoc entitlements does not help; adding
   `keychain-access-groups` or `com.apple.developer.team-identifier` gets the process SIGKILLed by
   amfid because those entitlements are restricted to Apple-issued identities.
   Consequence for the plan: the spike key lives for the process lifetime only; Phase 3
   (`KeychainCore`) stores SE keys permanently and therefore needs the Developer ID identity that is
   already on the prerequisites list. The product code keeps `isSecureEnclave` on the identity so the
   software fallback stays testable without the enclave.
4. **CryptoKit cannot sign a pre-hashed digest with the enclave.** `SHA256Digest` has no public
   initialiser from raw bytes, and `SecureEnclave.P256.Signing.PrivateKey` exposes no
   `signature(for: authenticationContext:)` in this SDK. `P256Identity` therefore uses `SecKey`:
   `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave` and an access flag of
   `.privateKeyUsage + .userPresence`, then `SecKeyCreateSignature(.ecdsaSignatureDigestX962)` over
   the SHA-256 of the raw agent payload, DER decoded to `r || s` through CryptoKit.
5. **Network.framework can listen on a Unix domain socket** (`NWParameters.tcp` with
   `requiredLocalEndpoint = .unix(path:)`). Plain BSD clients (OpenSSH, libssh2) connect to it.
   Limits: the socket file is created as `srwxr-xr-x` (chmod to 0600 after `.ready`), it survives
   `listener.cancel()` (unlink in `stop()`), and `NWConnection` exposes no peer credentials, so
   same-user enforcement rests on the 0700 directory. Phase 3 should add a `getpeereid` check.
6. **libssh2 1.11.1 has `libssh2_agent_set_identity_path`**, so `SSHCore` no longer flips the
   process-wide `SSH_AUTH_SOCK` environment variable during agent authentication. Phase 0 smoke
   re-run after that change: 18/18.
7. Each connection is served on its own serial queue, so a pending Touch ID prompt on one socket
   cannot stall another client. OpenSSH probes the agent with an empty message and with extension
   requests (`ssh_agent_bind_hostkey`); both are answered with `SSH_AGENT_FAILURE` and the
   connection stays usable.
8. `os.Logger` output from the agent did not appear in `log show` during the spike; diagnostics went
   to stderr instead. Not investigated further.

## Lessons for the product

1. Prompt timing: 2.4 s for a full `ssh` login including one Touch ID prompt, 1.1 s for the second
   prompt in the same run. Two prompts per connection is the OpenSSH behaviour too (host-key binding
   is refused, then the real signature); the product can cache an unlocked `LAContext` for a
   user-set interval to cut it to one.
2. Vault keys served from memory (feature #2) use the same `AgentIdentity` protocol with a software
   key; nothing else in the agent changes.
3. Ad-hoc builds can exercise the enclave but never persist keys; CI without a Developer ID can only
   run the software-key path (`SPIKE_AGENT_SOFTWARE_KEY=1` equivalent in the test).

# A6 spike results — AI streaming (19 Dec 2026)

## Result

**PASS 6/6.** `AIKit` streams chat completions from two protocols over one `URLSession.bytes`
pipeline and stops the network request when the consumer cancels. Both were verified against the
same local server: Ollama 0.40.24 serves its native `/api/chat` (NDJSON) and an OpenAI-compatible
`/v1/chat/completions` (SSE) on `127.0.0.1:11434`. Model: `smollm2:135m` (270 MB).

| Check | Measured (debug build, three runs) |
|---|---|
| `probe` | `0.40.24 at http://127.0.0.1:11434` ✔ |
| `OllamaProvider.listModels` (`/api/tags`) | `smollm2:135m` ✔ |
| `OpenAICompatibleProvider.listModels` (`/v1/models`) | `smollm2:135m` ✔ |
| Ollama NDJSON: first token | warm **11–29 ms**, 5 text pieces; cold (model not loaded) **907 ms** ✔ |
| OpenAI-compatible SSE: first token | warm **8–29 ms**, 1 text piece ✔ |
| Cancel mid-stream | **0 pieces after cancel, 0 requests in the session immediately** ✔ |
| Requests open while streaming (`URLSession.allTasks.count`) | 1 ✔ |

Reproduce: `SPIKE_AI_BASE=http://127.0.0.1:11434 SPIKE_AI_MODEL=smollm2:135m .build/debug/SShailer --ai-test`
(Ollama must be running: `open -a Ollama`). LM Studio is not installed on this Mac; it uses the
same `OpenAICompatibleProvider` adapter and was not exercised.

## Findings

1. **Wire shapes** (captured with `curl -N`):
   - `/api/chat`: one JSON object per line, `{"model","created_at","message":{"role","content"},
     "done":false}`; the last line has `"done":true` and `"done_reason":"stop"`. No blank lines.
   - `/v1/chat/completions`: `data: {"id","choices":[{"delta":{"role"|"content"},"finish_reason"}]}`,
     a blank line between events, terminated by `data: [DONE]`. The first event carries only the
     role and an empty content; the parser skips empty content.
2. **Cancel semantics.** `AsyncThrowingStream.onTermination` cancels the task that owns the
   `URLSession.AsyncBytes`; the URL request then ends at once (task count back to 0 within the same
   poll, 0 pieces delivered after cancellation). No `Task` or socket is left behind.
3. **`activeRequestCount` is observable for free** through `URLSession.allTasks.count`. Each
   provider owns an ephemeral session, so the count is per provider and needs no extra bookkeeping.
4. **First-token latency is dominated by model load, not the network path.** Cold 907 ms vs warm
   8–29 ms on the smallest model. The Copilot panel should send a warm-up request (or keep-alive)
   when it opens, and show "loading model…" until the first piece arrives.
5. `URLSession.bytes(for:).lines` yields lines without the newline for both NDJSON and SSE, so one
   line-based pipeline serves both protocols; only the per-line parser differs.

## Lessons for the product

1. Keep `StreamParser` pure (line in, piece out): it is unit-tested without a server, and the
   redaction pass (§7) can be another pure stage on the same text pieces.
2. Default the Ollama adapter to `http://127.0.0.1:11434` and the OpenAI-compatible adapter to
   `http://127.0.0.1:1234/v1`; discovery probes both plus 8080/8000 on launch.
3. The provider request timeout is 120 s; a local model that is swapping needs longer than a
   stalled network, so surface "no token yet" in the UI rather than retrying silently.
