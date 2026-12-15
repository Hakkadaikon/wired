closed (2026-12-15), successor: none (all 26 tasks landed; last commit 366cac7)

# QMux Support Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

Revision r1 (2026-12-13): addresses plan review r0 (`.superpowers/sdd/qmux/plan-review-r0.md`, C1 / I1-I16 / M1-M18) and the coordinator's decisions on it. Revision r2 (2026-12-13): addresses plan review r1 (`plan-review-r1.md`, N1-N3, R1-R6).

**Goal:** Serve MoQT (draft-22 hub) and WebTransport over QMux (draft-ietf-quic-qmux-02) on a TCP listener next to the existing QUIC/UDP one — natively over TLS 1.3/TCP and from browsers over QMux-over-WebSocket — with client fallback and make-before-break transport switching in the moq-go fork and moqt_chat.

**Architecture:** A new TCP side (`qxsrv`, a sibling of `srvrun` with one static instance per process) accepts TCP connections. It runs a new TLS 1.3 server over TLS records (`tlss`): a shim over the existing `sdrv` handshake driver in a new TCP mode, plus `tlsrec`. It then routes by ALPN: `moqt-NNqx` → the QMux engine (`qxconn`, built on the pure RFC 9000 frame codecs); `http/1.1` (or no ALPN while WebSocket is enabled) → RFC 6455 upgrade → QMux-over-WebSocket; `h3qx-02` → HTTP/3 over QMux (`h3qx`) → WebTransport.

**The Adapter is the transport behind the `wired_server_wt_*` API, chosen per session.** Each public session-taking `wired_server_wt_*` / `wired_server_session_*` function (enumerated by grep in Task 14) becomes a one-line dispatcher: `qxsrv_owns(s) ? qxsrv_wt_<op>(…) : <srvrun QUIC body>`. QMux events reach the application through the same `wired_srvrun_opt` callbacks QUIC uses. Because of this, `moqrawio`, the MoQT hub, `chatlive.c`, `chatsrv_session.c`, the examples and the guide all work unchanged.

**Tech Stack:** libc-free freestanding C (src/), unity test build (tests/run.c), Go (moq-go fork, qmux-go fork), TypeScript/Next.js + `@moq/qmux` 0.4.0 (moqt_chat frontend), puppeteer e2e.

**Spec:** the closed extraction ledgers `tasks/loopeng/Qmux.extract.md`, `QmuxWs.extract.md`, `MoqtQmux.extract.md` and `H3Qmux.extract.md`; the rulings in `.superpowers/sdd/qmux/progress.md`; the seam survey in `.superpowers/sdd/qmux/survey.md`.

## Global Constraints

- Execution: subagent-driven. `quic-coder` implements the src/ tasks and edits only its task's files; it never touches `tests/run.c`, `justfile` or git. `quic-integrator` (or the controller) does the run.c wiring, the gate and the commit, serially. Each new `*_test.c` needs three run.c edits: the production `#include`, the test `#include`, and the `test_<name>();` call. The Go and frontend tasks go to `hymme:coder`.
- No one pushes inside this plan; pushing is the user's call. After collecting a subagent's work, run `git ls-remote origin main` and compare it to the local base. The moq-go and qmux-go forks are local only: no push, no PR. After any push the user asks for, watch `gh run list` / `gh run view --log-failed`.
- src/ is libc-free. New syscalls need a number in BOTH `src/common/arch/x8664/x8664.h` and `src/common/arch/aarch64/aarch64.h`, plus a typed `wired_arch_*` wrapper in `src/common/arch/sysops.h`. No raw `syscallN`/`SYS_*` outside `common/arch/`. Update `docs/syscalls.md` with the `syscall-docs` skill in the same commit.
- Complexity limits: every function CCN ≤ 3, nesting ≤ 2, cognitive ≤ 4, ≤ 7 params, ≤ 4 exits. File Halstead volume ≤ 8000: split into `<stem>_<topic>.c` + `<stem>_impl.h` before a file nears the limit. Count branches before writing.
- Naming: app-facing names are `wired_*`/`WIRED_*`; internal names carry their module token, macros included (`QXREC_*`, `QXFR_*`, `QXTP_*`, `QXSRV_*`, `H3QX_*`). Tokens grep-checked empty on 2026-12-13: `tcpl_`, `qxsrv_`, `tlss_`, `qxrec_`, `qxfr_`, `qxping_`, `qxtp_`, `qxconn_`, `qxmon_`, `wshs_`, `wsfr_`, `wsconn_`, `h3qx_`, `sha1_digest`, `pem_b64_encode`, `tlsrec_ku_next`, `sdrv_set_tcp`, `sdrv_set_alpn_absent`, `SDRV_FLIGHT_MAX`, `wired_moqt_qx_alpns`, `wired_arch_listen`, `wired_arch_accept4`, `wired_arch_shutdown`. Re-grep `grep -rn '<name>' src/ tests/ fuzz/ examples/` before adding any other name (unity TU: statics, typedefs and macros collide too).
- RFC citations in comments use the forms `RFC 9000 19.8` and `draft-ietf-quic-qmux-02 4.2`; reset_stream_at is cited as `draft-ietf-quic-reliable-stream-reset-11` (the version src/ and docs/ track). Requirement IDs (S-NNN) appear ONLY in this plan's appendices and in tasks/ ledgers: never in code, test names, comments or commit messages.
- Wire constants, re-derived by hand. The draft's prose "\xffQMX" for the TP type is an erratum; the numeric value, qmux-go `internal/wire/frame.go:31` and @moq/qmux `frame.js:256` agree.
  - QX_TRANSPORT_PARAMETERS type `0x3f5153300d0a0d0a` → wire `ff 51 53 30 0d 0a 0d 0a`.
  - QX_PING `0x348c67529ef8c7bd` / `…be` → wire `f4 8c 67 52 9e f8 c7 bd` / `… be`.
  - max_record_size TP `0x0571c59429cd0845` → wire `c5 71 c5 94 29 cd 08 45`; default 16382; we advertise 16382.
  - reset_stream_at TP `0x1d` (existing `TP_RESET_STREAM_AT`) with an empty value; RESET_STREAM_AT frame `0x24`.
  - DATAGRAM `0x30`/`0x31`. max_datagram_frame_size `0x20` = own max_record_size (16382). Usable payload with a lone 0x30 frame = 16381.
- ALPN and tokens (rulings):
  - TLS ALPN `moqt-NNqx` per MoQT draft (`moqt-23qx moqt-22qx moqt-19qx moqt-18qx`), `h3qx-02`, and `http/1.1` (WebSocket only).
  - Never on TCP: `h3`, `hq-interop`, `h2`, bare `qmux`, `h3qx`.
  - A ClientHello with no ALPN extension is treated as `http/1.1` when WebSocket is enabled (RFC 7301 3.2 leaves this to a TCP server); otherwise it gets alert 120.
  - WebSocket subprotocol `qmux-02.<native QUIC ALPN>` (e.g. `qmux-02.moqt-22`). Bare `qmux-02` only when one application is registered. Never `qmux-00` or `qmux-01.*`.
  - No new URI scheme: browser QMux = `wss://`; native = `moqt://` + transport selection.
  - Server-requested native switching is not supported (ruling). Native switching is client-initiated. The browser server-requested switch uses `https://` vs `wss://` in the GOAWAY URI.
- Constants (rulings Q4, Q12, Q13, Q-W9..Q-W12; the knobs marked "opt" are configurable):
  - TLS handshake timeout 10 000 ms (opt); first-frame (peer QX_TRANSPORT_PARAMETERS) timeout 10 000 ms (opt).
  - Pending connections are counted separately from established slots. `QXSRV_MAX_CONNS` = 64 slots, and the pending bound defaults to 32 (opt, capped at `QXSRV_MAX_CONNS / 2`). The ruled default of 256 cannot bind with 64 slots, and a bound of half keeps 32 slots that half-open connects cannot take (I16). The coordinator recorded this change from Q13's 256 as a Ruling in progress.md.
  - Shutdown drain wait: min(3000 ms, idle timeout), then hard close.
  - Abuse monitor: CONNECTION_CLOSE PROTOCOL_VIOLATION on any of
    - more than 1000 records/s with Size < 16
    - more than 65 536 PADDING bytes/s
    - more than 100 QX_PING requests per 10 s
    - more than 1000 MAX_DATA/MAX_STREAM_DATA frames/s that raise a limit by < 1024.
  - A raised Reliable Size in RESET_STREAM_AT is ignored.
  - WebSocket:
    - more than 100 Pings per 10 s → Close 1008
    - request head limits 10 s / 8192 B / 64 fields → 408 / 431
    - accepted Close codes 1000-1003, 1007-1014 and 3000-4999; anything else fails with 1002
    - a non-minimal length → 1002.
  - MoQT-over-QMux transport parameters: initial_max_data 1 048 576; initial_max_stream_data_bidi_local, _bidi_remote and _uni 262 144; initial_max_streams_bidi and _uni 100; max_idle_timeout = the value srvrun advertises over QUIC.
- Buffers carry their sizing rationale next to the `#define`. Tests use the production constant, never a retyped number. Large state lives in static storage, never on the stack. All qxsrv tests share one static fixture (`tests/app/qxsrv_fixture.h`), because qxsrv is about 26 MiB.
- Cross-file test helpers go into shared test headers, following the `tests/tls/ch_groups.h` pattern: `tests/tls/tlss_fixture.h` (PKI + tlsc↔tlss pump), `tests/app/qxsrv_fixture.h` and `tests/app/moqt_setup_fixture.h`. Never reach a `static` in another `*_test.c`. After each new test file, check that `scripts/gen_shards.py` resolves its stem; if it does not, add an `OVERRIDES` entry in `scripts/shard_groups.py` (that change triggers `just py-check`).
- View-check: `wired_srvrun_opt` and `srvrun_cfg` are view-check roots (`scripts/viewcheck_structs.py`). Every new view member reachable from them needs a `views:` entry: `qmux_alpns`, `qmux_ws_path`, `cfg->qx`, the qxsrv slot, `tlss_cfg.alpns`/`keylog_path`, stored `wshs` spans, and h3qx views.
- Wire-format features stay `[~]` in the docs/features ledgers until a test pins them to an RFC vector or a captured third-party trace (Tasks 21-23). Loopback or self-talk green never flips a row to `[x]`.
- docs/ is Japanese (docs-ja.md; FORMAT.md 2.9: ledger prose in です・ます, requirement text in 常体). Every task that writes docs runs the `yomiyasu` skill on what it wrote. New terms go to docs/ubiquitous/ first, starting in Task 7.
- New ledgers, with their stems:

  | Ledger | Stem |
  |---|---|
  | `docs/features/draft-ietf-quic-qmux.md` | `QMUX` |
  | `draft-lcurley-qmux-websocket.md` | `QXWS` |
  | `draft-nandakumar-moq-qmux-moqt.md` | `MQQX` |
  | `draft-kazuho-httpbis-http3-over-qmux.md` | `H3QX` |
  | `rfc6455.md` | `6455` |

  Register each stem in FORMAT.md 2.1 and add its row to docs/features/README.md. Then `python3 scripts/check_features.py --fix` followed by `python3 scripts/check_features.py` must pass. Rows in Appendix B go under the ledgers' 対象外 or 参考情報 headings, so the coverage line uses the in-scope denominator.
- No compatibility shims. When an API changes, update examples/ and guide/ in the same change.
- Machine: 4 cores, 3.9 GB RAM. One build, test or e2e run at a time, with nothing alongside it. No local valgrind or `just test-san`; CI's sanitize job is the run-time check, so record "not run locally". Browser e2e runs under `systemd-run --user --scope -p MemoryMax=1800M -p MemorySwapMax=200M -- timeout 900 …`.
- Commits are conventional, about 30-50 lines per logical unit, with the RFC section in the subject where relevant. They end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` (confirm with `git log -1 --format=%B`). Update `.superpowers/sdd/qmux/progress.md` in the same breath as each commit.

### Gate G (every C task: one guarded command, run from the repo root)

```sh
if nix develop -c just test 2>&1 | grep -q "all tests passed" \
   && nix develop -c just ninja >/dev/null 2>&1 \
   && nix develop -c just ccn \
   && nix develop -c just wire-check \
   && nix develop -c just lint \
   && nix develop -c just fmt-check \
   && nix develop -c just halstead-check; then
  git commit -m "..."
fi
```

Notes on the gate:
- `just test` (single TU) is the gate leg: it is the stronger form, it catches collisions, and every task adds new names. Use `just test-fast` only for the inner red/green loop.
- Also run, as part of the same `&&` chain, whichever of these the diff touches:
  - `nix develop -c just py-check` (view-check: any srvrun opt/cfg or reachable struct; `scripts/`)
  - `nix develop -c just fuzz-smoke` (fuzz/, or any source a `fuzz/*.c` harness includes)
  - `nix develop -c just docs` (`src/**/*.h` doc comments)
  - `nix develop -c just chat-layers` (moqt_chat server)
  - `python3 scripts/check_features.py` (docs/features)
- If the sandbox blocks `nix develop`, follow build-and-verify.md ("When the sandbox blocks nix develop") and say so in the report.

## Review Focus

1. **A real Chrome ClientHello on the TCP listener.** Chrome sends GREASE, a 32-byte legacy_session_id, an X25519MLKEM768 key share before X25519, and ALPN `http/1.1`. Expect x25519 to be selected without HRR, the session id echoed, and one dummy CCS after ServerHello. Tests: Task 3 `test_sdrv_tcp_chrome_shape_ch` (hand-built), Task 23 `test_moqqmux_browser_ws_replay` (captured).
2. **Short TCP writes or EAGAIN in the middle of a TLS record** while the server streams hub-sized pieces. Expect the client's decrypted stream to equal exactly what was sent, with no duplicated or lost record. Test: Task 12 `test_qxsrv_partial_write_resumes`.
3. **A peer that disconnects, resets or half-closes mid-handshake while the server holds queued output.** Expect no SIGPIPE, the slot freed on the next step, and the pending count decremented. Test: Task 12 `test_qxsrv_peer_reset_mid_handshake_frees_slot`.
4. **TCP input while UDP is silent** (srvrun would otherwise block in the single-socket `recvmmsg`), and the reverse. Expect one `srvrun_step` to return and move the TCP slot, and a UDP Initial still answered while 64 idle TCP connections sit in the poll set. Tests: Task 2 `test_qxsrv_tcp_served_while_udp_idle` and `test_qxsrv_udp_served_with_idle_tcp`.
5. **An application that never reads, late STREAM data after a reset, and an Object larger than one record.** Expect:
   - the delivered bytes to equal the advertised credit, with no MAX_STREAM_DATA emitted while held and no FLOW_CONTROL_ERROR
   - late data dropped without a callback
   - a 65 536-byte send split into records no larger than the peer's max_record_size, delivered in order.

   Tests (Task 10): `test_qxconn_never_reading_app_no_growth`, `test_qxconn_late_stream_after_reset_ignored`, `test_qxconn_stream_split_by_peer_record_max`.

Also watched, with tests in their owning tasks:
- `wss://` with a self-signed certificate (WebTransport's cert-hash pinning does not apply to WebSocket): Task 19 `shows a trust hint when certHash is set and mode is not quic`.
- Voice datagrams over @moq/qmux (it throws on any `outgoingMaxAge`): Task 19 `voice datagram path does not throw over the qmux transport`.
- A burst of half-open connects: Task 2 `test_qxsrv_established_survives_halfopen_burst`.

## Spec notes

- Qmux S-035 quotes the first 8 plaintext bytes as `ff 51 4d 58 0d 0a 0d 0a`. The encoding of `0x3f5153300d0a0d0a` is `ff 51 53 30 0d 0a 0d 0a`, and this plan follows the numeric value. S-035 is not implemented anyway (no plaintext QMux; ALPN classifies).
- Server-requested native switching is ruled unsupported (progress.md). A GOAWAY `moqt://` URI keeps the native client's transport mode; a `wss://` GOAWAY to a native client keeps its current transport and reconnects under its mode (Task 17).

---

## File Structure

| Path | Responsibility |
|---|---|
| `src/common/arch/{x8664/x8664.h,aarch64/aarch64.h,sysops.h}` | listen/accept4/shutdown numbers + wrappers |
| `src/transport/io/socket/tcp/tcpl.{h,c}` | TCP listener: open, accept (non-blocking, NODELAY), SHUT_WR |
| `src/tls/record/tlsrec_ku.c` | KeyUpdate next-generation derivation shared by tlsc and tlss |
| `src/tls/handshake/core/sdrv/sdrv_tcp.c`, `sdrv.h` | sdrv TCP mode; `SDRV_FLIGHT_MAX` (hoisted from srvboot) |
| `src/tls/handshake/roles/tcpclient/tlsc_alpn.c` | configurable client ALPN (offer list + accepted reply) |
| `src/tls/handshake/roles/tcpserver/tlss*.{h,c}` | TLS 1.3 server over TLS records |
| `src/transport/qmux/rec/qxrec.{h,c}` | QMux record codec |
| `src/transport/qmux/frame/qxfr.{h,c}`, `qxping.c` | frame-type classification; QX_PING codec |
| `src/transport/qmux/tp/qxtp.{h,c}` | QX_TRANSPORT_PARAMETERS codec + validation |
| `src/transport/qmux/mon/qxmon.{h,c}` | abuse thresholds |
| `src/transport/qmux/conn/qxconn*.{h,c}` | QMux connection engine (pure: records in, records out, time in) |
| `src/app/http3/server/qxsrv/qxsrv*.{h,c}` | TCP server driver: static instance, slots, poll set, timers, TLS I/O, ALPN routing, `qxsrv_wt_*` ops |
| `src/app/http3/server/srvrun/*` (modify) | opt members, poll integration, step hook, `wired_server_wt_*` dispatch |
| `src/app/moqt/ver/*` (modify) | `wired_moqt_qx_alpns` |
| `src/crypto/symmetric/hash/hash/sha1.{h,c}` | SHA-1 one-shot (Sec-WebSocket-Accept only) |
| `src/crypto/pki/encoding/pem/pem_emit.c`, `pem.h` (modify) | `pem_b64_encode` |
| `src/app/http1/ws/wshs*.{h,c}`, `wsfr.{h,c}`, `wsconn.{h,c}` | RFC 6455 handshake, frame codec, message/close/ping engine |
| `src/app/http3/h3qx/h3qx*.{h,c}` | HTTP/3 + WebTransport over a qxconn (Tasks 24-25, last and cuttable) |
| `fuzz/fuzz_qxrec.c`, `fuzz/fuzz_wshead.c`, `fuzz/fuzz_wsframe.c` | fuzz harnesses (auto-discovered) |
| `tests/tls/tlss_fixture.h`, `tests/app/qxsrv_fixture.h`, `tests/app/moqt_setup_fixture.h` | shared test helpers |
| qmux-go fork, moq-go `pkg/moqt/session/qmuxconn/*`, `cmd/interop-client/*` | Go client transport + fallback |
| `examples/moqt_chat/server/{cli,srv}/*`, Docker/fly files | chat server QMux options |
| `examples/moqt_chat/frontend/src/lib/{moqtTransport,transportSwitch}.ts` | transport selector, fallback, switch |

---

### Task 1: TCP listen/accept/shutdown syscalls and `tcpl`

**Files:**
- Modify: `src/common/arch/x8664/x8664.h`, `src/common/arch/aarch64/aarch64.h`, `src/common/arch/sysops.h`, `docs/syscalls.md`
- Create: `src/transport/io/socket/tcp/tcpl.h`, `tcpl.c`
- Test: `tests/transport/tcpl_test.c` (`test_tcpl()`)

**Interfaces:**
- Produces:
  - Syscall numbers: x86-64 `SYS_shutdown 48`, `SYS_listen 50`, `SYS_accept4 288`; aarch64 `SYS_listen 201`, `SYS_shutdown 210`, `SYS_accept4 242`.
  - `static inline i64 wired_arch_listen(i64 fd, i64 backlog)`, `wired_arch_accept4(i64 fd, void* addr, void* addrlen, i64 flags)`, `wired_arch_shutdown(i64 fd, i64 how)`.
  - `#define TCPL_BACKLOG 128`, `#define TCPL_SHUT_WR 1`.
  - `i64 tcpl_open(const sockaddr* sa, u16 family);` — SOCK_STREAM|NONBLOCK|CLOEXEC, SO_REUSEADDR (no SO_REUSEPORT: a second process binding the port fails), bind, listen. Returns the fd or a negative errno.
  - `i64 tcpl_accept(i64 lfd, sockaddr* peer);` — accept4 with NONBLOCK|CLOEXEC; sets TCP_NODELAY. Returns the fd, `-11` (EAGAIN) when none is waiting, or another negative value on error.
  - `int tcpl_shutdown_wr(i64 fd);` — 1 ok, 0 failed.

- [ ] **Step 1: Write the failing tests.** Hosted `getsockname` is allowed in the test, as `tests/transport/tcpc_test.c` does.
  - `test_tcpl_accept_loopback`: `tcpl_open(127.0.0.1:0)`, `tcpc_open` to its port, poll → `CHECK(tcpl_accept(lfd, &peer) > 0)`; the client's `"ping"` is read on the accepted fd.
  - `test_tcpl_accept_empty_eagain`: `CHECK(tcpl_accept(lfd, &peer) == -11)` on a fresh listener.
  - `test_tcpl_shutdown_wr_sends_fin`: after `tcpl_shutdown_wr(afd) == 1`, the client's `tcpc_recv` returns 0; the client→server direction still delivers.
- [ ] **Step 2: Run** `nix develop -c just test-fast`. Expected: compile FAIL (`tcpl_open` undeclared).
- [ ] **Step 3: Implement.** Define IPPROTO_TCP 6 and TCP_NODELAY 1 as named `#define`s in tcpl.c. Run the `syscall-docs` skill.
- [ ] **Step 4: Verify.** `grep -rn '__asm__\|__builtin_ia32' src/ | grep -v common/arch/` and `grep -rn 'syscall[1-6](\|SYS_[a-z]' src/ | grep -v common/arch/` both empty. Wire run.c; Gate G.
- [ ] **Step 5: Commit** `feat(tcp): listen/accept4/shutdown wrappers and a TCP listener`

### Task 2: `qxsrv` skeleton and srvrun poll integration

**Files:**
- Create: `src/app/http3/server/qxsrv/qxsrv.h`, `qxsrv.c` (static instance, open, accept, slots, timers), `qxsrv_poll.c`, `qxsrv_impl.h`
- Modify: `src/app/http3/server/srvrun/srvrun.h` (opt members), `srvrun_impl_cfg.h` (`qxsrv* qx;` with a `views:` entry), `srvrun_pin.c` (`srvrun_listen_all` opens the listener; `wired_srvrun_serve_env` refuses invalid combinations), `srvrun_polling.c`, `srvrun_recv.c`
- Create: `tests/app/qxsrv_fixture.h` (one static fixture: srvrun env with `qmux_port`, loopback client helpers)
- Test: `tests/app/qxsrv_test.c` (`test_qxsrv()`)

**Interfaces:**
- Consumes: Task 1 `tcpl_*`.
- Produces:
  - `wired_srvrun_opt` members:
    - `u16 qmux_port;` (0 = no TCP side)
    - `u16 qmux_pending_max;` (0 → 32; values above `QXSRV_MAX_CONNS / 2` are clamped)
    - `u32 qmux_hs_timeout_ms;` (0 → 10000)
    - `u32 qmux_tp_timeout_ms;` (0 → 10000)
  - Refusals: `wired_srvrun_serve_env` logs and returns **0** (srvrun's refusal convention) when `qmux_port` is set and
    - a qxsrv is already active in this process — a CONCURRENT run; a finished run has already called `qxsrv_stop` — or
    - `busy_poll` or the XDP driver is on (poll(2) is never called there).

    **`qmux_port` with srvthreads is unsupported.** Every env after the first would refuse its whole run, so apps pass `qmux_port` to a single-env run only; state this in the `qmux_port` doc comment. Fork-based `wired_srvworkers_run` children fail `tcpl_open` (no SO_REUSEPORT) and return 0 the same way. moqt_chat is single-process by design (main.c:17-21).
  - `void qxsrv_stop(qxsrv* q);` — closes the listener and every slot, clears `pending`, and makes `qxsrv_active()` return 0. `wired_srvrun_serve_env` calls it on EVERY return path (each refusal after `qxsrv_start`, a listen failure, and the normal loop exit next to `srvrun_close_listen`), so the port is free for a later run in the same process, as the serve_env doc promises. The shared test fixture calls `qxsrv_stop` between tests.
  - Constants:
    - `#define QXSRV_MAX_CONNS 64` (one slot per moqt_chat peer, well above its room sizes)
    - `QXSRV_PENDING_DEFAULT 32`
    - `QXSRV_HS_TIMEOUT_MS 10000`
    - `QXSRV_TP_TIMEOUT_MS 10000`
    - `QXSRV_DRAIN_MS 3000`
  - `typedef enum { QXSRV_FREE = 0, QXSRV_TLS, QXSRV_QMUX, QXSRV_WS_HEAD, QXSRV_WS, QXSRV_H3, QXSRV_DRAIN } qxsrv_phase;`
  - `typedef struct qxsrv_conn qxsrv_conn;` (fd, phase, accepted_ms, deadline_ms, `int pending`; grows in later tasks)
  - `typedef struct qxsrv qxsrv;` (lfd, conns[], pending, pending_max, timeouts)
  - Storage: one static `qxsrv g_qxsrv` in qxsrv.c (not in `wired_srvrun_env`, so `wired_srvrun_env_size()` does not grow for apps without QMux); `_Static_assert(sizeof(qxsrv) <= (32u << 20), ...)`.
  - `qxsrv* qxsrv_active(void);` → 0 when no TCP side is running.
  - `qxsrv* qxsrv_start(const srvrun_cfg* cfg, const wired_srvrun_opt* opt);` → 0 when refused or the bind fails.
  - `usz qxsrv_poll_set(const qxsrv* q, i64* fds, u16* events, usz cap);` (listener only here; Task 12 adds connection fds with POLLIN, plus POLLOUT when output is pending)
  - `void qxsrv_step(qxsrv* q, const srvrun_cfg* cfg, u64 now_ms);` (accept loop + timers)
  - `u64 qxsrv_next_deadline_ms(const qxsrv* q);` (0 = none)
  - `void qxsrv_close_all(qxsrv* q);`
  - qxsrv_impl.h notes the two-way dependency: qxsrv reads `srvrun_cfg` (srvrun-internal), and srvrun holds `cfg->qx`.
  - srvrun: when `cfg->qx` is set, the wait polls UDP fds + `qxsrv_poll_set` in one `wired_arch_poll` (timeout = min(SRVRUN_PTO_MS, next qx deadline)). The single-socket blocking `recvmmsg` path is never taken (`srvrun_recv_blocks_unbounded` and `srvrun_wait_unbounded` treat `qx` as "more than one fd"), and `qxsrv_step` runs every step.

- [ ] **Step 1: Write the failing tests** (all on the shared fixture).
  - `test_qxsrv_accept_counts_pending`: two clients connect → after one step `pending == 2`, two slots in `QXSRV_TLS`.
  - `test_qxsrv_pending_cap_closes_at_accept`: `qmux_pending_max = 2`, a third client reads EOF after the step, `pending == 2`.
  - `test_qxsrv_pending_clamped`: `qmux_pending_max = 100` → effective bound `QXSRV_MAX_CONNS / 2`.
  - `test_qxsrv_handshake_timeout_closes`: step at `t0 + QXSRV_HS_TIMEOUT_MS + 1` → client EOF, slot `QXSRV_FREE`, `pending == 0`.
  - `test_qxsrv_tcp_served_while_udp_idle` (Review Focus 4), deterministic with no alarm:
    - with `cfg->qx` set and no UDP traffic, `CHECK(srvrun_recv_blocks_unbounded(cfg, st) == 0)`;
    - a client connects, and one `srvrun_step` leaves the slot in `QXSRV_TLS`.
  - `test_qxsrv_udp_served_with_idle_tcp` (Review Focus 4): 64 idle TCP clients; a QUIC Initial is sent from a client UDP socket; after one `srvrun_step` the server's answer is readable on that UDP socket.
  - `test_qxsrv_refused_second_env`: a second `wired_srvrun_serve_env` with `qmux_port` while one is active (concurrent) → returns 0 without binding.
  - `test_qxsrv_restart_after_run_returns`: `qxsrv_start` → `qxsrv_stop` → `qxsrv_start` on the same port succeeds, and `qxsrv_active()` is 0 between the two runs.
  - `test_qxsrv_refused_busy_poll`: `qmux_port` + `busy_poll` → returns 0.
- [ ] **Step 2: Run** `nix develop -c just test-fast`. Expected: FAIL (qxsrv undeclared).
- [ ] **Step 3: Implement.** The accepted fd is not read yet; Task 12 adds the read path.
- [ ] **Step 4:** Wire run.c; check gen_shards for the new stem; Gate G + `just py-check`.
- [ ] **Step 5: Commit** `feat(qxsrv): TCP listener slots, pending bound and handshake timer in the srvrun loop`

### Task 3: `sdrv` TCP mode and shared KeyUpdate derivation

**Files:**
- Create: `src/tls/handshake/core/sdrv/sdrv_tcp.c`, `src/tls/record/tlsrec_ku.c`
- Modify:
  - `sdrv.h` (members `int tcp; const char* alpn_absent;`, setters, `#define SDRV_FLIGHT_MAX 16384` hoisted from `SRVBOOT_HS_FLIGHT_MAX`, whose uses in `srvboot_impl.h`/`srvboot_seal.c` switch to it — no alias)
  - the sdrv CH checks (require-TP, reject-nonempty-sid, h3 pick, `sdrv_take_client_sid`, PSK/ticket path, HRR arm)
  - the EE builder (no TP ext in TCP mode; no ALPN ext when ALPN was absent)
  - `src/tls/record/tlsrec.h`
  - `src/tls/handshake/roles/tcpclient/tlsc_post.c` (use `tlsrec_ku_next`)
  - `fuzz/fuzz_tlsc.c` (add `tlsrec_ku.c`)
  - `fuzz/fuzz_onertt.c` (add `sdrv_tcp.c`)
- Test: `tests/tls/sdrv_tcp_test.c` (`test_sdrv_tcp()`)

**Interfaces:**
- Produces:
  - `void sdrv_set_tcp(sdrv* s, int on);` — TCP mode:
    - quic_transport_parameters (0x39) is not required, ignored when present, and never sent.
    - A non-empty legacy_session_id is accepted, and its BYTES are copied into `client_sid` (today only the length is recorded) and echoed (RFC 8446 4.1.3).
    - ALPN comes only from `raw_alpns`, never h3/hq. No match → alert 120.
    - The cipher suite must include 0x1301, else alert 40.
    - Early data is forced off.
    - `pre_shared_key` is ignored: always a full handshake, no ticket issued.
    - HRR stays enabled: a CH without an x25519 share gets an HRR via `sdrv_build_hrr`.
  - `void sdrv_set_alpn_absent(sdrv* s, const char* tok);` — the token assumed when the CH carries no ALPN extension (0 = alert 120). The EE then carries no ALPN.
  - `void tlsrec_ku_next(tlsrec_dir* d, u8 secret[32]);` — RFC 8446 7.2 "traffic upd" (moved verbatim from `tlsc_ku_next`).

- [ ] **Step 1: Write the failing tests.** Build ClientHellos with `tests/tls/ch_groups.h` / `clienthello_test.c` helpers; hoist any helper you need into `ch_groups.h`.
  - `test_sdrv_tcp_accepts_ch_without_tp`: CH with ALPN `moqt-22qx` and no 0x39 → accepted, `sdrv_last_error == 0`, token `moqt-22qx`.
  - `test_sdrv_quic_still_requires_tp`: TCP mode off → `0x0100 | 109`.
  - `test_sdrv_tcp_ignores_quic_tp_ext`: CH with 0x39 → accepted; the built EE has no 0x39.
  - `test_sdrv_tcp_echoes_session_id`: 32 distinct sid bytes → `client_sid[0..31]` equals them, and the ServerHello echo equals them.
  - `test_sdrv_tcp_never_selects_h3`: raw_alpns `"h3qx-02"`, offer `h3` only → `0x0100 | 120`.
  - `test_sdrv_tcp_never_selects_bare_h3qx`: offer `h3qx` → 120.
  - `test_sdrv_tcp_alpn_absent_default`: `sdrv_set_alpn_absent(s, "http/1.1")` + CH without ALPN → token `http/1.1`, no ALPN in EE.
  - `test_sdrv_tcp_alpn_absent_refused`: no default + CH without ALPN → 120.
  - `test_sdrv_tcp_requires_aes128gcm`: offer 0x1302 only → `0x0100 | 40`.
  - `test_sdrv_tcp_ignores_psk`: CH with a valid ticket from the same ticket key (the QUIC path's) → `psk_accepted == 0`, full handshake.
  - `test_sdrv_tcp_hrr_on_p256_only`: CH with only a P-256 share → `sdrv_hrr_pending == 1`; `sdrv_build_hrr` output is an HRR.
  - `test_sdrv_tcp_chrome_shape_ch` (Review Focus 1): GREASE values; 32-byte sid; key_share [0x11ec (1216 B), x25519]; supported_groups 0x11ec first; ALPN `http/1.1`; raw_alpns `"moqt-22qx http/1.1"` → accepted, `group == 0x001d`, `hrr_needed == 0`.
  - The existing `tests/tls/tlsc_test.c` KeyUpdate tests stay green.
- [ ] **Step 2: Run.** Expected: FAIL (`sdrv_set_tcp` undeclared).
- [ ] **Step 3: Implement.** Keep each sdrv check a one-branch predicate on `s->tcp`.
- [ ] **Step 4:** Wire run.c; Gate G + `just fuzz-smoke`.
- [ ] **Step 5: Commit**
  - `refactor(tls): share the KeyUpdate next-secret derivation (RFC 8446 7.2)`
  - `refactor(tls): hoist the server flight capacity into sdrv`
  - `feat(sdrv): TLS-over-TCP mode without QUIC transport parameters (RFC 8446 4.1.3)`

### Task 4: Configurable ALPN in the TCP TLS client (`tlsc`)

**Files:**
- Create: `src/tls/handshake/roles/tcpclient/tlsc_alpn.c`
- Modify: `tlsc.h` (cfg member), `tlsc_flight.c` (ClientHello ALPN ext), `tlsc_ee.c` (`tlsc_alpn_ok` → accept one of the offered values; absent still accepted as today), `tlsc_impl.h`
- Create: `tests/tls/tlss_fixture.h` (hoist the PKI/trust/cert statics `tlsc_test.c` uses, and an in-memory client↔server pump stub for Task 5)
- Modify: `tests/tls/tlsc_test.c` (include `tlss_fixture.h` and drop the hoisted statics)
- Test: `tests/tls/tlsc_alpn_test.c` (`test_tlsc_alpn()`)

**Interfaces:**
- Produces:
  - `tlsc_cfg` gains `wired_span alpn;` — the RFC 7301 ProtocolNameList body (length-prefixed names). An empty span means the default `08 "http/1.1"`. View: `alpn=caller`.
  - `wired_span tlsc_alpn(const tlsc* c);` — the server-selected protocol (empty when none).
  - https callers (`src/app/https/client/https_io.c`) are unchanged and keep the `http/1.1` default.

- [ ] **Step 1: Write the failing tests.**
  - `test_tlsc_alpn_default_on_wire`: cfg without alpn → the CH ALPN ext data is `00 09 08 68 74 74 70 2f 31 2e 31`.
  - `test_tlsc_alpn_custom_on_wire`: alpn `09 "moqt-22qx"` → the CH ALPN list equals it.
  - `test_tlsc_alpn_reply_must_be_offered`: offered `moqt-22qx`, EE selects `http/1.1` → TLSC_ERR, alert 47.
  - `test_tlsc_alpn_reply_accepted`: EE selects `moqt-22qx` → handshake continues; `tlsc_alpn == "moqt-22qx"`.
  - The existing `tlsc_test.c` OpenSSL goldens stay green (default unchanged).
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Wire run.c; Gate G + `just fuzz-smoke` (fuzz_tlsc) + `just py-check` (view entry).
- [ ] **Step 5: Commit** `feat(tlsc): caller-chosen ALPN offer list (RFC 7301 3.1)`

### Task 5: `tlss` — TLS 1.3 server handshake over records

**Files:**
- Create: `src/tls/handshake/roles/tcpserver/tlss.h`, `tlss.c`, `tlss_hs.c` (CH → [HRR] → SH/CCS/flight records), `tlss_fin.c` (client Finished, application keys), `tlss_rec.c` (deframe/open/seal, size limits, alert out), `tlss_impl.h`
- Modify: `docs/features/rfc8446.md` (move the TLS-over-TCP rows out of 対象外 as `[~]` with evidence; they flip in Task 21), `tests/tls/tlss_fixture.h` (real tlsc↔tlss pump)
- Test: `tests/tls/tlss_test.c` (`test_tlss()`)

**Interfaces:**
- Consumes: Task 3 (`sdrv_set_tcp`, `sdrv_set_alpn_absent`, `SDRV_FLIGHT_MAX`); Task 4 (`tlsc_cfg.alpn`); `tlsrec_*`.
- Key path. This is NOT the QUIC path: never call `srvfin_complete`, never use the QUIC `keyset`, never call `keysched_advance_handshake` (it uses the QUIC label prefix).
  - Handshake secrets: `c_hs`/`s_hs` = `tls_derive_secret(<sdrv_handshake_secret>, "c hs traffic"/"s hs traffic", transcript CH..SH)`, as `server_srv_verify_finished` does (server_srv.c:98-115). Feed them to `tlsrec_keys`.
  - After an HRR, the raw transcript starts with `message_hash(Hash(CH1))` in place of CH1, followed by HRR, CH2, SH… (RFC 8446 4.4.1). Follow `wired_server_build_hrr` (server.c:156-200) and `sdrv_hrr.c:48-55`.
  - Application secrets: `keysched_advance_master`, then `keysched_client_ap_secret` / `keysched_server_ap_secret`, then `tlsrec_keys`.
  - Client Finished: verified with `srvfin_verify_client_finished_suite`.
  - Transcript buffer: `WIRED_SERVER_TRANSCRIPT_MAX`. Flight buffer: `SDRV_FLIGHT_MAX`.
- Produces (mirror of `tlsc.h`):
  - `#define TLSS_ERR (-1)`, `TLSS_HANDSHAKE 0`, `TLSS_OPEN 1`, `TLSS_CLOSED 2`; `#define TLSS_RX_CAP (TLSREC_HDR + TLSREC_CT_MAX)`.
  - `typedef struct { const sdrv_init_in* id; const char* alpns; const char* alpn_absent; const char* keylog_path; } tlss_cfg;` (`views: id=caller, alpns=caller, alpn_absent=caller, keylog_path=caller`)
  - `void tlss_init(tlss* t, const tlss_cfg* cfg);` (seeds from `wired_arch_getrandom`)
  - `int tlss_init_seeded(tlss* t, const tlss_cfg* cfg, const u8 seed[64]);` — declared in `tlss_impl.h` only, mirroring `tlsc_start_seeded` in `tlsc_impl.h`. Used by tests and the capture harness. ServerHello.random = seed[0..31], x25519 scalar = seed[32..63].
  - `wired_mspan tlss_room(tlss* t);`
  - `int tlss_take(tlss* t, usz n, wired_obuf* out, wired_obuf* app);` → TLSS_*.
  - `usz tlss_seal(tlss* t, wired_span pt, wired_obuf* out);` — records ≤ 2^14, allowed once the server Finished is sent.
  - `usz tlss_close(tlss* t, wired_obuf* out);` (close_notify), `usz tlss_alert(tlss* t, u8 desc, wired_obuf* out);`
  - `wired_span tlss_alpn(const tlss* t);`, `u8 tlss_last_alert(const tlss* t);`
  - CCS: one dummy CCS after the first server handshake record (HRR or SH) when the sid is non-empty, never twice.

- [ ] **Step 1: Write the failing tests** (pump in `tlss_fixture.h`).
  - `test_tlss_tlsc_handshake_loopback`: client alpn `moqt-22qx` → both OPEN; `tlss_alpn == "moqt-22qx"`; `"hello"` round-trips both ways.
  - `test_tlss_alpn_absent_alert120`: the RFC 8448 3 ClientHello (no ALPN) as one plaintext record with no `alpn_absent` → TLSS_ERR, out `15 03 03 00 02 02 78`.
  - `test_tlss_alpn_absent_http11`: same CH with `alpn_absent = "http/1.1"` → the flight is produced; `tlss_alpn == "http/1.1"`.
  - `test_tlss_ccs_dummy_after_sh_when_sid`: 32-byte sid → record types 22, 20 (`01`), 23…
  - `test_tlss_no_ccs_without_sid`.
  - `test_tlss_hrr_then_open`: CH with only a P-256 share (+ 32-byte sid) → HRR record, one CCS; CH2 with x25519 → OPEN; no second CCS.
  - `test_tlss_ct_record_overflow_before_buffer`: header `17 03 03 41 01` → alert 22; `rx_len` never exceeded the header.
  - `test_tlss_plain_record_overflow`: `16 03 01 40 01` → alert 22.
  - `test_tlss_bad_mac_alert20`: a flipped byte in the client Finished record → alert 20.
  - `test_tlss_decode_error_on_garbage_ch`: a CH length past its end → alert 50.
  - `test_tlss_server_appdata_before_client_fin`: after the flight, `tlss_seal("x") > 0` while TLSS_HANDSHAKE.
  - `test_tlss_split_records_any_boundary`: the client flight fed one byte per call → same result.
  - `test_tlss_hs_message_split_across_records`: the client Finished split over two handshake records → reassembled, OPEN.
  - `test_tlss_hs_message_spans_key_change`: the plaintext CH record carries trailing bytes of a second handshake message → alert 10 (RFC 8446 5.1).
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** legacy_record_version 0x0303 out (0x0301 accepted on the first CH). Check the lengths in the 5-byte header before buffering.
- [ ] **Step 4:** Wire run.c; Gate G + `just py-check`.
- [ ] **Step 5: Commit** `feat(tls): TLS 1.3 server over TLS records (RFC 8446 5)`, split into the rec/hs/fin commits of ≤ 50 lines each.

### Task 6: `tlss` post-handshake — KeyUpdate, CCS rules, alerts, close_notify

**Files:**
- Create: `src/tls/handshake/roles/tcpserver/tlss_post.c`
- Test: `tests/tls/tlss_post_test.c` (`test_tlss_post()`)

**Interfaces:**
- Consumes: Task 5 (`tlss_*`, `tlss_fixture.h`); Task 3 `tlsrec_ku_next`.
- Produces: no new names; the behaviors of `tlss_take`/`tlss_seal` listed below.

- [ ] **Step 1: Write the failing tests.**
  - `test_tlss_keyupdate_before_open_unexpected` → alert 10.
  - `test_tlss_keyupdate_rx_advances`: tlsc KeyUpdate(0), then app data → decrypts.
  - `test_tlss_keyupdate_requested_answers_once`: KeyUpdate(1) → exactly one KeyUpdate(0) out, under the old keys; later records under the next keys.
  - `test_tlss_keyupdate_bad_value_illegal_parameter`: request_update = 2 → alert 47.
  - `test_tlss_rekey_before_limit`: write seq `TLSREC_SEAL_LIMIT - 1` → a KeyUpdate record precedes the app record and the seq restarts.
  - `test_tlss_ccs_dropped_during_hs`: `14 03 03 00 01 01` between CH and client Finished → ignored.
  - `test_tlss_ccs_after_fin_unexpected`, `test_tlss_ccs_value2_unexpected`, `test_tlss_ccs_before_ch_unexpected` → alert 10.
  - `test_tlss_close_notify_then_ignore`: → TLSS_CLOSED; a later valid app record yields nothing.
  - `test_tlss_fatal_alert_terminates`, `test_tlss_unknown_alert_terminates` → TLSS_ERR, out empty.
  - `test_tlss_empty_handshake_record_unexpected`, `test_tlss_all_zero_inner_unexpected`, `test_tlss_unknown_content_type_unexpected` → alert 10.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Wire run.c; Gate G.
- [ ] **Step 5: Commit** `feat(tls): KeyUpdate, change_cipher_spec and alert handling over TCP (RFC 8446 4.6.3, D.4, 6)`

### Task 7: QMux record codec and frame-type classifier

**Files:**
- Create: `src/transport/qmux/rec/qxrec.{h,c}`, `src/transport/qmux/frame/qxfr.{h,c}`, `fuzz/fuzz_qxrec.c`
- Create: docs/ubiquitous rows for QMux terms (QMux, record → レコード per the glossary rules); `docs/features/draft-ietf-quic-qmux.md` skeleton. In-scope rows start `[ ]`; the Appendix B rows go under 対象外/参考情報. Register stem `QMUX` in FORMAT.md 2.1 and add the README row; run `yomiyasu`.
- Test: `tests/transport/qxrec_test.c` (`test_qxrec()`), `tests/transport/qxfr_test.c` (`test_qxfr()`)

**Interfaces:**
- Consumes: `varint_*`.
- Produces:
  - Record sizes:
    - `#define QXREC_DEFAULT_SIZE 16382u` (qmux-02 5.2)
    - `#define QXREC_MAX 16382u` (own advertised limit: one record plus its Size fits one 2^14 TLS plaintext record)
    - `#define QXREC_BUF (QXREC_MAX + 8)`
  - `typedef int (*qxrec_on_rec)(void* ctx, wired_span frames);` (0 stops)
  - `typedef struct { u8 buf[QXREC_BUF]; usz have; u64 size; int size_known; u64 limit; u64 empty; } qxrec_rx;`
  - `void qxrec_rx_init(qxrec_rx* r, u64 own_max);`
  - `int qxrec_feed(qxrec_rx* r, wired_span in, qxrec_on_rec cb, void* ctx);` → 1 ok; 0 means Size > own limit (FRAME_ENCODING_ERROR) or the callback stopped. Size 0 increments `empty`.
  - `usz qxrec_put(wired_obuf* out, wired_span frames, u64 peer_max);` → 0 when `frames.n > peer_max` or there is no room.
  - Codepoints, with a doc comment tying them to draft-ietf-quic-qmux-02 13: `#define QXFR_TYPE_TP 0x3f5153300d0a0d0aULL`, `QXFR_TYPE_PING_REQ 0x348c67529ef8c7bdULL`, `QXFR_TYPE_PING_RESP 0x348c67529ef8c7beULL`.
  - `typedef enum { QXFR_OK = 0, QXFR_FORBIDDEN, QXFR_UNKNOWN, QXFR_UNNEG_DGRAM, QXFR_NONMINIMAL, QXFR_TRUNC } qxfr_class;`
  - `typedef struct { int datagram; int reset_stream_at; } qxfr_ext;`
  - `qxfr_class qxfr_type(wired_span rec, usz off, const qxfr_ext* ext, u64* type, usz* type_len);`
  - `u64 qxfr_error(qxfr_class k);` → 0x07 for FORBIDDEN/UNKNOWN/TRUNC; 0x0a for UNNEG_DGRAM/NONMINIMAL.

- [ ] **Step 1: Write the failing tests.**
  - `test_qxrec_put_size_prefix`: frames `01 02 03` → `03 01 02 03`.
  - `test_qxrec_split_any_boundary`: two records fed one byte at a time → two callbacks with exact spans.
  - `test_qxrec_many_records_one_feed`: three records in one feed → three callbacks in order.
  - `test_qxrec_size_zero_noop`: `00` → no callback, `empty == 1`.
  - `test_qxrec_oversize_rejected_before_buffer`: `7f ff` → 0, `have == 0`.
  - `test_qxrec_put_refuses_over_peer_max`: 16383 → 0; 16382 → 16384 bytes.
  - `test_qxfr_codepoints_on_wire`: TP == `ff 51 53 30 0d 0a 0d 0a`; PING_REQ == `f4 8c 67 52 9e f8 c7 bd`; PING_RESP ends `be`.
  - `test_qxfr_forbidden_types`: 0x01, 0x02, 0x03, 0x06, 0x07, 0x18, 0x19, 0x1a, 0x1b, 0x1e → FORBIDDEN.
  - `test_qxfr_permitted`: 0x00, 0x04, 0x05, 0x08..0x17, 0x1c, 0x1d, TP, both PINGs → OK.
  - `test_qxfr_ext_gated`: 0x30/0x31 without datagram → UNNEG_DGRAM; 0x24 without reset_stream_at → UNKNOWN; both enabled → OK.
  - `test_qxfr_nonminimal_type`: `40 08` → NONMINIMAL; 0x21 → UNKNOWN.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** `fuzz_qxrec.c` runs `qxrec_feed` with a callback that walks `qxfr_type`.
- [ ] **Step 4:** Wire run.c; Gate G + `just fuzz-smoke` + `python3 scripts/check_features.py`.
- [ ] **Step 5: Commit** `feat(qmux): record codec and frame-type rules (draft-ietf-quic-qmux-02 3.2, 4)`, `docs(features): draft-ietf-quic-qmux ledger skeleton`

### Task 8: QX_TRANSPORT_PARAMETERS and QX_PING codecs

**Files:**
- Create: `src/transport/qmux/tp/qxtp.{h,c}`, `src/transport/qmux/frame/qxping.c` (declared in `qxfr.h`)
- Test: `tests/transport/qxtp_test.c` (`test_qxtp()`)

**Interfaces:**
- Consumes: `tparam_put_int`/`tparam_get_int`, Task 7.
- Produces:
  - `#define QXTP_ID_MAX_RECORD 0x0571c59429cd0845ULL`
  - `typedef struct { u64 max_idle_timeout_ms, initial_max_data, initial_max_stream_data_bidi_local, initial_max_stream_data_bidi_remote, initial_max_stream_data_uni, initial_max_streams_bidi, initial_max_streams_uni, max_record_size, max_datagram_frame_size; int reset_stream_at; } qxtp;`
  - `usz qxtp_put_frame(wired_obuf* out, const qxtp* tp);` — params 0x01, 0x04..0x09, max_record_size, 0x20 when non-zero, and 0x1d (empty) when set.
  - `u64 qxtp_take(wired_span params, qxtp* tp);` → 0, or 0x08.
  - `usz qxping_put(wired_obuf* out, int response, u64 seq);`, `int qxping_get(wired_span rec, usz* off, int* response, u64* seq);`

- [ ] **Step 1: Write the failing tests.**
  - `test_qxtp_roundtrip`: the Global Constraints values + record 16382 + dgram 16382 + reset_stream_at round-trip.
  - `test_qxtp_frame_prefix`: begins `ff 51 53 30 0d 0a 0d 0a`, and Length equals the remaining bytes.
  - `test_qxtp_max_record_id_on_wire`: the param id encodes as `c5 71 c5 94 29 cd 08 45`.
  - `test_qxtp_forbidden_params`: 0x00, 0x02, 0x03, 0x0a..0x10 → 0x08.
  - `test_qxtp_duplicate_param` → 0x08. `test_qxtp_record_size_below_min`: 16381 → 0x08; absent → 16382.
  - `test_qxtp_reset_stream_at_nonempty` → 0x08. `test_qxtp_streams_over_2p60` → 0x08. `test_qxtp_bad_varint_len` → 0x08.
  - `test_qxtp_reserved_and_unknown_ignored`: ids 27, 0x11, 0x2ab2 → 0.
  - `test_qxtp_absent_defaults`: empty params → credits 0, streams 0, idle 0.
  - `test_qxping_roundtrip`: `(0, 5)` and `(1, 2^62-1)` round-trip; a truncated seq → 0.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Wire run.c; Gate G.
- [ ] **Step 5: Commit** `feat(qmux): QX_TRANSPORT_PARAMETERS and QX_PING codecs (draft-ietf-quic-qmux-02 4.2, 4.3, 5)`

### Task 9: `qxconn` lifecycle — first frame, PING, idle, close, monitor

**Files:**
- Create: `src/transport/qmux/conn/qxconn.h`, `qxconn.c`, `qxconn_close.c`, `qxconn_ping.c`, `qxconn_impl.h`; `src/transport/qmux/mon/qxmon.{h,c}`
- Create: the `qxct_pump` helper in `tests/transport/qxconn_fixture.h`
- Test: `tests/transport/qxconn_test.c` (`test_qxconn()`), `tests/transport/qxmon_test.c` (`test_qxmon()`)

**Interfaces:**
- Consumes: Tasks 7-8; `frame_get_conn_close`/`frame_put_conn_close`.
- Produces:
  - `typedef struct { void (*on_stream)(void* ctx, u64 sid, wired_span data, int fin); void (*on_reset)(void* ctx, u64 sid, u64 code); void (*on_stop)(void* ctx, u64 sid, u64 code); void (*on_datagram)(void* ctx, wired_span data); void (*on_ready)(void* ctx); void (*on_close)(void* ctx, int cause, u64 code, wired_span reason); } qxconn_ev;`
  - `enum { QXCONN_CAUSE_IDLE = 1, QXCONN_CAUSE_PEER_CLOSE, QXCONN_CAUSE_ERROR, QXCONN_CAUSE_LOCAL, QXCONN_CAUSE_ABRUPT };`
  - `enum { QXCONN_ST_WAIT_TP = 0, QXCONN_ST_OPEN, QXCONN_ST_CLOSING, QXCONN_ST_CLOSED };`
  - `void qxconn_init(qxconn* c, int is_server, const qxtp* local, const qxconn_ev* ev, void* ctx, u64 now_ms, u64 tp_timeout_ms);`
  - `int qxconn_start(qxconn* c, wired_obuf* out);` — the first record carries QX_TRANSPORT_PARAMETERS only.
  - `int qxconn_on_record(qxconn* c, wired_span frames, wired_obuf* out, u64 now_ms);` → 1 open; 0 closing/closed (out may hold one CONNECTION_CLOSE record).
  - `void qxconn_on_written(qxconn* c, u64 now_ms);`
  - `int qxconn_tick(qxconn* c, wired_obuf* out, u64 now_ms);` → returns 0 and sets CLOSED with cause IDLE when the idle timer fires (no frames written).
  - `int qxconn_close(qxconn* c, u64 app_code, wired_span reason, wired_obuf* out);` (frame 0x1d)
  - `void qxconn_abort(qxconn* c);`
  - `int qxconn_ping(qxconn* c, wired_obuf* out);`, `u64 qxconn_idle_ms(const qxconn* c);`, `int qxconn_state(const qxconn* c);`
  - `void qxconn_set_ws(qxconn* c);` (QMux over WebSocket: PADDING before the peer's TP is accepted — a deliberate deviation, binding only)
  - qxmon:
    - thresholds: `#define QXMON_SMALL_REC_BYTES 16`, `QXMON_SMALL_REC_PER_S 1000`, `QXMON_PADDING_PER_S 65536`, `QXMON_PING_PER_10S 100`, `QXMON_TINY_CREDIT_BYTES 1024`, `QXMON_TINY_CREDIT_PER_S 1000`
    - `int qxmon_record(qxmon* m, usz size, u64 now_ms);`, `int qxmon_padding(qxmon* m, usz n, u64 now_ms);`, `int qxmon_ping(qxmon* m, u64 now_ms);`, `int qxmon_credit(qxmon* m, u64 increment, u64 now_ms);` (0 = exceeded)

- [ ] **Step 1: Write the failing tests.**
  - `test_qxconn_start_emits_tp_first`: one record whose frames begin `ff 51 53 30 0d 0a 0d 0a`; a second `qxconn_start` writes nothing.
  - `test_qxconn_first_frame_not_tp_closes`: `00` + TP → CONNECTION_CLOSE 0x1c, code 0x0a, frame type 0x00.
  - `test_qxconn_second_tp_closes_pv` → 0x0a. `test_qxconn_tp_len_past_record_fee` → 0x07. `test_qxconn_tp_timeout_pv` → 0x0a.
  - `test_qxconn_ping_echo` (5 → 5). `test_qxconn_ping_coalesce`: 1, 2, 3 → one response with 3.
  - `test_qxconn_ping_resp_unsolicited_pv`, `test_qxconn_ping_resp_above_sent_pv`, `test_qxconn_ping_req_nonincreasing_pv` → 0x0a.
  - `test_qxconn_ping_seq_increasing`: seq 0 then 1.
  - `test_qxconn_idle_min_of_both`: 30000/10000 → 10000; peer 0 → 30000; both 0 → 0.
  - `test_qxconn_idle_restart_on_record_and_write`: record at t, `on_written` at t+9000 → alive at t+15000; at t+19001 `on_close(IDLE)`, out empty.
  - `test_qxconn_close_app_code`: `qxconn_close(2, "bye")` → frame 0x1d, code 2, reason "bye"; later records → no callbacks.
  - `test_qxconn_peer_close_answered_once`: exactly one CONNECTION_CLOSE out; a second peer close → nothing.
  - `test_qxconn_abort_no_output`.
  - `test_qxconn_monitor_small_records_closes`: 1001 one-byte PADDING records within 1 s → 0x0a.
  - `test_qxconn_ws_padding_before_tp_ok`.
  - `test_qxmon_windows`: each threshold passes at exactly the limit, fails at limit + 1, and resets after its window.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Frame dispatch goes through a table indexed by the classified type.
- [ ] **Step 4:** Wire run.c; Gate G.
- [ ] **Step 5: Commit** `feat(qmux): connection lifecycle, QX_PING and close sequence (draft-ietf-quic-qmux-02 4.2, 4.3, 7)`, `feat(qmux): abuse monitor thresholds (draft-ietf-quic-qmux-02 12.2)`

### Task 10: `qxconn` streams and flow control

**Files:**
- Create: `src/transport/qmux/conn/qxconn_stream.c`, `qxconn_fc.c`
- Test: `tests/transport/qxconn_stream_test.c` (`test_qxconn_stream()`)

**Interfaces:**
- Consumes: Task 9; `frame_get_stream`/`frame_put_stream`, `reset_stream_*`, `stop_sending_*`, `max_*`/`*_blocked` codecs.
- Produces:
  - `#define QXCONN_MAX_STREAMS 256` (100 bidi + 100 uni peer streams, plus our own)
  - `i64 qxconn_open(qxconn* c, int bidi);` → -1 before the peer's TP or without stream credit.
  - `int qxconn_send(qxconn* c, u64 sid, wired_span data, int fin, wired_obuf* out);` → 1 written (records ≤ peer max_record_size, contiguous offsets); 0 refused, all-or-nothing (credit or out room). A refusal for credit emits one DATA_BLOCKED/STREAM_DATA_BLOCKED per limit value.
  - `int qxconn_reset(qxconn* c, u64 sid, u64 code, u64 reliable_size, wired_obuf* out);` (RESET_STREAM in this task; RESET_STREAM_AT in Task 11)
  - `int qxconn_stop(qxconn* c, u64 sid, u64 code, wired_obuf* out);`, `int qxconn_hold(qxconn* c, u64 sid, int hold);`
  - Receive: STREAM data goes straight to `ev.on_stream` (no reassembly buffer). Credit is raised after the callback once half the window is consumed, unless the stream is held.

- [ ] **Step 1: Write the failing tests** (`qxct_pump`).
  - `test_qxconn_stream_roundtrip_bidi_uni`.
  - `test_qxconn_stream_split_by_peer_record_max` (Review Focus 5): 65 536 bytes with peer max 16382 → every record Size ≤ 16382; in order; one FIN.
  - `test_qxconn_offset_gap_pv` (0x0a). `test_qxconn_offset_overflow_fee` (2^62-2 + 2 → 0x07).
  - `test_qxconn_stream_limit_error` (0x04), `test_qxconn_flow_control_error` (0x03), `test_qxconn_final_size_error` (0x06).
  - `test_qxconn_wrong_direction_stream_state`: STREAM on the server's own uni id 3 → 0x05.
  - `test_qxconn_open_implicit_lower`: peer bidi 8 → 0 and 4 count as opened. `test_qxconn_no_open_before_peer_tp` → -1.
  - `test_qxconn_send_refused_then_blocked_once`: credit 10, send 11 → 0 and one STREAM_DATA_BLOCKED(10); a second refusal → no frame.
  - `test_qxconn_max_stream_data_after_delivery`. `test_qxconn_hold_stops_credit`.
  - `test_qxconn_stop_sending_answers_reset`: STOP_SENDING(9) → RESET_STREAM code 9.
  - `test_qxconn_never_reading_app_no_growth` (Review Focus 5): held stream, a callback that drops data; the peer sends until refused → delivered bytes == the initial credit, no MAX_STREAM_DATA emitted, no CONNECTION_CLOSE.
  - `test_qxconn_late_stream_after_reset_ignored` (Review Focus 5): RESET_STREAM final 100, then STREAM offset 50 len 10 → no callback, no error.
  - `test_qxconn_no_ack_frames_sent`: scan all output frames — none of 0x01-0x03, 0x06, 0x07, 0x18-0x1b, 0x1e.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Wire run.c; Gate G.
- [ ] **Step 5: Commit** `feat(qmux): streams in offset order (draft-ietf-quic-qmux-02 4.1; RFC 9000 19.8)`, `feat(qmux): flow control (RFC 9000 4)`

### Task 11: `qxconn` DATAGRAM and RESET_STREAM_AT

**Files:**
- Create: `src/transport/qmux/conn/qxconn_dg.c`, `qxconn_rsa.c`
- Test: `tests/transport/qxconn_ext_test.c` (`test_qxconn_ext()`)

**Interfaces:**
- Consumes: Task 10; `datagram_encode`/`datagram_decode`, `reset_stream_at_*`.
- Produces:
  - `int qxconn_send_dgram(qxconn* c, wired_span payload, wired_obuf* out);` (1/0), `usz qxconn_dgram_max(const qxconn* c);`
  - `qxconn_reset` with `reliable_size > 0` sends RESET_STREAM_AT when it was negotiated, and never a larger reliable size later.

- [ ] **Step 1: Write the failing tests.**
  - `test_qxconn_dgram_roundtrip`, `test_qxconn_dgram_unadvertised_pv` (0x0a), `test_qxconn_dgram_oversize_pv`, `test_qxconn_dgram_max_16381`, `test_qxconn_dgram_refused_when_peer_zero`.
  - `test_qxconn_rsa_delivers_up_to_reliable`: 0..99 sent, reliable 60 → the app saw 60 bytes, then `on_reset`.
  - `test_qxconn_rsa_reliable_gt_final_fee` (0x07), `test_qxconn_rsa_code_change_sse` (0x05), `test_qxconn_rsa_final_change_fse` (0x06), `test_qxconn_rsa_increase_ignored`, `test_qxconn_rsa_unnegotiated_fee` (0x07), `test_qxconn_rsa_sender_never_increases`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Wire run.c; Gate G.
- [ ] **Step 5: Commit** `feat(qmux): DATAGRAM frames (RFC 9221 4)`, `feat(qmux): RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset-11 4)`

### Task 12: `qxsrv` TLS connection I/O, close/drain, idle and shutdown

**Files:**
- Create: `src/app/http3/server/qxsrv/qxsrv_conn.c` (read → tlss → qxrec → qxconn; seal → ring → write), `qxsrv_close.c` (close_notify, SHUT_WR, drain, abrupt), `qxsrv_shut.c` (process shutdown)
- Modify: `qxsrv.h` (slot: `tlss`, `qxrec_rx`, `qxconn`, `wired_wt_session sess`, ring, record-end offsets), `qxsrv_poll.c` (conn fds), `tests/app/qxsrv_fixture.h` (client = tlsc + client qxconn over loopback TCP)
- Test: `tests/app/qxsrv_conn_test.c` (`test_qxsrv_conn()`)

**Interfaces:**
- Consumes: Tasks 2, 4, 5, 6, 7-11; `tcpc_send`/`tcpc_recv` (MSG_NOSIGNAL); `tcpl_shutdown_wr`; the srvrun shutdown word (`srvrun_recv_shut.c`).
- Produces:
  - Buffer sizes:
    - `#define QXSRV_OP_MAX SRVRUN_WTSEND_BUF` — 131 072, the largest payload COPIED at call time. This mirrors srvrun's contract (srvrun.h:720-724, `wired_server_wt_open_uni`): payloads up to this size are copied; a larger payload is accepted and held as a VIEW until it has been written out. chatlive passes fragments up to `CHATLIVE_FRAG_MAX` (1 MiB).
    - `#define QXSRV_PT_BUF (QXSRV_OP_MAX + 1024)` — one shared plaintext staging buffer per process, because ops are serialized. 131 072 B = 9 records × (2 B Size + ≤ 22 B STREAM header), plus headroom.
    - `#define QXSRV_TX_BUF (2 * (QXSRV_OP_MAX + 9 * 22) + 2048)` — the per-slot ciphertext ring. One copied op is at most 9 TLS records × 22 B overhead. Twice that lets a second op land while the kernel drains, and since the ring is ≥ the largest copied op, a refused copied op always fits once the ring drains.
    - Held views: each qxconn stream slot can hold one pending view `{ptr, len, off, fin}`. Each step (and each POLLOUT) moves up to `QXSRV_OP_MAX` bytes of pending views through `QXSRV_PT_BUF` into the ring, as credit and ring space allow, in stream order. A stream holding a view refuses new sends ("busy") until the view has drained. The caller keeps the view alive until `stream_inflight` reports 0 (srvrun's contract).
    - `int qxsrv_stream_pending(const qxsrv_conn* c, u64 sid);` → 1 while a held view still has unwritten bytes, OR its last byte is still in the ring and not yet accepted by the socket; 0 after that.
    - `QXSRV_RX_BUF TLSS_RX_CAP`
    - `#define QXSRV_REC_ENDS 64` (ring offsets where a QMux record ends, for the write-side idle restart; when full, the newest replaces the oldest)
  - `void qxsrv_set_conn_ev(qxsrv* q, const qxconn_ev* ev);` — the qxconn event table new QMux slots get. Tests install a recording/echo table here; Task 13 installs the session bridge as the default.
  - `int qxsrv_owns(const wired_wt_session* s);`, `qxsrv_conn* qxsrv_conn_of(wired_wt_session* s);` (pointer inside the slot array + generation match)
  - Behaviors:
    - TLS OPEN → QMux phase, `qxconn_start`, and `pending` decrements once the peer's TP is processed.
    - EOF without close_notify, a TCP reset, or a TLS error → `qxconn_abort`.
    - Local close: qxconn CLOSING → `tlss_close` → flush → `tcpl_shutdown_wr` → `QXSRV_DRAIN` until the peer sends FIN/close_notify, or min(QXSRV_DRAIN_MS, idle) passes → close.
    - Idle expiry: `tlss_close` + SHUT_WR, no frames.
  - `void qxsrv_shutdown(qxsrv* q, u64 now_ms);` — called when the srvrun shutdown word is set:
    - close the listener (no new accepts)
    - close each QMux session with 0x1d code 0 and each WebSocket session with Close 1001 (Task 16 adds the WS half)
    - send close_notify
    - after QXSRV_DRAIN_MS, `qxsrv_close_all`. The loop exits only when qxsrv is empty or the drain has passed.
  - TLS config: `tlss_cfg.alpns` = `opt.qmux_alpns` (Task 13). In this task, tests pass `"moqt-22qx"`.

- [ ] **Step 1: Write the failing tests** (an echo `qxconn_ev` installed via `qxsrv_set_conn_ev`).
  - `test_qxsrv_conn_echo_stream`: client bidi `"abc"` → echoed back.
  - `test_qxsrv_eof_without_close_notify_abrupt`: client TCP close after OPEN → `on_close(ABRUPT)`.
  - `test_qxsrv_close_sequence`: server close → client reads CONNECTION_CLOSE, then close_notify (TLSC_CLOSED), then EOF; slot DRAIN → FREE after the client closes.
  - `test_qxsrv_drain_bounded`: client never closes → FREE at `QXSRV_DRAIN_MS + 1`.
  - `test_qxsrv_first_frame_timeout`: no client TP → 0x0a at `tp_timeout + 1`.
  - `test_qxsrv_idle_restart_on_write`: idle 10 s; the client only reads; the server sends at t=6 s and t=12 s → still open at t=15 s.
  - `test_qxsrv_idle_expiry_close_notify`: no traffic → at idle + 1 the client sees TLSC_CLOSED with no CONNECTION_CLOSE, then EOF.
  - `test_qxsrv_partial_write_resumes` (Review Focus 2): server SO_SNDBUF 4096; three `MOQRAWIO_STAGE_BUF` sends on one uni stream while the client reads 1 KiB per step; a refused send is retried next step → the client's stream equals the 196 608 input bytes.
  - `test_qxsrv_large_view_drains`: a 1 MiB payload (`CHATLIVE_FRAG_MAX`-sized) handed over as a held view on a uni stream, while the client reads 16 KiB per step:
    - `qxsrv_stream_pending == 1` after the first step;
    - a second send on that stream is refused (busy);
    - the client finally receives the 1 MiB byte-exact with one FIN;
    - `qxsrv_stream_pending == 0` only after the socket has accepted the last byte.
  - `test_qxsrv_peer_reset_mid_handshake_frees_slot` (Review Focus 3): half a ClientHello, then RST (SO_LINGER 0) → after one step FREE, `pending == 0`, process alive.
  - `test_qxsrv_established_survives_halfopen_burst`: one established QMux session; 40 clients connect and stay silent → 32 accepted as pending, 8 closed at accept, and the established echo still works.
  - `test_qxsrv_shutdown_closes_sessions`: set the shutdown word → listener closed (new connect refused); the client sees 0x1d code 0 + close_notify; after `QXSRV_DRAIN_MS` all slots are FREE.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Wire run.c; Gate G + `just py-check`.
- [ ] **Step 5: Commit** `feat(qxsrv): TLS record I/O for QMux connections`, `feat(qxsrv): close_notify, drain and idle close (draft-ietf-quic-qmux-02 7)`, `feat(qxsrv): drain TCP sessions on shutdown`

### Task 13: `qxsrv` ALPN routing and session bridge

**Files:**
- Create: `src/app/http3/server/qxsrv/qxsrv_alpn.c`, `qxsrv_bridge.c`
- Modify: `src/app/moqt/ver/*` (`wired_moqt_qx_alpns`), `srvrun.h` (`const char* qmux_alpns;` with `views: qmux_alpns=caller`)
- Test: `tests/app/qxsrv_route_test.c` (`test_qxsrv_route()`)

**Interfaces:**
- Consumes: Task 12.
- Produces:
  - `usz wired_moqt_qx_alpns(char* out, usz cap);` → `"moqt-23qx moqt-22qx moqt-19qx moqt-18qx"`. Each moqver token gets `qx`; the doc comment ties the suffix to draft-ietf-quic-qmux-02 8.1.
  - Routing: token `moqt-*qx` → QMux. The bridge `qxconn_ev` calls `opt.raw_on_session(ctx, &slot->sess, native)`, where native = the token without the trailing `qx`. QMux events then go to `wt_on_stream_data`, `wt_on_datagram`, `wt_on_stream_reset` and `wt_on_session_close` with `&slot->sess`.
  - Local TP: the Global Constraints values, with `max_record_size = max_datagram_frame_size = QXREC_MAX` and `reset_stream_at = 1`.

- [ ] **Step 1: Write the failing tests.**
  - `test_qxsrv_route_native_alpn`: client alpn `moqt-22qx` → `raw_on_session` alpn `"moqt-22"`.
  - `test_qxsrv_route_stream_to_callback`: uni `"abc"`+FIN → `wt_on_stream_data(sid 2, "abc", 1)`.
  - `test_qxsrv_route_close_callback`: client 0x1d → `wt_on_session_close(&sess)`.
  - `test_qxsrv_qx_alpns_list`: equals the string above; no token is `qmux`, `h3` or `h3qx`.
  - `test_qxsrv_alpn_h3_only_alert120`: client alpn `h3` → alert 120.
  - `test_qxsrv_server_tp_values`: the client's view of the server TP (dgram 16382, record 16382, uni data 262144, streams 100/100).
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Wire run.c; Gate G + `just py-check`.
- [ ] **Step 5: Commit** `feat(qxsrv): route moqt-NNqx connections to the session callbacks (draft-ietf-quic-qmux-02 8.1)`

### Task 14: The Adapter — `wired_server_wt_*` per-session transport, MoQT over QMux

**Files:**
- Create: `src/app/http3/server/qxsrv/qxsrv_wt.c` (the `qxsrv_wt_*` ops over qxconn)
- Modify: every public session-taking function in `src/app/http3/server/srvrun/*.c`. Each becomes `return qxsrv_owns(s) ? qxsrv_wt_<op>(...) : srvrun_wt_<op>_quic(...);`, and the old body moves into a `static` `srvrun_wt_<op>_quic` (CCN stays ≤ 3).
  - Step 0 builds the list by grep, not by hand, and records it in the task report:
    `grep -rhoE '^[a-z].*\bwired_server_(wt|session)_[a-z0-9_]+\(' src/app/http3/server/srvrun/*.c | grep -oE 'wired_server_(wt|session)_[a-z0-9_]+' | sort -u` (24 names at HEAD: the 23 in the table plus `wired_server_wt_usage`; do not anchor on the session parameter — several signatures wrap it or add `const`)
  - Any function the grep returns that is missing from the table below is a plan gap; stop and report it.
  - Routing table, as of HEAD 255c75de1. The result is identical for QMux-TLS and QMux-WS sessions.

    | function | QMux result |
    |---|---|
    | `open_bidi_stream`, `open_bidi`, `open_uni`, `open_uni_stream`, `stream_send`, `stream_fin`, `stream_reset`, `stream_reply`, `stream_reply_open`, `stream_stop`, `stream_hold` | routed to `qxconn_*`; payloads above `QXSRV_OP_MAX` held as a view (Task 12) |
    | `send_datagram_to`, `send_datagram_prio` | routed to `qxconn_send_dgram` (prio ignored: a datagram is written at call time) |
    | `close_session` | `qxconn_close` (0x1d) |
    | `drain_session` | documented no-op returning success: QMux has no WT_DRAIN_SESSION, and MoQT GOAWAY is the app's drain signal; the session stays open |
    | `stream_inflight` | `qxsrv_stream_pending` (1 while a held view has unwritten bytes, then 0; copied payloads 0 once in the ring — written = acknowledged, draft-ietf-quic-qmux-02 4) |
    | `stream_priority`, `stream_schedule` | accept and return 1 (frames are built at call time; the send order is the caller's call order) |
    | `est_kbps` | 0 (shortcut: no QMux rate estimate; upgrade when SSTS needs one over QMux) |
    | `exporter` | failure (0) until tlss offers an RFC 8446 7.5 exporter (shortcut; no QMux caller needs it) |
    | `occupancy` | ring fill of the slot: bytes queued in `QXSRV_TX_BUF` plus held-view bytes left |
    | `session_is_raw` | 1 for QMux-TLS/WS sessions (0 for h3qx WT sessions, Task 25) |
    | `wt_aux` | 0 |

    (`wired_server_wt_usage` takes no session and is untouched.)
  - Link footprint (stated in `qxsrv_impl.h`): every srvrun binary — word_list, webtransport_interop, guide snippets, profile builds — now links qxsrv/tlss/qxconn/ws and carries the ~26 MiB `g_qxsrv` BSS. That is virtual memory only, never touched unless `qmux_port` is set. `just guide-verify` must show no golden change.
- Create: `tests/app/moqt_setup_fixture.h` (hoist `mtctl_uni_ctl` and the draft-22 SETUP builders from `tests/app/moqtrun_raw_test.c`; that file includes the header)
- Create: `docs/features/draft-nandakumar-moq-qmux-moqt.md` skeleton (stem `MQQX`; Appendix B rows under 対象外/参考情報; `yomiyasu`)
- Test: `tests/app/qxsrv_moq_test.c` (`test_qxsrv_moq()`)

**Interfaces:**
- Consumes: Tasks 10-13.
- Produces (`qxsrv_wt.c`; same shapes as the `wired_server_*` functions): the routing table above.
  - A refusal returns the same "busy" value the QUIC path returns, so the hub's retry logic applies. Backpressure is honored by refusal, and the WT session credit path is unused on raw.
  - `moqrawio`, `wired_moqraw_io`, the hub, `chatlive.c`, `chatsrv_session.c`, the examples and the guide snippets are unchanged.

- [ ] **Step 1: Write the failing tests.**
  - `test_qxsrv_wt_dispatch_owned`: for a QMux `sess`, `wired_server_wt_open_uni(&sess, "x")` → a uni stream arrives at the client; `wired_server_session_is_raw(&sess) == 1`; `wired_server_wt_aux(&sess) == 0`.
  - `test_qxsrv_wt_dispatch_quic_unchanged`: the existing srvrun WT tests stay green (no edits).
  - `test_qxsrv_moq_setup_roundtrip`: hub `wired_moqt_init(&hub, wired_moqraw_io())`; the client offers `moqt-22qx` and opens its uni control stream with a draft-22 SETUP (`moqt_setup_fixture.h`) → the client gets the hub's SETUP on a server-initiated uni stream (type and version as the raw-QUIC test asserts).
  - `test_qxsrv_moq_close_maps_to_0x1d`: `wired_moqt_close(code 3)` → the client sees 0x1d code 3.
  - `test_qxsrv_moq_control_stream_fin_pv`: client FIN on its control stream → closed with MoQT PROTOCOL_VIOLATION.
  - `test_qxsrv_moq_busy_refusal_retried`: client stream credit 1024, hub relays 4096 bytes → the first `stream_send` refused; after the client raises credit, the hub's retry delivers.
  - `test_qxsrv_chatlive_over_qmux`: a 1 MiB (`CHATLIVE_FRAG_MAX`) fragment through `wired_server_wt_open_uni` on a QMux session, polled with `wired_server_wt_stream_inflight` exactly as `chatlive.c` does → inflight is 1 while it drains and 0 after the last byte is written; the client receives it byte-exact.
  - `test_qxsrv_wt_unrouted_documented`: on a QMux session,
    - `wired_server_wt_drain_session` returns success and the session stays open;
    - `wired_server_wt_exporter` returns 0;
    - `wired_server_wt_occupancy` equals the slot's queued bytes;
    - `wired_server_wt_est_kbps == 0`;
    - `wired_server_wt_stream_priority` / `stream_schedule` return 1.
  - `test_qxsrv_wt_routed_ops`: on a QMux session, `open_bidi`, `stream_reply`, `send_datagram_prio` and `stream_reply_open` each produce their frame at the client.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Wire run.c; Gate G + `just docs` + `nix develop -c just guide-verify` (expect no golden change) + `python3 scripts/check_features.py`.
- [ ] **Step 5: Commit**
  - `refactor(srvrun): wired_server_wt_* dispatch per session transport`
  - `feat(qxsrv): WebTransport-shaped stream ops over QMux`
  - `docs(features): MoQT-over-QMux ledger skeleton`

### Task 15: WebSocket opening handshake (SHA-1, base64, HTTP/1.1 head)

**Files:**
- Create: `src/crypto/symmetric/hash/hash/sha1.{h,c}`, `src/app/http1/ws/wshs.h`, `wshs.c`, `wshs_field.c`, `wshs_origin.c`, `fuzz/fuzz_wshead.c`
- Modify: `src/crypto/pki/encoding/pem/pem.h` + `pem_emit.c` (`pem_b64_encode` lives in `pem_emit.c`, which `fuzz/fuzz_nip98.c` already includes), `docs/features/fips180-4.md` (SHA-1 rows)
- Create: `docs/features/rfc6455.md` and `docs/features/draft-lcurley-qmux-websocket.md` skeletons (stems `6455`, `QXWS`), docs/ubiquitous WebSocket terms, then `yomiyasu`
- Test: `tests/crypto/sha1_test.c` (`test_sha1()`), `tests/app/wshs_test.c` (`test_wshs()`)

**Interfaces:**
- Produces:
  - `void sha1_digest(const u8* data, usz n, u8 out[20]);` (doc: Sec-WebSocket-Accept only)
  - `int pem_b64_encode(wired_span in, wired_obuf* out);`
  - `#define WSHS_HEAD_MAX 8192`, `WSHS_FIELDS_MAX 64`, `WSHS_HEAD_TIMEOUT_MS 10000`, `WSHS_PROTO_MAX 16`, `#define WSHS_QMUX_VERSION "qmux-02"`
  - `typedef struct { wired_span target, host, origin, key, ext; wired_span protos[WSHS_PROTO_MAX]; usz nprotos; } wshs_req;` (views: all `caller`, into the slot's head buffer)
  - `typedef enum { WSHS_NEED_MORE = 0, WSHS_OK, WSHS_400, WSHS_403, WSHS_404, WSHS_408, WSHS_426, WSHS_431 } wshs_verdict;`
  - `wshs_verdict wshs_parse(wired_span head, wshs_req* r);`
  - `int wshs_accept_key(wired_span key, u8 out[28]);`
  - `int wshs_pick(const wshs_req* r, const wired_span* alpns, usz n, wired_span* token, wired_span* alpn);`
  - `int wshs_origin_norm(wired_span origin, wired_obuf* out);`
  - `usz wshs_put_101(wired_obuf* out, const u8 accept[28], wired_span token);`, `usz wshs_put_status(wired_obuf* out, wshs_verdict v);`

- [ ] **Step 1: Write the failing tests.**
  - `test_sha1_fips180_vectors`:
    - `"abc"` → `a9993e364706816aba3e25717850c26c9cd0d89d`
    - `""` → `da39a3ee5e6b4b0d3255bfef95601890afd80709`
    - the 56-byte `"abcdbcde…nopq"` → `84983e441c3bd26ebaae4aa1f95129e5e54670f1`
  - `test_pem_b64_encode_rfc4648`: `""`, `Zg==`, `Zm8=`, `Zm9v`, `Zm9vYg==`, `Zm9vYmE=`, `Zm9vYmFy` for `""`..`foobar`.
  - `test_wshs_accept_rfc6455_example`: `dGhlIHNhbXBsZSBub25jZQ==` → `s3pPLMBiTxaQ9kYGzzhZRbK+xOo=`.
  - `test_wshs_parse_valid` (`Upgrade: WebSocket`, `Connection: keep-alive, Upgrade`). `test_wshs_need_more_until_crlfcrlf`.
  - `test_wshs_rejects`, each with its status:
    - no Host / POST / HTTP/1.0 / a key decoding to 15 B / a bad base64 char / duplicate key / duplicate version / malformed Sec-WebSocket-Extensions → 400
    - version 8 → 426
    - an 8193 B head → 431; 65 fields → 431
  - `test_wshs_key_nonzero_pad_bits_400`: `dGhlIHNhbXBsZSBub25jZR==` (non-zero pad bits) → 400.
  - `test_wshs_pick_token`:
    - offered `qmux-02.moqt-23, qmux-02.moqt-22`, plus header lines `qmux-00` and `qmux-01.moqt-22`, with {`moqt-22`} registered → `qmux-02.moqt-22` / `moqt-22`
    - `qmux-00` and `qmux-01.*` are never picked
    - a bare `qmux-02` with one app registered → picked
    - nothing supported → 0
  - `test_wshs_origin_norm`: `HTTPS://Example.COM:443` → `https://example.com`; `http://a:8080` unchanged; `null` → 0.
  - `test_wshs_101_single_protocol_no_extensions`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Wire run.c; Gate G + `just fuzz-smoke` (fuzz_nip98 included) + `python3 scripts/check_features.py`.
- [ ] **Step 5: Commit** `feat(crypto): SHA-1 for Sec-WebSocket-Accept (FIPS 180-4 6.1)`, `feat(pem): base64 encoder (RFC 4648 4)`, `feat(ws): opening handshake parser and responses (RFC 6455 4.2)`

### Task 16: WebSocket frames and the QMux-over-WebSocket binding

**Files:**
- Create: `src/app/http1/ws/wsfr.{h,c}`, `src/app/http1/ws/wsconn.{h,c}`, `src/app/http3/server/qxsrv/qxsrv_ws.c`, `fuzz/fuzz_wsframe.c`
- Modify:
  - `srvrun.h`: `const char* qmux_ws_path;` (0 = WebSocket off; `views: qmux_ws_path=caller`). When set, `http/1.1` joins the TCP ALPN set and `alpn_absent = "http/1.1"`.
  - `qxsrv_alpn.c`, `qxsrv_shut.c` (Close 1001)
- Test: `tests/app/wsfr_test.c` (`test_wsfr()`), `tests/app/wsconn_test.c` (`test_wsconn()`), `tests/app/qxsrv_ws_test.c` (`test_qxsrv_ws()`)

**Interfaces:**
- Consumes: Tasks 9 (`qxconn_set_ws`), 12-15; `src/common/bytes/text/utf8.h`; `opt.wt_origin_check` (called with the normalized origin).
- Produces:
  - `typedef struct { u8 fin, opcode, masked, key[4]; u64 len; usz hdr; } wsfr_hdr;`, `typedef enum { WSFR_NEED = 0, WSFR_OK, WSFR_BAD, WSFR_TOOBIG } wsfr_res;`
  - `wsfr_res wsfr_parse(wired_span in, wsfr_hdr* h, u64 max_payload);`, `void wsfr_unmask(u8* p, usz n, const u8 key[4], u64 off);`, `usz wsfr_put(wired_obuf* out, u8 opcode, wired_span payload);`, `usz wsfr_put_close(wired_obuf* out, u16 code);`, `int wsfr_close_code_ok(u16 code);`
  - `#define WSCONN_PING_PER_10S 100`; `void wsconn_init(wsconn* w, u64 max_msg);`
  - `int wsconn_feed(wsconn* w, wired_span in, wired_obuf* out, int (*on_msg)(void* ctx, wired_span msg), void* ctx, u64 now_ms);`
  - `usz wsconn_put_msg(wired_obuf* out, wired_span frames);`, `usz wsconn_close(wsconn* w, u16 code, wired_obuf* out);`
  - Binding:
    - Each qxconn output record is re-framed as one binary message of its Frames, with the Size dropped.
    - Each received message goes to `qxconn_on_record`; an empty message is ignored.
    - Close = an optional final CONNECTION_CLOSE message + a Close frame + close_notify + TCP close, with no QMux drain wait.

- [ ] **Step 1: Write the failing tests.**
  - `test_wsfr_rfc6455_examples` (5.7):
    - `81 05 48 65 6c 6c 6f` (unmasked "Hello")
    - `81 85 37 fa 21 3d 7f 9f 4d 51 58` → "Hello"
    - `82 7e 01 00` → len 256
    - `82 7f 00 00 00 00 00 01 00 00` with max 16382 → TOOBIG
  - `test_wsfr_rsv_bad`, `test_wsfr_opcode_3_bad`, `test_wsfr_nonminimal_len_bad` (`82 7e 00 7d`), `test_wsfr_top_bit_bad`, `test_wsfr_control_126_bad`, `test_wsfr_control_nofin_bad`.
  - `test_wsfr_put_minimal_unmasked`: 125/126/65 536 B payloads → 2/4/10 B headers.
  - `test_wsfr_close_codes`: 1000-1003, 1007-1014, 3000, 4999 ok; 999, 1004, 1005, 1006, 1015, 2999, 5000 rejected.
  - `test_wsconn_fragmented_binary_with_ping_between` (the Pong echoes the payload).
  - `test_wsconn_text_closes_1003`: a CONNECTION_CLOSE 0x0a message, then Close 1003.
  - `test_wsconn_unmasked_client_frame_closes`, `test_wsconn_close_echo`, `test_wsconn_close_1byte_1002`, `test_wsconn_close_code_1005_1002`, `test_wsconn_close_reason_bad_utf8_1007`.
  - `test_wsconn_ping_flood_1008`: 101 Pings in 10 s → 1008; 100 → open.
  - `test_wsconn_oversize_msg_1009`. `test_wsconn_new_data_before_fin_bad`, `test_wsconn_continuation_without_start_bad` → 1002.
  - `test_qxsrv_ws_upgrade_and_qmux`: client alpn `http/1.1`, GET under `qmux_ws_path` with `qmux-02.moqt-22` → 101; the first server binary message begins `ff 51 53 30 0d 0a 0d 0a`; `raw_on_session` alpn `moqt-22`.
  - `test_qxsrv_ws_no_alpn_ok`: the client offers no ALPN (gorilla/Node default) with WebSocket enabled → the upgrade succeeds.
  - `test_qxsrv_ws_padding_before_tp_ok`, `test_qxsrv_ws_origin_403`, `test_qxsrv_ws_wrong_path_404`, `test_qxsrv_ws_head_timeout_408`, `test_qxsrv_ws_tp_timeout_1008`, `test_qxsrv_ws_close_no_drain`, `test_qxsrv_ws_shutdown_close_1001`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Wire run.c; Gate G + `just fuzz-smoke` + `just py-check`.
- [ ] **Step 5: Commit** `feat(ws): frame codec (RFC 6455 5)`, `feat(ws): message, close and ping engine (RFC 6455 5.4, 5.5, 7)`, `feat(qxsrv): QMux over WebSocket (draft-lcurley-qmux-websocket-01)`

### Task 17: qmux-go and moq-go — `qmuxconn` and interop-client transport selection (Go, `hymme:coder`)

**Files:**
- qmux-go fork (`~/repos/hakkadaikon/qmux-go`, branch `wired-local`): `go.mod` bumped to quic-go v0.66.0 (moq-go's version), then `go test ./...` green. Commit there; no push.
- moq-go (`~/repos/hakkadaikon/moq-go`, new branch `wired-qmux` from `wired-moq-uri-pub`):
  - Modify: `go.mod` (`require github.com/okdaichi/qmux-go` + `replace … => ../qmux-go`), `cmd/interop-client/{main.go,dial.go,dial_test.go,README.md,Dockerfile.client}`. The Dockerfile builds with the parent directory as context so `../qmux-go` is inside it; the README gives the build command.
  - Create: `pkg/moqt/session/qmuxconn/{qmuxconn.go,dial.go,ws.go,qmuxconn_test.go}`

**Interfaces:**
- Consumes: `session.Conn` (`pkg/moqt/session/conn.go:194`) and `session.SendStream.Finished()`; qmux-go `qmux.Dial`, `qmux.DialMessages`, `*qmux.Conn`.
- Produces:
  - `func New(c *qmux.Conn) session.Conn` — `Finished()` returns a channel closed once the stream's final write and FIN were handed to the transport (written = acknowledged, qmux-02 4).
  - `func Dial(ctx context.Context, addr string, alpns []string, tlsCfg *tls.Config, cfg *qmux.Config) (session.Conn, error)`
    - `alpns` is built from the offered MoQT versions (`"moqt-" + v + "qx"`), not hard-coded, and set as `NextProtos`.
    - It errors when `NegotiatedProtocol` is not one of them.
  - `func DialWS(ctx context.Context, wssURL string, subprotocols []string, tlsCfg *tls.Config, cfg *qmux.Config) (session.Conn, error)`
    - gorilla websocket with `TLSClientConfig.NextProtos = ["http/1.1"]` set explicitly.
    - Subprotocols `qmux-02.moqt-NN`.
    - It errors on a missing or unoffered echo.
  - interop-client flags: `-transport auto|quic|qmux` (default `auto`) and `-fallback-delay` (default `250ms`).
    - A `wss://` relay URL → `DialWS` (QMux only). `moqt://` + qmux → TCP to the same host:port.
    - auto: QUIC first, QMux after a failure or the delay; the first completed MoQT SETUP wins and the other is closed.
    - A GOAWAY URI naming `wss://` in native mode → keep the current transport and reconnect under `-transport` (server-requested native switch unsupported, per the ruling).

- [ ] **Step 1: Write the failing tests** (`go test`; every timing test uses fake dialers).
  - `TestConnUniRoundTrip`, `TestConnDatagram`, `TestFinishedClosesAfterFIN` (in-process `qmux.Server` over a TLS loopback listener).
  - `TestDialOffersQxALPNs` (two versions → two `…qx` entries), `TestDialRejectsMissingALPN`, `TestDialWSSetsHTTP11ALPN`, `TestDialWSSubprotocol`, `TestDialWSRejectsUnofferedEcho`.
  - `TestTransportFlagParse`, `TestAutoFallsBackToQMuxWhenQUICFails`, `TestAutoStartsQMuxAfterDelay`, `TestAutoPrefersFirstSetup`, `TestQUICOnlyNeverDialsTCP`, `TestQMuxOnlyNeverDialsUDP`, `TestWSSURLUsesWebSocket`, `TestNativeGoawayWSSKeepsTransport`.
- [ ] **Step 2: Run** `cd ~/repos/hakkadaikon/moq-go && go test ./...`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go vet ./... && go test ./...` in both forks. Expected: PASS. Run `docker build` of `Dockerfile.client` only if docker is available; otherwise note "not built".
- [ ] **Step 5: Commit** (forks only, no push)
  - qmux-go: `build: quic-go v0.66.0`
  - moq-go: `feat(session): qmuxconn over TLS and WebSocket`, `feat(interop-client): -transport auto|quic|qmux with fallback`

### Task 18: moqt_chat server options

**Files:**
- Modify: `examples/moqt_chat/server/cli/chatcfg.{c,h}`, `srv/chatsrv_hub.c`, `srv/chatsrv.h`, `examples/moqt_chat/server.md`, `Dockerfile`, `docker-compose.yml`, `Dockerfile.fly`, `fly.toml` (TCP service for the QMux port)
- Create: `examples/moqt_chat/server/srv/chatsrv_qmux.c`
- Test: `tests/app/chatsrv_test.c`

**Interfaces:**
- Consumes: opt members from Tasks 2, 13 and 16 (and 24 if present); `wired_moqt_qx_alpns`.
- Produces:
  - Flags: `--qmux-port N` (default 0 = off, so production does not open TCP unless asked) and `--qmux-ws-path P` (default `/`, only with `--qmux-port`).
  - `void chatsrv_qmux_setup(chatsrv* v, wired_srvrun_opt* run, const chatcfg* cfg);`
  - GOAWAY: `--goaway-uri` passes through verbatim. A `wss://` value moves browsers to QMux; `https://` moves them back.

- [ ] **Step 1: Write the failing tests.**
  - `test_chatcfg_qmux_off_by_default`, `test_chatcfg_qmux_port_set`, `test_chatcfg_qmux_ws_path`.
  - `test_chatsrv_qmux_alpns` (`run.qmux_alpns` equals the moqver string).
  - `test_chatsrv_goaway_wss_uri_passthrough`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** argv stays in `main.c` + `cli/`.
- [ ] **Step 4:** Gate G + `nix develop -c just chat-layers`.
- [ ] **Step 5: Commit** `feat(moqt_chat): QMux listener options`

### Task 19: Frontend transport selector and Auto fallback (`hymme:coder`)

**Files (examples/moqt_chat/frontend):**
- Modify: `package.json`/`pnpm-lock.yaml` (`pnpm add -E @moq/qmux@0.4.0`), `src/lib/moqtClient.ts`, `src/lib/moqtVoiceClient.ts` (only if the adapter cannot absorb the setter), `src/lib/joinPrefs.ts`, `src/lib/joinForm.ts`, `src/app/joinScreen.tsx`, `src/hooks/useMoqtChat.ts`
- Create: `src/lib/moqtTransport.ts`, `src/lib/__tests__/moqtTransport.test.ts`

**Interfaces:**
- Produces:
  - `export type TransportMode = "auto" | "quic" | "qmux";`
  - `export interface MoqtTransport` — the WebTransport subset moqtClient/moqtVoiceClient use: `ready`, `closed`, `close(info?)`, `createBidirectionalStream()`, `createUnidirectionalStream()`, `incomingBidirectionalStreams`, `incomingUnidirectionalStreams`, `datagrams` (`readable`, `writable`, `maxDatagramSize`, `outgoingMaxAge`).
  - Adapter rule for qmux: `datagrams.outgoingMaxAge` is a no-op setter. @moq/qmux 0.4.0 throws `NotSupportedError` for any non-null value, and QMux datagrams are reliable once written, so there is no age to enforce.
  - `export const QMUX_FALLBACK_DELAY_MS = 2000;`, `export const QMUX_SUBPROTOCOL = "qmux-02." + MOQT_WT_PROTOCOL;`
  - `export function wssUrlFor(url: string): string`
  - `export async function openTransport(mode: TransportMode, url: string, opts: WebTransportOptions, deps?: { makeWebTransport, makeQmux }): Promise<{ t: MoqtTransport; kind: "webtransport" | "qmux-ws" }>`

- [ ] **Step 1: Write the failing tests** (vitest; fakes via `deps` and `fakeWebTransport.ts`; fake timers).
  - `auto uses webtransport when it becomes ready first`
  - `auto falls back to qmux when webtransport rejects`
  - `auto starts qmux after QMUX_FALLBACK_DELAY_MS and keeps the first ready, closing the other`
  - `quic mode never constructs qmux`; `qmux mode never constructs webtransport`
  - `qmux offers QMUX_SUBPROTOCOL`
  - `wssUrlFor maps https, moqt and wss`
  - `joinPrefs round-trips the transport mode` (default `auto`)
  - `voice datagram path does not throw over the qmux transport` (a fake qmux session whose `outgoingMaxAge` setter throws; `MoqtVoiceClient` sends one datagram)
  - `shows a trust hint when certHash is set and mode is not quic`
- [ ] **Step 2: Run** `cd examples/moqt_chat/frontend && pnpm test`. Expected: FAIL.
- [ ] **Step 3: Implement.** Read `@moq/qmux`'s `.d.ts` first and adapt it only inside `moqtTransport.ts`.
- [ ] **Step 4: Run** `pnpm check && pnpm test && pnpm build` and `nix develop -c just js-check`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(moqt_chat): transport selector with WebTransport-first fallback to QMux over WebSocket`

### Task 20: Frontend make-before-break transport switch (`hymme:coder`)

**Files:**
- Create: `src/lib/transportSwitch.ts`, `src/lib/__tests__/transportSwitch.test.ts`
- Modify: `src/hooks/useMoqtChat.ts`

**Interfaces:**
- Consumes: Task 19.
- Produces:
  - `export class ObjectDeduper { constructor(window: number); accept(track: string, group: bigint, subgroup: bigint, object: bigint): "new" | "dup" | "gap"; }`
  - `export async function switchTransport(old: MoqtChatClient, target: TransportMode, deps): Promise<{ ok: true; client: MoqtChatClient } | { ok: false; reason: string }>`
    - Close the old session (NO_ERROR) only after every subscription on the new one is Established.
    - On failure, keep the old session and report; do not retry before `QMUX_FALLBACK_DELAY_MS`.
    - If the old session dies first, reconnect under the current mode and report a gap.
  - A GOAWAY whose URI scheme names the other transport → `switchTransport`; a same-transport URI keeps today's rejoin.

- [ ] **Step 1: Write the failing tests.**
  - `opens and establishes the new session before closing the old`
  - `keeps the old session and reports when the new one fails`
  - `does not retry before the fallback delay`
  - `reconnects and reports a gap when the old session dies first`
  - `deduper drops a duplicate 4-tuple and reports a gap on discontinuity`
  - `GOAWAY to wss:// from a webtransport session switches to qmux`
- [ ] **Step 2: Run** `pnpm test`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `pnpm check && pnpm test && pnpm build`, `nix develop -c just js-check`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(moqt_chat): make-before-break switch between WebTransport and QMux`

### Task 21: Real-peer pin — qmux-go over TLS/TCP

**Files:**
- Capture tooling (gitignored):
  - `tasks/qmux-peer/client/main.go` — qmux-go client with `Config.EnableStreamResetPartialDelivery = true` (RESET_STREAM_AT) and `KeepAlivePeriod` set (QX_PING; qmux-go has no explicit ping call), and a tap dumping plaintext QMux and raw TCP bytes
  - `tasks/qmux-peer/seeded/` — a throwaway hosted harness running qxsrv with `tlss_init_seeded`
  - `tasks/qmux-peer/run.sh`, logs in `tasks/qmux-peer/logs_<YYYY-MM-DD>/`
- Create: `tests/qmuxgo_golden.h` (header comment: fork branch + sha, Go version, date, seed, scenarios), `tests/app/qxsrv_qmuxgo_test.c` (`test_qxsrv_qmuxgo()`)
- Modify: `docs/features/draft-ietf-quic-qmux.md`, `docs/features/rfc8446.md`

- [ ] **Step 1: Capture.** Scenarios: handshake + TP, uni echo, bidi, datagram, RESET_STREAM_AT, QX_PING, 0x1d from Go, server-initiated close. The log directory must exist before any ledger row cites it.
- [ ] **Step 2: Write the replay tests.**
  - `test_qmuxgo_tls_handshake_replay`: OPEN, ALPN `moqt-22qx`, server output byte-equal to the capture.
  - `test_qmuxgo_tp_parsed`: Go's TP equals qmux-go `DefaultConfig`.
  - `test_qmuxgo_stream_replay`, `test_qmuxgo_datagram_replay`, `test_qmuxgo_reset_stream_at_replay`, `test_qmuxgo_ping_replay`, `test_qmuxgo_close_replay`.
- [ ] **Step 3: Run** Gate G. Expected: PASS.
- [ ] **Step 4: Ledgers.** Flip only the pinned rows, each with `- test:` and a `- interop:` line citing the `logs_*` path; `yomiyasu`.
- [ ] **Step 5: Commit** `test(qxsrv): pin QMux over TLS to a qmux-go trace`, `docs(features): qmux rows pinned by the qmux-go trace`

### Task 22: Real-peer pin — qmux-go over WebSocket

**Files:**
- Create: `tasks/qmux-peer/wsclient/main.go` (gorilla websocket, `NextProtos ["http/1.1"]`, subprotocol `qmux-02.moqt-22`, `qmux.DialMessages`), `tests/qmuxgo_ws_golden.h`, `tests/app/qxsrv_qmuxgo_ws_test.c` (`test_qxsrv_qmuxgo_ws()`)
- Modify: `docs/features/draft-lcurley-qmux-websocket.md`, `docs/features/rfc6455.md`

- [ ] **Step 1: Capture** (seeded harness): upgrade, TP message, streams, datagram, Ping/Pong, Close.
- [ ] **Step 2: Write the replay tests:** `test_qmuxgo_ws_upgrade_replay` (the 101 byte-equal, Accept = `wshs_accept_key` of Go's key), `test_qmuxgo_ws_tp_message_replay`, `test_qmuxgo_ws_stream_replay`, `test_qmuxgo_ws_close_replay`.
- [ ] **Step 3: Run** Gate G. Expected: PASS.
- [ ] **Step 4: Ledgers** as in Task 21.
- [ ] **Step 5: Commit** `test(qxsrv): pin QMux over WebSocket to a qmux-go trace`

### Task 23: Real-peer pin — moq-go over QMux and browsers via `@moq/qmux`

**Files:**
- Create: `tests/moqgo_qmux_golden.h`, `tests/app/qxsrv_moqgo_test.c` (`test_qxsrv_moqgo()`), `tests/moqqmux_browser_golden.h`, `tests/app/qxsrv_browser_test.c` (`test_qxsrv_browser()`)
- Create: `examples/moqt_chat/e2e/scenarios/s38-qmux-ws-join.mjs`, `s39-transport-fallback.mjs`, `s40-transport-switch.mjs`
- Modify: `docs/features/draft-nandakumar-moq-qmux-moqt.md`, `draft-ietf-quic-qmux.md`, `draft-lcurley-qmux-websocket.md`

- [ ] **Step 1: Live moq-go runs.** Run the interop-client's full test set three ways: `-transport qmux`; `-transport auto` with the UDP port blocked; and a `wss://` relay URL. The server is `examples/moqt_chat/server/wired_server --qmux-port <udp port>`. Logs go to `tasks/qmux-peer/logs_<date>/`.
- [ ] **Step 2: Capture + replay:** `test_moqgo_qmux_setup_replay`, `test_moqgo_qmux_subscribe_replay` (seeded harness; hub replies byte-equal).
- [ ] **Step 3: Browser capture + replay.** Headless Chrome with `--ignore-certificate-errors-spki-list=<leaf SPKI sha256>` joins over QMux only, and the seeded harness records the TCP stream. Test: `test_moqqmux_browser_ws_replay` — Chrome's ClientHello with GREASE / X25519MLKEM768 / a 32-byte sid → dummy CCS; then the upgrade, TP and SETUP.
- [ ] **Step 4: e2e** (one at a time, under the memory cap; run with `node examples/moqt_chat/e2e/run-scenario.mjs <name>`):
  - s38: QMux-only join and a chat round-trip with a WebTransport peer
  - s39: Auto with `--disable-quic` joins over QMux
  - s40: in-call WebTransport → QMux switch via a `wss://` GOAWAY; no duplicated chat message, and voice continues
- [ ] **Step 5:** Gate G; flip the pinned ledger rows; `yomiyasu`. Commit `test(qxsrv): pin MoQT over QMux to moq-go and @moq/qmux traces`, `test(moqt_chat): QMux join, fallback and switch scenarios`

### Task 24: HTTP/3 over QMux (`h3qx-02`) — last, cuttable

Ruled in scope, but there is no third-party peer and it stays `[~]`. If time or review budget runs out, cut Tasks 24-25 and move their rows to `- gap:`.

**Files:**
- Create: `src/app/http3/h3qx/h3qx.h`, `h3qx.c` (control/QPACK streams, SETTINGS), `h3qx_req.c`, `src/app/http3/server/qxsrv/qxsrv_h3.c`
- Modify: `srvrun.h` (`int qmux_h3;` → `h3qx-02` joins the TCP ALPN set), `qxsrv_alpn.c`, `examples/moqt_chat/server/cli/chatcfg.c` (`--qmux-h3`)
- Create: `docs/features/draft-kazuho-httpbis-http3-over-qmux.md` skeleton (stem `H3QX`; `yomiyasu`)
- Test: `tests/app/h3qx_test.c` (`test_h3qx()`)

**Interfaces:**
- Consumes: Task 10 `qxconn_*`; `h3conn_open_control`, `h3conn_peer_settings_ok`, `h3_frame_get/put`, `h3_settings_get`, `h3_settings_mark`, the server QPACK decoder/encoder, `wired_http_exchange`/`wired_http_handler`.
- Produces:
  - `#define H3QX_ALPN "h3qx-02"` (doc: self-defined for draft-ietf-quic-qmux-02; draft-kazuho defines only `h3qx-01`)
  - `int h3qx_start(h3qx* h, qxconn* c, int wt, wired_obuf* out);`, `int h3qx_on_stream(h3qx* h, qxconn* c, u64 sid, wired_span data, int fin, wired_obuf* out);`
  - Requests go to `wired_srvrun_handler.http` when it is set; otherwise 501 (shortcut: `cb`-only handlers are not served over h3qx). QPACK encoder-stream bytes are applied in arrival order.

- [ ] **Step 1: Write the failing tests.**
  - `test_h3qx_settings_on_control_stream` (begins `00` then SETTINGS 0x04)
  - `test_h3qx_get_handler`, `test_h3qx_get_501_without_http_handler`
  - `test_h3qx_qpack_insert_then_reference_not_blocked`, `test_h3qx_reference_unreceived_entry_fails` (0x200)
  - `test_h3qx_missing_settings_closes` (0x10a via 0x1d)
  - `test_qxsrv_h3qx_alpn_selected` (TP streams_uni ≥ 3, uni data ≥ 1024)
  - `test_qxsrv_h3qx_bare_refused` (`h3qx` → 120)
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Wire run.c; Gate G + `just py-check`.
- [ ] **Step 5: Commit** `feat(h3qx): HTTP/3 control and QPACK streams over QMux (RFC 9114 6.2)`, `feat(h3qx): requests over QMux`

### Task 25: WebTransport over HTTP/3 over QMux — last, cuttable

**Files:**
- Create: `src/app/http3/h3qx/h3qx_wt.c`
- Modify: `qxsrv_wt.c` (`wired_server_session_is_raw` → 0 for h3qx WT sessions; WT signal handling), `qxsrv_h3.c`
- Test: `tests/app/h3qx_wt_test.c` (`test_h3qx_wt()`)

**Interfaces:**
- Consumes: Task 24; `wtwire`, `wtcapsule`, `capsule`, srvrun's WT-Available-Protocols negotiation (grep it), `opt.wt_on_session`, `opt.wt_origin_check`.
- Produces:
  - One WT session per h3qx connection (the slot's `sess`; shortcut: a second CONNECT is answered 400; upgrade when a client needs several).
  - WT streams and datagrams go to the same `wt_on_*` callbacks.
  - A WT stream reset is sent as RESET_STREAM_AT with the stream-header reliable size.

- [ ] **Step 1: Write the failing tests.**
  - `test_h3qx_wt_settings` (WT_ENABLED, ENABLE_CONNECT_PROTOCOL and H3_DATAGRAM all 1)
  - `test_h3qx_wt_connect_session_cb` (`WT-Protocol: "moqt-22"`)
  - `test_h3qx_wt_client_without_dgram_rejected`, `test_h3qx_wt_uni_stream_signal_routed`
  - `test_h3qx_wt_reset_uses_rsa` (0x24), `test_h3qx_wt_datagram_fits_record`
  - `test_h3qx_wt_moq_setup` (through `wired_moqraw_io()`, with the WT signal prefixed)
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Wire run.c; Gate G.
- [ ] **Step 5: Commit** `feat(h3qx): WebTransport sessions over HTTP/3 over QMux (draft-ietf-webtrans-http3-17)`

### Task 26: Documentation close-out

**Files:**
- Modify:
  - `docs/verification/interop.md` (QMux section: peers, versions, commands, results with log paths)
  - `docs/features/README.md`
  - the QMux-family ledgers (remaining `[~]` evidence lines; `- gap:` for unpinned rows, e.g. H3/WT over QMux)
  - the `docs/architecture/` page on the server loop (TCP side)
  - `.superpowers/sdd/qmux/progress.md`
- Add at the top of this plan when done: `closed (YYYY-MM-DD), successor: <next entry point>`.

- [ ] **Step 1:** Write and refresh the docs (Japanese, FORMAT.md rules), then run `yomiyasu`.
- [ ] **Step 2: Run** `python3 scripts/check_features.py --fix && python3 scripts/check_features.py` and `nix develop -c just docs`. Expected: PASS.
- [ ] **Step 3:** Confirm the coverage lines use the in-scope denominator (Appendix B rows under 対象外/参考情報).
- [ ] **Step 4:** `nix develop -c just py-check` if scripts/ was touched.
- [ ] **Step 5: Commit** `docs: QMux interop results and requirement ledgers`

---

## Appendix A: Traceability (in-scope requirement rows → task)

**Qmux.extract.md**

| Task | S-IDs |
|---|---|
| 1 | S-124, S-128 |
| 2 | S-150, S-151 (timer), S-134 (listener) |
| 3 | S-044, S-086, S-087, S-088, S-090, S-127, S-129, S-143 (echo) |
| 4 | S-126 |
| 5 | S-085, S-125, S-143 (CCS), S-144, S-145, S-146 (bad MAC), S-148 (decode_error), S-149 (server) |
| 6 | S-138, S-139, S-140, S-141, S-142, S-146 (wrap), S-147 (close_notify), S-148 |
| 7 | S-003, S-004, S-007, S-008, S-009, S-010, S-011, S-012, S-013, S-014, S-020 (rx), S-021, S-022, S-023, S-060, S-116, S-118 |
| 8 | S-028, S-034, S-036, S-045, S-047, S-048, S-049, S-050, S-051, S-052, S-053, S-054, S-055, S-056, S-057, S-058, S-061, S-104 (TP), S-105, S-110 |
| 9 | S-029, S-030, S-031 (TP gate), S-032, S-033, S-037, S-038, S-039, S-040, S-041, S-042, S-043, S-070, S-071, S-072, S-074, S-075, S-077, S-078, S-080, S-081, S-082, S-083, S-109, S-115, S-152 |
| 10 | S-001, S-015, S-016, S-017, S-018, S-019, S-020 (tx), S-024, S-025, S-026, S-027, S-031, S-046, S-059, S-062, S-063, S-064, S-065, S-066, S-067, S-068, S-111, S-113, S-114, S-119, S-120, S-121, S-122, S-123 |
| 11 | S-069, S-095, S-096, S-097, S-098, S-099, S-100, S-101, S-102, S-104, S-106, S-107, S-108 |
| 12 | S-002, S-073 (write hook), S-079, S-084, S-117 (tested: `test_qxsrv_eof_without_close_notify_abrupt`), S-147 (truncation), S-151, S-152 (TLS path) |
| 13 | S-006, S-091, S-134, S-135, S-136 |
| 14 | S-130, S-132, S-137 |
| 16 | S-153 (wss) |
| 17 | S-089, S-149 (client), S-153 (native), S-155 (native) |
| 18-20 | S-154, S-155 (browser) |
| 24-25 | S-131 |
| 21 | pins for the Task 3-14 rows |

**QmuxWs.extract.md**

| Task | S-IDs |
|---|---|
| 15 | S-006, S-007, S-008, S-009, S-010, S-029, S-030, S-031, S-032, S-035, S-036, S-037, S-038, S-039, S-040, S-059, S-060, S-064, S-065, S-066, S-067, S-071, S-072, S-074 |
| 16 | S-001, S-002, S-003, S-004, S-005, S-011, S-012, S-013, S-014, S-015, S-016, S-017, S-018, S-019, S-020, S-021, S-022, S-023, S-024, S-025, S-026, S-027, S-028, S-033, S-034, S-041, S-042, S-043, S-044, S-045, S-046, S-047, S-048, S-049, S-050, S-051, S-052, S-053, S-054, S-055, S-061, S-062, S-063, S-068, S-069, S-070, S-073, S-075 |
| 22 | pins |

**MoqtQmux.extract.md**

| Task | S-IDs |
|---|---|
| 14 | S-001, S-002, S-005, S-009, S-011, S-015, S-016 (backpressure by refusal: `test_qxsrv_moq_busy_refusal_retried`), S-017, S-022, S-024, S-025, S-027, S-028, S-029, S-040 |
| 25 | S-008 |
| 17 | S-003 (native), S-004, S-020 (native), S-038 (native), S-039 (native) |
| 18 | S-032 (browser half), S-037 |
| 19 | S-003 (browser), S-038 (browser), S-039 (browser) |
| 20 | S-020, S-033, S-034, S-035, S-036 |
| 23 | pins |

**H3Qmux.extract.md**

| Task | S-IDs |
|---|---|
| 24 | S-001, S-002, S-003, S-004, S-005, S-006, S-007, S-009, S-010, S-011, S-012, S-013, S-014, S-015 |
| 25 | S-016, S-017, S-018, S-019, S-020 |

## Appendix B: Rows outside the in-scope denominator (ledgered under 対象外 / 参考情報, with the reason)

**Not implemented (ruled out of scope)**
- Qmux S-092, S-093, S-094, S-103; MoqtQmux S-018: 0-RTT (Q7 / S-129).
- Qmux S-035: plaintext first-8-byte classification. There is no plaintext QMux, and ALPN classifies. Its quoted bytes are an erratum.
- Qmux S-076: idle keep-alive QX_PING (MAY), not implemented.
- QmuxWs S-056, S-057, S-058: the SDK as a WebSocket client. Under Q-W7, browsers and qmux-go are the clients.
- H3Qmux S-008: `https` without a port → TCP 443. This is client-side, and there is no SDK client for HTTP/3 over QMux.
- MoqtQmux S-032 native half: server-requested native switching is ruled unsupported. No spec defines a `moqt://` transport marker.

**Ruled deviation from draft-nandakumar-moq-qmux-moqt-00** (the deviating behavior is tested under the rows named)
- MoqtQmux S-006, S-007: `moqt-NNqx` instead of reusing `moqt-NN` (Q-M1 reading A). Tested as Qmux S-135 (Task 13).
- MoqtQmux S-013, S-014: draft-22 unidirectional control streams instead of bidi stream 0 (Q-M2). Exercised by `test_qxsrv_moq_setup_roundtrip`.
- MoqtQmux S-030: a TCP+TLS client offering h2 (WebTransport over HTTP/2). The repo has no HTTP/2, and the native client offers `moqt-NNqx` (Task 17, Qmux S-089).
- MoqtQmux S-023: priority mapped into QMux scheduling. Here frames are built at call time into a bounded ring, so the send order is the hub's priority-ordered call order; there is no separate QMux scheduler.

**Superseded**
- MoqtQmux S-010: `max_frame_size` 16384 (draft-opik-00), superseded by qmux-02 `max_record_size` 16382 (Qmux S-055..S-060, Tasks 7-8).

**Informational (no SDK code)**
- Qmux S-005 (no loss recovery or congestion control: the absence is structural), S-112 (optional TCP send-buffer limit; the ring is bounded by design), S-133 (transport kind exposed to apps; no consumer, YAGNI).
- MoqtQmux S-012 (configured values MAY replace Table 1), S-019 (head-of-line blocking is inherent), S-021 (datagrams reliable once written; covered by Qmux S-102), S-026 (security "TODO" pointer to qmux-02 §12), S-031 (reference precedence).
