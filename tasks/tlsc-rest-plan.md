closed (2026-12-11), successor: docs/features/rfc9846.md
# TCP TLS 1.3 client: alerts, close_notify, KeyUpdate, CertificateRequest (fix-plan K, M) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Execution is fixed:
> - `quic-coder` implementers for `src/`, `tests/` and `fuzz/` (TDD), one task at a time.
> - A `quic-reviewer` pass after every code task (1-6).
> - `jp-writer` for the Japanese prose of Task 8.
> - The coordinator alone wires `tests/run.c`, commits, pushes and watches CI after each task, and hand-runs the capture of Task 7. A final `hymme:diff-review` covers the whole range.

**Goal:** Close fix-plan sections K and M: the TCP TLS client (`tlsc`) sends an alert when it aborts, sends close_notify, accepts KeyUpdate, answers a handshake CertificateRequest anonymously, and the ServerHello parser returns the RFC 9846 alert for duplicate, misplaced and misframed input.

**Architecture:**
- The ServerHello parser (`serverhello*.c`, shared by `tlsc` and the QUIC client `tlsdriver`) keeps its contract (`serverhello_out.alert` on refusal) and only changes which code it reports. A pre-scan for supported_versions moves to a new `serverhello_ver.c`.
- `tlsc` stays pure (no I/O). `tlsc_fail` gains the AlertDescription; `tlsc_take` emits at most one alert record into `out` when the state turns final. No new public error codes: `TLSC_ERR` / `TLSC_ERR_CERT` stay.
- Post-handshake handling is a second column in the existing stage table (`tlsc_msgbuf.c`): `TLSC_WAIT_CERT` also accepts CertificateRequest, `TLSC_DONE` also accepts KeyUpdate. The client never sends `update_requested` and never sends a certificate, so there is no initiating side to track.
- The HTTPS client (`src/app/https/client/`) calls `tlsc_close` and makes one send attempt before it closes the socket; without that, nothing this plan emits reaches the wire.
- Tasks run **sequentially** in number order. Task 2 splits `tlsc_flight.c` before anything is added to it.

**Tech Stack:** C (libc-free, freestanding), unity test build `tests/run.c`, `just` recipes, `docs/features/rfc9846.md` checked by `just features-check`, OpenSSL 3.0.13 `s_server` (`/usr/bin/openssl`, the only third-party TLS tool found locally on 2026-12-11) through the hand-run harness `tasks/i341-tls/`.

**Spec:**
- `tasks/specs/rfc9846.txt` (RFC 9846; `L` = line number in this file). Section numbers below are 9846 numbers: ServerHello 4.2.3, Extensions 4.3, CertificateRequest 4.4.2, Certificate 4.5.1, CertificateVerify 4.5.2, Finished 4.5.3, KeyUpdate 4.7.3, record layer 5.1, alerts 6 / 6.1 / 6.2, traffic secret update 7.2, traffic keys 7.3, older servers E.1.
- Requirements ledger (closed): `tasks/loopeng/Tls9846-delta.extract.md`. Its decisions bind this plan: S-020 (never send user_canceled), S-023 (answer with update_not_requested only), S-024 (no epoch check on receive; skip the answer at 2^48-1), S-034 (a downgrade sentinel aborts with illegal_parameter), S-048 (continue anonymously), S-049 (answer a received close_notify once, no flush), Q5. Its decision E7 (implement K-1..K-3 only after the whole-role extraction K-4) is superseded by the coordinator ruling below.
- Fix-plan rows K-1..K-5, M-1..M-3 in `tasks/fix-plan-2026-11-20.md`; ledger `docs/features/rfc9846.md`. Coordinator rulings: `.superpowers/sdd/tlsc-rest-plan/progress.md`.
- Each implementer reads the S-ID rows and the spec lines named in its task before Step 1.

## Decisions (coordinator rulings, binding)

- **K-4 is not done (YAGNI).** The whole-role extraction `tasks/loopeng/Tls13Client.extract.md` is not written. Its purpose, backing K-1..K-3, is met by the per-RFC-line derivation in this plan. The rest would mostly restate what `tlsc` does not implement (HelloRetryRequest, PSK, 0-RTT, client certificates, a second suite or group) for a client with one caller. Reopen when `tlsc` gains a second ClientHello path, resumption, or a caller other than `wired_https_*`. Accepted cost: a later extraction may find a missed client MUST.
- **M-4 / M-5 ride in Task 1.** No supported_versions -> protocol_version (70); no key_share -> missing_extension (109). The QUIC client (`tlsdriver`) reports the same new codes.
- **A CertificateRequest without signature_algorithms is accepted.** The reply is anonymous and signs nothing; only framing and the context length are checked.
- **Coarse alert mappings are accepted:** every chain / host-name failure sends bad_certificate (42); every `tlsrec_open` failure sends bad_record_mac (20). Each is a `shortcut:` comment at its site.
- **A HelloRetryRequest is refused with illegal_parameter (47)**, the `tlsdriver` ruling, also for a cookie-only one.
- **No TLA+ pass**; see the next section.

## Verification layer (per rfc-and-verification-layers.md)

**Plain TDD; no TLA+ pass (`hymme:loop-engineering`) before implementation.** Reasons:
- The closed ledger already routed S-020/S-023/S-024/S-038/S-048/S-049 to "TDD 経路" in its traceability matrix.
- No concurrency: `tlsc` is a pure function of one byte stream, called by one owner. The only interleaving is "peer record order" against "`tlsc_close` / `tlsc_seal` between two `tlsc_take` calls".
- The post-handshake product state is three booleans (`wr_shut`, `user_canceled`, state open/final) against six events (KeyUpdate 0, KeyUpdate 1, close_notify, other alert, `tlsc_close`, abort). It is enumerated as transition tables (Task 3 Step 1, Task 4) and tested row by row.
- The hard KeyUpdate case, two `update_requested` crossing in flight, cannot occur: this client never initiates.

Properties the table tests stand in for (what a model would have checked): (P1) no record is sealed after a close_notify or an error alert was sent; (P2) at most one closing alert per connection; (P3) a KeyUpdate answer is sealed under the old write key and the write key then advances exactly once; (P4) every received KeyUpdate advances the read key exactly once, also after the write side is shut; (P5) final states are absorbing.

Reopen the TLA+ question if `tlsc` ever initiates KeyUpdate (rekey instead of close at `TLSREC_SEAL_LIMIT`), gains post-handshake auth, or gets a second concurrent caller.

## Global Constraints

- **Implementers (`quic-coder`):**
  - Edit only the files listed in the task. No `git add`, `commit` or `push`. Do not edit `tests/run.c` or `justfile`.
  - Verify isolated builds in `$TMPDIR`. Emit tool calls as structured calls, never as prose markup.
  - Temporary diagnostics: none expected; any added go in one file and are removed before reporting.
  - Do NOT push. The coordinator checks `git ls-remote origin main` against the local base after collecting each task.
- **New `.c` files and their wiring (coordinator; production includes only, no new test file — every new test is called from `test_serverhello()`, `test_tlsc()` or `test_https()` in existing files):**
  - Task 1: `src/tls/handshake/core/tls/serverhello_ver.c`, after `serverhello_ext.c` (run.c:67 today).
  - Task 2: `src/tls/handshake/roles/tcpclient/tlsc_fin.c` and `tlsc_alert.c`, after `tlsc_record.c` (run.c:229).
  - Task 4: `src/tls/handshake/roles/tcpclient/tlsc_post.c`, after `tlsc_alert.c`.
  - After each: `grep -c` the edit, the object==source count check, `just wire-check`.
  - Fuzz harnesses list their sources by hand. The implementer of the task adds the same include to `fuzz/fuzz_tlsc.c` (all four files) and `fuzz/fuzz_tlsmsg.c` (`serverhello_ver.c` only); these two are every harness that includes `serverhello.c` or a `tlsc_*.c` (`grep -l`, 2026-12-11).
- **libc-free:** `src/` includes only `sys/syscall.h` types and `util/*` / project headers.
- **Complexity per function:** CCN <= 3, nesting <= 2 (`just ccn`), cognitive <= 4 (`just lint`), Halstead exits <= 4, params <= 7; per file volume <= 8000 / bugs <= 2 (`just halstead-check`). Values on 2026-12-11 (`just halstead`): `tlsc_flight.c` 6414 / 1.31 (split in Task 2), `tlsc.c` 4240 / 1.09, `serverhello.c` 4048 / 1.22, `tlsc_record.c` 3585 / 1.08, `serverhello_ext.c` 3511 / 1.20, `tlsc_ee.c` 3193, `tlsc_msgbuf.c` 3160, `tlsc_cert.c` 2933, `https_io.c` 5016 / 1.23. Each task names its split; a different split is reported, not improvised.
- **Unity build:** before adding a name, `grep -rn '<name>' src tests fuzz`. Grepped empty on 2026-12-11: `tlsc_close`, `tlsc_alert_flush`, `tlsc_on_ku`, `tlsc_on_cr`, `tlsc_app_secrets`, `TLSC_AL_*`, `TLSC_KU_MAX`, `HS_KEY_UPDATE`, `serverhello_version`, files `tlsc_fin`, `tlsc_alert`, `tlsc_post`, `serverhello_ver`. `HS_CERTIFICATE_REQUEST` exists as a private `#define ... 0x0d` in `src/crypto/pki/cert/certreq/certreq.c:6` (see Task 5).
- **No compatibility layer:** `tlsc_fail` changes signature in place; every call site is updated in Task 2. No public `wired_*` signature changes, so `examples/` and `guide/` need no edits.
- **Test buffers = production sizes:** tests use `TLSC_RX_CAP`, `TLSC_MSGBUF_CAP`, `WIRED_HTTPS_TX_CAP` by name. The tight-`out` tests size their buffer from the record lengths defined in this plan, not from a guess.
- **Wire rows:** a ledger row whose behaviour is bytes on the wire goes `[ ]` -> `[~]` on a unit test and to `[x]` only in Task 7, when the bytes are pinned to an OpenSSL capture. Loopback-green never flips it.
- **Commit gate** (every commit, same working tree):
  ```sh
  if just test-fast 2>&1 | grep -q "all tests passed" \
     && just ninja >/dev/null 2>&1 \
     && just ccn; then git commit -m "..."; fi
  ```
  - Plus `[ "$(find src -name '*.c' | wc -l)" = "$(find build/src -name '*.o' | wc -l)" ]` and `just features-check`.
  - Never pipe a gate into `tail`/`head` before `&&`; never `;`-chain a gate and a commit.
  - Every task adds symbols: one full `just test` (single TU) before push.
  - Trailer: confirm with `git log -1 --format=%B` (today: `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`).
- **After every task (coordinator):** `quic-reviewer` on the diff; commit via the gate (micro-commits per `hymme:commit-flow`); before push `just fmt-check`, `just lint`, `just halstead-check`, `just fuzz-smoke`, `just docs` (Tasks 2-5 add struct members and prototypes), `just py-check` (view-check: no task adds a view member); push; `gh run list` until green. Update the fix-plan row in the same breath as the commit.

## Review Focus

Failure modes the spec implies but states no test for; each is pinned in the named task.

1. **KeyUpdate flood.** A server sends `update_requested` without end. Expected: each is answered while `out` has room for the 27-byte answer; when it has not, the connection fails (`TLSC_ERR`) and no partial answer is written. The 24-byte internal_error alert follows only if it still fits. The HTTPS `tx` buffer only grows, so this bounds the answers per request. Task 4 (`test_tlsc_ku_out_full`, rows 14a / 14b), Task 6 (`test_https_ku_flood_fails`, sizing comment).
2. **Alert with no room.** The abort happens while `out` is full (or the seal limit is reached). Expected: the state is still final, `out->len` is unchanged, no partial record. Task 2 (`test_tlsc_abort_alert_no_room`).
3. **No alert ping-pong, no second alert.** An abort caused by the peer's own fatal alert sends nothing; a second failure after the first sends nothing more. Task 2 (`test_tlsc_abort_alert_once`).
4. **Use after close.** `tlsc_seal` after `tlsc_close`, `tlsc_close` twice, `tlsc_close` after the server's close_notify, `tlsc_close` during the handshake. Expected: 0 and no bytes each time. Task 3 (`test_tlsc_close_table`).
5. **KeyUpdate off a record boundary.** A KeyUpdate followed by another message in the same record, or split across two records with another record type between. Expected: unexpected_message (5.1 L3464-3470) and the read key is not advanced. Task 4 (`test_tlsc_ku_boundary`).

---

### Task 1: ServerHello alert codes (M-1, M-2, M-3)

**Ledger rows:** S-008, S-009, S-002, S-003, S-033, S-034. Spec: 4.3 L1592-1596 (recognized but not specified for the message -> illegal_parameter), L1673-1674 (no two extensions of one type), 6 L3783-3790 (unparseable -> decode_error; semantically invalid -> illegal_parameter), 4.2.3 L1340 (`legacy_session_id_echo<0..32>`), 4.3.1 L1754-1763 (check supported_versions before the rest), E.1 L6320-6322 (unsupported chosen version -> protocol_version), 4.2.3 L1422-1427 (sentinel on a ServerHello indicating TLS 1.2 or below -> illegal_parameter), 6.2 L3986-3988 (missing_extension).

Two codes below are outside M-1..M-3 and included by ruling (fix-plan rows M-4, M-5 are added when committing): a ServerHello with no supported_versions reports 47 today where E.1 asks for protocol_version (70), and a real TLS 1.2 ServerHello is refused as 110 on its first legacy extension before the version is even looked at; a ServerHello with no key_share reports 47 where 6.2 defines missing_extension (109).

**Files:**
- Create: `src/tls/handshake/core/tls/serverhello_ver.c`
- Modify: `src/tls/handshake/core/tls/serverhello.c`, `serverhello_ext.c`, `serverhello_impl.h`, `serverhello.h` (the `alert` doc comment)
- Modify: `fuzz/fuzz_tlsc.c`, `fuzz/fuzz_tlsmsg.c` (include `serverhello_ver.c` beside `serverhello_ext.c`)
- Test: `tests/tls/serverhello_test.c`; `tests/tls/tlsdriver*_test.c` and `tests/tls/tlsc_test.c` only where an existing assertion names a code that this table changes (`grep -n 'alert == \|last_error' tests/tls`)

**Interfaces:**
- Produces (unchanged signatures): `tls_parse_server_hello`, `tls_parse_server_hello_group`; `serverhello_out.alert` now follows the table below. Rows 1-11 are checked in this order (first hit wins). Rows 12-16 come from the single-pass walk, so among them the first violation in extension order wins; row 17 is checked after the walk.

| # | condition | alert |
|---|---|---|
| 1 | fewer than 4 bytes, or the declared handshake length overruns `buf` (`hs_parse` fails). Bytes after the message are not looked at, as today (`handshake.c:25`); both callers pass exactly one message. No behaviour change, only the code | 50 |
| 2 | message type is not ServerHello | 10 |
| 3 | body shorter than 35, `legacy_session_id_echo` length > 32, or the prefix overruns the body | 50 |
| 4 | extensions length missing-but-bytes-remain, short of or past the body, or any extension header/data overruns the block (also a 1-3 byte tail) | 50 |
| 5 | no supported_versions (also: the body ends right after legacy_compression_method) and random ends in `44 4F 57 4E 47 52 44 01` or `.. 00` | 47 |
| 6 | no supported_versions otherwise | 70 |
| 7 | supported_versions data is not 2 bytes | 50 |
| 8 | selected_version != 0x0304 | 47 |
| 9 | legacy_version != 0x0303 | 70 |
| 10 | downgrade sentinel with 0x0304 selected (kept from today) | 47 |
| 11 | legacy_compression_method != 0 | 47 |
| 12 | a second key_share, supported_versions or pre_shared_key (M-1) | 47 |
| 13 | a type the SDK recognizes but 4.3 does not list for ServerHello (M-2): 0, 10, 13, 16, 42, 44, 45, 50, 57 | 47 |
| 14 | any other type | 110 |
| 15 | key_share data does not span one KeyShareEntry exactly / pre_shared_key not 2 bytes | 50 |
| 16 | key_share refused (group, key length) | 47 |
| 17 | no key_share | 109 |

  Row 13 needs no per-client "offered" list: 4.3 keys the rule on *recognizes*, not on *offered*. This retires the `shortcut:` comment in `serverhello_ext.c`.
- Produces (internal, `serverhello_impl.h`): `int serverhello_version(wired_span body, wired_span block, serverhello_out* out);` — rows 5-10: scans `block` for supported_versions (framing only, row 4 on overrun), sets `out->version`, returns 1 or 0 with `out->alert`. `sh_fields` gains `u8 seen;` (one bit per `sh_ext_tab` row).

- [ ] **Step 1: Failing tests** in `serverhello_test.c`, built on `build_sh` / `sh_parse_appended`, each asserting return 0 and `sh.alert`:
  - `test_serverhello_dup_ext`: a second supported_versions (`00 2b 00 02 03 04`) appended -> 47; a second key_share (copy of the first) -> 47; a second pre_shared_key (`00 29 00 02 00 00` twice) -> 47.
  - `test_serverhello_misplaced_ext`: for each of types 0, 10, 13, 16, 42, 44, 45, 50, 57 append `tt tt 00 00` -> 47; type 0xff01 (renegotiation_info) -> 110.
  - `test_serverhello_framing_is_decode_error`: handshake length one more than the buffer holds (overrun) -> 50; body cut to 34 bytes -> 50; `legacy_session_id_echo` length byte 33 with 33 bytes present -> 50; session_id length 0xff -> 50; extensions length +1 -> 50.
  - `test_serverhello_no_versions`: supported_versions retyped to 0xff01 is not enough (it must be absent): build a body that stops after legacy_compression_method -> 70; the same with random tail `DOWNGRD\x01` -> 47; with `DOWNGRD\x00` -> 47; a block holding only key_share -> 70; a block holding only renegotiation_info (`ff 01 00 01 00`) -> 70 (not 110).
  - `test_serverhello_no_key_share`: block holding only supported_versions -> 109.
  - `test_serverhello_wrong_type_alert`: type byte 8 -> 10.
  - Precedence rows: bad legacy_version plus an unknown extension -> 70; selected_version 0x0303 -> 47.
  - Update the existing assertions the table changes, to these values: `test_server_hello_rejects_missing_supported_versions` -> `sh.alert == 70`; `test_server_hello_truncated` and `test_server_hello_malformed_framing` -> 50 where they check the code; `test_server_hello_wrong_type` -> 10; any `tlsdriver` test feeding a ServerHello without supported_versions -> `err_crypto(70)`, without key_share -> `err_crypto(109)`.
- [ ] **Step 2:** `just test-fast` -> FAIL on the new codes.
- [ ] **Step 3:** Implement. `serverhello.c`: rows 1-3 and 11 set `out->alert` where they fail (the default `47` at `sh_parse` entry goes away; every refusal sets its own code); `sh_take` calls `serverhello_version` before `serverhello_walk`. `serverhello_ext.c`: `seen` bit per table row (row 12), the misplaced-type table (row 13: named macros where the header sits in this directory, the number with a comment otherwise), row 17 after the walk. `serverhello_ver.c`: rows 5-10 (`sh_version_ok`, `sh_legacy_version_ok`, `sh_downgrade_sentinel` move here).
- [ ] **Step 4:** `just test-fast` pass; `just ccn` on the three files; `just fuzz-smoke`.
- [ ] **Step 5: Commit** (gated): `fix(tls): ServerHello duplicate, misplaced and misframed input report the RFC 9846 alert (4.3, 6)`

**Ledger effect:** no row flips. 9846-145's gap line loses its M-1/M-2 sentence; 9846-142, 9846-145, 9846-146 gain the new test names. Fix-plan M-1, M-2, M-3 -> `[x]`; M-4, M-5 added as `[x]`. M-4 (70) is unit-tested only: no local server sends this client a ServerHello without supported_versions (Task 7).

---

### Task 2: The client sends an alert when it aborts (K-5)

**Ledger rows:** S-002, S-003, S-008, S-009, S-022, S-030, S-034, S-038. Spec: 6.2 L3890-3893 (on transmission or receipt of a fatal alert both sides close at once), L3895-3897 (SHOULD send the alert, MUST close without sending or receiving more), 7.3 L4245-4246 (current sending key, or plaintext with no key), 5.1 L3507-3511 (`legacy_record_version` 0x0303 on every record but the first ClientHello), 6 L3778-3780 (error alerts are sent at level fatal).

**Files:**
- Create: `src/tls/handshake/roles/tcpclient/tlsc_fin.c` — the Finished group moved unchanged out of `tlsc_flight.c`: `tlsc_send_fin`, `tlsc_app_keys`, `tlsc_fin_ok`, `tlsc_on_fin`. `tlsc_derive` stays in `tlsc_flight.c`, loses `static`, and is declared in `tlsc_impl.h`.
- Create: `src/tls/handshake/roles/tcpclient/tlsc_alert.c` — `tlsc_fail`, `tlsc_live` (moved from `tlsc.c`), `tlsc_alert_flush`.
- Modify: `tlsc.h` (two members), `tlsc_impl.h`, `tlsc.c`, `tlsc_msgbuf.c`, `tlsc_record.c`, `tlsc_flight.c`, `tlsc_ee.c`, `tlsc_cert.c` (every `tlsc_fail` site), `fuzz/fuzz_tlsc.c` (two includes)
- Test: `tests/tls/tlsc_test.c`

**Interfaces:**
- Produces (`tlsc_impl.h`):
  - `#define TLSC_AL_NONE 0`, `TLSC_AL_UNEXPECTED_MESSAGE 10`, `TLSC_AL_BAD_RECORD_MAC 20`, `TLSC_AL_RECORD_OVERFLOW 22`, `TLSC_AL_BAD_CERTIFICATE 42`, `TLSC_AL_ILLEGAL_PARAMETER 47`, `TLSC_AL_DECODE_ERROR 50`, `TLSC_AL_DECRYPT_ERROR 51`, `TLSC_AL_INTERNAL_ERROR 80`, `TLSC_AL_UNSUPPORTED_EXTENSION 110` (RFC 9846 6).
  - `int tlsc_fail(tlsc* c, int code, u8 alert);` — records `code` and `alert` if the state is live (the first failure sticks); returns 0. `TLSC_AL_NONE` means "send nothing".
  - `void tlsc_alert_flush(tlsc* c, wired_obuf* out);` — called once at the end of `tlsc_take`. If the state is an error, `c->alert != 0` and `!c->wr_shut`: append `{2, alert}` as an alert record and set `wr_shut`. Stage `TLSC_WAIT_SH` (no key yet): the 7 plaintext bytes `15 03 03 00 02 02 <alert>`, written directly by `tlsc_alert.c` — `tlsrec_put_plain` is not used, it writes record version `03 01` for the ClientHello (5.1 L3507-3511 wants `03 03` here); any later stage: `tlsrec_seal(&c->wr, TLSREC_ALERT, ...)` (24 bytes). No room or a refused seal: write nothing, still set `wr_shut`.
  - `void tlsc_derive(const tlsc* c, const u8* secret, const char* label, u8 out[32]);`
- Produces (`tlsc.h`, members of `tlsc`, each with a doc comment): `u8 alert;` (AlertDescription to send on abort), `u8 wr_shut;` (an alert was sent or given up: the write side is closed, RFC 9846 6.1 / 6.2).
- Consumes: Task 1's `serverhello_out.alert`.

Abort table (cause -> `code`, alert). Sites keep today's `code`.

| site | cause | alert |
|---|---|---|
| `tlsc_start_seeded` | the ClientHello does not fit `out` (nothing is connected yet; `tlsc_take` never runs) | 0 |
| `tlsc_next` | `tlsrec_deframe` < 0 | 22 |
| `tlsc_fill` | more bytes than `tlsc_room` offered (caller bug) | 0 |
| `tlsc_record` | outer type does not match the stage (plaintext after keys, protected before) | 10 |
| `tlsc_record` | `tlsrec_open` fails | 20 |
| `tlsc_on_ccs` | CCS not `01`, after the server Finished, or inside a split message (5 L3433-3435) | 10 |
| `tlsc_content` | inner type not 21..23; another type inside a split handshake message (5.1) | 10 |
| `tlsc_on_alert` | any alert that is not the accepted close_notify / user_canceled | 0 |
| `tlsc_on_app` | application data before `TLSC_DONE` | 10 |
| `tlsc_on_app` | `app` has no room | 80 |
| `tlsc_hs_bytes` | zero-length handshake fragment (5.1 L3472) | 10 |
| `tlsc_hs_bytes`, `tlsc_msg_next` | flight or message longer than `TLSC_MSGBUF_CAP` | 80 |
| `tlsc_dispatch` | message type not expected at this stage (4.7.3 L3346-3349 for a KeyUpdate before the Finished, 4.7.2 L3329-3331 for a post-handshake CertificateRequest) | 10 |
| `tlsc_on_sh` | HelloRetryRequest (same ruling as `tlsdriver_ch.c`: one group, share always sent) | 47 |
| `tlsc_on_sh` | `tls_parse_server_hello` fails | `sh.alert` |
| `tlsc_on_sh` | pre_shared_key selected (never offered) | 110 |
| `tlsc_on_sh` | cipher suite not offered (4.2.3 L1375-1376); non-empty `legacy_session_id_echo` (L1369-1371); all-zero x25519 secret (7.4.2 L4294) | 47 |
| `tlsc_on_sh` | ServerHello does not end its record (5.1 L3464-3467) | 10 |
| `tlsc_on_ee` | framing (lengths) | 50 |
| `tlsc_on_ee` | a type the SDK recognizes that 4.3 does not list for EncryptedExtensions (4.3 L1593-1596): 13, 41, 43, 44, 45, 50, 51 | 47 |
| `tlsc_on_ee` | any other type outside the three offered (0, 10, 16); this includes 42 and 57, which 4.3 allows here but this client never offers | 110 |
| `tlsc_on_ee` | duplicate type; ALPN reply is not exactly `http/1.1` | 47 |
| `tlsc_on_ee` | non-empty server_name data (trailing data, 4.3 L1562-1566) | 50 |
| `tlsc_on_cert` | `tls_cert_chain` fails; empty certificate_list (4.5.1 L2981-2982) | 50 |
| `tlsc_on_cert` | non-empty certificate_request_context | 47 |
| `tlsc_on_cert` | a CertificateEntry extension (none offered) | 110 |
| `tlsc_on_cert` | chain or host name not accepted (`TLSC_ERR_CERT`) | 42 |
| `tlsc_on_cv` | parse fails or bytes trail | 50 |
| `tlsc_on_cv` | scheme not offered (4.5.2 L3078-3080; `TLSC_ERR_CERT`) | 47 |
| `tlsc_on_cv` | signature does not verify (4.5.2 L3106-3107; `TLSC_ERR_CERT`) | 51 |
| `tlsc_on_fin` | length is not 36 | 50 |
| `tlsc_on_fin` | verify_data wrong (4.5.3 L3115-3117) | 51 |
| `tlsc_on_fin` | Finished does not end its record | 10 |
| `tlsc_on_fin` | no room in `out` for the client Finished | 80 |

Three rows are deliberate simplifications (rulings), each written as a `shortcut:` comment at its site: `tlsrec_open` reports no reason, so an inner plaintext over 2^14+1 (record_overflow, 5.2), an unprotected record over 2^14 in the plaintext stage (record_overflow, 5.1) and an all-zero inner plaintext (unexpected_message, 5.4 L3718-3719) also send bad_record_mac; `tls_cert_entry` exposes only the length of an entry's extensions, so a recognized-but-misplaced type in a CertificateEntry sends unsupported_extension (110) where 4.3 L1593-1596 asks for illegal_parameter (upgrade: have `cert.c` hand out the extension bytes); `castore_validate_chain` reports no reason, so expired, unknown CA and name mismatch all send bad_certificate (42, the code the server role uses), where 6.2 offers certificate_expired / unknown_ca.

- [ ] **Step 1: Failing tests** in `tlsc_test.c`.
  - Helper `static int tlsct_out_alert(usz off, tlsrec_dir* d, u8 desc)`: the bytes `tlsct_out[off..tlsct_ob.len)` are exactly one alert record `{2, desc}`; `d == 0` means the 7 plaintext bytes `15 03 03 00 02 02 desc`, otherwise the record opens under `d`. Client keys: handshake stage `tlsct_secret(s.hs, "c hs traffic", &s.tr, ...)` after `tlsct_keys`; open stage the existing `tlsct_ap("c ap traffic", &d)`.
  - `test_tlsc_ee_misplaced_ext`: OpenSSL's EncryptedExtensions with `tt tt 00 00` appended, re-sealed, for each of 13, 41, 43, 44, 45, 50, 51 -> `TLSC_ERR`, alert 47; for 42, 57 and 0xff01 -> alert 110.
  - `test_tlsc_abort_alert_table`: one row per line of the abort table that has an existing fixture (`test_tlsc_sh_checks`, `test_tlsc_sh_9846_checks`, `test_tlsc_ee_checks`, `test_tlsc_malformed`, `test_tlsc_cert_entry_ext_refused`, `test_tlsc_untrusted_root`, `test_tlsc_hostname_mismatch`, `test_tlsc_expired`, `test_tlsc_cv_wrong_key`, `test_tlsc_bad_finished`, `test_tlsc_out_of_order`, `test_tlsc_hrr_fails`, `test_tlsc_tls12_serverhello`): assert the state as today and `tlsct_out_alert(<bytes sent before>, <key or 0>, <alert>)`. ServerHello rows are plaintext (`d == 0`, offset 157 = `sizeof(tlsco_ch)`); EE..Finished rows are under the client handshake key at sequence 0; post-handshake rows (an unknown handshake type 99, a CertificateRequest `0d 00 00 03 00 00 00`, a flipped tag, application data of type 99) under the client application key. `test_tlsc_tls12_serverhello` expects 70 (Task 1 row 6).
  - `test_tlsc_abort_alert_once` (Review Focus 3): after the open handshake feed a protected fatal alert `{2, 40}` -> `TLSC_ERR`, `tlsct_ob.len` unchanged; then feed garbage -> still unchanged. Separately: a bad Finished then more bytes -> exactly one alert record in `out`.
  - `test_tlsc_abort_alert_no_room` (Review Focus 2): rerun a bad-EncryptedExtensions row with `tlsct_ob.cap` set to the bytes already sent + 23 (one short of the 24-byte record) -> `TLSC_ERR`, `len` unchanged, `c->wr_shut == 1`.
  - Regression: `test_tlsc_openssl_trace` (the four golden `cfin` records) passes untouched.
- [ ] **Step 2:** `just test-fast` -> FAIL (no `alert` member / three-argument `tlsc_fail`).
- [ ] **Step 3:** Split first (`tlsc_fin.c`, no behaviour change), then implement. `tlsc_ee.c`: the walk returns the alert (`u8`, 0 = accept) instead of 1/0; its rows table gains the alert of each data check (`{ALPN_TYPE, tlsc_alpn_ok, 47}`, `{SNI_TYPE, tlsc_sni_ok, 50}`), and a `static const u16` list of the seven recognized-but-misplaced types decides 47 against 110 for a type outside `tlsc_ee_types`. `tlsc_flight.c`: `tlsc_sh_ok` becomes `static u8 tlsc_sh_alert(const tlsc* c, wired_span msg, u8 spub[32])` (0 = accept), shaped like `server_hello_alert` in `tlsdriver_ch.c`. `tlsc_cert.c`: `tlsc_cert_list` returns the alert the same way. `tlsc_take`: `tlsc_alert_flush(c, out)` after the loop.
- [ ] **Step 4:** `just test-fast` pass; `just ccn` on each touched file; `just fuzz-smoke`; run the test binary once under valgrind `--track-origins=yes` (new struct members, build-and-verify.md).
- [ ] **Step 5: Commits** (gated): `refactor(tlsc): move the Finished handling to tlsc_fin.c`, then `feat(tlsc): send the alert when the handshake or the connection is aborted (RFC 9846 6.2, 7.3)`

**Ledger effect:** 9846-169 `[ ]` -> `[~]`; new row 9846-179 added `[~]` (Task 8 lists the new rows). The K-5 gap lines under 9846-142, 9846-143, 9846-145, 9846-146, 9846-155 are replaced by `test_tlsc_abort_alert_table` (rows stay `[x]`). 9846-164 stays `[~]` and gains the test as evidence that no path sends 117. Fix-plan K-5 -> `[~]` (wire pin in Task 7).

---

### Task 3: close_notify (K-1)

**Ledger rows:** S-020, S-038, S-049. Spec: 6.1 L3836-3839 (level warning; data after it ignored), L3857-3859 (MUST send before closing the write side unless an error alert was sent, L3857-3858; no effect on the read side), L3869-3875 (flush-then-close is a MAY this client does not take).

**Files:**
- Modify: `tlsc.h` (prototype, header comment), `tlsc_alert.c` (`tlsc_close`), `tlsc_record.c` (`tlsc_on_alert`), `tlsc.c` (`tlsc_seal`), `fuzz/fuzz_tlsc.c` (one `tlsc_close` call after the input is consumed)
- Test: `tests/tls/tlsc_test.c`

**Interfaces:**
- Produces (`tlsc.h`): `usz tlsc_close(tlsc* c, wired_obuf* out);` — RFC 9846 6.1: close the write side. Appends the alert `{1, 0}` sealed under the current write key (24 bytes) and sets `wr_shut`. A call that returns 0 (state not open, write side already shut, no room in `out`, or the seal refused) writes nothing and does **not** set `wr_shut`, so a later call with room still sends it. Returns the record length, or 0 (nothing written) unless the state is `TLSC_OPEN`, the write side is still open and `out` has room. The read side is untouched: `tlsc_take` keeps delivering data until the server's close_notify.
- Changed: `tlsc_seal` returns 0 once `wr_shut` is set. On a received close_notify (`tlsc_closing`), `tlsc_on_alert` writes the same record into `io->out` if the write side is still open, then sets `TLSC_CLOSED`; no room -> no record, state still `TLSC_CLOSED`.
- user_canceled is never sent (S-020 decision): no code path builds description 90.

- [ ] **Step 1: Failing tests.**
  - `test_tlsc_close_sends_warning`: open handshake, `tlsc_seal` one record (write sequence 0), `tlsc_close` -> returns 24; the record opens under the test's client application key at sequence 1 as type 21, content `01 00`; state still `TLSC_OPEN`.
  - `test_tlsc_close_notify_answered` (on OpenSSL's own bytes): feed `tlsco_p256_srv`, then `tlsco_p256_post` (it ends in OpenSSL's close_notify) -> `TLSC_CLOSED`; `out` holds the client Finished followed by exactly one 24-byte record that opens as `01 00`; `tlsct_ab.len > 1000` as in `test_tlsc_nst_ignored`.
  - `test_tlsc_close_table` (Review Focus 4), each row asserts return 0 and `out->len` unchanged: `tlsc_close` during the handshake (after the ServerHello only); `tlsc_close` twice; `tlsc_close` after the server's close_notify; `tlsc_seal` after `tlsc_close`; `tlsc_close` after an abort; `tlsc_close` with `c->wr.seq` set to `TLSREC_SEAL_LIMIT` by the test (the seal is refused; `c->wr_shut == 0` after); `tlsc_close` with 23 bytes free in `out` (one short of the 24-byte record) -> 0, `out->len` unchanged, `c->wr_shut == 0`, and the same call repeated with 24 bytes free -> 24. And the reverse order: `tlsc_close`, then a record that aborts (a flipped tag) -> `TLSC_ERR`, no alert, `out->len` unchanged (the write side is shut, P1 / P2). One more row: `tlsc_close`, then the server's data record and close_notify -> data delivered to `app`, state `TLSC_CLOSED`, no second close_notify (P2).
  - `test_tlsc_close_notify_no_room`: server close_notify with `out` full -> `TLSC_CLOSED`, nothing written.
- [ ] **Step 2:** `just test-fast` -> FAIL (`tlsc_close` undefined).
- [ ] **Step 3:** Implement; `tlsc_close` and the answer share one static helper in `tlsc_alert.c`.
- [ ] **Step 4:** `just test-fast` pass; `just ccn`; `just fuzz-smoke`.
- [ ] **Step 5: Commit** (gated): `feat(tlsc): send close_notify on close and in answer to the server's (RFC 9846 6.1)`

**Ledger effect:** 9846-167 `[ ]` -> `[~]`, 9846-168 `[ ]` -> `[~]`; new row 9846-178 added `[~]`; 9846-166 `[~]` -> `[x]` (dedicated test on OpenSSL's captured close_notify; receive side only). Fix-plan K-1 -> `[~]`.

---

### Task 4: KeyUpdate (K-2)

**Ledger rows:** S-023, S-024, S-019 (regression), S-025 / S-046 (unchanged: the seal limit counts per key because `tlsrec_keys` restarts `seq`). Spec: 4.7.3 L3346-3349 (before the Finished -> unexpected_message), L3351-3352 (MUST update the receiving keys), L3363-3365 (other value -> illegal_parameter), L3367-3369 (answer with update_not_requested), L3391-3392 (KeyUpdate goes out under the old key), L3401-3408 (2^48-1); 7.2 L4198-4201; 5.1 L3464-3467.

Exact values: KeyUpdate is handshake type 24, body one byte (`update_not_requested` 0, `update_requested` 1), so the whole message is `18 00 00 01 rr`. `application_traffic_secret_N+1 = HKDF-Expand-Label(application_traffic_secret_N, "traffic upd", "", 32)`, then key / iv per 7.3 (`tlsrec_keys`). The answer is `18 00 00 01 00` sealed under the **old** write key (27-byte record), after which the write key advances.

**Files:**
- Create: `src/tls/handshake/roles/tcpclient/tlsc_post.c` — `tlsc_on_nst` (moved from `tlsc_msgbuf.c`), `tlsc_on_ku`.
- Modify: `src/tls/handshake/core/tls/handshake.h` (`#define HS_KEY_UPDATE 24`), `tlsc.h` (members), `tlsc_impl.h`, `tlsc_msgbuf.c` (second column of the stage table), `tlsc_fin.c` (`tlsc_app_keys` keeps the secrets), `fuzz/fuzz_tlsc.c`
- Test: `tests/tls/tlsc_test.c`

**Interfaces:**
- Produces (`tlsc.h`, members of `tlsc`): `u8 c_ap[32];` / `u8 s_ap[32];` (the current client / server application_traffic_secret_N, RFC 9846 7.2; replaced in place on every update, wiped with the struct), `u64 wr_epoch;` (write-key updates made so far).
- Produces (`tlsc_impl.h`): `#define TLSC_KU_MAX ((1ULL << 48) - 1)` (4.7.3 L3401-3403); `int tlsc_on_ku(tlsc* c, wired_span msg, tlsc_io* io);`; `int tlsc_on_nst(tlsc* c, wired_span msg, tlsc_io* io);`.
- `tlsc_msgbuf.c`: a second table `tlsc_alts[]` of the same row type, `[TLSC_DONE] = {HS_KEY_UPDATE, tlsc_on_ku}` (Task 5 adds its row); `tlsc_dispatch` tries the primary row, then the alt row (a row with `fn == 0` matches nothing), else `tlsc_fail(c, TLSC_ERR, TLSC_AL_UNEXPECTED_MESSAGE)`.
- Consumes: `tlsc_fail` (Task 2), `wr_shut` (Tasks 2-3).

`tlsc_on_ku`, in this order: `msg.n != 5` -> decode_error (50); `msg.p[4] > 1` -> illegal_parameter (47, L3363-3365); not at a record boundary -> unexpected_message (10); advance `s_ap` and the read key; then, only if `msg.p[4] == 1 && !c->wr_shut && c->wr_epoch < TLSC_KU_MAX`: seal the answer (a refused seal -> internal_error 80), advance `c_ap` and the write key, `wr_epoch++`. No check on how many updates the peer has made (L3404-3406).

Transition table (state `TLSC_OPEN` unless noted) — this is the test list:

| # | given | event | expect |
|---|---|---|---|
| 1 | — | KU(0) | no bytes out; next server record must be under s_ap_1 (a record under s_ap_0 -> `TLSC_ERR`, alert 20) |
| 2 | — | KU(1) | 27-byte record out, opens under c_ap_0 as `18 00 00 01 00`; next `tlsc_seal` opens under c_ap_1 at sequence 0; server record under s_ap_1 accepted. Two more checks from this state, each on a fresh client: `tlsc_close` -> the 24-byte record opens under c_ap_1 (sequence 0) as `01 00`, not under c_ap_0; a record that aborts (a flipped tag) -> the 24-byte alert 20 opens under c_ap_1. Neither depends on the `ku` trace |
| 3 | — | KU(1), KU(1) | two answers, the second sealed under c_ap_1; `wr_epoch == 2` |
| 4 | — | KU(0) x3 then data under s_ap_3 | data delivered |
| 5 | `wr_shut` (after `tlsc_close`) | KU(1) | read key advances, no bytes out (P1, P4) |
| 6 | `wr_epoch = TLSC_KU_MAX` (set by the test) | KU(1) | read key advances, no bytes out, `wr_epoch` unchanged, state `TLSC_OPEN`; a following `tlsc_seal` still opens under c_ap_0 (S-024) |
| 7 | `user_canceled` seen | KU(0), then close_notify under s_ap_1 | `TLSC_CLOSED`; `out` gains exactly one 24-byte record that opens under c_ap_0 as `01 00` (Task 3's answer) |
| 7b | `user_canceled` seen | KU(1) | answered as row 2 (27 bytes under c_ap_0) |
| 8 | — | KU with body `02` | `TLSC_ERR`, alert 47 under c_ap_0 |
| 9 | — | KU with a 2-byte body (`18 00 00 02 00 00`) | `TLSC_ERR`, alert 50 |
| 9b | — | KU with an empty body (`18 00 00 00`) | `TLSC_ERR`, alert 50 |
| 10 | stage `TLSC_WAIT_EE`..`TLSC_WAIT_FIN` | KU under the handshake key | `TLSC_ERR`, alert 10 under the client handshake key (L3346-3349) |
| 10b | stage `TLSC_WAIT_SH` | a plaintext handshake record holding `18 00 00 01 00` | `TLSC_ERR`, the plaintext alert `15 03 03 00 02 02 0a` |
| 11 | — | NewSessionTicket, KU(0) in one record (KU last) | accepted, read key advances once |
| 12 | — | KU(0) then a NewSessionTicket in the same record | `TLSC_ERR`, alert 10; read key not advanced: `c->rd.key` and `c->rd.iv` equal a copy taken before the record |
| 13 | — | KU split across two records | accepted; with an application-data record between the halves -> `TLSC_ERR`, alert 10 |
| 14a | — | KU(1) with 26 bytes free in `out` | `TLSC_ERR`; the 27-byte answer does not fit and is not written; `out` gains exactly the 24-byte alert 80, which opens under c_ap_0 (the write key did not advance) |
| 14b | — | KU(1) with 23 bytes free in `out` | `TLSC_ERR`, `out->len` unchanged |
| 15 | `c->wr.seq = TLSREC_SEAL_LIMIT` (set by the test) | KU(1) | `TLSC_ERR`, `out->len` unchanged (the answer and the alert are both refused by the seal limit) |
| 16 | state `TLSC_CLOSED` (server close_notify fed first) | KU(1) under s_ap_0 | ignored: `out->len`, `c->rd` and `c->wr` unchanged (P5) |
| 17 | state `TLSC_ERR` | KU(1) under s_ap_0 | ignored: `out->len`, `c->rd` and `c->wr` unchanged (P5) |

- [ ] **Step 1: Failing tests** in `tlsc_test.c`.
  - Helper `static void tlsct_upd(u8 secret[32], tlsrec_dir* d)`: the test's own `hkdf_expand_label(secret, {"traffic upd", 11, empty}, 32)` in place, then `tlsrec_keys(d, secret)`. `tlsct_ap` gains an out-parameter for the secret (or a sibling `tlsct_ap_secret`).
  - `test_tlsc_ku_table` (rows 1-11 with 7b, 9b, 10b; rows 16-17), `test_tlsc_ku_boundary` (rows 12-13, Review Focus 5), `test_tlsc_ku_out_full` (rows 14a, 14b, 15, Review Focus 1). Row 7's close_notify check relies on Task 3.
  - Delete `test_tlsc_keyupdate_fails` (the behaviour it pinned is gone); `test_tlsc_nst_ignored` stays green (S-019).
- [ ] **Step 2:** `just test-fast` -> FAIL.
- [ ] **Step 3:** Implement. `tlsc_app_keys` derives into `c->c_ap` / `c->s_ap` instead of locals (the `master` wipe stays).
- [ ] **Step 4:** `just test-fast` pass; `just ccn`; `just fuzz-smoke`; valgrind `--track-origins=yes` once.
- [ ] **Step 5: Commit** (gated): `feat(tlsc): accept KeyUpdate and answer update_requested (RFC 9846 4.7.3, 7.2)`

**Ledger effect:** 9846-160 `[ ]` -> `[~]`, 9846-161 `[ ]` -> `[~]` (the label and the record are the test's own until Task 7). New rows: 9846-173, 9846-174 added `[~]`; 9846-175, 9846-176, 9846-180 added `[x]` (refusals of synthetic input, rows 8, 10 / 10b, 12-13). Fix-plan K-2 -> `[~]`.

---

### Task 5: CertificateRequest in the handshake, answered anonymously (K-3)

**Ledger rows:** S-005, S-048; S-027 / S-047 / S-050 out of scope (see Traceability). Spec: 4.4.2 L2673-2698 (follows EncryptedExtensions; context zero length in the main handshake; `extensions<0..2^16-1>`; unrecognized extensions ignored), 4.5.1.2 L2962-2963 (anonymous), 4.5.2 L3016-3018 (CertificateVerify only with a non-empty Certificate), 4.7.2 L3329-3331 (post-handshake request without post_handshake_auth -> unexpected_message; already the result of Task 2's dispatch row), 4.3.3 L1863-1865 (`SignatureSchemeList`, used only to build the test vector).

Exact values: CertificateRequest is type 13 (`0x0d`). The client's answer is `0b 00 00 04 00 00 00 00` (empty context, empty certificate_list) in its own record under the client handshake key (30 bytes), then the Finished record (58 bytes). The client Finished covers the transcript **including** the CertificateRequest and the client Certificate; the application traffic secrets cover the transcript only **through the server Finished** (7.1), so they are derived before the client Certificate is added.

**Files:**
- Modify: `src/tls/handshake/core/tls/handshake.h` (`#define HS_CERTIFICATE_REQUEST 0x0d`; `certreq.c` drops its private define and includes `handshake.h`, or — if that include crosses a layer the implementer may not cross — keeps a byte-identical define, which the unity TU accepts; report which), `tlsc.h` (member `u8 cert_req;`, header comment), `tlsc_impl.h`, `tlsc_cert.c` (`tlsc_on_cr`), `tlsc_msgbuf.c` (alt row `[TLSC_WAIT_CERT] = {HS_CERTIFICATE_REQUEST, tlsc_on_cr}`), `tlsc_fin.c`
- Test: `tests/tls/tlsc_test.c`

**Interfaces:**
- Produces (`tlsc_impl.h`): `int tlsc_on_cr(tlsc* c, wired_span msg, tlsc_io* io);` — a second CertificateRequest (`c->cert_req` set) -> unexpected_message (10); context length != 0 -> illegal_parameter (47); the extensions length not spanning the rest, or an extension overrunning the block -> decode_error (50); an empty block is accepted (S-005); extension contents are not read, so a block without signature_algorithms is accepted too (ruling). Adds the message to the transcript, sets `cert_req`, leaves the stage at `TLSC_WAIT_CERT`.
- `tlsc_fin.c`, the division after this task: `static void tlsc_app_secrets(tlsc* c)` derives `c->c_ap` / `c->s_ap` (and wipes `master`) right after the server Finished is in the transcript; `tlsc_app_keys` shrinks to installing them (`tlsrec_keys(&c->rd, c->s_ap)`, `tlsrec_keys(&c->wr, c->c_ap)`) and still runs after the client flight is sealed. Between the two, `tlsc_on_fin` first checks that `out` has room for the whole client flight (88 bytes with `cert_req`, 58 without) and fails with internal_error (80) before writing anything if not; then, when `cert_req`, adds and seals the empty Certificate before `tlsc_send_fin`. Without `cert_req` the bytes sent are unchanged.

- [ ] **Step 1: Failing tests** (server flights re-sealed from OpenSSL's p256 messages with `tlsct_reseal` / `tlsct_cat`, a CertificateRequest inserted after EncryptedExtensions; the test recomputes the server Finished over the new transcript as the other re-sealing tests do).
  - `test_tlsc_certreq_anonymous`: CR `0d 00 00 0b 00 00 08 00 0d 00 04 00 02 04 03` (body 11 bytes: context length `00`; extensions length `00 08`; one extension: type `00 0d`, data length `00 04`, data = `supported_signature_algorithms<2..2^16-2>` list length `00 02` + ecdsa_secp256r1_sha256 `04 03`) -> `TLSC_OPEN`; `out` after the ClientHello is a 30-byte record that opens under the client handshake key (sequence 0) as type 22 `0b 00 00 04 00 00 00 00`, then a 58-byte record (sequence 1) whose verify_data equals the test's own over CH..server Finished + client Certificate; a server record under `s ap traffic` derived over CH..server Finished is accepted.
  - `test_tlsc_certreq_empty_exts`: CR `0d 00 00 03 00 00 00` -> `TLSC_OPEN` (9846-152).
  - `test_tlsc_certreq_refused`, each `TLSC_ERR` with the alert under the handshake key: context length 1 (`0d 00 00 04 01 aa 00 00`) -> 47; extensions length one past the body -> 50; an extension overrunning the block -> 50; two CertificateRequests -> 10; CertificateRequest after Certificate -> 10; CertificateRequest before EncryptedExtensions -> 10.
  - `test_tlsc_certreq_flight_no_room`: the anonymous flight with 87 bytes free in `out` (it fits the 30-byte Certificate but not the 88-byte flight) -> `TLSC_ERR`; `out` gains exactly one 24-byte record, the alert 80 under the client handshake key at sequence 0 (no Certificate record was written).
  - `test_tlsc_certreq_post_handshake`: CR after the open handshake -> `TLSC_ERR`, alert 10 under the application key (4.7.2).
  - Regression: the four golden `cfin` records unchanged.
- [ ] **Step 2:** `just test-fast` -> FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `just test-fast` pass; `just ccn`; `just halstead-check` (confirm `tlsc_fin.c` and `tlsc_cert.c`); `just fuzz-smoke`.
- [ ] **Step 5: Commit** (gated): `feat(tlsc): answer a CertificateRequest with an empty Certificate (RFC 9846 4.4.2, 4.5.1.2)`

**Ledger effect:** 9846-152 `[ ]` -> `[~]`, 9846-156 `[ ]` -> `[~]`; new row 9846-177 added `[x]` (`test_tlsc_certreq_post_handshake`). 9846-157 leaves the denominator: it moves to 対象外 ("TCP クライアントは証明書を送らない", S-048 / S-050 decisions). Fix-plan K-3 -> `[~]`.

---

### Task 6: The HTTPS client lets the alerts out

**Ledger rows:** S-020, S-049 (the caller's half). Spec: 6.1 L3857-3858, 6.2 L3895-3897.

**Files:**
- Modify: `src/app/https/client/https.c` (`https_end`), `https_io.c` (`https_flush` loses `static`), `https_impl.h` (prototype), `https.h` (the `WIRED_HTTPS_TX_CAP` sizing comment)
- Test: `tests/app/https_test.c`

**Interfaces:**
- Consumes: `tlsc_close` (Task 3); alert bytes already queued by `tlsc_take` (Tasks 2-5).
- `https_end`, before `tcpc_close`: if `r->fd >= 0`, `tlsc_close(&r->tls, &tx)` into `https_tx_room` (a no-op unless the TLS state is `TLSC_OPEN`: DNS and connect stages, aborts and answered close_notify write nothing), then one `https_flush(r)`. Both run before `bytes_wipe(&r->tls, ...)` (`https.c:15`): `tlsc_close` needs the write key, and that wipe is what erases `c_ap` / `s_ap`, which now live as long as the connection (S-040). Comment at the site: `shortcut: one non-blocking send; a socket that would block loses the alert (RFC 9846 6.2 SHOULD). Upgrade to a draining close state if a peer is seen to depend on it.`
- `WIRED_HTTPS_TX_CAP` stays 2048. Sizing rationale to write beside it: ClientHello <= ~420, client Certificate 30, Finished 58, request <= 876, close_notify or alert 24 = 1408; the remaining 640 bytes are the KeyUpdate answers one request can make (23 x 27), after which the request fails (Review Focus 1).

- [ ] **Step 1: Failing tests** in `https_test.c` (the socketpair replay fixtures).
  - `test_https_e2e_openssl_replay`: the expected byte count gains 24; the last 24 bytes read on the server side start `17 03 03 00 13`.
  - `test_https_e2e_untrusted_root`: the server side reads, after the ClientHello, one 24-byte record starting `17 03 03 00 13` (the bad_certificate alert; its content is pinned in `tlsc_test.c`) and then EOF.
  - `test_https_abort_sends_close_notify`: `wired_https_abort` after the handshake -> the same 24-byte tail; `test_https_abort_closes_fd` (abort before TLS) still writes nothing.
  - `test_https_ku_flood_fails`: after the replayed handshake set `httpst_r.tx_n = WIRED_HTTPS_TX_CAP - 26` (as if earlier answers had filled it), seal one `18 00 00 01 01` as a handshake record with a copy of `httpst_r.tls.rd` (the client's read direction is the server's write key and sequence) and write it on the server side -> `WIRED_HTTPS_E_TLS`; `tx_n == WIRED_HTTPS_TX_CAP - 2` when `https_end` runs (the 27-byte answer did not fit, the 24-byte alert did; Task 4 row 14a).
- [ ] **Step 2:** `just test-fast` -> FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `just test-fast` pass; `just ccn src/app/https/client/https.c`; `just guide-verify` (an HTTPS guide page's golden output must not change; if it does, review the diff before `--update`).
- [ ] **Step 5: Commit** (gated): `feat(https): send close_notify or the pending alert before closing the socket (RFC 9846 6.1, 6.2)`

**Ledger effect:** none on its own; it is the precondition for Task 7 capturing the client's bytes from a real socket.

---

### Task 7: Pin the new behaviour to OpenSSL captures

**Who:** the coordinator, by hand (loopback sockets, `tasks/` is gitignored), with a `quic-coder` for the test edits. Harness: `tasks/i341-tls/` (`run.sh`, `client.c`, `golden.py`, existing PKI under `pki/`; do not regenerate the PKI).

**Files:**
- Modify (not committed): `tasks/i341-tls/run.sh`, `client.c`, `golden.py`, `README.md`
- Create: `tests/tlsc_openssl_golden_post.h` (new arrays only; `tests/tlsc_openssl_golden.h` stays byte-identical so no existing test or fuzz seed moves)
- Modify: `tests/tls/tlsc_test.c`, `fuzz/corpus/fuzz_tlsc/` (add the new server flights as seeds)

Traces (same client parameters as today: seed 0..63, host nip05.test, now 20270101000000, so `tlsco_ch` is shared). Every `s_server` run adds `-msg -msgfile out/<trace>/msg.log`; the log line is the proof that OpenSSL decoded what the client sent. Each trace has its own fallback: what stays `[~]` if the capture or its proof fails.

| trace | `s_server` | client does | golden arrays | proof of acceptance | if it fails |
|---|---|---|---|---|---|
| `cr` | p256 args + `-verify 1` | handshake, GET | `tlsco_cr_srv`, `tlsco_cr_cflight` (30 + 58 bytes) | OpenSSL answers the GET | 9846-152, 9846-156 and fix-plan K-3 stay `[~]` |
| `ku` | no `-www`, no `-quiet`; stdin kept open, because `s_server` exits on stdin EOF: `(sleep 1; printf 'K\n'; sleep 1; printf 'pong\n'; sleep 5) | openssl s_server ...` | handshake; send `ping\n`; read until the text line arrives; send `ping2\n`; `tlsc_close` | `tlsco_ku_srv`, `tlsco_ku_post` (NewSessionTickets, KeyUpdate, the text line), `tlsco_ku_cku` (27 bytes), `tlsco_ku_cclose` (24 bytes) | server stdout shows `ping2` (sealed under c_ap_1); `msg.log` shows `<<<` KeyUpdate and `<<<` Alert warning close_notify | 9846-160, 9846-161, 9846-167, 9846-173, 9846-174, 9846-178 and fix-plan K-1, K-2 stay `[~]` |
| `badca` | p256 args | anchor = i341-root2 | `tlsco_badca_srv`, `tlsco_badca_calert` (24 bytes) | `msg.log`: `<<<` Alert fatal bad_certificate | 9846-169, 9846-179 and fix-plan K-5 stay `[~]` |
| `hrr` | p256 args, stateful (no `-stateless`) | the harness does not hand the client the server's real ServerHello: it feeds it `tlsco_hrr_srv` instead, then forwards the client's 7 bytes to the server socket | `tlsco_hrr_srv` (a HelloRetryRequest record), `tlsco_hrr_calert` (7 bytes) | `msg.log`: `<<< TLS 1.3, Alert [length 0002], fatal illegal_parameter` (observed on OpenSSL 3.0.13) | 9846-169 stays `[~]` (its plaintext half is unpinned) |

Why `hrr` is built this way: the plaintext alert needs a first flight that this client refuses, and a real server that then decodes the alert. No `s_server` mode gives both. `-tls1_2` sends no ServerHello: the ClientHello offers only TLS_AES_128_GCM_SHA256 (`clienthello.c:38`), so OpenSSL answers handshake_failure. `-groups P-256` sends no HelloRetryRequest: supported_groups holds x25519 alone, so OpenSSL again answers handshake_failure. `-stateless` does send a cookie HelloRetryRequest, but measured on OpenSSL 3.0.13 it keeps no state afterwards, does not log the client's alert and answers unexpected_message, so the evidence line never appears. Hence a stateful server whose first flight the harness replaces.

`tlsco_hrr_srv` is the 181-byte HelloRetryRequest record captured once from `openssl s_server -stateless` with the p256 arguments, **without** the ChangeCipherSpec record `14 03 03 00 01 01` that follows it on the wire (the client aborts on the HelloRetryRequest; the CCS is dropped from the fixture, and the header comment says so). If that capture is not at hand, the fallback fixture is the stateful server's own ServerHello record with its 32-byte random overwritten by the HelloRetryRequest value (4.2.3), i.e. a rewritten capture. Either way the server-side input of this trace is a **rewritten / substituted capture, not a live exchange** — the precedent is row 9846-143 (`test_tlsc_sh_9846_checks`, an OpenSSL ServerHello rewritten) — while the client's 7 bytes `15 03 03 00 02 02 2f` are decoded by a live OpenSSL. The golden header and the ledger's test line both state this. Consequence: **M-4 (protocol_version 70) stays unit-tested only**, and no ledger row's `[x]` depends on it.

Not capturable, staying on unit tests: a post-handshake CertificateRequest (OpenSSL refuses to send one to a client that did not offer post_handshake_auth; 9846-177), the 2^48-1 bound itself (`test_tlsc_ku_table` row 6), and OpenSSL reading the client's *answer* to its close_notify (9846-168, see below).

- [ ] **Step 1: Probe.** Extend `run.sh` / `client.c` for one trace at a time and confirm the proof column by eye before trusting any byte. One mechanism is unverified until this step: that `K` on stdin produces a KeyUpdate in the mode the harness drives. The `hrr` evidence line was observed on OpenSSL 3.0.13 with the stateful server; confirm it again in the harness run. For each trace whose proof does not appear, record what was seen in `tasks/i341-tls/README.md`, skip its replay test and apply its "if it fails" column.
- [ ] **Step 2:** `golden.py` writes `tests/tlsc_openssl_golden_post.h` (header comment: OpenSSL version, date, command lines, like the existing header).
- [ ] **Step 3: Failing-then-passing replay tests** in `tlsc_test.c` (each feeds the captured server bytes to a seeded client and compares the client's bytes with the captured ones, byte for byte):
  - `test_tlsc_openssl_certreq`: `tlsco_cr_srv` -> `TLSC_OPEN`, `tlsct_sent(tlsco_cr_cflight, 88)` after the ClientHello. Plus the rewritten-capture row for 9846-152: OpenSSL's CertificateRequest with its extensions block emptied, flight re-sealed -> `TLSC_OPEN`.
  - `test_tlsc_openssl_keyupdate`: `tlsco_ku_srv`, `tlsc_seal("ping\n")`, `tlsco_ku_post` -> the client's bytes after its first data record equal `tlsco_ku_cku`; the text line is in `app`; `tlsc_seal("ping2\n")` then `tlsc_close` -> last 24 bytes equal `tlsco_ku_cclose`.
  - `test_tlsc_openssl_bad_certificate`: root2 as anchor, `tlsco_badca_srv` -> `TLSC_ERR_CERT`, client bytes after the ClientHello equal `tlsco_badca_calert`.
  - `test_tlsc_openssl_hrr`: `tlsco_hrr_srv` (the substituted HelloRetryRequest record, no CCS) -> `TLSC_ERR`, client bytes after the ClientHello equal `tlsco_hrr_calert` = `15 03 03 00 02 02 2f`. Comment: the server input is a substituted capture (precedent 9846-143); the alert bytes are the ones a live OpenSSL logged as `fatal illegal_parameter`.
- [ ] **Step 4:** `just test-fast` pass; `just fuzz-smoke`.
- [ ] **Step 5: Commit** (gated): `test(tlsc): pin CertificateRequest, KeyUpdate, close_notify and abort alerts to OpenSSL 3.0.13 traces` (the subject names only the traces that were captured)

**Ledger effect (each only if its trace was captured, its proof seen and its replay test green):**
- `cr`: 9846-156 -> `[x]`; 9846-152 -> `[x]` (rewritten `cr` capture, the precedent of 9846-143). Fix-plan K-3 -> `[x]`.
- `ku`: 9846-160, 9846-161, 9846-173, 9846-174 -> `[x]` (161's bound itself is `test_tlsc_ku_table` row 6); 9846-167, 9846-178 -> `[x]` (the client-initiated close_notify, which `msg.log` shows OpenSSL decoded). Fix-plan K-2, K-1 -> `[x]`.
- `badca` and `hrr` together: 9846-169 -> `[x]` (protected and plaintext; with only one of the two it stays `[~]`). Its test line in the ledger says that the `hrr` server input is a substituted capture, as 9846-143's line does. `badca` alone: 9846-179 -> `[x]`, fix-plan K-5 -> `[x]`.
- 9846-168 stays `[~]`: replaying OpenSSL's close_notify shows the client answers, not that a peer decoded the answer, and `s_server` closes its socket right after its own close_notify. It becomes `[x]` only on a capture where the peer's own log shows the client's close_notify arriving *after* the peer sent its own (`msg.log` `>>>` close_notify followed by `<<<` close_notify), for example from a server that half-closes and keeps reading. The fix-plan K-1 line records this remainder.

---

### Task 8: Ledgers and prose

**Files (`jp-writer` for the Japanese prose; the coordinator for the ledgers):**
- `docs/features/rfc9846.md`: the row edits listed under each task, in the commit of that task; here the final sweep — the new rows below present, the coverage line recounted, 9846-157 moved to 対象外, and the 対象外 preamble sentence that points at K-4 reworded to the K-4 ruling (the extraction is not done; client-side requirements outside the 9846 delta are not extracted).
- `docs/security/limitations/https-client.md`: the sections that say KeyUpdate / CertificateRequest fail the connection (around lines 113-123) and "クライアントはアラートを送らない" (around line 161) rewritten to the new behaviour and its limits (anonymous only; answers but never initiates KeyUpdate; one send attempt for the last alert; post-handshake CertificateRequest refused).
- `docs/design/https-client.md` section 6.2: rows for alerts, close_notify, KeyUpdate, CertificateRequest with the function names.
- `src/tls/handshake/roles/tcpclient/tlsc.h`: the file header comment (it still says a CertificateRequest and a KeyUpdate end the connection).
- `tasks/fix-plan-2026-11-20.md`: K-1, K-2, K-3, K-5, M-1..M-3 `[x]` with commit, test names and CI run; new rows M-4 (no supported_versions -> protocol_version) and M-5 (no key_share -> missing_extension) added already closed by Task 1; K-4 closed as not done, with the ruling's reason and reopen condition (Decisions).
- `tasks/tlsc-rest-plan.md`: first line `closed (YYYY-MM-DD), successor: docs/features/rfc9846.md`.

- [ ] **Step 1:** Edit; `just features-check`; `just docs`; `cd guide && pnpm build` only if a guide page names the changed limits (`grep -rn 'KeyUpdate\|close_notify' guide/src`).
- [ ] **Step 2: Commit** (gated): `docs(features): TCP TLS client alerts, close_notify, KeyUpdate and CertificateRequest`
- [ ] **Step 3:** Final `hymme:diff-review` over the whole range; fix findings; push; CI green.

**New ledger rows** (MUSTs this plan implements that have no row today; IDs appended after 9846-172, each placed in its section, written by `jp-writer` in the ledger's EARS style, added in the commit of the task named):

| ID | section, lines | requirement | task | state |
|---|---|---|---|---|
| 9846-173 | 4.7.3 L3351-3352 | on a KeyUpdate the TCP client updates its receiving keys | 4 | `[~]`, `[x]` with `ku` |
| 9846-174 | 4.7.3 L3391-3392 | the TCP client seals its KeyUpdate under the old key and uses the next key only after it | 4 | `[~]`, `[x]` with `ku` |
| 9846-175 | 4.7.3 L3363-3365 | a request_update other than 0 or 1 ends the connection (illegal_parameter) | 4 | `[x]` (`test_tlsc_ku_table` row 8) |
| 9846-176 | 4.7.3 L3346-3349 | a KeyUpdate before the server Finished ends the connection (unexpected_message) | 4 | `[x]` (rows 10, 10b) |
| 9846-177 | 4.7.2 L3329-3331 | a post-handshake CertificateRequest ends the connection (unexpected_message; post_handshake_auth is never offered) | 5 | `[x]` (`test_tlsc_certreq_post_handshake`) |
| 9846-178 | 6.1 L3857-3858 | the TCP client sends close_notify before it closes its write side, unless it already sent an error alert | 3, 6 | `[~]`, `[x]` with `ku` |
| 9846-179 | 6.2 L3895-3897 | on a fatal error the TCP client sends the alert and reads and sends nothing more | 2 | `[~]`, `[x]` with `badca` |
| 9846-180 | 5.1 L3464-3467 | a KeyUpdate that does not end its record ends the connection (unexpected_message) | 4 | `[x]` (`test_tlsc_ku_boundary`) |

**Expected totals** (today: テスト済み 145/172、間接 19、未テスト 8). Denominator: 172 + 8 new - 1 (9846-157) = 179.
- Every trace captured: テスト済み 160/179、間接 19、未テスト 0. Tested = 145 + 9846-166 + {152, 156, 160, 161, 167, 169} + the 8 new rows; indirect = 19 - 9846-166 + 9846-168.
- No trace captured: テスト済み 150/179、間接 29、未テスト 0 (tested = 145 + 9846-166 + 175, 176, 177, 180).
- `just features-check` is the authority; a different count means a row was missed.

---

## Traceability (S-ID -> task)

| S-ID | where |
|---|---|
| S-002, S-003, S-033 (receive side), S-034 | Task 1 (codes), Task 2 (sent) |
| S-005 | Task 5 (`test_tlsc_certreq_empty_exts`), Task 7 |
| S-007 | Tasks 4, 5: the two messages the client now builds are constants, asserted byte for byte |
| S-008, S-009 | Task 1 (M-1..M-3), Task 2 (decode_error / unsupported_extension sent) |
| S-019 | Task 4 regression (`test_tlsc_nst_ignored`, table row 11) |
| S-020 | Task 3 (level warning), Task 6; user_canceled is never sent (decision) |
| S-021 | done (9846-165); Task 4 table row 7 covers its meeting with KeyUpdate |
| S-022 | Task 2 (every abort has a specific code; 117 is never sent) |
| S-023, S-024 | Task 4, Task 7 |
| S-025, S-046 | done (9846-162, 9846-163); Task 4 leaves `tlsrec` untouched |
| S-030 | Task 2 (bad_certificate), Task 7 (`badca`) |
| S-038 | Task 2 (plaintext before keys, current key after), Task 3, Task 7 |
| S-040 | Tasks 4, 6: `c_ap` / `s_ap` now live for the whole connection (KeyUpdate needs them) instead of being wiped at the Finished. Each update overwrites the old secret in place (7.2 L4203-4206); `https_end` wipes them with the struct (`bytes_wipe(&r->tls, ...)`, `https.c:15`), after `tlsc_close`. 9846-172 keeps its text (key-share private key, shared secret, handshake secrets) and stays `[~]` |
| S-048 | Task 5, Task 7 |
| — (no S-ID; 8446-era MUSTs behind K-1, K-2, K-5) | new rows 9846-173..180, Task 8 |
| S-049 | Task 3, Task 6 |

**Out of scope, with the reason:**
- S-027 (client half), S-047 (client half), S-050: rules for a certificate the client sends. The client answers anonymously (S-048 decision) and has no key to sign with, so no certificate path exists. Ledger row 9846-157 moves to 対象外.
- S-045: the client sends no early data (unchanged).
- Post-handshake client authentication (4.3.6, 4.7.2): post_handshake_auth is not offered; a post-handshake CertificateRequest is refused with unexpected_message (Task 2 / Task 5 test), which is the whole requirement for such a client.
- Sending `update_requested` / rekeying at the seal limit: S-025 decision (close instead) stands.
- HelloRetryRequest support: stays refused, now with illegal_parameter (ruling); a cookie-only HelloRetryRequest from a real server is refused too. Outside K and M.
- K-4 (whole-role extraction): not done (ruling, Decisions).

