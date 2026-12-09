closed (2026-12-09), successor: tasks/fix-plan-2026-11-20.md (section I). Progress was tracked in the SDD ledger; the step checkboxes below are the write-once plan, not a ledger.

# Spec deltas, batch 1 (rsr-11, RFC 9868, RFC 9295, RFC 8813, RFC 9651) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Execution is fixed: subagent-driven, `quic-coder` implementers for `src/` (TDD), the coordinator alone wires `tests/run.c`, commits and pushes.

**Goal:** Close every "not satisfied" requirement in the five reviewed delta ledgers, update the features ledgers and src citations they name, and land the citation-only fix-plan items I-10..I-14.

**Architecture:** Six independent tasks. Tasks 1, 2, 5 touch disjoint domains (srvloop rx accounting, AF_XDP frame parse, sfield/WT negotiation). Tasks 3 and 4 both edit `keyusage.c` and run in order 3 then 4. Task 6 is comment/doc only; its `san_x509.c` part runs last.

**Tech Stack:** C (libc-free, freestanding), unity test build `tests/run.c`, `just` recipes, `docs/features` ledgers checked by `scripts/check_features.py`.

**Spec (requirements ledgers, reviewed, all S-IDs closed):**
- `tasks/loopeng/ReliableReset11-delta.extract.md` (draft-ietf-quic-reliable-stream-reset-11, text in `tasks/specs/`)
- `tasks/loopeng/Udp9868-delta.extract.md` (RFC 9868)
- `tasks/loopeng/Ed9295-delta.extract.md` (RFC 9295 §3)
- `tasks/loopeng/Ecdh8813-delta.extract.md` (RFC 8813 §3)
- `tasks/loopeng/Sf9651-delta.extract.md` (RFC 9651)
- `tasks/fix-plan-2026-11-20.md` section I (I-4, I-6..I-9 are the deltas above; I-10..I-14 are Task 6)

Each implementer reads its own ledger in full before Step 1; line numbers there point into `tasks/specs/*.txt`.

## Global Constraints

- **Do not touch** `src/crypto/pki/encoding/x509/san*.c`, `san*.h`, `nameconstraints*`, `src/crypto/asymmetric/ecc/p256*`, `src/tls/handshake/roles/tcpclient/tlsc_cert.c`, `src/tls/ext/salpn/sni_check.h`, `tests/crypto/san*_test.c`, `tests/crypto/nameconstraints_test.c`, `tests/crypto/p256_ecdhe_test.c`, `tests/tls/sni_check_test.c` (another in-flight, uncommitted change owns them). Only exception: Task 6 Step 5, run last, after `git status` shows `san_x509.c` clean. The coordinator stages with `git add <explicit paths>` only, never `git add -A`/`.`/`-u`/`commit -a`, which would sweep those hunks.
- Implementers (`quic-coder`): edit only the files listed in their task; no `git add`/`commit`/`push`; do not edit `tests/run.c` or `justfile`; verify isolated builds in `$TMPDIR`. Emit tool calls as structured calls, never as prose markup. Temporary diagnostics: none expected; if added, one file, removed before reporting.
- Coordinator: wires `tests/run.c` (3 edits per new file: production include, test include, call in `main()`), then `grep` that each edit landed; checks `git ls-remote origin main` against the local base after collecting each implementer's work.
- libc-free: `src/` includes only `sys/syscall.h` types and `util/*`/project headers; no inline asm/builtins/raw syscalls outside `src/common/arch/`.
- Complexity per function: CCN <= 3, nesting depth <= 2 (`just ccn`), cognitive <= 4 (`just lint`), Halstead per function exits <= 4, params <= 7, per file volume <= 8000 and bugs <= 2 (`just halstead-check`). Count `&&`, `||`, `?:`, `if`, `for`, `while` before writing; split compound conditions into predicate helpers.
- Unity build: every `static` helper, macro and typedef shares one namespace. Before adding any name, `grep -rn '<name>' src/ tests/`. Non-static internal API carries its module token (`sfd_*`, `utf8_*`, `x509_*`, `xdpf_*`, `rxacct_*`).
- Commit gate (every commit, same working tree):
  ```sh
  if just test-fast 2>&1 | grep -q "all tests passed" \
     && just ninja >/dev/null 2>&1 \
     && just ccn; then git commit -m "..."; fi
  ```
  plus `[ "$(find src -name '*.c' | wc -l)" = "$(find build/src -name '*.o' | wc -l)" ]` and `just wire-check` after any wiring change. Never pipe a gate into `tail`/`head` before `&&`; never `;`-chain gate and commit.
- Before push, per touched type: `.c/.h` -> `just fmt-check` and `just lint` (pinned toolchain via nix devShell; if the sandbox blocks `nix develop`, say so and watch the CI run); `src/**/*.h` -> `just docs`; `src/` signature change reachable from `fuzz/*.c` -> `just fuzz-smoke`; `src/**`/`examples/**` -> `just halstead-check`; `docs/features/**` -> `just features-check` then `python3 scripts/check_features.py --fix`; `docs/security/vuln-ledger.md` -> `just vuln-check`; `guide/**` -> `cd guide && pnpm lint && pnpm check && pnpm test && pnpm build && pnpm test:dist` and `just guide-verify`. Any new symbol -> one full `just test` (single TU) before push.
- RFC citations in comments name the primary source and section (`RFC 9295 3`, `draft-ietf-quic-reliable-stream-reset-11 5.2`). Test constants are re-derived by hand (values below were computed and cross-checked; implementers re-check, never copy from a search snippet).
- Wire-format rows stay `[~]` in `docs/features` until a test pins one side to an RFC vector or a real-peer capture; loopback/hand-built agreement alone is not `[x]`.
- Test buffers use the production sizes (60/64-byte golden frames, the request's `wt_avail[256]`, real loop structs via `lpcov_loop()`).
- No compatibility layer: renamed APIs update every caller, test, fuzz harness, `examples/` and `guide/` in the same change; no aliases.
- `docs/features`: follow `docs/features/FORMAT.md` (one-sentence EARS, `(§x)` after the ID, next free ID, `- test:` lines grep-verified, `[~]` uses `- evidence:`). Prose in です・ます, requirement sentences in 常体.
- Never write ledger S-IDs, I-numbers, "EARS"/"loopeng"/method names in `src/`, `docs/`, `tests/` or commit messages.
- Decisions already taken (record them, do not reopen): rsr S-015 deviation (WT data streams keep Reliable Size = WT header length on a STOP_SENDING answer: the webtrans MUST outranks the rsr-11 5.4 SHOULD; reason goes in a src comment and in the WT ledger); X25519/X448 keyUsage allows at most one of encipherOnly/decipherOnly; trust anchors get no SPKI-specific keyUsage check (RFC 5280 6.1: anchors are inputs); id-ecPublicKey certs with keyEncipherment/dataEncipherment are NOT rejected by the verifier (RFC 8813 3's MUST NOT binds issuers; Go/BoringSSL accept; cert-manager's default EC certs set digitalSignature+keyEncipherment) — a deliberate verifier deviation recorded in the Ecdh8813 ledger and rfc5480.md; id-ecDH/id-ecMQV do forbid dataEncipherment; a present-but-undecodable keyUsage fails closed in every check.
- Commits: conventional micro-commits (~30-50 lines), trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` (confirm with `git log -1 --format=%B`). Update the delta ledger's traceability "テスト" column and the fix-plan row in the same breath as the commit (tasks/ is gitignored; edit in place, do not overwrite).

## Review Focus

1. **EC certificates with keyEncipherment** (cert-manager defaults, RSA-template ECDSA certs): must keep validating, since the verifier deviates on purpose. Task 4 keeps `kuds` (P-256, DS+KE) accepted in `test_leaf_ku_without_digital_signature_rejects` and lists it under the deviation row.
2. **Parameters that RFC 8941 already forbade** (`;Q=1` uppercase key, `;q=` empty value, trailing comma `"a",`) in WT-Available-Protocols: after Task 5 the whole field is ignored, so a client that sent sloppy parameters loses its WT-Protocol. Task 5 pins these three inputs.
3. **RESET_STREAM_AT arriving before the data below Reliable Size** (normal reordering, rsr-11 5.1): the new final-size fixing must not reject the later STREAM frames that stay at or below the final size. Task 1 test (d) pins "STREAM below final size after RESET_STREAM_AT -> 0".
4. **UDP Length vs checksum order**: a UDP Length beyond the IP payload must be rejected before the checksum reads `UDP Length` bytes (out-of-bounds read otherwise). Task 2 pins `0x0b` (exceeds) and `0x07` (< 8) under `XDPFRAME_SKIP_UDP_CSUM` too, so the length check cannot hide behind the checksum.
5. **An EC leaf whose keyUsage lacks digitalSignature** (e.g. keyAgreement only, a key-agreement cert offered as a TLS server cert): `castore_leaf_ku_signs` must reject it. Task 4 adds an OpenSSL fixture with keyUsage keyAgreement only and pins the rejection (RFC 5280 4.2.1.12 consistency).

---

### Task 1: draft-ietf-quic-reliable-stream-reset-11 receive checks

Ledger: `ReliableReset11-delta.extract.md`. Unsatisfied: S-009 (second half), S-011, S-012 (a)(b), S-013 (RESET_STREAM_AT-first case). Root cause: `RXACCT_BY_KIND` in `srvloop_rxacct_frame.c` has no `FK_RESET_STREAM_AT`, and no reset error code is remembered. Design note 5 is resolved: `framewalk.c` measures RESET_STREAM_AT with `reset_stream_at_decode` (incl. `rs_at_size_ok`), so `srvloop_wt_reset_frame`'s decode-failure-to-0 fold is unreachable; no change there.

**Files:**
- Modify: `src/app/http3/server/srvloop/srvloop_rxacct.h` (struct `wired_srvloop_rxacct`)
- Modify: `src/app/http3/server/srvloop/srvloop_rxacct_frame.c`
- Modify: `src/app/http3/server/srvloop/srvloop_rxacct.c` (`rxacct_claim` sets fields one by one and does NOT zero the entry: add `reset_seen = 0; reset_code = 0;` there)
- Modify (comments only): `src/app/http3/server/srvloop/dispatch_queue.c`, `src/app/http3/server/srvrun/srvrun_wt.c`, `src/tls/handshake/core/sdrv/sdrv_p256.c`, `src/tls/handshake/core/sdrv/sdrv.h`, `src/tls/ext/tparam/tparam.h`, `src/tls/ext/stp/server_tp.c`, `src/transport/packet/frame/frame/stream_ctl.c`, `src/transport/packet/frame/frame/stream_ctl.h`, `src/transport/packet/frame/pipeline/framewalk.c`
- Test: `tests/app/srvloop_test.c` (next to `test_srvloop_rxacct_retired_stream_ignored`, reuse `lpcov_loop`, `lpcov_rx_stream`)
- Docs: `docs/features/draft-webtrans-http3.md` (WTH3-038, WTH3-039)

**Interfaces:**
- Consumes: `reset_stream_encode`, `reset_stream_at_encode(u8*, usz, const reset_stream_at_frame*)`, `reset_stream_at_decode`, `finalsize_set`, `ERR_STREAM_STATE_ERROR` (0x05), `ERR_FINAL_SIZE_ERROR` (0x06), `ERR_FLOW_CONTROL_ERROR` (0x03).
- Produces: two new members of `wired_srvloop_rxacct`: `u64 reset_code;` (the Application Error Code of the first RESET_STREAM/RESET_STREAM_AT) and `u8 reset_seen;` (1 once one arrived). Each with a preceding `/** ... */` doc comment (not trailing `/**<`).

- [ ] **Step 1: Write the failing tests** (each on a fresh `lpcov_loop()`; helpers `static u64 lpcov_rx_rsat(wired_srvloop* l, u64 id, u64 code, u64 fs, u64 rel)` encodes one RESET_STREAM_AT and returns `srvloop_rxacct_payload`, and `lpcov_rx_rs(l, id, code, fs)` the same for RESET_STREAM)

```c
/* draft-ietf-quic-reliable-stream-reset-11 5.2: the Application Error Code
 * of a stream's resets never changes. */
static void test_srvloop_rxacct_reset_code_change_is_stream_state_error(void) {
  wired_srvloop* l = lpcov_loop();
  CHECK(lpcov_rx_rs(l, 0, 0x10c, 9) == 0);
  CHECK(lpcov_rx_rsat(l, 0, 0x10c, 9, 0) == 0);
  CHECK(lpcov_rx_rsat(l, 0, 0x10d, 9, 0) == ERR_STREAM_STATE_ERROR);
  l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 0x10c, 9, 4) == 0);
  CHECK(lpcov_rx_rs(l, 0, 0x10d, 9) == ERR_STREAM_STATE_ERROR);
}

/* rsr-11 5 / 5.2: RESET_STREAM_AT fixes the final size; any later FIN,
 * RESET_STREAM or RESET_STREAM_AT with another one is FINAL_SIZE_ERROR, and
 * a RESET_STREAM_AT disagreeing with an earlier FIN or RESET_STREAM is too. */
static void test_srvloop_rxacct_reset_at_fixes_final_size(void) {
  wired_srvloop* l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 4) == 0);
  CHECK(lpcov_rx_stream(l, 0, 1, 1) == ERR_FINAL_SIZE_ERROR); /* FIN at 2 */
  l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 4) == 0);
  CHECK(lpcov_rx_rs(l, 0, 7, 10) == ERR_FINAL_SIZE_ERROR);
  l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 4) == 0);
  CHECK(lpcov_rx_rsat(l, 0, 7, 10, 4) == ERR_FINAL_SIZE_ERROR);
  l = lpcov_loop();
  CHECK(lpcov_rx_rs(l, 0, 7, 9) == 0);                  /* RESET first */
  CHECK(lpcov_rx_rsat(l, 0, 7, 10, 0) == ERR_FINAL_SIZE_ERROR);
  l = lpcov_loop();
  CHECK(lpcov_rx_stream(l, 0, 8, 1) == 0);              /* FIN at 9 */
  CHECK(lpcov_rx_rsat(l, 0, 7, 10, 0) == ERR_FINAL_SIZE_ERROR);
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 0) == 0);
}

/* rsr-11 5.2: a larger Reliable Size is ignored, but the frame's error code
 * and final size are still checked. */
static void test_srvloop_rxacct_reset_at_increase_still_checked(void) {
  wired_srvloop* l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 2) == 0);
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 5) == 0);
  CHECK(lpcov_rx_rsat(l, 0, 8, 9, 5) == ERR_STREAM_STATE_ERROR);
  l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 2) == 0);
  CHECK(lpcov_rx_rsat(l, 0, 7, 10, 5) == ERR_FINAL_SIZE_ERROR);
}

/* rsr-11 5.2 / 5.1: a STREAM+FIN after a reset compares only the final
 * size (never the error code), and data at or below it is accepted. */
static void test_srvloop_rxacct_fin_after_reset_checks_size_only(void) {
  wired_srvloop* l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 7, 2, 2) == 0);
  CHECK(lpcov_rx_stream(l, 0, 0, 0) == 0);  /* byte 0, below final size */
  CHECK(lpcov_rx_stream(l, 0, 1, 1) == 0);  /* FIN at 2, same */
  CHECK(lpcov_rx_stream(l, 0, 2, 1) == ERR_FINAL_SIZE_ERROR); /* FIN at 3 */
}

/* rsr-11 4: RESET_STREAM_AT's Final Size counts toward the connection's
 * flow-control bytes like RESET_STREAM's (RFC 9000 4.5). */
static void test_srvloop_rxacct_reset_at_counts_conn_bytes(void) {
  wired_srvloop* l = lpcov_loop();
  l->rx_max_data   = 5;
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 0) == ERR_FLOW_CONTROL_ERROR);
}

/* A retired accounting slot reused by another stream starts with no reset
 * seen: the newcomer's first error code is not compared with the old
 * stream's (lpcov_loop memsets, so only slot reuse exercises the claim). */
static void test_srvloop_rxacct_reused_slot_forgets_reset_code(void) {
  wired_srvloop* l   = lpcov_loop();
  u64            cap = WIRED_SRVLOOP_RXACCT_CAP;
  for (u64 k = 0; k < cap; k++) {
    CHECK(lpcov_rx_stream(l, 4 * k, 0, 0) == 0);
  }
  CHECK(lpcov_rx_rs(l, 0, 7, 1) == 0);            /* stream 0 known, code 7 */
  CHECK(lpcov_rx_rs(l, 4 * cap, 9, 1) == 0);      /* claims stream 0's slot */
  CHECK(lpcov_rx_rs(l, 4 * cap, 10, 1) == ERR_STREAM_STATE_ERROR);
}
```
Also extend `test_srvloop_rxacct_kinds_matches_full_walk` with one RESET_STREAM_AT payload `{0, 7, 9, 0}` at limits 20 and 3: gated == full walk at both, and at limit 3 the error is `ERR_FLOW_CONTROL_ERROR`. Limit 20 is the discriminating case: no error, so only the packed byte count shows whether the gated entry skipped the walk (today's mask lacks `FK_RESET_STREAM_AT`, so gated counts 5 and the full walk 14). Before relying on the slot-reuse test, confirm with `rxacct_known_slot`/`rxacct_retire` that a reset-known entry is retirable; if not, retire it the way `test_srvloop_rxacct_full_retires_known_entry` does (FIN). Add the six calls to `test_srvloop`'s list next to the existing rxacct calls (this is inside `srvloop_test.c`, not `run.c`).

- [ ] **Step 2: Run, confirm red.** `just test-fast 2>&1 | grep -E 'FAIL|all tests passed'` — expect failures in the five new tests (RESET_STREAM_AT currently returns 0).

- [ ] **Step 3: Implement in `srvloop_rxacct_frame.c`**
  - Split to keep CCN <= 3: `static u64 rxacct_reset_fields(wired_srvloop* l, u64 id, u64 code, u64 final_size)` does only the entry lookup (`!e` -> 0) and calls `static u64 rxacct_reset_entry(wired_srvloop* l, wired_srvloop_rxacct* e, u64 code, u64 final_size)`, which holds the current body of `rxacct_reset` (`finalsize_set` -> `ERR_FINAL_SIZE_ERROR`, grow, clear gaps) and then returns the code check. Order fixed: final size first, then code.
  - `static u64 rxacct_code(wired_srvloop_rxacct* e, u64 code)`: first reset records `reset_code`/`reset_seen` and returns 0; a later different code returns `ERR_STREAM_STATE_ERROR`.
  - `rxacct_reset` decodes RESET_STREAM and calls `rxacct_reset_fields`; new `static u64 rxacct_reset_at(wired_srvloop* l, const framewalk_item* fr)` decodes with `reset_stream_at_decode` and calls it with `stream_id, error_code, final_size` (Reliable Size deliberately unused: the receiver acts on the reset at once, the existing shortcut in `dispatch_queue.c`).
  - `RXACCT_BY_KIND[FK_RESET_STREAM_AT] = rxacct_reset_at`; add `1u << FK_RESET_STREAM_AT` to the mask in `srvloop_rxacct_kinds`; update the file-head and kinds comments.
  - STREAM+FIN path (`rxacct_fin`) is unchanged: it must not compare codes.
  - In `srvloop_rxacct.c` `rxacct_claim`, reset `reset_seen` and `reset_code` next to `finalsize_init`/`gaps` (the claim does not zero the entry; a reused slot would otherwise inherit the old stream's code).

- [ ] **Step 4: Comments.** `grep -rn 'reliable-stream-reset\|rsr-09' src/` and cite `draft-ietf-quic-reliable-stream-reset-11` with -11 sections (transport parameter 3, frame 4, resets 5, multiple frames 5.2, STOP_SENDING 5.4); check each old section against `tasks/specs/draft-ietf-quic-reliable-stream-reset-09.txt` before mapping. At `srvrun_wt_abort_reset` (`srvrun_wt.c`) state the deviation: rsr-11 5.4 SHOULD sets Reliable Size 0 when answering STOP_SENDING, but draft-ietf-webtrans-http3-17 (find the section of L863-866 in `tasks/specs/draft-ietf-webtrans-http3-17.txt`) MUST keep the WT header, so WT data streams keep the header length.

- [ ] **Step 5: Green + isolated metrics.** `just test-fast` -> "all tests passed"; `just ccn src/app/http3/server/srvloop/srvloop_rxacct_frame.c`; `just docs` (header member added).

- [ ] **Step 6: Ledger.** `draft-webtrans-http3.md`: WTH3-038 evidence cites rsr-11 §3 (not -09 3, -09 4 -> -11 §5) and adds one sentence for the STOP_SENDING deviation and its reason; WTH3-039 evidence adds one sentence: a reset that changes the error code closes with STREAM_STATE_ERROR and one that changes the final size with FINAL_SIZE_ERROR, naming `test_srvloop_rxacct_reset_code_change_is_stream_state_error` and `test_srvloop_rxacct_reset_at_fixes_final_size` in prose. `just features-check`.

- [ ] **Step 7: Commit (coordinator)** — gate, then e.g. `fix(srvloop): check RESET_STREAM_AT final size and reset error code (rsr-11 5.2)`, `docs(srvrun): cite reliable-stream-reset-11`, `docs(features): ...`. Update ledger test column + fix-plan I-4.

---

### Task 2: RFC 9868 surplus area on the AF_XDP receive path

Ledger: `Udp9868-delta.extract.md`. Unsatisfied: S-001, S-003, S-005 (with surplus), S-006..S-009, S-013. Two edits: accept `8 <= UDP Length <= IP payload`, and checksum over UDP Length. Kernel socket path is out of scope.

**Files:**
- Modify: `src/transport/io/xdp/xdpframe/xdpframe.c` (`xdpf_udp_csum_ok`, `xdpf_udp`)
- Modify: `src/transport/io/xdp/xdpframe/xdpframe_v6.c` (`xdpf_udp6_csum_ok`, `xdpf_udp6`)
- Test: `tests/transport/xdpframe_test.c`
- Docs: `docs/features/rfc768.md` (768-008 test line, 768-009 rewrite, new 768-011)

**Interfaces:**
- Consumes: `udp4_check(wired_span dgram, ipv4addrs)`, `udp6_check(wired_span, ipv6addrs)` — both use `dgram.n` as the pseudo-header length, so passing a span of exactly UDP Length bytes is the whole checksum fix.
- Produces: `static int xdpf_udp_len_ok(const u8* ip, usz hlen)` (v4: `8 <= ulen <= total - hlen`) and `static int xdpf_udp6_len_ok(const u8* ip)` (v6: `8 <= ulen <= plen`). `xdpframe_parse`/`xdpframe_parse6` signatures unchanged; `payload_len = ulen - 8` on both.

Frame offsets: v4 golden (60 B) UDP Length at 38-39 (=10), checksum 40-41 (=0); v6 golden (64 B) UDP Length at 58-59 (=10), checksum 60-61 (=0x7668). Hand-computed (RFC 1071 over pseudo-header + header + data, pseudo length = UDP Length; the method reproduces the golden 0x7668):

| frame | UDP Length | data | checksum |
|---|---|---|---|
| v4 10.7.0.2:5555 -> 10.7.0.1:4433 | 9 | `h` | 0x5cc7 |
| v4 same | 10 | `hi` | 0x5c5c |
| v4 same, errant middlebox: field 9, summed over the 10-byte IP payload with pseudo length 10 | 9 | `hi` | 0x5c5d |
| v6 same, errant middlebox: field 9, summed over 10 bytes with pseudo length 10 | 9 | `hi` | 0x7669 |
| v6 fd00::2:5555 -> fd00::1:4433 | 9 | `h` | 0x76d3 |
| v6 same | 10 | `hi` | 0x7668 |
| v6 same | 8 | (none) | 0xded5 |

- [ ] **Step 1: Write the failing tests** (add a helper `xdpft_set(u8* f, usz off, u8 a, u8 b)` writing two bytes into a copy; v4 copies go through `xdpft_mutate` so the IP checksum is refilled)

```c
/* RFC 9868 7 / 18: UDP Length shorter than the IP payload is a valid
 * datagram; only UDP Length - 8 bytes are user data, the surplus is never
 * read or delivered. */
static void test_xdpframe_rx_accepts_surplus(void) {
  /* len 9, checksum 0: payload "h", surplus "i" */
  CHECK(rx.payload_len == 1 && rx.payload[0] == 'h');
  /* len 8, checksum 0: zero-length user data with surplus */
  CHECK(rx.payload_len == 0);
}

/* RFC 9868 9 / 14: the checksum covers only the UDP Length bytes, with UDP
 * Length in the pseudo-header; one computed over the whole IP payload
 * fails. */
static void test_xdpframe_rx_csum_covers_udp_length(void) {
  /* len 9 + 0x5cc7 -> accepted, payload_len 1 */
  /* len 9 + 0x5c5d (errant middlebox, whole IP payload) -> rejected */
}

static void test_xdpframe_rx6_accepts_surplus(void) {
  /* f[59]=9, f[60..61]=76 d3 -> accepted, payload_len 1, payload[0]=='h' */
  /* f[59]=9, f[60..61]=76 69 (errant middlebox, whole IP payload) -> rejected */
  /* f[59]=8, f[60..61]=de d5 -> accepted, payload_len 0 */
}
```
Extend `test_xdpframe_rx_rejects`: keep `xdpft_rejects(60, 39, 0x0b)` with comment "udp len > ip total - 20"; add `xdpft_rejects(60, 39, 0x07)` (< 8), and both again via `xdpft_rejects_f(..., XDPFRAME_SKIP_UDP_CSUM)`. Extend `test_xdpframe_rx6_rejects`: add `xdpft_rejects6(64, 59, 0x07, 0)` and `xdpft_rejects6(64, 59, 0x0b, XDPFRAME_SKIP_UDP_CSUM)`. Register the three new tests in `test_xdpframe`.

- [ ] **Step 2: Run, confirm red.** `just test-fast` — the surplus/checksum tests fail (equality check rejects).

- [ ] **Step 3: Implement.** In both files: length predicate first, checksum second (the `||`/`&&` order is the bounds guarantee: checksum reads `ulen` bytes only after `ulen <= payload`); checksum span length = UDP Length; `payload_len` from UDP Length. v6 `xdpf_udp6` reads `ulen` from `udp + 4`, not `plen`. Update the comments to cite RFC 9868 7/9/18.

- [ ] **Step 4: Green.** `just test-fast`; `just ccn src/transport/io/xdp/xdpframe/xdpframe.c src/transport/io/xdp/xdpframe/xdpframe_v6.c`.

- [ ] **Step 5: Ledger `rfc768.md`.** 768-009 becomes: Length が 8 未満、または IP ヘッダーが示すペイロード長を超える場合は拒否(RFC 9868 §7)。768-011 (フィールド): Length が IP のペイロード長より短いとき、実装は Length − 8 バイトだけをユーザーデータとして渡し、残りの余剰領域を読まずに捨てなければならない(RFC 9868 §18)。Mark 768-011 `[~]` with `- evidence:` naming `test_xdpframe_rx_accepts_surplus` / `test_xdpframe_rx6_accepts_surplus` and stating that no third-party sender of a surplus area was tested. 768-008 gets `- test:` `test_xdpframe_rx_csum_covers_udp_length`. `just features-check`, then `--fix`.

- [ ] **Step 6: Commit (coordinator):** `fix(xdpframe): accept a UDP surplus area and checksum UDP Length bytes (RFC 9868 7, 9, 18)`, `docs(features): RFC 9868 in the RFC 768 ledger`. Update ledger + fix-plan I-6.

---

### Task 3: RFC 9295 §3 keyUsage sets for X25519/X448 and Ed25519/Ed448

Ledger: `Ed9295-delta.extract.md`. Unsatisfied: S-003, S-005, S-009, S-010, S-012. Also align `x509_ed_leaf_sig_ok`/`x509_ed_ca_ok` to the 9295 sets (design note 1). S-006 (CRL issuer) is out of scope.

**Files:**
- Modify: `src/crypto/pki/encoding/x509/keyusage.c`, `keyusage.h`
- Modify (comments): `src/crypto/pki/trust/castore/pathvalidate.c` (every `RFC 8410 5` -> `RFC 9295 3`)
- Test: `tests/crypto/keyusage_test.c`; comments in `tests/crypto/pathvalidate_test.c`, `tests/castore_ku_golden.h`
- Docs: `docs/features/rfc8410.md` (8410-008..010, new 8410-021, 対象外)

**Interfaces:**
- Produces (used by Task 4): in `keyusage.c`, bit defines for all nine bits (add `KEYUSAGE_BIT_DATAENCIPHERMENT 3`, `KEYUSAGE_BIT_ENCIPHERONLY 7`, `KEYUSAGE_BIT_DECIPHERONLY 8`), `#define KU_M(b) (1u << (b))`, and `static u32 ku_mask(wired_span bits)` returning bit i set iff `ku_bit_set(bits, i)`, i = 0..8. `ku_bit_set_2/_4/_5` are deleted; every check becomes "required mask present AND forbidden mask absent" on `ku_mask`. Public signatures unchanged.

Sets (RFC 5280 4.2.1.3 bit numbers; DS0 NR1 KE2 DE3 KA4 KCS5 CRL6 EO7 DO8):
- `x509_keyagreement_ok`: needs KA; forbids DS NR KE DE KCS CRL; rejects EO and DO together.
- `x509_ed_leaf_sig_ok`: needs one of NR DS CRL; forbids KE DE KA KCS EO DO.
- `x509_ed_ca_ok`: needs KCS; forbids KE DE KA EO DO.
- All: keyUsage absent -> 1; present but undecodable -> 0 (the required-bit test fails on the empty mask; never return a forbidden-bit test alone).

- [ ] **Step 1: Write the failing tests.** Add a two-octet fixture macro (unused-bits 7, so octet 2 carries only decipherOnly):

```c
/* extnValue BIT STRING 03 03 07 b0 b1: bit0..bit7 in b0, bit8 (decipherOnly)
 * as b1's MSB. */
#define KUT_EXT_KU2(b0, b1)                                              \
  0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x04, 0x05, 0x03, 0x03, 0x07, \
      (b0), (b1)
#define KUT_TBS2(b0, b1) \
  0x30, 0x1e, KUT_DUMMY6, 0xa3, 0x10, 0x30, 0x0e, KUT_EXT_KU2(b0, b1)
```
Tests (`KU2(b0,b1)` = span over a `static const u8[] = {KUT_TBS2(b0,b1)}`):
  - `test_x25519_forbidden_bits`: `x509_keyagreement_ok` == 0 for b0 = 0x88, 0x48, 0x28, 0x18, 0x0c, 0x0a (KA plus each of DS NR KE DE KCS CRL).
  - `test_x25519_encipher_decipher_at_most_one`: (0x09,0x00) -> 1; (0x08,0x80) -> 1; (0x09,0x80) -> 0.
  - `test_ed_leaf_sig_crlsign_alone`: (0x02,0) -> 1.
  - `test_ed_leaf_sig_forbidden_bits`: base DS 0x80 plus each of 0x20, 0x10, 0x08, 0x04, 0x01 -> 0; (0x80,0x80) -> 0.
  - `test_ed_ca_requires_keycertsign`: (0x02,0) -> 0; (0x80,0) -> 0; (0xc6,0) -> 1 (KCS+DS+NR+CRL).
  - `test_ed_ca_forbidden_bits`: base 0x04 plus each of 0x20, 0x10, 0x08, 0x01 -> 0; (0x04,0x80) -> 0.
  - Change `test_ed_ca_crlsign` to expect 0 (rename `test_ed_ca_crlsign_alone_rejected`), comment cites RFC 9295 3.
  - `test_ku_malformed_fails_closed` stays green unchanged.

- [ ] **Step 2: Run, confirm red** (`just test-fast`).

- [ ] **Step 3: Implement** the mask refactor and the three sets in `keyusage.c`; doc comments in `keyusage.h` restate each set and cite RFC 9295 3. Helper predicates keep each function at CCN <= 3.

- [ ] **Step 4: Comments.** Replace `RFC 8410 5` with `RFC 9295 3` in `keyusage.c/.h`, `pathvalidate.c` (lines near `x25519_family_ok`, `agreement_family_ok`, `ed_family_ok`, `castore_cert_spki_ku_ok`, `parent_may_issue`), `tests/crypto/keyusage_test.c`, `tests/crypto/pathvalidate_test.c`, `tests/castore_ku_golden.h`. Check: `grep -rn 'RFC 8410 5' src tests` is empty.

- [ ] **Step 5: Green + fuzz.** `just test-fast`; `just ccn src/crypto/pki/encoding/x509/keyusage.c`; `just fuzz-smoke` (`fuzz_x509.c`, `fuzz_tlsc.c` include `keyusage.c`).

- [ ] **Step 6: Ledger `rfc8410.md`.** Section heading notes RFC 9295 §3 replaces §5; 8410-008..010 become the RFC 9295 §3 sets above (one sentence each, `(RFC 9295 §3)`), with new `- test:` lines; new 8410-021: id-X25519/id-X448 の keyUsage に encipherOnly と decipherOnly が両方あれば拒否しなければならない。対象外 gains: CRL 発行者証明書の Ed の keyUsage 規則 (src に CRL 処理がない) and トラストアンカーには SPKI 別の keyUsage 判定を当てない (RFC 5280 6.1: アンカーは検証の入力). `just features-check`, `--fix`.

- [ ] **Step 7: Commit (coordinator):** `refactor(keyusage): check bits through one mask`, `fix(keyusage): RFC 9295 3 required and forbidden keyUsage bits`, `docs: cite RFC 9295 3 for Ed/X25519 keyUsage`. Update ledger + fix-plan I-7.

---

### Task 4: RFC 8813 §3 dataEncipherment on id-ecDH/id-ecMQV, verifier deviation for id-ecPublicKey

Ledger: `Ecdh8813-delta.extract.md`. Runs after Task 3 (uses `ku_mask`, `KU_M`, `KEYUSAGE_BIT_DATAENCIPHERMENT`).
Ruling (coordinator, 2026-12-09, supersedes design memo 1): the verifier does NOT reject id-ecPublicKey certs whose keyUsage sets keyEncipherment/dataEncipherment. RFC 8813 3's MUST NOT binds certificate issuers; Go and BoringSSL accept such certs, and cert-manager's default EC certs set digitalSignature+keyEncipherment. So: S-002 (dataEncipherment on id-ecDH/id-ecMQV) and S-003 (ledger) are implemented; S-001 becomes a recorded deviation; S-004 holds for id-ecDH/id-ecMQV (keyAgreement required, so undecodable fails closed) and needs nothing for id-ecPublicKey. `pathvalidate.c` is not changed.

**Files:**
- Modify: `src/crypto/pki/encoding/x509/keyusage.c`, `keyusage.h`
- Modify (comments): `src/crypto/pki/trust/castore/pathvalidate.c` (`RFC 5480 3` -> `RFC 5480 3 / RFC 8813 3` where the ECDH set is described)
- Test: `tests/crypto/keyusage_test.c`, `tests/crypto/pathvalidate_path_test.c`, fixture added to `tests/castore_path_golden.h`
- Docs: `docs/features/rfc5480.md` (5480-020, new 5480-022 deviation row, 対象外 §3 bullet), `docs/features/rfc5280.md` (5280-033 test line)
- Ledger (coordinator, gitignored): `tasks/loopeng/Ecdh8813-delta.extract.md` design memo 1 and S-001 "現状" rewritten to the ruling

**Interfaces:**
- Consumes: Task 3's `ku_mask`, `KU_M`; `castore_leaf_ku_signs(wired_span leaf)` (`pathvalidate_impl.h`).
- Produces: `x509_ecdh_keyusage_ok` forbids DS NR KE DE KCS CRL (signature unchanged). No new public function.

- [ ] **Step 1: Generate the fixture.** One self-signed P-256 leaf, keyUsage keyAgreement only (no digitalSignature):
  ```sh
  d=$(mktemp -d) && cd "$d" && openssl req -x509 -new -newkey ec \
    -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -subj /CN=kuka \
    -days 7300 -addext basicConstraints=critical,CA:FALSE \
    -addext keyUsage=critical,keyAgreement -addext extendedKeyUsage=serverAuth \
    -outform DER -out kuka.der && openssl x509 -inform DER -in kuka.der -noout -ext keyUsage
  ```
  Expected: `Key Usage: critical` / `Key Agreement`. Add it to `castore_path_golden.h` as `static const u8 pkp_kuka_der[]` with one comment line in the header's list (`kuka: self-signed, keyUsage keyAgreement only`), OpenSSL version included.

- [ ] **Step 2: Write the failing / pinning tests.**
  - keyusage_test.c `test_ecdh_keyusage_forbidden_dataencipherment`: `KUT_TBS(0x18)` (KA+DE) -> 0. (Red today.)
  - pathvalidate_path_test.c `test_leaf_ku_key_agreement_only_rejects`: `castore_leaf_ku_signs(PKP_SPAN(pkp_kuka_der)) == 0` (RFC 5280 4.2.1.12: the key signs CertificateVerify, so keyUsage must allow digitalSignature). Green today; it pins 5280-033 with an EC leaf whose keyUsage lacks digitalSignature.
  - `test_leaf_ku_without_digital_signature_rejects` is unchanged: `kuds` (P-256, DS+KE) stays accepted — it now also pins the deviation; add one comment line citing RFC 8813 3 and the deviation.
  - `test_ku_malformed_fails_closed` stays green (covers id-ecDH/id-ecMQV undecodable keyUsage).

- [ ] **Step 3: Run, confirm red** for the dataEncipherment test only (`just test-fast`).

- [ ] **Step 4: Implement** the DE bit in `x509_ecdh_keyusage_ok`; fix `keyusage.h`'s ECDH doc and the comments to list dataEncipherment and cite `RFC 5480 3 / RFC 8813 3`.

- [ ] **Step 5: Green + fuzz.** `just test-fast`; `just ccn src/crypto/pki/encoding/x509/keyusage.c`; `just fuzz-smoke`; `just docs`.

- [ ] **Step 6: Ledgers.**
  - `rfc5480.md` 5480-020: replace "keyTransport" with dataEncipherment, cite (§3、RFC 8813 §3), add `- test:` `test_ecdh_keyusage_forbidden_dataencipherment`.
  - New 5480-022 `[x]` (§3、RFC 8813 §3), stating the deviation in the requirement sentence: id-ecPublicKey の証明書の keyUsage に keyEncipherment か dataEncipherment があっても、実装はそれを理由に拒否してはならない(RFC 8813 §3 の MUST NOT は発行者への規則で、検証側は意図して受け入れる)。`- test:` `tests/crypto/pathvalidate_path_test.c` — `test_leaf_ku_without_digital_signature_rejects`. One `- gap:` line with the reason: Go と BoringSSL は受け入れ、cert-manager の既定の EC 証明書は digitalSignature と keyEncipherment を立てます。
  - 対象外 §3 bullet: keep the issuer guidance (許される組み合わせ、keyAgreement と keyCertSign の SHOULD NOT); drop the part now covered by 5480-022.
  - `rfc5280.md` 5280-033: add `- test:` `tests/crypto/pathvalidate_path_test.c` — `test_leaf_ku_key_agreement_only_rejects`.
  - `just features-check`, then `python3 scripts/check_features.py --fix`.
  - Coordinator: rewrite `Ecdh8813-delta.extract.md` design memo 1 and S-001's 現状 to the ruling (deliberate verifier deviation, reasons above, pinned by the kuds test); S-004 note: id-ecPublicKey has no keyUsage check, so nothing can open.

- [ ] **Step 7: Commit (coordinator):** `fix(keyusage): forbid dataEncipherment on id-ecDH/id-ecMQV (RFC 8813 3)`, `test(castore): pin an EC leaf without digitalSignature`, `docs(features): RFC 8813 in the RFC 5480 ledger`. Update ledger test column + fix-plan I-8.

---

### Task 5: RFC 9651 types in WT-Available-Protocols

Ledger: `Sf9651-delta.extract.md`. Unsatisfied: S-003, S-005, S-007 (second line), S-008. Root (design note 1): `sfield_skip_to_comma` never parses parameters. Fix: parse parameters as RFC 9651 4.2.3.2 with a bare-item parser that also knows Date and Display String, then require `OWS "," OWS member` or end. Priority keeps RFC 8941 (`sfd_bare`, unchanged).

**Files:**
- Move (refactor commit first): `src/app/webtransport/capsule/wtcapsule/wtcapsule_utf8.c` -> `src/common/bytes/text/utf8.c` + new `src/common/bytes/text/utf8.h` (existing `text/` module dir, no new dir); the two decls move out of `wtcapsule.h`
- Modify callers of the moved API: `src/app/http3/server/srvrun/srvrun_notify.c`, `srvrun_drain.c`, `srvrun_bcast_ring.c` (comment), any in `src/app/webtransport/`; `tests/app/wtcapsule_test.c`; `fuzz/fuzz_capsule.c` (include path)
- Create: `src/app/http3/core/sfield/sfield_bare9651.c`
- Modify: `src/app/http3/core/sfield/sfield.c`, `sfield.h`, `sfield_dict.c`, `sfield_dict_bare.c`, `sfield_dict_impl.h`
- Modify: `src/app/http3/server/srvrun/srvrun_tok.c`; comments in `src/app/http3/request/h3reqdrive/request_drive_take.c`, `request_drive.h`
- Test: `tests/app/sfield_test.c`, `tests/app/srvrun_test.c`
- Docs: `docs/features/draft-webtrans-http3.md` (WTH3-024, WTH3-076)
- Coordinator wiring: `tests/run.c` production includes `common/bytes/text/utf8.c` (replacing the wtcapsule_utf8.c include) and `app/http3/core/sfield/sfield_bare9651.c`

**Interfaces:**
- Produces: `int utf8_valid(wired_span s);` and `usz utf8_truncate_len(wired_span s, usz cap);` (renamed from `wtcapsule_utf8_*`, behavior identical; no alias left).
- Produces (`sfield_dict_impl.h`): `int sfd_number(sfield_iter* it, sfield_item* v);` (made non-static), `int sfd_params_with(sfield_iter* it, int (*bare)(sfield_iter*, sfield_item*));` (the parameter loop of `sfield_dict.c`, which now calls it with `sfd_bare`), `int sfd_bare9651(sfield_iter* it, sfield_item* v);` (`@` -> Date: `sfd_number` and kind must be `SFIELD_INTEGER`; `%` -> Display String; else `sfd_bare`).
- `sfield_next_string` keeps its signature and 1/0/-1 contract; after the closing DQUOTE it runs `sfd_params_with(it, sfd_bare9651)`, skips OWS, then accepts end or `,` + OWS + a following member; a trailing comma or any other byte is -1.
- Display String (RFC 9651 4.2.10): `%"`, then bytes: `"` ends; `%` + two lowercase hex digits (`0-9a-f`) decodes one byte, with `it->off + 2 <= it->n` checked first; `%x00-1f`, `%x7f-ff` fail; others are literal. UTF-8 is checked streaming without a buffer: append each decoded byte to `u8 seq[4]`; when `utf8_valid(seq[0..k))` reset k = 0; k reaching 4 without a valid prefix, or k != 0 at the closing DQUOTE, fails (UTF-8 is prefix-free, so the shortest valid prefix segmentation is exact). A literal byte arriving while a multi-byte sequence is pending (e.g. `%c3` then `a`) is appended like any decoded byte, so no prefix becomes valid and the parse fails — it is never a fresh start.
- `srvrun_tok.c`: `static int srvrun_wt_offer_ok(wired_span avail)` walks every member with `sfield_next_string` into a local scratch sized to the request's field buffer (`u8 scratch[sizeof(((wired_h3reqdrive_req*)0)->wt_avail)]`, 256 bytes: a decoded member is never longer than the field value, so no valid member is refused for size; not the caller's smaller token buffer) and returns 1 only if the walk ends with 0; `srvrun_wt_select` returns 0 when it fails, before choosing (keep CCN <= 3 by placing the call in `srvrun_wt_negotiate` or a wrapper).

- [ ] **Step 1: Refactor commit (no behavior change).** Move the UTF-8 file with `git mv`, rename the API, update callers/tests/fuzz include, coordinator updates `run.c`; `just test-fast`, `just fuzz-smoke`, `just ninja`, count check. Commit `refactor(utf8): hoist the UTF-8 validator to common/bytes/text`.

- [ ] **Step 2: Write the failing tests** in `sfield_test.c` (each list parsed from a fresh iterator; "-> a, b, end" means successive returns 1 with that content, then 0):
  - `test_sfield_param_date`: `"foo";d=@1659578233, "bar"` -> foo, bar, end (RFC 9651 3.3.7 example). `"a";d=@-62135596800` and `"a";d=@253402214400` -> a, end.
  - `test_sfield_param_date_malformed`: `"a";d=@1.5`, `"a";d=@`, `"a";d=@1234567890123456` -> -1.
  - `test_sfield_param_display_string`: `"a";t=%"This is intended for display to %c3%bcsers."` -> a, end (RFC 9651 3.3.8 example). `"a";t=%"x,y", "b"` -> a, b, end. `"a";t=%"x;y"` -> a, end. `"a";t=%"q%22q"` -> a, end.
  - `test_sfield_param_display_string_malformed`: each -> -1: `%"%C3%BC"` (uppercase), `%"%zz"`, `%"%c"`, `%"%`, a raw 0x01 inside, a raw 0xc3 inside, `%"%c3%28"` (bad UTF-8), `%"%80"` (lone continuation), `%"abc` (no closing DQUOTE) — each as `"a";t=<value>`.
  - `test_sfield_member_new_types_rejected`: `"a", @1` -> a, then -1; `%"a"` -> -1.
  - `test_sfield_list_syntax_strict` (Review Focus 2): `"a";Q=1` -> -1; `"a";q=` -> -1; `"a",` -> -1.
  - `test_sfield_dict_rejects_9651_types`: `sfield_dict_next` over `u=@1` -> -1 and over `u=1;d=%"x"` -> -1 (Priority stays RFC 8941).
  - Existing `test_sfield_parameters_are_skipped` stays green.
  - `srvrun_test.c` `test_srvrun_wt_negotiate_late_bad_member_no_header`, modeled on `test_srvrun_wt_negotiate_bad_syntax_no_header`: server list `"foo"`, offers `"foo", bar`, `"foo", @1`, `"foo", %"x"`, `"foo";t=%"%C3"` each -> session accepted, no `wt-protocol` field.

- [ ] **Step 3: Run, confirm red** (`just test-fast`).

- [ ] **Step 4: Implement** `sfield_bare9651.c`, the parameter/separator tail in `sfield.c` (delete `sfield_skip_to_comma`/`sfield_skip_comma`), `sfd_params_with`, and `srvrun_wt_offer_ok`. Comments: `sfield.h`, `sfield.c`, `sfield_bare9651.c`, `srvrun_tok.c`, `request_drive_take.c`, `request_drive.h` cite RFC 9651 for the WT fields; `sfield_dict*.c` and `priupdate.*` keep RFC 8941 (Priority, RFC 9218).

- [ ] **Step 5: Green + metrics.** `just test-fast`; `just ccn` on each touched sfield/srvrun file; `just halstead-check`; `just docs`.

- [ ] **Step 6: Ledger `draft-webtrans-http3.md`.** WTH3-024 adds `- test:` `test_srvrun_wt_negotiate_late_bad_member_no_header`; WTH3-076 adds `test_sfield_param_date`, `test_sfield_param_display_string`, `test_sfield_param_display_string_malformed`. Both stay `[x]` (pinned to the RFC 9651 examples). `just features-check`.

- [ ] **Step 7: Commit (coordinator):** `fix(sfield): parse list-member parameters with RFC 9651 Date and Display String`, `fix(srvrun): ignore WT-Available-Protocols when any member is invalid`, `docs(features): ...`. Full `just test` once (new symbols). Update ledger + fix-plan I-9.

---

### Task 6: citation-only updates (fix-plan I-10..I-14)

No behavior change, so no new test. Each edit cites the current source; read the cited section in `tasks/specs/` before rewording.

**Files:**
- `src/transport/io/socket/tcp/tcpc.c:27` — RFC 793 -> RFC 9293 (I-12; confirm 9293 is still silent on the point the comment makes)
- `src/common/bytes/iptext/iptext_v6.c:54` — RFC 6874 -> RFC 9844 3 (I-11; behavior unchanged: zone IDs rejected)
- `guide/src/content/docs/en/tls/sha256.mdx`, `guide/src/content/docs/ja/tls/sha256.mdx` — "FIPS 180" -> "FIPS 180-4" / RFC 6234 (I-13)
- `docs/security/vuln-ledger.md` V-0499..V-0502 — draft-ietf-webtrans-overview-13 -> -14 (I-14; only the source column, the -14 change is §2's URI sentence)
- LAST: `src/crypto/pki/encoding/x509/san_x509.c` — RFC 2818 3.1 -> RFC 9110 4.3.4 (I-10, near line 24) and RFC 6874 -> RFC 9844 3 (I-11, near line 41)

- [ ] **Step 1:** Edit the four non-san sites. Check: `grep -rn 'RFC 793\b\|RFC 6874' src | grep -v san_x509.c` empty.
- [ ] **Step 2:** `just test-fast`, `just ninja`, `just ccn`; `just vuln-check`; guide: `cd guide && pnpm lint && pnpm check && pnpm test && pnpm build && pnpm test:dist`, `just guide-verify`.
- [ ] **Step 3: Commit (coordinator):** `docs: cite RFC 9293 and RFC 9844 3`, `docs(guide): the SHA-256 "abc" vector is from FIPS 180-4 / RFC 6234`, `docs(security): V-0499..V-0502 cite webtrans-overview-14`.
- [ ] **Step 4: Precondition for san_x509.c.** `git status --porcelain src/crypto/pki/encoding/x509/san_x509.c` must be empty (the in-flight change committed). If not, stop and report; never commit someone else's hunks.
- [ ] **Step 5:** Re-read `san_x509.c` (lines will have moved), make the two citation edits only, gate, commit `docs(x509): cite RFC 9110 4.3.4 and RFC 9844 3 for SAN IP literals`. Update fix-plan I-10..I-14.

---

## Execution order

1, 2, 5 in parallel (disjoint files; coordinator serializes `run.c` and commits). 3 then 4 (same file). 6 steps 1-3 anytime; steps 4-5 last. After all: full `just test`, `just lint`, `just fmt-check`, `just docs`, `just fuzz-smoke`, `just halstead-check`, `just features-check`, then push and watch `gh run list`.
