closed (2026-12-11), successor: docs/features/draft-webtrans-http3-17.md
# WebTransport over HTTP/3 draft-17 (beside -15/-16) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Execution is fixed:
> - `quic-coder` implementers for `src/` and `tests/` (TDD).
> - `jp-writer` for the Japanese prose of Tasks 7 and 8.
> - A `quic-reviewer` pass after every code task (1-5).
> - The coordinator alone wires `tests/run.c`, commits, pushes and watches CI after each task. A final `hymme:diff-review` covers the whole range.

**Goal:** Add draft-ietf-webtrans-http3-17 as a third live WebTransport version beside -15/-16 (which share one codepoint):
- select one version per connection from the client's SETTINGS (-17 §7.1);
- use that version's error code for a misplaced WT_STREAM type;
- only then advertise the -17 SETTINGS_WT_ENABLED codepoint;
- fix the WT_MAX_STREAMS baseline, which -17 now states explicitly;
- pin STOP_SENDING delivery;
- open a -17 ledger.

**Architecture:**
- One new pure module `wtver` (`src/app/http3/core/h3settings/wtver.{c,h}`). It holds three tables: SETTINGS id to bit, `seen` mask to version, and version to H3 code. It has no state.
- The connection's version lives in `srvloop_h3peer` (`wt_seen`, `wt_draft`). It is latched once, when the client's SETTINGS frame is walked (`priority_ctrl_frames.c`), and never changes (RFC 9114 7.2.4 allows one SETTINGS).
- The four places that raise the error for a misplaced 0x41 read the code from `wtver_signal_error(l->h3peer.wt_draft)` instead of a hard-coded `H3_FRAME_ERROR`.
- `:protocol` stays a per-request acceptance check (`srvrun_wt_protocol.c`), not a version input.
- The -17 codepoint is advertised only after the selection and the codes exist (Task 3 follows Tasks 1-2), so no build ever advertises -17 without -17 behaviour.
- The WT_MAX_STREAMS receive baseline gets its own members. The public struct `wired_wt_session` gains two members (`peer_max_streams_bidi`, `peer_max_streams_uni`). No function signature changes, and no example or guide page builds the struct with a literal, so `examples/` and `guide/` need no source edits (no-compat rule satisfied).
- Tasks run **sequentially** in number order.

**Tech Stack:** C (libc-free, freestanding), unity test build `tests/run.c`, `just` recipes, `docs/features` ledgers checked by `scripts/check_features.py`, quic-interop-runner (WebTransport mode) and moq-interop-runner for Task 6.

**Spec:**
- Delta ledger: `tasks/loopeng/Wt17-delta.extract.md` (S-001..S-023, closed). Decisions Q1-Q7, E2 and design memos 1-9 are binding. Memo 10 / E1 is superseded by decision (e) below.
- Spec texts: `tasks/specs/draft-ietf-webtrans-http3-17.txt`, `tasks/specs/draft-ietf-webtrans-http3-16.txt`, diff `tasks/specs/draft-ietf-webtrans-http3.16-17.diff`.
- Fix-plan row I-3 in `tasks/fix-plan-2026-11-20.md`. Coordinator rulings: `.superpowers/sdd/wt17-plan/progress.md`.
- Each implementer reads the S-ID rows and design memos named in its task before Step 1.

## Global Constraints

- **Implementers (`quic-coder`):**
  - Edit only the files listed in the task. No `git add`, `commit` or `push`. Do not edit `tests/run.c` or `justfile`.
  - Verify isolated builds in `$TMPDIR`.
  - Emit tool calls as structured calls, never as prose markup.
  - Temporary diagnostics: none expected. Any that are added go in one file and are removed before reporting.
  - Do NOT push. The coordinator checks `git ls-remote origin main` against the local base after collecting each task.
- **New `.c` files and their wiring (coordinator, three `tests/run.c` edits each where a test file is new):**
  - Task 1: `src/app/http3/core/h3settings/wtver.c`.
    - `#include "app/http3/core/h3settings/wtver.c"` after `settings_build.c` (run.c:479 today);
    - `#include "app/wtver_test.c"` after `app/h3settings_build_test.c` (run.c:1260);
    - `test_wtver();` after `test_h3settings_control_stream_always_greased();` (run.c:1801).
  - Task 2: `src/app/http3/server/srvloop/dispatch_route_body.c` (Halstead split). Production include only, after `dispatch_route_note.c` (run.c:566).
  - Task 4: `src/app/webtransport/session/session/session_flow.c` (Halstead split). Production include only, after `session.c` (run.c:749).
  - After each: `grep -c` the edits, the object==source count check, and `just wire-check`.
  - No fuzz harness includes `priority_ctrl_frames.c`, `dispatch_route_note.c` or `session.c` (`grep -l` on `fuzz/*.c`, 2026-12-10), so no harness needs the new files. `scripts/shard_groups.py` groups by directory, so it needs no entry.
- **libc-free:** `src/` includes only `sys/syscall.h` types and `util/*`/project headers.
- **Complexity per function:** CCN <= 3, nesting <= 2 (`just ccn`), cognitive <= 4 (`just lint`), Halstead exits <= 4, params <= 7, per file volume <= 8000 / bugs <= 2 (`just halstead-check`). Each task names its splits. Do not invent a different split without saying so in the report.
- **Unity build:** before adding a name, `grep -rn '<name>' src tests fuzz`. Every new name in this plan grepped empty on 2026-12-10:
  - `wtver*`, `WTVER_*`, `H3_SETTINGS_WT_ENABLED_D16`, `H3_SETTINGS_WT_ENABLED_D17`, `wtsession_seed_streams`;
  - files `dispatch_route_body`, `session_flow`;
  - members `wt_seen`, `wt_draft`, `peer_max_streams_bidi`, `peer_max_streams_uni`;
  - every test name below.

  The implementer still greps `sr_sl_send_settings_ids` before use.
- **Commit gate** (every commit, same working tree):
  ```sh
  if just test-fast 2>&1 | grep -q "all tests passed" \
     && just ninja >/dev/null 2>&1 \
     && just ccn; then git commit -m "..."; fi
  ```
  - Also run `[ "$(find src -name '*.c' | wc -l)" = "$(find build/src -name '*.o' | wc -l)" ]`.
  - Run `just features-check`: a test renamed by a task is renamed in `docs/features/*.md` in the same commit.
  - Never pipe a gate into `tail`/`head` before `&&`. Never `;`-chain a gate and a commit.
  - Any new symbol requires one full `just test` (single TU) before push.
- **Fuzz:** `just fuzz-smoke` in Task 3 (`fuzz_onertt.c` includes `settings_build.c`; `fuzz_capsule.c` decodes with `h3_settings_get`, whose bound `H3_SETTINGS_MAX` changes). Task 1 edits only `settings_build.h`/`.c` defines; run it there too.
- **After every task (coordinator):**
  1. `quic-reviewer` on the task diff; fix findings before committing.
  2. Commit via the gate.
  3. Before push, per touched file type:
     - `.c/.h` -> `just fmt-check`, `just lint` (pinned toolchain; if the sandbox blocks `nix develop`, say so and watch CI)
     - `src/**/*.h` -> `just docs`
     - `src/**` -> `just halstead-check`, `just guide-verify`
     - `docs/features/**` -> `python3 scripts/check_features.py --fix`, then `just features-check`, `just py-check`
  4. `git ls-remote origin main` against the local base, then push.
  5. Watch `gh run list` / `gh run view --log-failed` until green before the next task.
- **Citations:** new and rewritten comments cite `draft-ietf-webtrans-http3-17 <section>` (e.g. `draft-ietf-webtrans-http3-17 7.1`). Comments describing -16-only behaviour keep `-16`.
- **Spec values (re-derived by hand from `-17.txt` §9.2 and RFC 9000 16):**
  - SETTINGS_WT_ENABLED -17: `0x20b8933b` (varint `a0 b8 93 3b`). -15/-16: `0x2c7cf000` (`ac 7c f0 00`).
  - draft-02 SETTINGS_ENABLE_WEBTRANSPORT `0x2b603742` (`ab 60 37 42`); draft-07 SETTINGS_WEBTRANSPORT_MAX_SESSIONS `0xc671706a` (8-byte varint `c0 00 00 00 c6 71 70 6a`).
  - `H3_FRAME_UNEXPECTED` 0x0105, `H3_FRAME_ERROR` 0x0106 (`frame.h:43-44`).
  - WT_STREAM type 0x41 (varint `40 41`). STOP_SENDING type 0x05, RESET_STREAM_AT type 0x24.
  - WT application code 1 on the wire is `0x52e4a40fa8dc` (`c0 00 52 e4 a4 0f a8 dc`, the aiomoqt capture in `srvrun_wtsess_test.c`). An out-of-range code: H3_NO_ERROR 0x100 (`41 00`).
- **Test buffers use production sizes:** SETTINGS round-trips size their buffers with `H3SETTINGS_CONTROL_STREAM_MAX`.
- **IDs and method names:** never write S-/Q-/E- IDs or method names ("EARS", "loopeng", "TLA+") in `src/`, `tests/`, `docs/`, commit messages or the guide. They appear only in this plan and in `tasks/`.
- **`docs/features`:** follow `FORMAT.md`:
  - one sentence per requirement, with `(§x)` after the ID;
  - `- test:` lines are grep-verified;
  - `[~]` uses `- evidence:`; open work carries `- gap:`;
  - prose in です・ます, requirement sentences in 常体.

  Other docs use である調 and describe the present state only. Run the yomiyasu skill on all new prose.
- **Commits:**
  - Conventional micro-commits (~30-50 lines).
  - Trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`; confirm the form with `git log -1 --format=%B`.
  - Update the traceability "テスト" column of `tasks/loopeng/Wt17-delta.extract.md` in the same breath as each commit. `tasks/` is gitignored; edit it in place.
- **Decisions** (record, do not reopen):
  - (a) `wtver` lives in `src/app/http3/core/h3settings/`: version selection reads HTTP/3 SETTINGS ids, and the codepoint constants live in `settings_build.h`.
  - (b) `H3_SETTINGS_WT_ENABLED` (static in `settings_build.c`) is renamed `H3_SETTINGS_WT_ENABLED_D16`. It moves into `settings_build.h` with `H3_SETTINGS_WT_DRAFT02`. No alias is kept.
  - (c) Order: selection (Task 1) and the latch plus codes (Task 2) land before the advertisement (Task 3).
  - (d) The draft-07 classification (decision Q1) keys only on the client's SETTINGS ids `0x2b603742` / `0xc671706a`; `srvrun_wt_protocol.c` is not touched.
  - (e) **STOP_SENDING stays delivered through `wt_on_stream_reset`. There is no `is_stop` argument; Task 5 pins it by test only** (coordinator ruling).
    - -17 §4.4 says to deliver it "as a stream reset", and no app needs to tell the two apart.
    - Re-checked 2026-12-10: the extract ledger's S-016 "現状" and memo 10 are stale.
    - `srvloop_gather_one_wt_reset` (`dispatch_max.c:30`) queues STOP_SENDING with `is_stop=1`. `srvrun_deliver_one_wt_reset` (`srvrun_peer.c:134`) delivers each queued entry with the `rawq_reset_code_in` mapping. `srvrun_wtsend_stop_notify` (`srvrun_stream.c:138`) covers the send-only case.
    - Task 8 records the correction in the extract ledger.
  - (f) **If no third-party client speaks -17, the -17 wire rows ship `[~]` and I-3 closes `[~]` with that gap** (coordinator ruling; rfc-and-verification-layers completion rule). The wire rows are codepoint advertisement, version selection and the 0x41 code.
  - (g) **Test fixture default:** `sr_make_confirmed_conn` (`tests/app/srvrun_test.c:93`) sets `c->l.h3peer.wt_draft = WTVER_D16`, beside its existing `settings_seen = 1` / `h3_datagram = 1` defaults. Every existing srvrun test therefore keeps its meaning: such a fixture never walks a real client SETTINGS. New -17 tests set `wt_draft` explicitly. `sr_sl_fixture_no_settings` also resets it to `WTVER_UNSET`, so the real latch runs when its test sends SETTINGS.

## Review Focus

1. **Clients that send only `0x2c7cf000`** (webtransport-go today, aiomoqt, proxygen-based clients) must select -16 and keep `H3_FRAME_ERROR`. **Clients with only draft-02/07 settings** must select draft-07. That Chrome sends only draft-02/07 SETTINGS is the assumption behind `settings_build.c:12-20`; it is **unverified** for current Chrome (memo 7). Pinned by Task 2's table rows 2-5 and by the Task 6 re-run.
2. **The 13th SETTINGS pair** must fit `h3_settings` (`H3_SETTINGS_MAX`) and the control stream buffer (`H3SETTINGS_CONTROL_STREAM_MAX` 96, worst case 87) with the grease pair present. Pinned by Task 3's `test_h3settings_control_stream_always_greased` round trip of all 13 pairs.
3. **A client SETTINGS_WT_ENABLED value of 0, 2 or a large value** must not raise `H3_SETTINGS_ERROR`; the id alone selects the version (decision Q3). Pinned by Task 2's value rows.
4. **A misplaced 0x41 before the client's SETTINGS** closes with `H3_FRAME_UNEXPECTED`, even for a client that would later have sent -16 or draft-07 settings (decision Q2, a known deviation). Pinned by Task 2's ordering test (b); documented in Task 8.
5. **The proxygen data-only peer** (SETTINGS_WT_INITIAL_MAX_DATA only) must keep the 2^60 send cap while it never sends WT_MAX_STREAMS. It must be accepted, not closed, when it later sends WT_MAX_STREAMS 1. Pinned by Task 4's keep-green list plus the new capsule test.

---

### Task 1: `wtver`: pick one WebTransport version from the client's SETTINGS ids

**Ledger rows:** S-008, S-010, S-011, S-012, S-007 (code table); design memo 6 (the 9-row table); decisions Q1, Q2, Q3. -17 §7.1 L1662-1688, §4.3 L805-807; -16 §4.3.

**Files:**
- Modify: `src/app/http3/core/h3settings/settings_build.h`:
  - add `H3_SETTINGS_WT_ENABLED_D17 0x20b8933b` (doc: -17 §9.2; -17 §7.1 "sends SETTINGS_WT_ENABLED once for each distinct codepoint");
  - move in `H3_SETTINGS_WT_DRAFT02 0x2b603742` and `H3_SETTINGS_WT_ENABLED_D16 0x2c7cf000` from the `.c` with their doc comments (decision (b)).
- Modify: `src/app/http3/core/h3settings/settings_build.c`: drop the two moved defines and use the D16 name. No behaviour change.
- Create: `src/app/http3/core/h3settings/wtver.h`, `wtver.c`
- Test: `tests/app/wtver_test.c` (entry `void test_wtver(void)`)
- Wiring (coordinator): see Global Constraints.

**Interfaces (produces; used by Task 2):**
```c
#define WTVER_UNSET 0 /* client SETTINGS not yet received */
#define WTVER_D07   1 /* draft-02/07-era settings only, no SETTINGS_WT_ENABLED */
#define WTVER_D16   2 /* 0x2c7cf000 (-15/-16 share it) */
#define WTVER_D17   3
#define WTVER_SEEN_D17 1u
#define WTVER_SEEN_D16 2u
#define WTVER_SEEN_D07 4u
u8  wtver_seen_bit(u64 id);       /* WTVER_SEEN_* for one SETTINGS id, 0 otherwise */
u8  wtver_select(u8 seen);        /* version for an OR of seen bits */
u16 wtver_signal_error(u8 draft); /* H3 code for a misplaced WT_STREAM type */
```
- `wtver_seen_bit`: a static `{id, bit}` table of 4 rows scanned by a loop (CCN 3): `0x20b8933b`->D17, `0x2c7cf000`->D16, `0x2b603742`->D07, `0xc671706a`->D07.
- `wtver_select` (CCN 1): `static const u8 pick[8]` indexed by `seen & 7`, `{D17, D17, D16, D17, D07, D17, D16, D17}`. D17 wins; otherwise D16; otherwise draft-07 if present; otherwise D17.
- `wtver_signal_error` (CCN 1): `static const u16 code[4] = {H3_FRAME_UNEXPECTED, H3_FRAME_ERROR, H3_FRAME_ERROR, H3_FRAME_UNEXPECTED}` indexed by `draft & 3`. Include `app/http3/core/h3/frame.h` for the codes.

- [ ] **Step 1: Failing tests** (`tests/app/wtver_test.c`, statics called from `test_wtver`)
  - `test_wtver_seen_bit_codepoints`: the four ids map as above; `0x2c7cf001`, `0x33`, `0` -> 0.
  - `test_wtver_select_table` (memo 6 rows 2-9, every `seen` value 0..7): `select(0)==D17`, `select(4)==D07`, `select(2)==D16`, `select(6)==D16`, `select(1)==select(3)==select(5)==select(7)==D17`.
  - `test_wtver_signal_error_by_draft`: UNSET -> 0x0105, D07 -> 0x0106, D16 -> 0x0106, D17 -> 0x0105.
- [ ] **Step 2:** In `$TMPDIR`, a stub harness that includes `wtver_test.c` without `wtver.c` -> link FAIL (undefined `wtver_select`).
- [ ] **Step 3:** Implement the header moves and `wtver.h` / `wtver.c`. Doc comments cite -17 §7.1 (selection) and -17 / -16 §4.3 (the two codes).
- [ ] **Step 4:** Coordinator wires run.c. `just test-fast` passes, `just wire-check` passes, `just ccn src/app/http3/core/h3settings/wtver.c` exits 0, and `just fuzz-smoke` is green.
- [ ] **Step 5: Commit** `feat(h3settings): select the WebTransport draft from the client's SETTINGS`

### Task 2: Latch the version per connection and use it for the misplaced-0x41 code

**Ledger rows:** S-002, S-007, S-008..S-012 (wiring); memo 6 ordering tests (a)-(d); decisions Q2, Q3, (g). -17 §3.1 L376-382, §4.3, §7.1.

**Files:**
- Modify: `src/app/http3/server/srvloop/srvloop_h3peer.h`: two members, each with a doc comment citing -17 §7.1. `srvloop_init_ctrl` already zeroes the whole `h3peer`, so no init edit is needed.
  - `u8 wt_seen;`: the OR of `WTVER_SEEN_*` from the client's SETTINGS.
  - `u8 wt_draft;`: a `WTVER_*` value, `WTVER_UNSET` until the SETTINGS frame has been walked.
- Modify: `src/app/http3/server/srvloop/priority_ctrl_frames.c`:
  - `static void ctrl_wt_seen_set(wired_srvloop* l, u64 id)`: `l->h3peer.wt_seen |= wtver_seen_bit(id)`. Call it in `ctrl_settings_walk` beside `ctrl_wt_initial_set`. The value is never inspected (-17 §3.1 "MUST ignore").
  - `ctrl_on_settings`: after the walk, `l->h3peer.wt_draft = wtver_select(l->h3peer.wt_seen)`.
  - `ctrl_on_other`: the 0x41 check uses `wtver_signal_error(l->h3peer.wt_draft)`; update its comment.
- Modify: `src/app/http3/server/srvloop/dispatch_route_note.c` (`srvloop_route_note_frame_unexpected`): `u16 code[2] = {H3_FRAME_UNEXPECTED, wtver_signal_error(l->h3peer.wt_draft)}` (non-static, no new branch). The file is at Halstead volume 7718 / bugs 1.99, so split it first:
  - Create `src/app/http3/server/srvloop/dispatch_route_body.c` and move the body-route group there unchanged: `route_body_overflowed`, `route_too_large_status`, `route_window_stuck`, `route_is_over`, `srvloop_route_complete_over`, `srvloop_route_body_on`, `srvloop_route_body_head_len`, `srvloop_route_body_decode`, `route_body_unsendable`, `srvloop_route_body_refused` (L171-end today), plus their static prototypes (L10-13).
  - These statics are used only within that group (checked 2026-12-10). If the implementer finds a cross use, hoist the helper to `dispatch_impl.h` with the `srvloop_` prefix and report it.
  - Coordinator wiring: Global Constraints.
- Modify: `src/app/http3/server/srvrun/srvrun_aead.c` (`srvrun_close_on_req_frame_error`). An added `?:` would take it to CCN 4, so index two small arrays by `wt` instead:
  - `u16 code[2] = {H3_FRAME_ERROR, wtver_signal_error(c->l.h3peer.wt_draft)}`;
  - `wired_span why[2] = {cut, sig}`.

  Latch 1 (a truncated frame) stays H3_FRAME_ERROR (RFC 9114 7.1).
- Modify: `src/app/http3/server/srvrun/srvrun_wt_capsule.c` (`srvrun_wt_rx_state`): the code table becomes non-static, with `[BODYWIN_WT_SIGNAL] = wtver_signal_error(c->l.h3peer.wt_draft)`.
- Modify (comments only: -17 §4.3, "the code depends on the selected draft"): `src/app/http3/request/h3reqdrive/request_parse_frames.c:10-27`, `request_drive.h`, `src/app/http3/server/srvloop/body_window.h:32`.
- Test: `tests/app/srvloop_test.c`, `tests/app/srvrun_test.c`, `tests/app/srvrun_wth3_test.c`
- Ledger: `docs/features/draft-webtrans-http3.md` WTH3-035 gains the -16 note (fixture default) in commit B.

**Interfaces:**
- Consumes: Task 1's `wtver_seen_bit`, `wtver_select`, `wtver_signal_error`, `WTVER_*`.
- Produces (tests): `static void sr_sl_send_settings_ids(srvrun_conn* c, const u64* kv, usz n)` in `srvrun_test.c` beside `sr_sl_send_settings`. It takes `n` (id, value) pairs and builds them the way `sr_sl_send_wt_initial_settings` does (`varint_encode` + `h3_frame_put`). `sr_sl_send_settings` becomes the `n == 0` call.

- [ ] **Step 1: Failing tests, commit A (the latch and the control-stream site)**
  - Fixture (decision (g)): `sr_make_confirmed_conn` sets `wt_draft = WTVER_D16`; `sr_sl_fixture_no_settings` sets `wt_draft = WTVER_UNSET`.
  - `srvloop_test.c` `test_srvloop_h3ctrl_wt_draft_select`, table-driven.
    - Each row's control stream is `00` + SETTINGS(pairs) + `40 41 00`.
    - Assert the latched `l.h3peer.wt_draft` and the latched error. Use an `h3c_ctrl` variant that keeps the fixture so the test can read `wt_draft`.

    | pairs (id=value) | wt_draft | error |
    |---|---|---|
    | none | D17 | 0x0105 |
    | 0xc671706a=1 | D07 | 0x0106 |
    | 0x2b603742=1 | D07 | 0x0106 |
    | 0x2c7cf000=1 | D16 | 0x0106 |
    | 0x2c7cf000=1, 0xc671706a=1 | D16 | 0x0106 |
    | 0x20b8933b=1 | D17 | 0x0105 |
    | 0x20b8933b=1, 0xc671706a=1 | D17 | 0x0105 |
    | 0x20b8933b=1, 0x2c7cf000=1 | D17 | 0x0105 |
    | all four | D17 | 0x0105 |

  - Same test, value rows with no trailing 0x41: `0x20b8933b=2` -> error 0 and D17; `0x2c7cf000=0` -> error 0 and D16; `0x20b8933b=0x3fffffff` -> error 0 and D17.
  - `test_srvloop_h3ctrl_control_frames:7896`: `wtsig` (empty SETTINGS + 0x41) now expects `H3_FRAME_UNEXPECTED`. Add `wtsig16` = `00 04 05 ac 7c f0 00 01 40 41 00` -> `H3_FRAME_ERROR`.
  - `srvrun_wth3_test.c` `test_srvrun_wth3_connect_before_settings_takes_draft` (ordering a): from `sr_sl_fixture_no_settings`, CONNECT is held. Then `sr_sl_send_settings_ids(c, {0x2c7cf000,1}, 1)` -> the session is established and `c->l.h3peer.wt_draft == WTVER_D16`.
- [ ] **Step 2:** `just test-fast` -> FAIL (no `wt_draft` member: compile error, then the wrong codes).
- [ ] **Step 3:** Implement the members, the latch and `ctrl_on_other`.
- [ ] **Step 4:** `just test-fast` pass; `just ccn src/app/http3/server/srvloop/priority_ctrl_frames.c`.
- [ ] **Step 5: Commit A** (gated): `feat(srvloop): latch the client's WebTransport draft from its SETTINGS`
- [ ] **Step 6: Failing tests, commit B (the three request/CONNECT-stream sites)**
  - `srvrun_test.c`: the existing tests run on the -16 fixture default, so their `H3_FRAME_ERROR` assertions stand. Edit only their comments to say "a -16 connection": `test_srvrun_wt_signal_frame_after_headers_closes`, `test_srvrun_on_body_wt_signal_frame_error`, `test_srvrun_connect_stream_wt_signal_closes` (`srvrun_test.c:28561`). Add -17 twins that set `c->l.h3peer.wt_draft = WTVER_D17` after the fixture and expect `H3_FRAME_UNEXPECTED`; the reason strings are unchanged:
    - `test_srvrun_wt_signal_frame_after_headers_closes_d17`
    - `test_srvrun_on_body_wt_signal_frame_error_d17`
    - `test_srvrun_connect_stream_wt_signal_closes_d17`
  - `srvrun_wth3_test.c` ordering tests (memo 6), real path from `sr_sl_fixture_no_settings`:
    - `test_srvrun_wth3_signal_before_settings_unexpected` (b): HEADERS + `40 41 00` on request stream 0 before any SETTINGS -> close code `H3_FRAME_UNEXPECTED`, `wt_draft == WTVER_UNSET`.
    - `test_srvrun_wth3_signal_after_d16_settings_frame_error` (c): SETTINGS `0x2c7cf000=1`, then the same violation -> `H3_FRAME_ERROR`.
    - `test_srvrun_wth3_signal_after_d07_settings_frame_error` (d): SETTINGS `0xc671706a=1`, same violation -> `H3_FRAME_ERROR`.
- [ ] **Step 7:** `just test-fast` -> the `_d17` twins and (b) FAIL.
- [ ] **Step 8:** Do the `dispatch_route_body.c` split first, as a pure move. Run `just test-fast` green and `just halstead-check` on both files. Then edit the three sites.
- [ ] **Step 9:** `just test-fast` pass; `just ccn` and `just halstead-check` on every touched `.c`. This must print nothing:
  `for f in src/app/http3/server/srvloop/priority_ctrl_frames.c src/app/http3/server/srvloop/dispatch_route_note.c src/app/http3/server/srvrun/srvrun_aead.c src/app/http3/server/srvrun/srvrun_wt_capsule.c; do grep -q 'wtver_signal_error' "$f" || echo "MISSING $f"; done`
- [ ] **Step 10: Commit B** (gated; the split as its own commit first): `refactor(srvloop): move the body-route helpers into dispatch_route_body.c`, then `fix(srvrun): close a misplaced WT_STREAM type with the selected draft's code`.

### Task 3: Advertise the -17 SETTINGS_WT_ENABLED codepoint

**Ledger rows:** S-001, S-009, S-013; design memo 1; decision Q7. -17 §9.2 L1824-1826, §7.1 L1653-1669.

**Files:**
- Modify: `src/app/http3/core/h3settings/settings_build.c`: `append_wt_max_sessions` appends the `H3_SETTINGS_WT_ENABLED_D17 = 1` pair right after the D16 pair. Appends add no branch, so its CCN stays 2 and no split is needed.
- Modify: `src/app/http3/core/h3/frame.h:70-77`: `H3_SETTINGS_MAX` 12 -> 13. The comment "11 defined pairs" -> 12, naming both SETTINGS_WT_ENABLED codepoints.
- Modify: `src/app/http3/core/h3settings/control_settings.h:68-72`: the worst-case comment 82 -> 87 (the new pair is 4 + 1 bytes). The value 96 stays.
- Modify: `docs/features/draft-webtrans-http3.md` WTH3-008 evidence (both codepoints), same commit.
- Test: `tests/app/h3settings_build_test.c`, `tests/app/h3settings_control_settings_test.c`
- Fuzz: `fuzz_onertt`, `fuzz_capsule`

**Interfaces:** Consumes Task 1's `H3_SETTINGS_WT_ENABLED_D17`.

- [ ] **Step 1: Failing tests**
  - `test_h3settings_build_h3_datagram_and_wt_enabled`: `buf[H3SETTINGS_CONTROL_STREAM_MAX]`; `s.n == 8`; pairs[3..6] unchanged; add `CHECK(s.pairs[7].id == 0x20b8933b && s.pairs[7].value == 1)`. Comment: -17 §7.1, both codepoints in one frame, each once.
  - `test_h3settings_control_settings_advertises_wt`: a pair `0x20b8933b = 1` is present, and `0x2c7cf000` appears exactly once.
  - `test_h3settings_control_stream_always_greased`: with WT on, `h3_settings_get` decodes all 13 pairs (`s.n == 13`), and the whole control stream length is `<= H3SETTINGS_CONTROL_STREAM_MAX`.
  - (`test_h3settings_build_wt_flow_control_initial_limits` builds with `wt_max_sessions = 0`, so it has no WT_ENABLED pair; it is unaffected.)
- [ ] **Step 2:** `just test-fast` -> the three tests FAIL.
- [ ] **Step 3:** Implement the append and `H3_SETTINGS_MAX 13`.
- [ ] **Step 4:** `just test-fast` -> "all tests passed"; `just fuzz-smoke` green. `h3frame_test.c:114-139` follows the constant symbolically; confirm it still passes.
- [ ] **Step 5: Commit** `feat(h3settings): advertise the draft-17 SETTINGS_WT_ENABLED codepoint`

### Task 4: Keep the WT_MAX_STREAMS receive baseline at the client's SETTINGS value

**Ledger rows:** S-020 (fix), S-021 (already met; pinned here); design memo 4; decision Q4. -17 §5.6.2 L1366-1373, §5.6.4 L1478-1484.

**Files:**
- Modify: `src/app/webtransport/session/session/session.h`:
  - Members `u64 peer_max_streams_bidi;` and `u64 peer_max_streams_uni;`. Doc: "the peer's last advertised Maximum Streams (its SETTINGS_WT_INITIAL_MAX_STREAMS_* until a WT_MAX_STREAMS arrives); the value a received WT_MAX_STREAMS must exceed (-17 §5.6.2)". Use the plain preceding `/** */` form (build-and-verify.md fmt note).
  - Rewrite the `max_streams_bidi` / `max_streams_uni` docs (L91-94): they become the **send limit**, the number of streams this server may open. That is the peer's latest Maximum Streams, or the seeded value, which a data-only peer's interop cap may raise to 2^60. It is no longer "0 = none received".
  - The `wired_wt_session_set_max_streams` doc: the comparison is against the `peer_*` member.
  - Declare `void wtsession_seed_streams(wired_wt_session* s, int bidi, u64 peer_value, u64 send_limit);`.
- Modify: `src/app/webtransport/session/session/session.c` (bugs 1.76, so split first):
  - Create `src/app/webtransport/session/session/session_flow.c` and move the flow-control group there unchanged: `stream_limit_get`, `stream_opened_get`, `stream_limit_increase_ok`, `stream_limit_set`, `wired_wt_session_set_max_streams`, `wired_wt_session_stream_open_allowed`, `wired_wt_session_note_stream_opened`, `wired_wt_session_set_max_data`, `wired_wt_session_data_send_allowed`, `wired_wt_session_note_data_sent` (L142-end today, no use from the first half).
  - Coordinator wiring: Global Constraints.
  - In `session.c`, zero both new members in `wired_wt_session_init` (L37-38).
  - In `session_flow.c`:
    - `stream_limit_increase_ok` compares against the `peer_*` member;
    - `wired_wt_session_set_max_streams` sets both the `peer_*` member and `max_streams_*`;
    - new `wtsession_seed_streams` sets `peer_*` to `peer_value` and `max_streams_*` to `send_limit`.
- Modify: `src/app/http3/server/srvrun/srvrun_start.c` (`srvrun_wt_seed_limits`): seed each direction with `wtsession_seed_streams(s, bidi, u64_min(v[i], WTSESSION_STREAMS_MAX), u64_min(v[i] | cap, WTSESSION_STREAMS_MAX))`. The deviation comment on `srvrun_wt_streams_seed_cap` now says the cap affects only the send limit.
- Test: `tests/app/wt_session_test.c`, `tests/app/srvrun_test.c`
- Ledger: WTH3-069 in `docs/features/draft-webtrans-http3.md` gains the new test lines, same commit.

**Interfaces:** Produces `wtsession_seed_streams` (above). `wired_wt_session_set_max_streams` keeps its signature and return contract.

- [ ] **Step 1: Failing tests**
  - `wt_session_test.c` `test_flow_control_max_streams_baseline_separate_from_send_cap`:
    - init, then `wtsession_seed_streams(&s, 0, 0, WTSESSION_STREAMS_MAX)` and `s.flow_control = 1`;
    - `CHECK(wired_wt_session_stream_open_allowed(&s, 0) == 1)`;
    - `CHECK(wired_wt_session_set_max_streams(&s, 0, 0) == 0)`;
    - `CHECK(wired_wt_session_set_max_streams(&s, 0, 1) == 1 && s.max_streams_uni == 1)`.
  - `srvrun_test.c` `test_srvrun_wt_data_only_peer_streams_capsule_accepted`:
    - `hlen = sr_sl_wt_with_initial(c, 0, 0, 100)`, then `CHECK(c->wt.max_streams_uni == WTSESSION_STREAMS_MAX)`;
    - `sr_sl_flow_capsule(c, hlen, 0, 1)`, then `CHECK(c->wt_active == 1 && c->wt.max_streams_uni == 1)`.
  - `srvrun_test.c` `test_srvrun_wt_streams_capsule_equal_to_settings_closes`: `sr_sl_wt_with_initial(c, 3, 0, 100)`, then capsule uni 3 -> `c->wt_active == 0` (equal is not an increase).
  - Keep green, unchanged:
    - `test_srvrun_wtfc_data_only_peer`
    - `test_srvrun_wt_seed_limits_max_data_only_grants_streams` (`srvrun_test.c:12824`)
    - `test_srvrun_wt_initial_max_streams_from_settings`
    - `test_srvrun_wt_initial_max_data_from_settings` (S-021: 100 closes, 101 accepted).
- [ ] **Step 2:** `just test-fast` -> FAIL (`wtsession_seed_streams` undefined; then the data-only capsule closes the session).
- [ ] **Step 3:** The `session_flow.c` split first, as a pure move. Coordinator wires it; `just test-fast` green. Then implement as listed.
- [ ] **Step 4:** `just test-fast` pass; `just ccn` and `just halstead-check` on the touched `.c`; `just docs` (public header members).
- [ ] **Step 5: Commit** (gated, two commits): `refactor(wt): move session flow control into session_flow.c`, then `fix(wt): compare WT_MAX_STREAMS against the peer's advertised limit, not the send cap`.

### Task 5: Pin STOP_SENDING and RESET_STREAM_AT code delivery end to end

**Ledger rows:** S-016, S-017; design memo 9; decision (e). -17 §4.4 L872-888.

**Scope note:** a STOP_SENDING on a WT bidi stream frees that stream's whole slot (send and receive), not only the send half. That is the existing behaviour, accepted as is and out of this plan's scope. The tests below assert delivery and the open session, not slot survival.

**Files:**
- Test: `tests/app/srvrun_wtsess_test.c`, beside `test_srvrun_wt_reset_stream_at_delivers_reset`, using the same `wts_on_reset` recorder and fixture.
- Modify (only if a test is red): `src/app/http3/server/srvrun/srvrun_peer.c`
- Ledger: `docs/features/draft-webtrans-http3.md` WTH3-036 and WTH3-040, same commit.
  - Replace the stale `- gap:` lines with the new tests plus `test_srvrun_wt_reset_unmapped_delivers_no_app_error_code`, which already queues a STOP_SENDING (`{8, 1, 1}`).
  - Flip `[~]` -> `[x]` when the tests are green.

- [ ] **Step 1: Tests.** Each uses `sr_sl_fixture`, `g_sl_cfg.wt_on_stream_reset = wts_on_reset`, `wts_connect(c, 0, "https", "webtransport", 0, 0)` and `wts_stream(c, 4, {40 41 00 'x'})`, then one packet:
  - `test_srvrun_wt_stop_sending_mapped_delivers_app_error_code`: packet `05 04 c0 00 52 e4 a4 0f a8 dc` -> `g_wts_resets == 1`, `g_wts_reset_id == 4`, `g_wts_reset_mapped == 1 && g_wts_reset_code == 1`, `c->closing == 0`.
  - `test_srvrun_wt_stop_sending_unmapped_delivers_no_app_error_code`: packet `05 04 41 00` -> `g_wts_resets == 1`, `g_wts_reset_mapped == 0`, `c->closing == 0`.
  - `test_srvrun_wt_reset_stream_at_unmapped_delivers_no_app_error_code`: packet `24 04 41 00 40 5e 03` (code 0x100, final size 94, reliable size 3) -> `g_wts_resets == 1`, `g_wts_reset_mapped == 0`, the session still open.
- [ ] **Step 2:** `just test-fast`. Expected: PASS on the first run, which characterises decision (e). If any test is red, that is a real gap: fix the root cause in `srvrun_peer.c` with its own failing test, and report it.
- [ ] **Step 3: Commit** `test(srvrun): pin STOP_SENDING and RESET_STREAM_AT code delivery to the app`

### Task 6: Interop re-run (WebTransport and MoQT over WebTransport)

**Ledger rows:** S-001/S-009 and S-008..S-012 wire evidence; memo 7; decision (f). Coordinator task, no `src/` change expected.

**Files:**
- Modify: `docs/verification/interop.md` §4 (WebTransport) and the MoQT-over-WebTransport section: dates, run links, results.
- Modify: `tasks/quic-interop-matrix.md` (WebTransport section): one PASS entry per case in the quic-interop-matrix.md format, each with its `logs_*/` path.

- [ ] **Step 1: Which peers speak -17.** The clients are those in `~/repos/hakkadaikon/quic-interop-runner/implementations_webtransport.json` (webtransport-go, chrome, firefox, flupke-webtransport, ngtcp2) and the moq-interop-runner WebTransport clients.
  - For each client, pull the image and search its sources and compiled binaries for:
    - the text forms `20b8933b` / `548967227`;
    - the byte patterns `3b 93 b8 20` (little-endian u32, how a compiled browser or Go/C binary stores the constant), `20 b8 93 3b` (big-endian) and `a0 b8 93 3b` (the varint).
  - Record image digest and result per client in `tasks/wt17/peers.md`.
  - **As of 2026-12-10 no local checkout contains the codepoint.** If none speaks -17, decision (f) applies.
- [ ] **Step 2: Regression run.** Rebuild the server image from the Task 5 head. Run the 5 WebTransport clients × 7 cases sequentially, then the moq-interop-runner WebTransport leg.
  - Expected (the 2026-11-17 results): flupke, ngtcp2 and webtransport-go 7/7; Firefox 6/7; Chrome 0/7 (image mismatch); MoQT over WebTransport 12/14.
  - Record PASS only for `✓` rows with an existing `logs_*/` directory, never `?(E)`.
- [ ] **Step 3: Version check from the peer's side.** For webtransport-go, read its qlog (`QLOGDIR`). Confirm that our SETTINGS carries both `0x2c7cf000` and `0x20b8933b` and that the session still works.
- [ ] **Step 4: If a -17 client exists:** capture its control-stream SETTINGS (keylog + qlog). Add `tests/app/wt17_peer_golden.h` with those bytes and `test_srvrun_wth3_peer_settings_select_d17`, which feeds the captured SETTINGS and checks `wt_draft == WTVER_D17`. That is a pinned test, so the -17 selection row may become `[x]`.
- [ ] **Step 5: Commit** `docs(interop): re-run WebTransport clients with the draft-17 codepoint advertised`

### Task 7: The -17 ledger

**Ledger rows:** all S-IDs (see Traceability). Prose by `jp-writer`; the coordinator verifies `- test:` lines by grep.

**Files:**
- Create: `docs/features/draft-webtrans-http3-17.md`, stem `WT17`, modelled on `draft-moq-transport-23.md`.
  - Rows unchanged from -16 reuse the -16 wording and test refs under the same numbers (`WT17-001`..`WT17-083`). New rows start at `WT17-084`.
  - Build it with a one-shot copy script in `tasks/wt17/` (gitignored, not committed), then hand-edit the rows below.
- Modify: `docs/features/FORMAT.md` stem table: add `| draft-ietf-webtrans-http3-17 | `WT17` |`.
- Modify: `docs/features/README.md` §5.6: add the -17 row, then `python3 scripts/check_features.py --fix`.
- Modify: `docs/features/draft-webtrans-http3.md` (-16):
  - The intro gains one sentence: -17 has its own ledger (link), and the server picks one version per connection from the client's SETTINGS.
  - WTH3-035 says its tests pin -16 connections.

**Rows to rewrite or add in the -17 ledger** (wire rows `[~]` per decision (f) unless Task 6 pinned them):
- WT17-001 / WT17-008 (§3.1, §7.1, §9.2): 0x20b8933b, and both codepoints once each. `[~]`; Task 3 tests.
- WT17-019: removed, because -17 §3.2 deletes the server MUST. The number stays unused. Add a 対象外 line: "(§3.2) 0-RTT を前の値と比べずに受け入れてよい(MAY)。-16 のクライアントにも同じ規則を当てるため使わない".
- WT17-033 (§4.3): "the initiator of a bidirectional stream" wording; existing tests.
- WT17-035 (§4.3): H3_FRAME_UNEXPECTED. `[~]`; Task 2's `_d17` tests and the table test.
- WT17-036, WT17-040 (§4.4): the -17 wording (every WT_APPLICATION_ERROR code delivered unchanged; RESET_STREAM_AT added to the out-of-range rule). `[x]`; Task 5 tests.
- WT17-038 (§4.4): Reliable Size = header length plus the application's offset. **`[x]`**: the SDK takes no offset, so the Reliable Size is always the header length, which the existing tests `test_srvrun_wt_reset_stream_at_covers_header` and `test_srvrun_wt_reset_stream_at_fallbacks` pin. Plus `- gap: WebTransport ストリームのリセットに reliable offset を渡す API はありません。`
- WT17-069 / WT17-071 (§5.6.2 / §5.6.4): the baseline before any capsule is the client's SETTINGS_WT_INITIAL_* value. `[x]`; Task 4 tests plus the existing ones.
- WT17-045 (§4.6): add "rejecting a buffered stream leaves its session as is"; existing tests.
- New WT17-084 (§7.1): on the client's SETTINGS, select one version for the connection. `[~]`; `test_wtver_select_table`, `test_srvloop_h3ctrl_wt_draft_select`.
- New WT17-085 (§7.1): with 0x20b8933b present, select -17. `[~]`.
- New WT17-086 (§7.1): otherwise, with 0x2c7cf000, select the highest supported draft (-16). `[~]`.
- New WT17-087 (§7.1): otherwise select -17. Evidence: draft-07-era settings keep draft-07 behaviour. `[~]`.
- New WT17-088 (§3.1): a client's SETTINGS_WT_ENABLED value is not an error. `[x]`; the value rows of `test_srvloop_h3ctrl_wt_draft_select`.
- 対象外 additions:
  - (§4.4) intermediaries forwarding RESET_STREAM_AT and keeping the post-header reliable size;
  - (§8) the deadlock note for connections without flow control (advisory, no server requirement).

- [ ] **Step 1:** Write the ledger; `python3 scripts/check_features.py --fix`; `just features-check` exit 0; `just py-check`.
- [ ] **Step 2:** `grep -n 'S-0\|EARS\|TLA' docs/features/draft-webtrans-http3-17.md` -> empty.
- [ ] **Step 3: Commit** `docs(features): add the draft-ietf-webtrans-http3-17 ledger`

### Task 8: Prose docs and closing

**Files:**
- Modify: `docs/security/protocols.md` §3 (L101): the section-number sentence names -17. Add one short paragraph on version selection: the client's SETTINGS decides one version per connection, and the 0x41 code follows the version.
- Modify: `docs/security/limitations/http3.md` §1, three items:
  - a misplaced 0x41 before the client's SETTINGS closes with H3_FRAME_UNEXPECTED, even for a -16 or draft-07 client;
  - no reliable-offset API for WT stream resets;
  - -17's 0-RTT relaxation is not used.
- Guide: no page cites the SETTINGS codepoints or the draft revision (`grep -rn '2c7cf000\|webtrans-http3-1' guide/src` -> empty on 2026-12-10), so no page edit. Run `just guide-verify`. If a golden changes because the SETTINGS bytes grew, update it with `node runner/run.ts --update <id>` and review the diff in the same commit.
- `tasks/` (not committed):
  - Tick I-3 in `tasks/fix-plan-2026-11-20.md` with commit and log pointers (`[~]` under decision (f) if no -17 peer exists).
  - Fill the "テスト" column of `tasks/loopeng/Wt17-delta.extract.md`.
  - Add a correction note to that ledger's S-016 and S-017 "現状" text and to memo 10. STOP_SENDING already reaches the app through `wt_on_stream_reset` (`dispatch_max.c` `srvloop_gather_one_wt_reset` -> `srvrun_peer.c` `srvrun_deliver_one_wt_reset`, `srvrun_stream.c` `srvrun_wtsend_stop_notify`). The planned new callback was dropped (decision (e)); Task 5's tests pin the behaviour.
  - Add `closed (YYYY-MM-DD), successor: docs/features/draft-webtrans-http3-17.md` as line 1 of this plan.

- [ ] **Step 1:** Write the prose (`jp-writer`, yomiyasu). Run `cd guide && pnpm build` only if guide files changed.
- [ ] **Step 2: Commit** `docs: describe draft-17 version selection and its limits`
- [ ] **Step 3:** Final `hymme:diff-review` over the range from Task 1's base; fix findings; push; watch CI to green.

---

## Traceability (S-ID -> task)

| S-ID | Task | Note |
|---|---|---|
| S-001, S-009 | 3 | send 0x20b8933b beside 0x2c7cf000 |
| S-002 | 2 | value rows; the value is ignored |
| S-003 | 7 | already met (no WT_ENABLED required); WT17-007 evidence |
| S-004 | out of scope | server MAY, not used (memo 2): 0-RTT comes before the client's SETTINGS, and -16 clients still need the non-decrease rule |
| S-005 | 7 | already met; stays WTH3-019 in the -16 ledger |
| S-006 | 7 | already met; WT17-033 wording |
| S-007 | 1, 2 | code table + four sites |
| S-008, S-010, S-011, S-012 | 1, 2, 6 | selection; wire rows `[~]` per decision (f) |
| S-013 | 3 | 0x2c7cf000 still sent once |
| S-014 | out of scope | reliable-offset API not built (decision Q6); offset 0 meets the MUST, WT17-038 gap line |
| S-015 | 7 | already met; existing tests |
| S-016, S-017 | 5, 8 | behaviour exists (decision (e)); pinned by tests; extract ledger corrected |
| S-018 | out of scope | intermediary behaviour; the SDK is an endpoint |
| S-019 | 7 | already met; WT17-045 |
| S-020 | 4 | baseline fix |
| S-021 | 4 | already met; existing test re-pinned |
| S-022 | out of scope | intermediary behaviour |
| S-023 | out of scope | advisory text, no requirement; 対象外 line |
