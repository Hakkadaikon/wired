closed (2026-12-12), successor: docs/features/draft-jennings-moq-uri.md

> 実行の記録と、計画からの逸脱・裁定は `.superpowers/sdd/moq-uri-rawquic-plan/progress.md` を正とする。この文書のチェックボックスは消し込んでいない。計画と違う点: 重複する PATH / AUTHORITY は last-wins ではなく PROTOCOL_VIOLATION(テスト名は `test_moqraw_repeat_refused`)。新規の example ファイルは `chatadmit_raw.c`、`chatroom_guest.c`、`chatcfg_raw.c` の 3 つ。`chatpend_opened_raw` は `chatadmit_raw.c` にある。Task 10 は 2026-12-12 に実施(https://github.com/Hakkadaikon/moq-go)。

# moqt:// over raw QUIC (fix-plan J-1 / J-2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Execution is fixed:
> - `quic-coder` implementers for `src/` and `tests/` (Tasks 1-2, the C half of Task 7), TDD.
> - `hymme:coder` for `examples/moqt_chat/server/**` with its tests (Tasks 3-5) and for the Go client in the local clone (Task 6).
> - `jp-writer` for the Japanese prose of Tasks 8 and 9.
> - A `quic-reviewer` pass after every C task (1-5, 7).
> - The coordinator alone commits, pushes, watches CI, runs the live runs of Tasks 6-7 and does Task 10. A final `hymme:diff-review` covers the whole range.

**Goal:** A third-party raw-QUIC client given one `moqt://` URI joins an open moqt_chat room, every other raw entry is refused with the code the specs name, and both are pinned by that client's captured bytes.

**Architecture:**
- The SDK already negotiates `moqt-NN`, checks PATH/AUTHORITY syntax and calls the AUTHORITY hook. The only SDK change: the admission hook (`wired_moqt_admit_fn`) receives the client SETUP's PATH and AUTHORITY, so an application can decide on (session, path, authority present) in one place. The SDK itself still accepts a SETUP without PATH or without AUTHORITY (draft-22 9.1.1-2 have no rule against it).
- moqt_chat turns the raw listener on, on the same UDP port. A raw session gets a pending record of a new kind, and at SETUP the gate admits it only when AUTHORITY is present and PATH names a room that is live AND open with a free seat. The room half is one pure function in `room/` that reuses the existing join rule.
- A present AUTHORITY is judged by the SDK hook `wired_moquri_accept_authority` against the authority of `--public-url`; an absent one is refused by the chat's admission.
- moqt_chat's own uni-stream send path (`live/chatlive.c`) stops writing the WebTransport stream signal on raw sessions.
- The test client is floatdrop/moq-go `draft-22` at `05582430d69fc353c5199afa5f5f1c0e109272ca`, patched in a LOCAL clone. Every patch is exported to `tasks/moq-uri/fork/`. Nothing is pushed until Task 10, which waits for the user's approval.
- Tasks run **sequentially** in number order.

**Tech Stack:** C (libc-free, freestanding), unity test build `tests/run.c`, `just` recipes, moqt_chat e2e harness (Node + puppeteer), Go (moq-go, quic-go), tcpdump/tshark, `docs/features` ledgers checked by `scripts/check_features.py`.

**Spec:**
- Delta ledger: `tasks/loopeng/MoqUriRawQuic-delta.extract.md` (S-001..S-074; 55 to implement, 19 informational). Its "現状コードとの対照" table and design memos 1-9 are binding.
- Coordinator rulings: `.superpowers/sdd/moq-uri-rawquic-plan/progress.md`. Questions: `tasks/moq-uri/open-questions.md` (Q3, Q4, Q6, Q7, Q8 and Q11..Q13 take the recommended answers; Q5 is overruled for moqt_chat: the SDK still accepts a SETUP without AUTHORITY, the chat refuses it with 0x19).
- Client choice: `tasks/moq-uri/client-candidates.md`.
- Spec texts: `tasks/loopeng/moq-uri/draft-jennings-moq-uri-01.txt`, `tasks/specs/draft-ietf-moq-transport-22.txt` (6.1.2, 6.2, 6.2.2, 9.1, 9.1.1, 9.1.2, 9.2).
- Earlier work: `tasks/moqt-uri-plan.md`, `tasks/loopeng/MoqUri.extract.md`.
- Each implementer reads the S-ID rows named in its task before Step 1.

## Design decisions

**(a) Where "PATH absent" is refused: in the chat's admission hook, fed by a wider SDK hook argument.**
- Rejected: calling `accept_path` with an empty span for an absent option. It changes what every other hook user sees, and an absent PATH and an empty PATH (both legal, both seen from real clients: moq-go omits, xquic sends length 0) become indistinguishable.
- Rejected: a "path required" flag in `moqraw_policy`. It answers PATH-absent only. The room decision still needs the session and the path together, and `accept_path(ctx, path)` has no session.
- Rejected: chat-only, `accept_path` stashes the path for `admit`. When PATH passes and AUTHORITY is then refused, `admit` never runs and the stash survives; the next raw client that sends no PATH would be admitted with the previous client's path.
- Taken (ruled): `wired_moqt_admit_fn` takes `const wired_moqt_admit_req*` (token, has_path, path, has_authority, authority) in place of the bare token. One admission path, no second hook. The SDK's behaviour toward peers is unchanged; only the hook's argument list changes, and its users (moqt_chat, the inline code of the two guide pages, the tests) change in the same commit (no-compat rule).
- Consequence: moqt_chat does NOT set `raw_policy.accept_path`. Syntax (MALFORMED_PATH) stays in the SDK; "which path" is decided at admission. In moqt_chat a SETUP with a wrong AUTHORITY and a bad room therefore closes INVALID_AUTHORITY (the SDK verdict runs before admission), and inside admission an absent AUTHORITY is judged before PATH. PATH-before-AUTHORITY remains true inside the SDK verdict.

**(b) How raw admission reads room existence and mode: one new pure function in `room/chatroom_rules.c`.**
- A stored room's mode is `chatroom.auth` (u8, written once in `chatroom_enter.c:34` as `w->auth == 1`); its life is `chatroom.state`.
- `chatroom_decide` cannot be reused: an absent room falls to the create rule, a present one to `chatroom_join_rule`, which admits a token-less join by `!r->auth`, a negation.
- `chatroom_decide_guest` = room found by id AND `state == CHATROOM_LIVE` AND `auth == 0`, then the existing `chatroom_join_rule` (host match, seats) must answer CHATROOM_R_NONE. Equality on both fields: any other byte in `auth` or any other state refuses. No join logic is copied. It has two outcomes only: admitted, or `invalid-path`.

**(c) Verification layer: exhaustive enumeration in a unit test, no TLA+ and no SMT.**
- Admission is a stateless function of (AUTHORITY present, PATH present, query shape, id match, state, auth byte, host match, seats). Nothing is remembered between calls and no ordering is involved.
- The whole input space of the room half is 192 rows; the test walks all of them against an oracle written separately from the code. A model checker would add nothing a loop does not already cover.
- The one ordering property (the hub's SETUP is not sent before admission) already exists in the hub (`moqtrun_ctl.c:142-147`) and is pinned for raw sessions by a Task 1 test.

**(d) Raw is always on in moqt_chat; AUTHORITY is always judged (ruled).** The authority comes from `--public-url` in either spelling (`https://host[:port]` and `moqt://host[:port]` name the same authority; both default to 443). A present AUTHORITY goes through the SDK hook. The SDK skips the hook when the option is absent (`moqraw.c:131-135`), so the chat's admission refuses `has_authority == 0` with INVALID_AUTHORITY 0x19, token `invalid-authority`. There is no configuration and no SETUP shape in which a raw session enters without an authority match.

**(e) What a raw guest sees (ruled).**
- Every refusal that depends on PATH or on room state is `INVALID_PATH` 0x8 (draft-ietf-moq-transport-22 12.2, spec text L6758) with the token `invalid-path`: no PATH, bad query, unknown/ended/verifying room, auth room, host mismatch, a FULL open room, raw on the lobby port. The close tells nothing about which rooms exist, their mode or their occupancy. There is no `room-full` on raw.
- Refusals that depend on neither keep their own codes, because they reveal nothing about rooms: SETUP timeout (`setup-timeout`), no free pending record (`server-busy`), a SETUP on a session with no pending admission record (UNAUTHORIZED, today's behaviour), and the authority refusals of (d).
- A SETUP token on raw is never parsed, verified or spent.

**(f) Frontend: no change.** Invite links already carry `?room=&host=` and may carry a `moqt://` relay. The raw client reuses the same query as its PATH.

**(g) Raw members and the chat's send paths.** Read on 2026-12-11: `grep -rn 'connect_stream_id\|wtwire' examples/moqt_chat/server` hits only `live/chatlive.c`.
- `live/chatlive.c:91-106` (`chatlive_stage`, the `io.send_uni2` override set at `srv/chatsrv_hub.c:25`): always writes `wired_wtwire_signal_put(..., s->connect_stream_id)` before the Object bytes. The SDK's own mux skips that prefix when the session is raw (`src/app/moqt/qraw/moqrawio.c:16-22`); the override bypasses it. On a raw session the subscriber would read the signal bytes as a stream header. Fix in Task 5: no prefix when `wired_server_session_is_raw(s)`.
- Every other io op (`send_uni`, `open_uni_stream`, `open_bidi`, datagrams, close, budget): not affected, because they stay the `wired_moqraw_io()` functions (`chatsrv_hub.c:24`), which are raw-aware.
- `chatlive_slot_free` (`wired_server_wt_stream_inflight`) and `chatlive_release`: not affected, because they take the session and a QUIC stream id and carry no WebTransport framing. Task 7's subscribe-audio case exercises them on a raw session.
- `srv/chatsrv_session.c:14` (`wired_server_wt_aux`): used by the raw wrapper to refuse the lobby port (Task 4/5).
- `srv/chatsrv_stats.c` (`wired_server_wt_usage`): process-wide counters, not affected.

**(h) Which drafts are pinned.** The chat's raw ALPN list is the hub's whole list (`moqt-23`, `-22`, `-19`, `-18`). Only `moqt-22` is pinned to a third-party client here (moq-go). The 18 row has the earlier xquic capture at the SDK level only; 19 and 23 on raw have in-process tests only. Their wire rows stay `[~]`.

**(i) The client's certificate check keeps Go's chain verification and replaces only the name check.** Go's stock verifier (RootCAs + ServerName) is not enough: it accepts wildcard dNSNames (draft-jennings-moq-uri-00 L300-301 forbids them, kept by ruling) and rejects a certificate whose only matching name is a uniformResourceIdentifier (-01 section 5 accepts it). So the dialer sets `InsecureSkipVerify: true` together with a `VerifyConnection` that verifies the chain against the roots and then checks the name. One constructor builds every `tls.Config`, and a Go test fixes "skip is never set without the verifier" (Task 6 patch 0003).

## Global Constraints

- **Implementers:** edit only the files listed in the task. No `git add`, `commit` or `push`. Do not edit `tests/run.c` or `justfile`. Verify isolated builds in `$TMPDIR`. Emit tool calls as structured calls, never as prose markup. Do NOT push; the coordinator compares `git ls-remote origin main` with the local base after each task.
- **Ledger IDs and method names** (S-IDs, EARS, STRIDE, "allow-list ruling") appear only in this plan's Traceability section and under `tasks/`. Never in `src/`, `examples/`, `docs/`, `guide/`, test names or commit titles.
- **No new `src/**/*.c`** in this plan, so `tests/run.c` needs no wiring. Task 4 adds `examples/moqt_chat/server/gate/chatadmit_raw.c`; its implementer adds the `#include` to `tests/app/chat_fixture.h` (after `chatadmit.c`). `scripts/gen_ninja.sh` discovers example sources itself.
- **libc-free:** `src/` and the example include only `sys/syscall.h` types, `util/*` and project headers.
- **Complexity per function:** CCN <= 3, nesting <= 2 (`just ccn`), cognitive <= 4 (`just lint`), Halstead exits <= 4, params <= 7, per file volume <= 8000 / bugs <= 2 (`just halstead-check`).
- **Unity build:** every new name below grepped empty in `src tests fuzz examples` on 2026-12-11: `wired_moqt_admit_req`, `chatroom_decide_guest`, `CHATROOM_R_INVALID_PATH`, `CHATROOM_INVALID_PATH`, `CHATPEND_RAW`, `chatpend_opened_raw`, `chatadmit_raw`, `chatadmit_finish`, `chatsrv_on_session_raw`, `chatsrv_raw_alpns`, `CHATROOM_R_INVALID_AUTHORITY`, `CHATROOM_INVALID_AUTHORITY`, `chatlive_prefix`, `moqgo_*`, `test_chatraw_*`, and every other new test name: `test_moqtrun_raw_admit_*`, `test_moqtrun_admit_wt_has_no_path`, `test_moqraw_repeat_last_wins`, `test_moqraw_no_authority_accepted`, `test_moqraw_path_code_first`, `test_moqtrun_raw_hub_setup_has_no_uri_options`, `test_moqtrun_raw_goaway_session_uri_empty`, `test_moqtrun_raw_d23_same_verdicts`, `test_salpn_raw_no_common_id_alert_120`, `test_chatroom_guest_*`, `test_chatroom_reason_raw_codes`, `test_chatcfg_raw_authority*`, `test_chatsrv_raw_wiring`, `test_chatlive_*`, `test_moqtrun_rawpeer_moqgo_*`. The member name `raw_authority` is a substring of the existing function `moqraw_authority_ok`, so a grep for it is not empty; it is a struct member and cannot collide with it. `chatpend_query_ok` exists as a `static` in `gate/chatpend.c` and becomes public (Task 4). The implementer greps again before use.
- **Stored views:** `wired_moqt_admit_req` is built on the stack for one call and never stored. `raw_authority` is held by value. If `just view-check` asks for an entry, add it to the `views:` comment of that struct.
- **moqt_chat layering** (`just chat-layers`): `wired_moqt_hub` and `wired_srvrun_opt` are named only in `srv/` and `main.c`; argv only in `main.c` and `cli/`; `room/` names no `wired_moqt_`, `moqctl_`, `nip98`, `nostrev`.
- **Commit gate** (every commit, same working tree):
  ```sh
  if just test-fast 2>&1 | grep -q "all tests passed" \
     && just ninja >/dev/null 2>&1 \
     && just ccn; then git commit -m "..."; fi
  ```
  - Also `[ "$(find src -name '*.c' | wc -l)" = "$(find build/src -name '*.o' | wc -l)" ]`.
  - Never pipe a gate into `tail`/`head` before `&&`. Never `;`-chain a gate and a commit.
  - New symbols exist in every C task: one full `just test` (single TU) before each push.
  - Confirm the trailer with `git log -1 --format=%B` before the first commit.
- **Before push, per touched file type:** `.c/.h` -> `just fmt-check`, `just lint`, `just halstead-check` (pinned toolchain; if the sandbox blocks `nix develop`, say so and watch CI); `src/**/*.h` -> `just docs`; `src/` signature change (Task 1) -> `just fuzz-smoke` and `just guide-verify`; chat server -> `just chat-layers`, `just test-room` (the unity TU at the room profile), `just py-check` (runs `view-check`); `docs/features` -> `just features-check`; e2e scripts -> `just js-check`.
- **Interop builds:** the relay used for the Task 6 smoke run is built with `CONNTABLE_CAP=64 just ninja examples/moqt_interop/wired_server` (a default-4 build caused false failures on 2026-12-10). The moqt_chat server keeps its 20-connection room profile (`scripts/just/flags.sh:62`) for the acceptance runs (ruled); `CONNTABLE_CAP` does not apply to it.
- **TLS verification is never switched off.** No run in this plan uses `-tls-disable-verify` or `TLS_DISABLE_VERIFY`. The unpatched client gets the test CA through `SSL_CERT_FILE`, the patched one through `-tls-ca`.
- **Wire rows stay `[~]`** in every ledger until a test fed with moq-go's captured bytes exists (Task 7). A loopback-green test never flips one.
- **Live-run records:** a PASS is written only with the run directory (`tasks/moq-uri/runs/<date>/<case>/`) that proves it.

## Review Focus

1. **A raw client that completes the handshake and never sends SETUP** must not hold a pending slot forever: closed `setup-timeout` at 5000 ms, like a WebTransport room session. Pinned by Task 4 `test_chatraw_setup_timeout`.
2. **A raw connection to `--lobby-port`** must not become a room session or a lobby session. Pinned by Task 4 `test_chatraw_lobby_port_refused`.
3. **A PATH whose query is ordered differently or carries extra keys** (`/?host=..&room=..`, `&x=1`) is read by the same reader as the CONNECT `:path` and admitted; a percent-encoded room id (`%41...`) is not decoded and is refused. Pinned by Task 4 `test_chatraw_query_shapes`.
4. **Shutdown with `--goaway-uri https://...` while a raw member is in a room:** the member's GOAWAY must carry an empty New Session URI, not an https one. Pinned by Task 2 `test_moqtrun_raw_goaway_session_uri_empty`.
5. **An operator whose `--public-url` port differs from the port clients dial** gets INVALID_AUTHORITY for every raw client. The server logs the authority it answers to at startup. Pinned by Task 5 `test_chatcfg_raw_authority_log`; documented in Task 9.

---

### Task 1: The admission hook receives the client SETUP's PATH and AUTHORITY

**Ledger rows:** S-066 (enabling), S-033 (ordering), S-024, S-029 (enabling the chat's refusal).

**Files:**
- Modify: `src/app/moqt/run/moqtrun_hooks.h` (typedef, doc comment), `src/app/moqt/run/moqtrun_hooks.c:77-86` (`moqtrun_admit_refused` builds the request).
- Modify: `examples/moqt_chat/server/gate/chatgate.h`, `examples/moqt_chat/server/gate/chatadmit.c` (signature only; behaviour unchanged in this task).
- Modify by hand: `guide/src/content/docs/en/moqt/authorize.mdx` (code block lines 42-51, prose 67-76) and `guide/src/content/docs/ja/moqt/authorize.mdx` (code block from line 42, prose from line 66). The admit hook there is inline code in the page, not a compiled snippet: `guide/snippets/moqt-authorize/` does not use `admit` (grep, 2026-12-11). `just guide-verify` will not catch a stale signature; verify both pages by eye against the new typedef.
- Test: `tests/app/moqtrun_hooks_test.c` (the `mthk_admit*` recorders), `tests/app/moqtrun_raw_test.c`, `tests/app/chatgate_test.c` (`chr_admit` helper).

**Interfaces:**
- Produces:
  ```c
  /** What the client's SETUP carried, for wired_moqt_admit_fn. Views are
   * valid during the call only. */
  typedef struct {
    const moqctl_token* token;         /* first AUTHORIZATION TOKEN with a value, 0 when none */
    int                 has_path;      /* 1 when the SETUP carried PATH (raw QUIC only) */
    wired_span          path;          /* its value, already syntax-checked; may be empty */
    int                 has_authority; /* 1 when the SETUP carried AUTHORITY (raw QUIC only) */
    wired_span          authority;     /* its value, already syntax-checked and accepted by raw_policy */
  } wired_moqt_admit_req;

  typedef u32 (*wired_moqt_admit_fn)(
      void* ctx, wired_wt_session* s, const wired_moqt_admit_req* rq,
      wired_span* reason);
  ```
- `chatadmit_session` takes the same four parameters and reads `rq->token` where it read `token`.

- [ ] **Step 1: Write the failing tests** in `tests/app/moqtrun_raw_test.c` (reuse the file's raw-session helpers; draft 22):
  - `test_moqtrun_raw_admit_sees_path`: SETUP with PATH `/?room=x` and AUTHORITY `relay:4443`. The recorder sees `has_path == 1`, `path` equal to those 8 bytes, `has_authority == 1`, `authority` equal to `relay:4443`, `token == 0`. It returns 0. The hub's SETUP is on the wire after the call and not before it.
  - `test_moqtrun_raw_admit_no_path`: SETUP with AUTHORITY only. The recorder is called with `has_path == 0`. It returns `MOQRAW_CLOSE_INVALID_PATH`; the session closes with 0x8 and the hub's SETUP is never sent.
  - `test_moqtrun_raw_admit_no_authority`: SETUP with PATH only and a `raw_policy.accept_authority` that refuses everything. The SDK does not close (hook not consulted for an absent option); the recorder is called with `has_authority == 0`. It returns `MOQRAW_CLOSE_INVALID_AUTHORITY`; the session closes with 0x19 and the hub's SETUP is never sent.
  - `test_moqtrun_raw_admit_empty_path`: PATH with a zero-length value gives `has_path == 1`, `path.n == 0`.
  - `test_moqtrun_raw_admit_after_policy`: `raw_policy.accept_authority` returns 0. The recorder's call count stays 0 and the close code is 0x19.
  - In `tests/app/moqtrun_hooks_test.c`, `test_moqtrun_admit_wt_has_no_path`: a WebTransport session's admit call has `has_path == 0` and `has_authority == 0`.
- [ ] **Step 2: Run** `just test-fast`. Expected: compile error on `wired_moqt_admit_req`.
- [ ] **Step 3: Change the typedef and `moqtrun_admit_refused`.** The request is a local in `moqtrun_admit_refused`, filled from `m->has_path` / `m->path`, `m->has_authority` / `m->authority` and `moqtrun_setup_token(m)`. Update the doc comment: the hook now sees both options; the SDK does not refuse an absent one itself.
- [ ] **Step 4: Update the users** (chat gate, existing test recorders, the inline code and prose of the two guide pages). The guide text says in one sentence that `rq->has_path` / `rq->path` and `rq->has_authority` / `rq->authority` carry the raw-QUIC options and that an application that requires either one refuses here.
- [ ] **Step 5: Run** `just test-fast`, `just ninja`, `just ninja examples/moqt_chat/server/wired_server`, `just fuzz-smoke`, `just docs`, `cd guide && pnpm build`. Expected: all pass. Then read both mdx pages once more against the typedef (not machine-checked).
- [ ] **Step 6: Commit** `feat(moqt): pass the SETUP PATH and AUTHORITY to the admission hook`

### Task 2: Pin the raw-QUIC receive rules that have no test yet

**Ledger rows:** S-004, S-027, S-029, S-031, S-032, S-036; Q13 (draft 23). Tests only; a red test means the fix goes in this task and the report says so.

**Files:**
- Test: `tests/app/moqtrun_raw_test.c`, `tests/app/moqraw_test.c`.
- Modify only if a test is red: `src/app/moqt/run/moqtrun_encode.c:93` (`moqtrun_goaway_uri`, which empties the URI for a raw peer) or `src/app/moqt/run/moqtrun_up_announcer.c:23` (`wired_moqt_goaway_session`).

**Interfaces:** Consumes Task 1's `wired_moqt_admit_req`. Produces nothing new.

- [ ] **Step 1: Write the tests.**
  - `test_moqraw_repeat_last_wins` (`moqraw_test.c`): a SETUP body with PATH twice (`/a` then `bad path` with a space) closes 0x9; in the other order it is accepted and the hook sees `/a`. Same pair for AUTHORITY (`relay:1` then `other:1`, hook accepting only `relay:1`): 0x19, and accepted in the other order.
  - `test_moqraw_no_authority_accepted`: `accept_authority` set to a hook that always refuses; a SETUP without AUTHORITY returns verdict 0.
  - `test_moqraw_path_code_first`: malformed PATH and malformed AUTHORITY together give 0x9; hook-refused PATH and hook-refused AUTHORITY together give 0x8.
  - `test_moqtrun_raw_hub_setup_has_no_uri_options` (`moqtrun_raw_test.c`): decode the hub's SETUP sent on a raw session; `has_path == 0` and `has_authority == 0`.
  - `test_moqtrun_raw_goaway_session_uri_empty`: `wired_moqt_goaway_session(hub, s, "https://next.example/?room=a", 2000)` on a raw session sends a GOAWAY whose New Session URI length is 0.
  - `test_moqtrun_raw_d23_same_verdicts`: the accept, 0x8, 0x9, 0x19, 0x1A cases of the existing raw tests, run once more with ALPN `moqt-23`.
- [ ] **Step 2: Run** `just test-fast`. Expected: the tests pass or name the rule the code breaks.
- [ ] **Step 3: If `..._goaway_session_uri_empty` is red,** route the per-session GOAWAY through `moqtrun_goaway_uri` like the hub-wide one.
- [ ] **Step 4: S-004.** Grep `tests/tls/salpn_raw_test.c` (comment at :276) for the test that fails the handshake with alert 120 when no offered id is configured. Record its name for Task 8. If none asserts the alert, add `test_salpn_raw_no_common_id_alert_120` there.
- [ ] **Step 5: Commit** `test(moqt): pin raw-QUIC Setup Option receive rules`

### Task 3: Room rule for a guest: live AND open

**Ledger rows:** S-033, S-035, S-067.

**Files:**
- Modify: `examples/moqt_chat/server/room/chatroom.h` (reason, code, prototype), `examples/moqt_chat/server/room/chatroom.c` (token and code tables), `examples/moqt_chat/server/room/chatroom_rules.c`.
- Modify if it names reasons: `examples/moqt_chat/server/srv/chatsrv_stats.c` and its test.
- Test: `tests/app/chatroom_test.c`.

**Interfaces:**
- Produces:
  ```c
  #define CHATROOM_INVALID_PATH 0x8       /* draft-ietf-moq-transport-22 12.2 */
  #define CHATROOM_INVALID_AUTHORITY 0x19 /* draft-ietf-moq-transport-22 12.2 */
  /* enum chatroom_reason: CHATROOM_R_INVALID_PATH then
   * CHATROOM_R_INVALID_AUTHORITY, appended just before CHATROOM_R_N;
   * tokens "invalid-path" / "invalid-authority", codes as above. */

  /* A join that proves no identity. CHATROOM_R_NONE only when w->room names
   * a room whose state is CHATROOM_LIVE and whose mode byte is 0 (open),
   * w->host is its host and a seat is free; *slot is then its slot.
   * Everything else, a full room included, is CHATROOM_R_INVALID_PATH.
   * Never creates; no side effect. */
  chatroom_reason chatroom_decide_guest(
      const chatroom_table* t, const chatroom_who* w, usz* slot);
  ```

- [ ] **Step 1: Write the failing tests.**
  - `test_chatroom_guest_table`: put the room under test in slot 1 by writing its fields, with a live AUTH room of another id in slot 0 beside it (so a wrong slot or a first-slot shortcut shows). Walk state in {FREE, VERIFYING, LIVE, ENDING} x mode byte in {0, 1, 2, 255} x asked id in {the room's, a third id} x asked host in {the room's, another} x members in {0, CHATROOM_PEOPLE - 1, CHATROOM_PEOPLE} (192 rows). The oracle is written in the test, independent of the code, with two outcomes: NONE iff id matches, state is LIVE, mode byte is 0, host matches and members < CHATROOM_PEOPLE; INVALID_PATH otherwise. On NONE, `slot == 1`. After every row the table compares equal (`bytes` compare) to a copy taken before the call. One extra row asks for slot 0's id and host: INVALID_PATH.
  - `test_chatroom_guest_never_creates`: empty table, `w.create = 1`, `w.auth = 0`, a pubkey set: INVALID_PATH and the table is unchanged.
  - `test_chatroom_guest_ended_is_invalid_path`: a room ended a moment ago (tombstone present) answers INVALID_PATH, not `room-ended`.
  - `test_chatroom_reason_raw_codes`: `chatroom_reason_code(CHATROOM_R_INVALID_PATH) == 0x8`, token `invalid-path`; `chatroom_reason_code(CHATROOM_R_INVALID_AUTHORITY) == 0x19`, token `invalid-authority`.
- [ ] **Step 2: Run** `just test-fast`. Expected: compile error on `chatroom_decide_guest`.
- [ ] **Step 3: Implement.** Find the room with `chatroom_find`; gate on a predicate `state == CHATROOM_LIVE && auth == 0`; then call `chatroom_join_rule` and admit only when it answers exactly CHATROOM_R_NONE; every other answer becomes INVALID_PATH. Do not map reasons through a table: a zero-initialized entry would read as CHATROOM_R_NONE (admitted). Each `&&`/`||` lives in its own predicate helper (CCN <= 3).
- [ ] **Step 4: Run** `just test-fast`, `just test-room`, `just ccn examples/moqt_chat/server/room/chatroom_rules.c`, `just chat-layers`. Expected: pass.
- [ ] **Step 5: Commit** `feat(moqt_chat): room rule for a guest join, live and open only`

### Task 4: Gate: raw pending sessions and raw admission

**Ledger rows:** S-033, S-035, S-066, S-067, S-024 (chat half), S-029 (chat refuses an absent AUTHORITY).

**Files:**
- Create: `examples/moqt_chat/server/gate/chatadmit_raw.c`.
- Modify: `examples/moqt_chat/server/gate/chatgate.h` (`CHATPEND_RAW`, `chatpend_opened_raw`, file list comment), `gate/chatgate_impl.h` (`chatpend_query_ok`, `chatadmit_finish`, `chatadmit_raw`), `gate/chatpend.c` (kind rule, opened_raw, un-static `chatpend_query_ok`), `gate/chatadmit.c` (shared tail, dispatch by kind).
- Modify: `tests/app/chat_fixture.h` (one `#include`).
- Test: `tests/app/chatgate_test.c`.

**Interfaces:**
- Consumes: Task 1 `wired_moqt_admit_req`; Task 3 `chatroom_decide_guest`, `CHATROOM_R_INVALID_PATH`.
- Produces:
  ```c
  /* chatpend_kind gains CHATPEND_RAW (before CHATPEND_KIND_N); its rule is
   * {CHATPEND_SETUP_MS, 1, CHATROOM_R_SETUP_TIMEOUT}. */

  /* A new raw-QUIC session: pending without a path until its SETUP. On the
   * lobby port it is refused invalid-path; with no free record, server-busy. */
  void chatpend_opened_raw(chatgate* g, wired_wt_session* s, int lobby_port);

  /* ?room=<22 base64url>&host=<64 lowercase hex>, within CHATPEND_PATH_MAX. */
  int chatpend_query_ok(wired_span path);

  /* The admission tail both kinds share: drops s's pending record, counts
   * refused[r], sets *reason, closes s through the close port unless r is
   * CHATROOM_R_NONE; returns chatroom_reason_code(r). */
  u32 chatadmit_finish(
      chatgate* g, wired_wt_session* s, chatroom_reason r, wired_span* reason);

  /* A raw session's SETUP: AUTHORITY must be present (else
   * CHATROOM_R_INVALID_AUTHORITY; a present one was already matched by the
   * hub's raw_policy); then PATH must be present and pass
   * chatpend_query_ok; its room/host go to chatroom_decide_guest; NONE
   * enters the room. The token is not read. */
  u32 chatadmit_raw(
      chatgate* g, wired_wt_session* s, const wired_moqt_admit_req* rq,
      wired_span* reason);
  ```
- `chatadmit_session` picks its handler from a table indexed by `chatpend_kind`: NONE and ROOM -> the existing room handler, LOBBY -> admit, RAW -> `chatadmit_raw`. A `_Static_assert` ties the table size to `CHATPEND_KIND_N`.

- [ ] **Step 1: Write the failing tests** in `tests/app/chatgate_test.c`. Helper `chr_admit_raw(s, path /* 0 = no PATH */, tok /* 0 = none */)` calls `chatpend_opened_raw` then `chatadmit_session` with `has_authority = 1`; `chr_admit_raw_noauth(s, path)` does the same with `has_authority = 0`. Open room A and auth room B are created with the existing fixtures and made live with `chatroom_verdict` (assert `room[..].auth` is 0 for A and 1 for B first).
  - `test_chatraw_open_room_admits`: PATH `chrfx_path_a1` returns 0; the room's `n` grows by 1; nothing is closed; the pending record is gone.
  - `test_chatraw_auth_room_invalid_path`: PATH `chrfx_path_b2`, once without a token and once with the valid join token `chrfx_j3b`: both 0x8 with reason `invalid-path`; `n` unchanged; `chr_replay_n()` unchanged; `chr_t.verifies == 0`.
  - `test_chatraw_no_path`: `has_path == 0` gives 0x8 `invalid-path`.
  - `test_chatraw_unknown_room`: a well-formed id that names no room; a verifying room; a just-ended room: each 0x8 `invalid-path`.
  - `test_chatraw_query_shapes`: empty value, `/`, `/?room=<22>` alone, `/?host=<64>` alone, a 21-char id, uppercase hex host, a 257-byte path, `/?lobby=1`, a percent-encoded id: each 0x8. `/?host=<64>&room=<22>` and `/?room=..&host=..&x=1` for room A: 0.
  - `test_chatraw_one_answer`: auth room, unknown room, no PATH and open room A filled to CHATROOM_PEOPLE members give byte-identical (code, reason): 0x8 `invalid-path`. The full room's `n` is unchanged.
  - `test_chatraw_no_authority`: `chr_admit_raw_noauth` with room A's valid PATH: 0x19 `invalid-authority`, `n` unchanged, pending record gone. With no PATH as well: still 0x19 (authority is judged first). With `has_authority = 1` the same PATH returns 0.
  - `test_chatraw_setup_timeout`: opened raw, no SETUP, tick to 4999 ms: open; 5000 ms: closed `CHATROOM_R_SETUP_TIMEOUT`'s code and empty reason, counted in `refused` (its own code, not 0x8).
  - `test_chatraw_lobby_port_refused`: `chatpend_opened_raw(g, s, 1)` closes 0x8 `invalid-path`; no pending record.
  - `test_chatraw_pending_full_busy`: with every pending record taken, `server-busy` with its own code (not 0x8).
  - `test_chatraw_no_record_unauthorized`: `chatadmit_session` for a session that was never opened (no pending record), with a valid raw request: UNAUTHORIZED 0x2 as today, nobody enters.
  - `test_chatraw_wt_join_unchanged`: a WebTransport token-less join of room A still returns 0, and a WebTransport session with `has_path == 0` is never judged by the raw handler.
- [ ] **Step 2: Run** `just test-fast`. Expected: compile errors on the new names.
- [ ] **Step 3: Implement** the four pieces in the files above. `chatadmit_raw` builds a `chatroom_who` with only `room` and `host` set (from `chatpend_query`, the reader the CONNECT path uses). Keep each guard in its own helper (CCN <= 3).
- [ ] **Step 4: Run** `just test-fast`, `just test-room`, `just ccn examples/moqt_chat/server/gate/chatadmit_raw.c examples/moqt_chat/server/gate/chatadmit.c examples/moqt_chat/server/gate/chatpend.c`, `just chat-layers`, `just halstead-check`. Then run the test binary once under valgrind `--track-origins=yes`. Expected: pass, no uninitialized reads.
- [ ] **Step 5: Commit** `feat(moqt_chat): admit raw-QUIC sessions to live open rooms only`

### Task 5: Listener wiring, the authority from `--public-url`, and the raw send path

**Ledger rows:** S-006, S-009, S-010, S-022, S-028, S-030, S-034, S-036 (chat half); Q12; decision (g).

**Files:**
- Modify: `examples/moqt_chat/server/cli/chatcfg.h`, `cli/chatcfg.c` (authority, log line).
- Modify: `examples/moqt_chat/server/srv/chatsrv.h`, `srv/chatsrv_impl.h`, `srv/chatsrv_hub.c`, `srv/chatsrv_session.c`, `examples/moqt_chat/server/main.c`.
- Modify: `examples/moqt_chat/server/live/chatlive.h`, `live/chatlive.c:91-106` (no signal prefix on a raw session).
- Modify: `tests/app/chat_fixture.h`. It includes `srv/chatsrv_rooms.c` and `srv/chatsrv_lobby.c` today. Add, after them and in this order: `live/chatlive.c`, `srv/chatsrv_goaway.c`, `srv/chatsrv_stats.c`, `srv/chatsrv_origin.c`, `srv/chatsrv_step.c`, `srv/chatsrv_session.c`, `srv/chatsrv_hub.c`. `srv/chatsrv_http.c` stays out (`chatsrv_init` and `chatsrv_callbacks` do not reach it).
  - `wired_die`: `chatsrv_hub.c:102` dies only when the protocol list does not fit `wt_protocols[64]`, `chatsrv_goaway.c:18` only for a `--goaway-uri` over 8094 bytes. The fixture keeps the real `wired_die` (it would end the test run); the tests pass `goaway_uri = ""` and never reach either. No stub, no `#define`.
  - Statics: every file-scope `static` of these files carries the `chatsrv_` / `chatlive_` prefix (read 2026-12-11: `chatsrv_hub_setup`, `chatsrv_hooks`, `chatsrv_hub_callbacks`, `chatsrv_goaway_room`, `chatsrv_goaway_rooms`, the `chatsrv_stats_*` / `chatsrv_log_*` helpers, `chatsrv_origin_allowed`, `chatlive_sessions` and the `chatlive_*` helpers). The implementer greps each against `src tests` before adding the include; a collision is fixed by renaming in the example.
  - Size: `chatlive_sessions` is CHATLIVE_SLOTS x 3 slots of about 1 MiB and the `chatsrv` holds a 1 MiB cache arena. Both are static storage (BSS), about 13 MiB at the default profile and about 61 MiB in `just test-room`; the test's `chatsrv` is `static`, never on the stack.
- Test: `tests/app/chatsrv_test.c`.

**Interfaces:**
- Consumes: Task 4 `chatpend_opened_raw`; SDK `wired_moquri_authority`, `wired_moquri_authority_set`, `wired_moquri_accept_authority`, `wired_moqt_on_session_raw`, `wired_srvrun_opt.raw_on_session` / `raw_session_ctx`, `wired_srvboot_id.raw_alpns`.
- Produces:
  ```c
  /* chatcfg: the canonical host:port raw-QUIC clients must name, from
   * --public-url in either spelling. Held by value. */
  wired_moquri_authority raw_authority;

  /* chatsrv: its own copy, the ctx of hub.raw_policy.accept_authority. */
  wired_moquri_authority raw_authority;

  /* wired_rawq_on_session-shaped (ctx = the chatsrv). */
  void chatsrv_on_session_raw(void* ctx, wired_wt_session* s, wired_span alpn);

  /* The raw-QUIC ALPN list: the hub's protocol list chatsrv_callbacks wrote. */
  const char* chatsrv_raw_alpns(const chatsrv* v);

  /* live/chatlive.h: the bytes a uni stream starts with before the hub's
   * own: nothing on raw QUIC (draft-ietf-moq-transport-22 6.3), the
   * WebTransport stream signal otherwise. 1 and *n set on success (*n is 0
   * for raw), 0 when the signal does not fit cap. */
  int chatlive_prefix(int raw, u64 connect_stream_id, u8* buf, usz cap, usz* n);
  ```
- `chatlive_stage` calls `chatlive_prefix(wired_server_session_is_raw(s), s->connect_stream_id, slot->buf, CHATLIVE_SIG_MAX, &sig)` in place of the bare `wired_wtwire_signal_put`; a 0 return keeps today's `-1`. `chatlive_fits` keeps reserving CHATLIVE_SIG_MAX for both kinds. That `chatlive_stage` really passes the session's kind is pinned by `test_chatlive_stage_*` below, on real srvrun sessions.
- `chatcfg_parse` derives `raw_authority` from the normalized https origin it already keeps in `public_url`: scheme replaced by `moqt`, then `wired_moquri_authority_set`. It dies when that fails. It logs `raw QUIC authority: <host:port>\n` once.
- `chatsrv_init` copies the value and sets `hub.raw_policy.accept_authority = wired_moquri_accept_authority`, `hub.raw_policy.ctx = &v->raw_authority`. `accept_path` stays 0 (decision (a)).
- `chatsrv_on_session_raw` mirrors `chatsrv_on_session`: counts the session, calls `wired_moqt_on_session_raw(&v->hub, s, alpn)`, then `chatpend_opened_raw(&v->gate, s, wired_server_wt_aux(s))`.
- `main.c` sets `id.raw_alpns = chatsrv_raw_alpns(&g_chatsrv)` after `chatsrv_callbacks`.

- [ ] **Step 1: Write the failing tests** in `tests/app/chatsrv_test.c`.
  - `test_chatcfg_raw_authority`: `--public-url` -> canonical authority: `https://hub.example:4433` -> `hub.example:4433`; `https://hub.example` -> `hub.example:443`; `moqt://Hub.Example` -> `hub.example:443`; `moqt://hub.example.:4433` -> `hub.example:4433`; `https://[::1]:4433` -> `[::1]:4433`.
  - `test_chatcfg_raw_authority_accepts`: configured `hub.example:4433`; `wired_moquri_accept_authority` returns 1 for `HUB.example:4433` and `hub.example.:4433`; 0 for `hub.example` (port 443), `other.example:4433`, `user@hub.example:4433`, and the empty value.
  - `test_chatcfg_raw_authority_log`: the captured log (`test_capture.h`) contains `raw QUIC authority: hub.example:4433`.
  - `test_chatsrv_raw_wiring`: a static `chatsrv` and a zeroed `wired_srvrun_opt`; after `chatsrv_init(&v, &cfg)` (cfg from `--public-url https://hub.example:4433`) and `chatsrv_callbacks(&v, &run)`: `v.hub.raw_policy.accept_authority == wired_moquri_accept_authority`; `v.hub.raw_policy.ctx == &v.raw_authority`; `v.hub.raw_policy.accept_path == 0`; `v.raw_authority` holds `hub.example:4433`; `run.raw_on_session == chatsrv_on_session_raw`; `run.raw_session_ctx == &v`; `chatsrv_raw_alpns(&v) == v.wt_protocols` and that string contains `moqt-22`; `v.hub.admit == chatadmit_session`.
  - `test_chatlive_prefix`: `raw = 1` returns 1 with `*n == 0` and leaves `buf` untouched (pre-filled with 0xAA); `raw = 0`, id 0 returns 1 and `buf[0..*n)` equals what `wired_wtwire_signal_put(ref, cap, 0, 0)` writes; `raw = 0` with `cap = 0` returns 0.
  - `test_chatlive_stage_raw_has_no_signal`: a live raw-QUIC session from the srvrun test helper `srr_raw_live()` (`tests/app/srvrun_raw_test.c:141`); `chatlive_send_uni2(&c->wt, head {0x10, 0x11}, body {0x20})` returns a stream id >= 0, and the ring slot it armed (`chatlive_sessions[..].ring[..].buf`, visible in the unity TU) starts with `10 11 20`. `chatlive_release(&c->wt)` afterwards.
  - `test_chatlive_stage_wt_has_signal`: a WebTransport session from `sr_wtsend_fixture()` (`tests/app/srvrun_test.c:20228`); the same call arms a slot whose first bytes equal `wired_wtwire_signal_put(ref, 9, 0, c->wt.connect_stream_id)` and are followed by `10 11 20`.
  - Both tests use statics of `srvrun_test.c` / `srvrun_raw_test.c`, which `tests/run.c` includes before the chat tests (run.c:1342, 1347 vs 1482), so the single-TU `just test` builds them. For `just test-fast` the coordinator checks that `scripts/shard_groups.py` keeps `chatsrv_test.c` in the shard of `srvrun_test.c` and adds that grouping when it does not (shared file, coordinator only).
- [ ] **Step 2: Run** `just test-fast`. Expected: compile errors on `raw_authority` and `chatlive_prefix`.
- [ ] **Step 3: Implement** the cli half, then the srv half and `main.c`, then `chatlive_prefix`.
- [ ] **Step 4: Run** `just test-fast`, `just test-room`, `just ninja examples/moqt_chat/server/wired_server`, `just chat-layers`, `just py-check`. Expected: pass; `chat-layers: ok`.
- [ ] **Step 5: Start the server once** (`--public-url moqt://localhost:<port>`) and confirm the log line. The first raw connection is Task 7.
- [ ] **Step 6: Commit** `fix(moqt_chat): no WebTransport stream signal on raw-QUIC uni streams`, then `feat(moqt_chat): accept raw-QUIC sessions on the main port`

### Task 6: The test client, in a LOCAL clone only

**Ledger rows:** S-001, S-002, S-005, S-007 (client side), S-008, S-012..S-021, S-038..S-048, S-050, S-065, S-071, S-074.

**No GitHub fork is created and nothing is pushed in this task** (Task 10). The clone's only remote is upstream.

**Files:**
- Local clone: `~/repos/hakkadaikon/moq-go` (upstream https://github.com/floatdrop/moq-go, base `05582430d69fc353c5199afa5f5f1c0e109272ca`, branch `wired-moq-uri`). Touch only `cmd/interop-client`, `internal/dial`, `pkg/moqt/uri`, `pkg/moqt/session/quicconn`.
- Create in wired (gitignored `tasks/`): `tasks/moq-uri/smoke-2026-12-11.md`, `tasks/moq-uri/fork/README.md` (base SHA, build command, toolchain), `tasks/moq-uri/fork/audit.md`, `tasks/moq-uri/fork/NNNN-*.patch`.

**Interfaces:**
- Produces: two binaries kept side by side: `interop-client.upstream` (base SHA, unpatched) and `interop-client` (patched). New flags `-tls-ca <pem file>`, `-ns`, `-track`, `-no-authority`; new case `subscribe-one`.

- [ ] **Step 1: Clone and build the base SHA.** The host has Go 1.22.2; `go.mod` asks for 1.27 with toolchain go1.27.5. Build with `GOTOOLCHAIN=go1.27.5`, or with the repository's Dockerfile if the download is blocked. Record the command that worked and the binary's sha256 in `fork/README.md`. Keep the result as `interop-client.upstream`.
- [ ] **Step 2: Setup-only smoke run, before any patch.** Make a test CA and a leaf with openssl (ECDSA P-256, SAN dNSName `localhost` and iPAddress 127.0.0.1). Build the relay with `CONNTABLE_CAP=64 just ninja examples/moqt_interop/wired_server` and start it with `--cert/--key`, `--keylog` and `--qlog`. Run the unpatched client's `setup-only` case with `RELAY_URL=moqt://localhost:<port>` and `SSL_CERT_FILE=<test CA pem>` (Go reads its system roots from that variable on Linux). Verification stays on.
  - Expected: the case passes and the relay's log shows a draft-22 raw session.
  - If the client reports an unknown authority, it does not take its roots from `SSL_CERT_FILE`: write patch 0002 (`-tls-ca`) first, alone, and repeat this step with it. Record that the smoke run then used base SHA + 0002.
  - If it fails in TLS or QUIC for another reason: stop. Treat it as a wired defect (`superpowers:systematic-debugging`, both ends' logs), not as a reason to patch the client. Record the outcome in `tasks/moq-uri/smoke-2026-12-11.md` with the log paths.
- [ ] **Step 3: Audit.** For every ledger row of this task write one line in `fork/audit.md`: the file:line at the base SHA that meets it (opened and read), or `patch NNNN`. Also read what `client-candidates.md` lists as unread: `pkg/moqt/message/setup.go` (option order, each option once) and the handling of a server SETUP that carries PATH or AUTHORITY.
- [ ] **Step 4: Patches, each test-first (`go test ./...`), one local commit each.**
  - `0001` Send PATH with a zero-length value when the URI has no path and no query (`internal/dial/dial.go:51`). Test `TestQUICOptionsEmptyPath`: for `moqt://h:1` the session options hold a PATH whose value is `""`; for `moqt://h:1/a?b=1` the value is `/a?b=1`; the fragment of `moqt://h:1/a#f` is in neither option; AUTHORITY is `h:1` as written and `H` stays `H` for `moqt://H`.
  - `0002` `-tls-ca <pem>`: the file's certificates become the only roots. Test `TestTLSCARootsOnly`: a server certificate signed by that CA verifies; one signed by another CA fails. Upstream's `-tls-disable-verify` is used by no run of this plan and, from patch 0003 on, does not reach the `moqt://` path at all.
  - `0003` Identity per draft-jennings-moq-uri-01 sections 4 and 5, with the wildcard refusal of draft-jennings-moq-uri-00 L300-301 ("wildcard matching MUST NOT be supported"; -01 L314-315 leaves it open, the ruling keeps it), in `pkg/moqt/uri`:
    ```go
    // Canonical returns the section 4 form: scheme and host lowercased,
    // unreserved percent-escapes decoded, port always written (443 when
    // absent or empty), one trailing "." of a reg-name dropped, "." and
    // ".." segments kept, fragment dropped.
    func (u *URI) Canonical() string
    // VerifyIdentity reports nil when one subjectAltName of cert matches u:
    // a dNSName equal to the canonical host (no wildcard: "*" is an
    // ordinary byte), an iPAddress equal to an IP-literal host, or a URI
    // name whose canonical form equals u's without query and fragment.
    // The subject Common Name is never read. It does not look at the chain.
    func VerifyIdentity(u *URI, cert *x509.Certificate) error
    ```
    and, beside the dialer (decision (i)):
    ```go
    // verifyPeer returns the tls.Config.VerifyConnection for u: it verifies
    // the peer's chain against roots (intermediates from the handshake,
    // current time, no DNS name, KeyUsages = [ExtKeyUsageServerAuth] set
    // explicitly), then VerifyIdentity on the leaf. It always verifies from
    // cs.PeerCertificates and never branches on cs.DidResume; an empty
    // PeerCertificates is an error, not an index.
    func verifyPeer(roots *x509.CertPool, u *uri.URI) func(tls.ConnectionState) error
    // newTLSConfig is the only place that builds a tls.Config for a moqt://
    // dial: ALPN, SNI (the URI host for a name, empty for an IP literal),
    // InsecureSkipVerify true and VerifyConnection = verifyPeer(roots, u).
    // ClientSessionCache stays nil (no resumption, so every handshake
    // carries a certificate). It has no "insecure" parameter.
    func newTLSConfig(u *uri.URI, roots *x509.CertPool, alpn []string) *tls.Config
    ```
    `-tls-disable-verify` (and the `TLS_DISABLE_VERIFY` environment variable) together with a `moqt://` URL is rejected with an error before any dial; the flag keeps its upstream meaning on the `https://` (WebTransport) path only. Test `TestDisableVerifyRejectedOnMoqt`. `fork/README.md` notes that this differs from the moq-interop-runner convention (`TLS_DISABLE_VERIFY=1`), which matters for Task 10's registry question. `InsecureSkipVerify` is set because the stock verifier cannot be narrowed to "no wildcard" nor widened to "URI name only"; the chain check it would have done is done by `verifyPeer`. Any error aborts the handshake, so no SETUP is sent.
    Tests:
    - `TestCanonicalVectors`: the vectors are the inline array `VECS` in `examples/moqt_chat/frontend/src/lib/__tests__/moqtUri.test.ts:5` (the same rows as `tests/app/moquri_test.c`). Transcribe them by hand into a Go table and say so in the test's comment, with the wired commit they were taken from.
    - `TestVerifyIdentity` rows (name check only): dNSName `hub.example` vs `moqt://HUB.example./x` ok; CN `hub.example` with no SAN fails; dNSName `*.example` vs `moqt://a.example` fails; iPAddress `127.0.0.1` vs `moqt://127.0.0.1:4433` ok; dNSName `127.0.0.1` vs the same URI fails; iPAddress `::1` vs `moqt://[::1]` ok; URI name `moqt://hub.example:443/room` vs `moqt://hub.example/room?x=1#f` ok and vs `moqt://hub.example/other` fails.
    - `TestVerifyPeerChain` (the wrapper that does chain verification): a leaf from the given CA with a matching name passes; a leaf from an unknown CA with a matching name fails; an expired leaf fails; a leaf chained through an intermediate sent in the handshake passes; a valid chain with a non-matching name fails; a leaf from the given CA whose only extended key usage is clientAuth fails; a `tls.ConnectionState` with empty `PeerCertificates` returns an error and does not panic; the same state with `DidResume = true` is verified exactly like a fresh one (bad chain still fails). `TestTLSConfigSkipImpliesVerifier` also asserts `ClientSessionCache == nil`.
    - `TestTLSConfigSkipImpliesVerifier`: for a name host, an IPv4 literal and an IPv6 literal, `newTLSConfig` returns a config with `VerifyConnection != nil`; and a source scan in the test (`go/parser` over the non-test files of the four touched packages) finds `InsecureSkipVerify` assigned in exactly two places: inside `newTLSConfig`, and upstream's `-tls-disable-verify` branch on the `https://` (WebTransport) dial path, which the test names by function. Any other assignment, or that branch becoming reachable from the `moqt://` dial, fails the test.
    - `TestSNI`: `newTLSConfig` for `moqt://Hub.Example:4433` has `ServerName == "hub.example"`; for `moqt://127.0.0.1` and `moqt://[::1]` it is empty.
  - `0004` Refuse before dialing: a host with a non-ASCII byte or a percent-escape that decodes outside printable ASCII (no IDNA conversion, matching the SDK), userinfo, an empty host, a scheme other than `moqt` on this route. Test `TestParseRefusals` with one row each; an A-label host (`xn--...`) parses.
  - `0005` The client closes the session when the server's SETUP carries AUTHORITY (0x19) or PATH (0x8). Tests `TestServerSetupWithAuthorityCloses` and `TestServerSetupWithPathCloses`, each with a fake server SETUP. When Step 3 finds the behaviour already there, the patch holds the two tests only.
  - `0006` A `subscribe-one` case in `cmd/interop-client`: flags `-ns <a/b/c>` (namespace tuple, `/`-separated) and `-track <name>`; it subscribes, waits up to 10 s for one Object, prints `object group=<g> id=<o> bytes=<n>` and exits 0, or exits 1 on timeout or close. Test `TestSubscribeOnePrintsFirstObject` against the repository's in-process test relay.
  - `0007` A test-only switch `-no-authority` that leaves the AUTHORITY option out of the SETUP (moq-go always sends it; the chat's refusal of a client that omits it needs a real QUIC peer that does). Test `TestNoAuthorityOmitsOption`. Bytes captured with this switch are the fork's own, and the golden header says so.
- [ ] **Step 5: Verify-only rows, as Go tests where the audit found no existing test:** a `moqt://` URL dials raw QUIC only and an `https://` URL sends neither option (`TestRouteByScheme`); a failed handshake returns an error with no second attempt on another host or transport (`TestNoFallback`); the port defaults to 443 (`TestDefaultPort`); the QUIC config of a `moqt://` dial enables datagrams (`TestQUICConfigEnablesDatagrams`); `grep -rn 'LookupSRV\|SVCB\|mdns\|SRVName' .` is empty (recorded in `audit.md`).
- [ ] **Step 6: Export.** `git format-patch -o <wired>/tasks/moq-uri/fork/ 05582430d69fc353c5199afa5f5f1c0e109272ca..wired-moq-uri`. Re-create the clone from the base SHA plus the patch files in a scratch directory and run `go test ./...` there: the patches alone must reproduce the client. Write `sha256sum` of every patch file and of both binaries into `fork/README.md`.
- [ ] **Step 7: Re-run the smoke case with the patched client and `-tls-ca <test CA pem>`** (no `SSL_CERT_FILE`) against the same relay and `RELAY_URL=moqt://localhost:<port>`. Expected: pass. Append to the smoke file.

### Task 7: Acceptance run against moqt_chat, captured and pinned

**Ledger rows:** S-064 and the wire evidence for S-003, S-006, S-013..S-015, S-021..S-025, S-028, S-033..S-035, S-066, S-067, S-038, S-039, S-071.

**Files:**
- Create: `examples/moqt_chat/e2e/scenarios/s37-raw-quic-join.mjs`. It needs `WIRED_E2E_MOQGO` and `WIRED_E2E_MOQGO_UPSTREAM`, the two binaries of Task 6. When either is unset it prints one line (`s37: skipped, WIRED_E2E_MOQGO[_UPSTREAM] not set`) and returns success without starting anything. Scenarios are picked by id (`just e2e-stability <id>`, `e2e/run-scenario.mjs`); no workflow under `.github/workflows/` runs them (CI runs `just js-check` only), so the skip matters for a person running every scenario in a loop, and `js-check` still lints the file.
- Create: `tests/moqgo_golden.h`.
- Test: `tests/app/moqtrun_rawpeer_test.c`, `tests/app/chatgate_test.c`.
- Create (gitignored): `tasks/moq-uri/runs/<date>/<case>/` with `hub.log`, `client.log`, `keylog`, the pcap, the decrypted stream dump and a `README` naming the wired commit, the patch set and both binaries' sha256.

**Interfaces:**
- Consumes: Tasks 1-6.
- Produces: `tests/moqgo_golden.h` arrays `moqgo_alpn[]`, `moqgo_setup_join[]`, `moqgo_setup_auth_room[]`, `moqgo_setup_unknown_room[]`, `moqgo_setup_no_path[]`, `moqgo_setup_empty_path[]`, `moqgo_setup_other_authority[]`, `moqgo_setup_upper_authority[]`, `moqgo_setup_no_authority[]` (fork switch `-no-authority`, marked as the fork's own bytes), `moqgo_sni[]` (the ClientHello server_name extension body of the join case), `moqgo_want_setup[]`, and the room id / host hex each PATH names. The header comment follows `tests/app/moqtrun_rawpeer_test.c:3-20`: upstream SHA, the sha256 of each patch file and of both binaries, date, command line, capture method.

- [ ] **Step 1: The scenario.** Reuse `e2e/lib/roomsE2e.mjs` (`startRoomServices`, `creator`, `linkOf`, `waitRoomLog`). Issue a leaf from the test CA: ECDSA P-256, valid 10 days (the browser still pins it by hash), SAN dNSName `localhost` and iPAddress 127.0.0.1. Start the hub with `--cert/--key`, `--public-url moqt://localhost:<port>`, `--keylog`, `--qlog`. Then:
  1. A browser (key 9) creates an OPEN room over WebTransport; wait for `moqt room: live`. A second browser key creates an AUTH room.
  2. Run the client's `setup-only` case with `-tls-ca <test CA>` for each row below and collect exit status and output.
- [ ] **Step 2: The cases and what must be observed from the client's side.**

  | Case | Client | RELAY_URL | Client must see | Hub log must show |
  |---|---|---|---|---|
  | join | patched | `moqt://localhost:P/?room=<open>&host=<H>` | pass (server SETUP received) | the room's people count +1, then a leave |
  | subscribe-chat | patched, `subscribe-one -ns wired/moqt_chat/<open> -track user1` | same URI as join | `object group=.. id=.. bytes=..` with bytes > 0 and a payload that starts with `{`; exit 0 | the subscription granted; no stream reset toward the raw member |
  | subscribe-audio | patched, `subscribe-one -ns wired/moqt_chat/<open> -track user1/audio` | same URI as join | `object group=.. id=.. bytes=..` with bytes > 0; exit 0 | same; `stat_live_drop` does not grow |
  | full-room | patched | the open room's URI while it holds CHATROOM_PEOPLE members (three more browser guests) | closed 0x8 | `invalid-path` +1 |
  | no-authority | patched, `-no-authority` | same URI as join | closed 0x19 | `invalid-authority` +1 |
  | upper | patched | `moqt://LOCALHOST:P/?room=<open>&host=<H>` | pass | same |
  | auth-room | patched | `moqt://localhost:P/?room=<auth>&host=<H2>` | closed, application code 0x8 | refused `invalid-path` +1 |
  | unknown-room | patched | a well-formed id that names no room | closed 0x8 | `invalid-path` +1 |
  | no-path | upstream | `moqt://localhost:P` (PATH omitted) | closed 0x8 | `invalid-path` +1 |
  | empty-path | patched | `moqt://localhost:P` (PATH length 0) | closed 0x8 | `invalid-path` +1 |
  | other-authority | patched | `moqt://127.0.0.1:P/?room=<open>&host=<H>` | closed 0x19 | no admission |
  | wrong-name | patched | `moqt://localhost:P/...`, hub restarted with a leaf whose only SAN is `other.test` | handshake aborted by the client, no SETUP sent | no SETUP, no admission |

  The upstream binary of the no-path case gets the CA the way Task 6 Step 2 settled (`SSL_CERT_FILE`, or base SHA + patch 0002 alone; the run README says which). The two subscribe cases, per `examples/moqt_chat/wire.md` 2.3, 3 and the Track table:
  - Namespace: the three fields `wired`, `moqt_chat`, `<room id>` (the 22-character id of the open room), i.e. `-ns wired/moqt_chat/<room id>`. PUBLISH and SUBSCRIBE both use exactly this namespace; the hub confines a member to it.
  - Publisher: the browser that created the open room (key 9). It is the first session in the room, so it takes participant id `user1`; the scenario reads the id back from the page and fails if it is not `user1`.
  - `user1` is its chat Track (Track Alias 0..3, the hub's reliable relay): one kind-1311 Nostr event per Group, one Object, the payload the event's JSON. The scenario starts the client, waits for the hub to accept the SUBSCRIBE, then has the browser send one chat message.
  - `user1/audio` is its voice Track (alias above `CHATSRV_ALIAS_LIMIT`, `srv/chatsrv_hub.c:8-13`): the lossy relay through `io.send_uni2`, which is `chatlive_stage`, the path decision (g) fixes. The browser is unmuted with the harness's fake microphone, as the voice scenarios do. Default port 443 cannot be bound here; it is pinned by Task 6 `TestDefaultPort` and the SDK's `test_moquri_vecs`.
- [ ] **Step 3: Capture.** `tcpdump -i lo udp port P` during each case; decrypt with tshark and the hub's keylog; extract the client's ALPN and server_name extensions, its control stream's SETUP bytes, the hub's SETUP, the CONNECTION_CLOSE code and, for the two subscribe cases, the first bytes of the uni stream the hub opened toward the raw member (they must be the hub's stream header, with no WebTransport signal before it). If the sandbox denies CAP_NET_RAW, the fallback is one temporary hex probe in `src/app/moqt/run/moqtrun_setup.c` (one file, removed before the commit; `git status` must be clean of it). State a result only when the hub's log and the client's log agree on it.
- [ ] **Step 4: Write `tests/moqgo_golden.h`** from the capture, byte for byte, and the failing tests:
  - `tests/app/moqtrun_rawpeer_test.c`: `test_moqtrun_rawpeer_moqgo_setup` (ALPN gives draft 22; `moqgo_setup_join` decodes with PATH and AUTHORITY each once; the admission request's path equals the captured PATH value; the hub answers `moqgo_want_setup`), `test_moqtrun_rawpeer_moqgo_other_authority` (policy set from `moqt://localhost:<P>`; close 0x19, admission not called), `test_moqtrun_rawpeer_moqgo_upper_authority` (accepted).
  - `tests/app/chatgate_test.c`: a helper puts a live room with the captured id and host into a slot (mode byte given). `test_chatraw_moqgo_join` (0, member added), `test_chatraw_moqgo_auth_room`, `test_chatraw_moqgo_unknown_room`, `test_chatraw_moqgo_full_room` (the join bytes against the room with CHATROOM_PEOPLE members), `test_chatraw_moqgo_no_path`, `test_chatraw_moqgo_empty_path` (each 0x8 `invalid-path`), `test_chatraw_moqgo_no_authority` (0x19 `invalid-authority`). `test_moqtrun_rawpeer_moqgo_sni` in the rawpeer file checks that `moqgo_sni[]` names `localhost`, the host of the URI the run used (the server takes no decision from it; the test keeps the captured value from drifting from the run record). Each feeds the captured SETUP through `moqctl_setup_take_v` at draft 22 and the resulting request to `chatadmit_session`; the expected code is the one the client reported in Step 2.
- [ ] **Step 5: Run** `just test-fast`, `just test`, `just test-room`, `just js-check`. Expected: pass. A golden test that is red means the code disagrees with the peer: fix the code, never the captured bytes.
- [ ] **Step 6: Commit** `test(moqt): pin moq-go raw-QUIC SETUP bytes for the hub and the chat gate`, then `test(moqt_chat): e2e scenario for a raw-QUIC guest join`.

### Task 8: Feature ledger

**Ledger rows:** all server rows (see Traceability); the client and informational rows as `対象外` lines.

**Files:**
- Create: `docs/features/draft-jennings-moq-uri.md` (stem `MQURI`, format per `docs/features/FORMAT.md`).
- Modify: `docs/features/FORMAT.md` (stem table), `docs/features/README.md` (row and totals, via `python3 scripts/check_features.py --fix`), `docs/features/draft-moq-transport-22.md` (MQ22-076/077 test lines; the `対象外` note near line 1518 that says raw QUIC is checked in-process only).

- [ ] **Step 1: Draft the ledger** (`jp-writer`): server requirements of draft-jennings-moq-uri-01 sections 3.2, 4 and 6.2 that the SDK or moqt_chat implements, plus the already-shipped canonical-form and https-mapping rows of `tasks/loopeng/MoqUri.extract.md` with their `tests/app/moquri_test.c` tests. One sentence per row, the spec section in parentheses, no ledger S-IDs.
- [ ] **Step 2: Attach tests.** Grep every test name before listing it. A row about bytes on the wire is `[x]` only when a `tests/moqgo_golden.h`-fed test or `tests/app/moqtrun_rawpeer_test.c` is on its `- test:` line; otherwise `[~]` with an `- evidence:` line. Only draft 22 has third-party bytes: rows that speak of raw QUIC on drafts 18, 19 or 23 stay `[~]` and their evidence line names the in-process test (`test_moqtrun_raw_d23_same_verdicts`, the xquic capture for 18). The rule "the server does not compare SNI with AUTHORITY" is `[~]`: evidence is the `other-authority` and `upper` cases of Task 7 and the absence of any SNI read in `src/app/moqt/`.
- [ ] **Step 3: `対象外`.** Client rules (URI to SETUP options, certificate identity, default port) with "tested in the test client, `docs/verification/interop.md`"; discovery (SVCB, SRV, mDNS, ECH) and operator advice with "the SDK has no resolver and publishes no DNS records".
- [ ] **Step 4: Run** `just features-check`. Expected: pass.
- [ ] **Step 5: Commit** `docs(features): draft-jennings-moq-uri ledger`

### Task 9: Prose docs and closing

**Files:**
- Modify: `examples/moqt_chat/server.md` (the `--public-url` row: it is also the raw-QUIC authority; a short section on raw QUIC: same port, guests join live open rooms with `moqt://host:port/?room=&host=`, the startup log line, the port-mismatch symptom), `examples/moqt_chat/wire.md` (close table: `invalid-path` 0x8 and `invalid-authority` 0x19 and when, a full room included; which refusals keep their own codes on raw; raw sessions never present a token), `examples/moqt_chat/e2e.md` (scenario s37 and its two environment variables).
- Modify: `docs/verification/interop.md` (moq-go draft-22 over raw QUIC: date, upstream SHA, patch list with each patch's sha256, the Task 7 table, run directory; that drafts 18/19/23 on raw are not covered by this client), `docs/security/limitations/scope.md` (rows at lines 22 and 30-32: what is now implemented, what stays out: discovery, raw auth rooms, IDN conversion, wildcard certificates).
- Modify (gitignored ledgers): `tasks/fix-plan-2026-11-20.md` (J-1, J-2), `tasks/loopeng/MoqUriRawQuic-delta.extract.md` (test names in the traceability matrix), `tasks/moqt-multidraft-ledger.md`, `tasks/moq-uri/open-questions.md` and this plan (first line `closed (YYYY-MM-DD), successor: ...` when done).

- [ ] **Step 1: Write the prose** (`jp-writer`, yomiyasu). No S-IDs, no method names.
- [ ] **Step 2: Run** `just docs`, `cd guide && pnpm build` if a guide page changed since Task 1. Expected: pass.
- [ ] **Step 3: Commit** `docs(moqt_chat): raw-QUIC guest joins and the moq-go interop run`
- [ ] **Step 4: Update the ledgers in the same breath** and close the finished documents.
- [ ] **Step 5: Final review.** `hymme:diff-review` over the whole range; push; watch CI (`gh run list`, `gh run view --log-failed`).

### Task 10 (PENDING USER APPROVAL; coordinator only): publish the fork

**Do not start until the user has approved creating and pushing a fork of moq-go (progress.md "Pending user: Q14").** Nothing in Tasks 1-9 depends on it.

- [ ] **Step 1:** Ask the user; record the answer in `.superpowers/sdd/moq-uri-rawquic-plan/progress.md`.
- [ ] **Step 2:** Create the fork under the user's account, push `wired-moq-uri` (base `draft-22`), and check that the pushed tree equals base SHA + `tasks/moq-uri/fork/*.patch`.
- [ ] **Step 3:** Record the fork URL and head SHA in `tasks/moq-uri/fork/README.md` and `docs/verification/interop.md`. Whether to open upstream PRs for patches 0001 and 0003 and whether to update the moq-interop-runner registry entry (`default_ref` is still draft-20) are separate questions for the user.

## Traceability (S-ID -> task)

"verify" = the behaviour exists; the task adds or names the test. No row of the 55 is out of scope. Existing test names are those the delta ledger lists; Task 8 greps each before it goes into `docs/features`.

| S-ID | Task | Note |
|---|---|---|
| S-001, S-002, S-074 | 6, 7 | audit + `TestRouteByScheme`; live in every case |
| S-003 | 7, 8 | verify; `test_moqtrun_raw_ver_from_alpn` + moq-go ALPN golden |
| S-004 | 2, 8 | verify; alert 120 test |
| S-005 | 6 | `TestNoFallback` |
| S-006 | 5, 7 | `test_chatsrv_raw_wiring`, `test_chatlive_prefix`, `test_chatlive_stage_raw_has_no_signal`, `test_chatlive_stage_wt_has_signal`; join, subscribe-chat and subscribe-audio cases |
| S-007 | 6, 8 | server: verify, `test_srvrun_raw_peer_without_datagram_closed`; client: `TestQUICConfigEnablesDatagrams` |
| S-008 | 6 | `TestDefaultPort` (443 cannot be bound in the live run) |
| S-009, S-028 | 5, 7 | `test_chatcfg_raw_authority*`; upper case |
| S-010 | 5, 9 | startup log line; documented symptom |
| S-011 | 6, 8 | verify; server `test_moquri_vecs` (the `:443` rows), client `TestDefaultPort` |
| S-012..S-014, S-016, S-017, S-021 | 6, 7 | `TestQUICOptionsEmptyPath`; captured bytes |
| S-015 | 6, 7 | patch 0001; empty-path case |
| S-018 | 6 | `TestRouteByScheme` |
| S-019 | 6 | patch 0005: `TestServerSetupWithAuthorityCloses`, `TestServerSetupWithPathCloses` |
| S-020, S-041 | 6 | patch 0004 (non-ASCII host refused: recorded deviation, Q8) |
| S-022, S-034 | 5, 7 | `test_chatsrv_raw_wiring`; other-authority case and golden |
| S-023 | 2, 8 | verify; `test_moqraw_authority`, `test_moqtrun_raw_malformed_closes`; `test_moqtrun_raw_d23_same_verdicts` |
| S-025 | 2, 8 | verify; `test_moqraw_path`, `test_moqtrun_raw_malformed_closes`; `test_moqtrun_raw_d23_same_verdicts` |
| S-024, S-066, S-067 | 1, 3, 4, 7 | admission request; guest rule; gate; goldens |
| S-026 | 8 | verify; `test_moqraw_wt`, `test_moqtrun_raw_same_setup_on_wt_closes` |
| S-027 | 2 | `test_moqtrun_raw_hub_setup_has_no_uri_options` |
| S-029 | 1, 2, 4, 7 | SDK accepts: `test_moqraw_no_authority_accepted`, `test_moqtrun_raw_admit_no_authority`; chat refuses 0x19: `test_chatraw_no_authority`, no-authority case and golden |
| S-030 | 5 | userinfo row of `test_chatcfg_raw_authority_accepts` |
| S-031 | 2 | `test_moqraw_repeat_last_wins` |
| S-032 | 2 | `test_moqraw_path_code_first`; chat ordering in decision (a) |
| S-033, S-035 | 1, 3, 4, 7 | join, subscribe, auth-room and full-room cases |
| S-036 | 2 | `test_moqtrun_raw_goaway_session_uri_empty` |
| S-037 | 8 | `[~]` evidence line |
| S-038 | 6, 7 | `TestSNI`; captured `moqgo_sni[]` |
| S-039, S-040, S-042..S-046, S-071 | 6, 7 | patch 0003 (`TestVerifyIdentity`, `TestVerifyPeerChain`, `TestTLSConfigSkipImpliesVerifier`); wrong-name case |
| S-047 | 6 | grep recorded in `audit.md` |
| S-048 | 6, 7 | patch 0002; every live case verifies against the test CA (`-tls-ca`, or `SSL_CERT_FILE` for the upstream binary) |
| S-050 | 6 | grep recorded in `audit.md` |
| S-064 | 7 | `tests/moqgo_golden.h` |
| S-065 | 6, 7 | one URI argument in every case |
| S-049, S-051..S-063, S-068..S-070, S-072, S-073 | out of scope | informational (ruling Q2): discovery, ECH and record-publishing rules bind clients that do discovery and operators; the SDK has no resolver and publishes no records, and the test client resolves A/AAAA only. Listed under `対象外` in Task 8 |
