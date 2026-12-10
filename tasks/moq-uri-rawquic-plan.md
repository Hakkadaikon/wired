# moqt:// over raw QUIC (fix-plan J-1 / J-2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Execution is fixed:
> - `quic-coder` implementers for `src/` and `tests/` (Tasks 1-2, the C half of Task 7), TDD.
> - `hymme:coder` for `examples/moqt_chat/server/**` with its tests (Tasks 3-5) and for the Go client in the local clone (Task 6).
> - `jp-writer` for the Japanese prose of Tasks 8 and 9.
> - A `quic-reviewer` pass after every C task (1-5, 7).
> - The coordinator alone commits, pushes, watches CI, runs the live runs of Tasks 6-7 and does Task 10. A final `hymme:diff-review` covers the whole range.

**Goal:** A third-party raw-QUIC client given one `moqt://` URI joins an open moqt_chat room, every other raw entry is refused with the code the specs name, and both are pinned by that client's captured bytes.

**Architecture:**
- The SDK already negotiates `moqt-NN`, checks PATH/AUTHORITY syntax and calls the AUTHORITY hook. The only SDK change: the admission hook (`wired_moqt_admit_fn`) receives the client SETUP's PATH, so an application can decide on (session, path) in one place. The SDK itself still accepts a SETUP without PATH (draft-22 9.1.2 has no rule against it).
- moqt_chat turns the raw listener on, on the same UDP port. A raw session gets a pending record of a new kind, and at SETUP the gate admits it only when PATH names a room that is live AND open. That decision is one pure function in `room/` that reuses the existing join rule.
- AUTHORITY is judged by the SDK hook `wired_moquri_accept_authority` against the authority of `--public-url`.
- The test client is floatdrop/moq-go `draft-22` at `05582430d69fc353c5199afa5f5f1c0e109272ca`, patched in a LOCAL clone. Every patch is exported to `tasks/moq-uri/fork/`. Nothing is pushed until Task 10, which waits for the user's approval.
- Tasks run **sequentially** in number order.

**Tech Stack:** C (libc-free, freestanding), unity test build `tests/run.c`, `just` recipes, moqt_chat e2e harness (Node + puppeteer), Go (moq-go, quic-go), tcpdump/tshark, `docs/features` ledgers checked by `scripts/check_features.py`.

**Spec:**
- Delta ledger: `tasks/loopeng/MoqUriRawQuic-delta.extract.md` (S-001..S-074; 55 to implement, 19 informational). Its "現状コードとの対照" table and design memos 1-9 are binding.
- Coordinator rulings: `.superpowers/sdd/moq-uri-rawquic-plan/progress.md`. Questions: `tasks/moq-uri/open-questions.md` (Q3..Q8 take the recommended answers).
- Client choice: `tasks/moq-uri/client-candidates.md`.
- Spec texts: `tasks/loopeng/moq-uri/draft-jennings-moq-uri-01.txt`, `tasks/specs/draft-ietf-moq-transport-22.txt` (6.1.2, 6.2, 6.2.2, 9.1, 9.1.1, 9.1.2, 9.2).
- Earlier work: `tasks/moqt-uri-plan.md`, `tasks/loopeng/MoqUri.extract.md`.
- Each implementer reads the S-ID rows named in its task before Step 1.

## Design decisions

**(a) Where "PATH absent" is refused: in the chat's admission hook, fed by a wider SDK hook argument.**
- Rejected: calling `accept_path` with an empty span for an absent option. It changes what every other hook user sees, and an absent PATH and an empty PATH (both legal, both seen from real clients: moq-go omits, xquic sends length 0) become indistinguishable.
- Rejected: a "path required" flag in `moqraw_policy`. It answers PATH-absent only. The room decision still needs the session and the path together, and `accept_path(ctx, path)` has no session.
- Rejected: chat-only, `accept_path` stashes the path for `admit`. When PATH passes and AUTHORITY is then refused, `admit` never runs and the stash survives; the next raw client that sends no PATH would be admitted with the previous client's path.
- Taken: `wired_moqt_admit_fn` takes `const wired_moqt_admit_req*` (token, has_path, path) in place of the bare token. The SDK's behaviour toward peers is unchanged; only the hook's argument list changes, and its three users (moqt_chat, the guide snippet `moqt-authorize`, the tests) change in the same commit (no-compat rule).
- Consequence: moqt_chat does NOT set `raw_policy.accept_path`. Syntax (MALFORMED_PATH) stays in the SDK; "which path" is decided at admission. In moqt_chat a SETUP with a wrong AUTHORITY and a bad room therefore closes INVALID_AUTHORITY (the SDK verdict runs before admission). PATH-before-AUTHORITY remains true inside the SDK verdict.

**(b) How raw admission reads room existence and mode: one new pure function in `room/chatroom_rules.c`.**
- A stored room's mode is `chatroom.auth` (u8, written once in `chatroom_enter.c:34` as `w->auth == 1`); its life is `chatroom.state`.
- `chatroom_decide` cannot be reused: an absent room falls to the create rule, a present one to `chatroom_join_rule`, which admits a token-less join by `!r->auth`, a negation.
- `chatroom_decide_guest` = room found by id AND `state == CHATROOM_LIVE` AND `auth == 0`, then the existing `chatroom_join_rule` (host match, seats). Equality on both fields: any other byte in `auth` or any other state refuses. No join logic is copied.

**(c) Verification layer: exhaustive enumeration in a unit test, no TLA+ and no SMT.**
- Admission is a stateless function of (PATH present, query shape, id match, state, auth byte, host match, seats). Nothing is remembered between calls and no ordering is involved.
- The whole input space of the room half is 192 rows; the test walks all of them against an oracle written separately from the code. A model checker would add nothing a loop does not already cover.
- The one ordering property (the hub's SETUP is not sent before admission) already exists in the hub (`moqtrun_ctl.c:142-147`) and is pinned for raw sessions by a Task 1 test.

**(d) Raw is always on in moqt_chat; AUTHORITY is always judged.** The authority comes from `--public-url` in either spelling (`https://host[:port]` and `moqt://host[:port]` name the same authority; both default to 443). There is no configuration in which raw is open without an authority check.

**(e) What a raw guest sees.** `room-full` keeps its existing code and token. Every other refusal (no PATH, bad query, unknown/ended/verifying room, auth room, host mismatch, raw on the lobby port) is `INVALID_PATH` 0x8 with the token `invalid-path`, so the close tells nothing about which rooms exist or their mode. A SETUP token on raw is never parsed, verified or spent.

**(f) Frontend: no change.** Invite links already carry `?room=&host=` and may carry a `moqt://` relay. The raw client reuses the same query as its PATH.

## Global Constraints

- **Implementers:** edit only the files listed in the task. No `git add`, `commit` or `push`. Do not edit `tests/run.c` or `justfile`. Verify isolated builds in `$TMPDIR`. Emit tool calls as structured calls, never as prose markup. Do NOT push; the coordinator compares `git ls-remote origin main` with the local base after each task.
- **Ledger IDs and method names** (S-IDs, EARS, STRIDE, "allow-list ruling") appear only in this plan's Traceability section and under `tasks/`. Never in `src/`, `examples/`, `docs/`, `guide/`, test names or commit titles.
- **No new `src/**/*.c`** in this plan, so `tests/run.c` needs no wiring. Task 4 adds `examples/moqt_chat/server/gate/chatadmit_raw.c`; its implementer adds the `#include` to `tests/app/chat_fixture.h` (after `chatadmit.c`). `scripts/gen_ninja.sh` discovers example sources itself.
- **libc-free:** `src/` and the example include only `sys/syscall.h` types, `util/*` and project headers.
- **Complexity per function:** CCN <= 3, nesting <= 2 (`just ccn`), cognitive <= 4 (`just lint`), Halstead exits <= 4, params <= 7, per file volume <= 8000 / bugs <= 2 (`just halstead-check`).
- **Unity build:** every new name below grepped empty in `src tests fuzz examples` on 2026-12-11: `wired_moqt_admit_req`, `chatroom_decide_guest`, `CHATROOM_R_INVALID_PATH`, `CHATROOM_INVALID_PATH`, `CHATPEND_RAW`, `chatpend_opened_raw`, `chatadmit_raw`, `chatadmit_finish`, `chatsrv_on_session_raw`, `chatsrv_raw_alpns`, `raw_authority`, `moqgo_*`, `test_chatraw_*`. `chatpend_query_ok` exists as a `static` in `gate/chatpend.c` and becomes public (Task 4). The implementer greps again before use.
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
- **Interop builds:** the relay used for the Task 6 smoke run is built with `CONNTABLE_CAP=64 just ninja examples/moqt_interop/wired_server` (a default-4 build caused false failures on 2026-12-10). The moqt_chat server takes its cap from the room profile (`scripts/just/flags.sh:62`, 20) and ignores `CONNTABLE_CAP`; see Open questions 2.
- **Wire rows stay `[~]`** in every ledger until a test fed with moq-go's captured bytes exists (Task 7). A loopback-green test never flips one.
- **Live-run records:** a PASS is written only with the run directory (`tasks/moq-uri/runs/<date>/<case>/`) that proves it.

## Review Focus

1. **A raw client that completes the handshake and never sends SETUP** must not hold a pending slot forever: closed `setup-timeout` at 5000 ms, like a WebTransport room session. Pinned by Task 4 `test_chatraw_setup_timeout`.
2. **A raw connection to `--lobby-port`** must not become a room session or a lobby session. Pinned by Task 4 `test_chatraw_lobby_port_refused`.
3. **A PATH whose query is ordered differently or carries extra keys** (`/?host=..&room=..`, `&x=1`) is read by the same reader as the CONNECT `:path` and admitted; a percent-encoded room id (`%41...`) is not decoded and is refused. Pinned by Task 4 `test_chatraw_query_shapes`.
4. **Shutdown with `--goaway-uri https://...` while a raw member is in a room:** the member's GOAWAY must carry an empty New Session URI, not an https one. Pinned by Task 2 `test_moqtrun_raw_goaway_session_uri_empty`.
5. **An operator whose `--public-url` port differs from the port clients dial** gets INVALID_AUTHORITY for every raw client. The server logs the authority it answers to at startup. Pinned by Task 5 `test_chatcfg_raw_authority_log`; documented in Task 9.

---

### Task 1: The admission hook receives the client SETUP's PATH

**Ledger rows:** S-066 (enabling), S-033 (ordering), S-024.

**Files:**
- Modify: `src/app/moqt/run/moqtrun_hooks.h` (typedef, doc comment), `src/app/moqt/run/moqtrun_hooks.c:77-86` (`moqtrun_admit_refused` builds the request).
- Modify: `examples/moqt_chat/server/gate/chatgate.h`, `examples/moqt_chat/server/gate/chatadmit.c` (signature only; behaviour unchanged in this task).
- Modify: `guide/snippets/moqt-authorize/` (source and golden), `guide/src/content/docs/en/moqt/authorize.mdx`, `guide/src/content/docs/ja/moqt/authorize.mdx`.
- Test: `tests/app/moqtrun_hooks_test.c` (the `mthk_admit*` recorders), `tests/app/moqtrun_raw_test.c`, `tests/app/chatgate_test.c` (`chr_admit` helper).

**Interfaces:**
- Produces:
  ```c
  /** What the client's SETUP carried, for wired_moqt_admit_fn. Views are
   * valid during the call only. */
  typedef struct {
    const moqctl_token* token;    /* first AUTHORIZATION TOKEN with a value, 0 when none */
    int                 has_path; /* 1 when the SETUP carried PATH (raw QUIC only) */
    wired_span          path;     /* its value, already syntax-checked; may be empty */
  } wired_moqt_admit_req;

  typedef u32 (*wired_moqt_admit_fn)(
      void* ctx, wired_wt_session* s, const wired_moqt_admit_req* rq,
      wired_span* reason);
  ```
- `chatadmit_session` takes the same four parameters and reads `rq->token` where it read `token`.

- [ ] **Step 1: Write the failing tests** in `tests/app/moqtrun_raw_test.c` (reuse the file's raw-session helpers; draft 22):
  - `test_moqtrun_raw_admit_sees_path`: SETUP with PATH `/?room=x` and AUTHORITY `relay:4443`. The recorder sees `has_path == 1`, `path` equal to those 8 bytes, `token == 0`. It returns 0. The hub's SETUP is on the wire after the call and not before it.
  - `test_moqtrun_raw_admit_no_path`: SETUP with AUTHORITY only. The recorder is called with `has_path == 0`. It returns `MOQRAW_CLOSE_INVALID_PATH`; the session closes with 0x8 and the hub's SETUP is never sent.
  - `test_moqtrun_raw_admit_empty_path`: PATH with a zero-length value gives `has_path == 1`, `path.n == 0`.
  - `test_moqtrun_raw_admit_after_policy`: `raw_policy.accept_authority` returns 0. The recorder's call count stays 0 and the close code is 0x19.
  - In `tests/app/moqtrun_hooks_test.c`, `test_moqtrun_admit_wt_has_no_path`: a WebTransport session's admit call has `has_path == 0`.
- [ ] **Step 2: Run** `just test-fast`. Expected: compile error on `wired_moqt_admit_req`.
- [ ] **Step 3: Change the typedef and `moqtrun_admit_refused`.** The request is a local in `moqtrun_admit_refused`, filled from `m->has_path` / `m->path` and `moqtrun_setup_token(m)`. Update the doc comment: the hook now sees PATH; the SDK does not refuse an absent PATH itself.
- [ ] **Step 4: Update the three users** (chat gate, guide snippet with both mdx pages, existing test recorders). The guide text says in one sentence that `rq->has_path` / `rq->path` carry the raw-QUIC PATH.
- [ ] **Step 5: Run** `just test-fast`, `just ninja`, `just ninja examples/moqt_chat/server/wired_server`, `just guide-verify`, `just fuzz-smoke`, `just docs`. Expected: all pass; the snippet golden changes only if its output text changed.
- [ ] **Step 6: Commit** `feat(moqt): pass the SETUP PATH to the admission hook`

### Task 2: Pin the raw-QUIC receive rules that have no test yet

**Ledger rows:** S-004, S-027, S-029, S-031, S-032, S-036; Q13 (draft 23). Tests only; a red test means the fix goes in this task and the report says so.

**Files:**
- Test: `tests/app/moqtrun_raw_test.c`, `tests/app/moqraw_test.c`.
- Modify only if a test is red: `src/app/moqt/run/moqtrun_goaway.c`.

**Interfaces:** Consumes Task 1's `wired_moqt_admit_req`. Produces nothing new.

- [ ] **Step 1: Write the tests.**
  - `test_moqraw_repeat_last_wins` (`moqraw_test.c`): a SETUP body with PATH twice (`/a` then `bad path` with a space) closes 0x9; in the other order it is accepted and the hook sees `/a`. Same pair for AUTHORITY (`relay:1` then `other:1`, hook accepting only `relay:1`): 0x19, and accepted in the other order.
  - `test_moqraw_no_authority_accepted`: `accept_authority` set to a hook that always refuses; a SETUP without AUTHORITY returns verdict 0.
  - `test_moqraw_path_code_first`: malformed PATH and malformed AUTHORITY together give 0x9; hook-refused PATH and hook-refused AUTHORITY together give 0x8.
  - `test_moqtrun_raw_hub_setup_has_no_uri_options` (`moqtrun_raw_test.c`): decode the hub's SETUP sent on a raw session; `has_path == 0` and `has_authority == 0`.
  - `test_moqtrun_raw_goaway_session_uri_empty`: `wired_moqt_goaway_session(hub, s, "https://next.example/?room=a", 2000)` on a raw session sends a GOAWAY whose New Session URI length is 0.
  - `test_moqtrun_raw_d23_same_verdicts`: the accept, 0x8, 0x9, 0x19, 0x1A cases of the existing raw tests, run once more with ALPN `moqt-23`.
- [ ] **Step 2: Run** `just test-fast`. Expected: the tests pass or name the rule the code breaks.
- [ ] **Step 3: If `..._goaway_session_uri_empty` is red,** make the per-session GOAWAY drop the URI for a raw peer in `moqtrun_goaway.c`, the way `wired_moqt_goaway` does.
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
  #define CHATROOM_INVALID_PATH 0x8 /* draft-ietf-moq-transport-22 9.1.2 */
  /* enum chatroom_reason: CHATROOM_R_INVALID_PATH, appended just before
   * CHATROOM_R_N; token "invalid-path", code CHATROOM_INVALID_PATH. */

  /* A join that proves no identity. CHATROOM_R_NONE only when w->room names
   * a room whose state is CHATROOM_LIVE and whose mode byte is 0 (open),
   * w->host is its host and a seat is free; *slot is then its slot.
   * CHATROOM_R_ROOM_FULL when only the seat is missing. Everything else is
   * CHATROOM_R_INVALID_PATH. Never creates; no side effect. */
  chatroom_reason chatroom_decide_guest(
      const chatroom_table* t, const chatroom_who* w, usz* slot);
  ```

- [ ] **Step 1: Write the failing tests.**
  - `test_chatroom_guest_table`: put one room in slot 0 by writing its fields, then walk state in {FREE, VERIFYING, LIVE, ENDING} x mode byte in {0, 1, 2, 255} x asked id in {the room's, another} x asked host in {the room's, another} x members in {0, CHATROOM_PEOPLE - 1, CHATROOM_PEOPLE} (192 rows). The oracle is written in the test, independent of the code: NONE iff id matches, state is LIVE, mode byte is 0, host matches and members < CHATROOM_PEOPLE; ROOM_FULL iff the same with members == CHATROOM_PEOPLE; INVALID_PATH otherwise. On NONE, `slot == 0`. After every row the table compares equal (`bytes` compare) to a copy taken before the call.
  - `test_chatroom_guest_never_creates`: empty table, `w.create = 1`, `w.auth = 0`, a pubkey set: INVALID_PATH and the table is unchanged.
  - `test_chatroom_guest_ended_is_invalid_path`: a room ended a moment ago (tombstone present) answers INVALID_PATH, not `room-ended`.
  - `test_chatroom_reason_invalid_path`: `chatroom_reason_code(CHATROOM_R_INVALID_PATH) == 0x8`, token `invalid-path`.
- [ ] **Step 2: Run** `just test-fast`. Expected: compile error on `chatroom_decide_guest`.
- [ ] **Step 3: Implement.** Find the room with `chatroom_find`; gate on a predicate `state == CHATROOM_LIVE && auth == 0`; then call `chatroom_join_rule` and keep its answer only when it is NONE or ROOM_FULL. Do not map reasons through a table: a zero-initialized entry would read as CHATROOM_R_NONE (admitted). Each `&&`/`||` lives in its own predicate helper (CCN <= 3).
- [ ] **Step 4: Run** `just test-fast`, `just test-room`, `just ccn examples/moqt_chat/server/room/chatroom_rules.c`, `just chat-layers`. Expected: pass.
- [ ] **Step 5: Commit** `feat(moqt_chat): room rule for a guest join, live and open only`

### Task 4: Gate: raw pending sessions and raw admission

**Ledger rows:** S-033, S-035, S-066, S-067, S-024 (chat half).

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

  /* A raw session's SETUP: PATH must be present and pass chatpend_query_ok;
   * its room/host go to chatroom_decide_guest; NONE enters the room. The
   * token is not read. */
  u32 chatadmit_raw(
      chatgate* g, wired_wt_session* s, const wired_moqt_admit_req* rq,
      wired_span* reason);
  ```
- `chatadmit_session` picks its handler from a table indexed by `chatpend_kind`: NONE and ROOM -> the existing room handler, LOBBY -> admit, RAW -> `chatadmit_raw`. A `_Static_assert` ties the table size to `CHATPEND_KIND_N`.

- [ ] **Step 1: Write the failing tests** in `tests/app/chatgate_test.c`. Helper `chr_admit_raw(s, path /* 0 = no PATH */, tok /* 0 = none */)` calls `chatpend_opened_raw` then `chatadmit_session`. Open room A and auth room B are created with the existing fixtures and made live with `chatroom_verdict` (assert `room[..].auth` is 0 for A and 1 for B first).
  - `test_chatraw_open_room_admits`: PATH `chrfx_path_a1` returns 0; the room's `n` grows by 1; nothing is closed; the pending record is gone.
  - `test_chatraw_auth_room_invalid_path`: PATH `chrfx_path_b2`, once without a token and once with the valid join token `chrfx_j3b`: both 0x8 with reason `invalid-path`; `n` unchanged; `chr_replay_n()` unchanged; `chr_t.verifies == 0`.
  - `test_chatraw_no_path`: `has_path == 0` gives 0x8 `invalid-path`.
  - `test_chatraw_unknown_room`: a well-formed id that names no room; a verifying room; a just-ended room: each 0x8 `invalid-path`.
  - `test_chatraw_query_shapes`: empty value, `/`, `/?room=<22>` alone, `/?host=<64>` alone, a 21-char id, uppercase hex host, a 257-byte path, `/?lobby=1`, a percent-encoded id: each 0x8. `/?host=<64>&room=<22>` and `/?room=..&host=..&x=1` for room A: 0.
  - `test_chatraw_full_room`: room A with CHATROOM_PEOPLE members: the code and token of `room-full`, not `invalid-path`.
  - `test_chatraw_one_answer`: auth room, unknown room and no PATH give byte-identical (code, reason).
  - `test_chatraw_setup_timeout`: opened raw, no SETUP, tick to 4999 ms: open; 5000 ms: closed `CHATROOM_R_SETUP_TIMEOUT`'s code and empty reason, counted in `refused`.
  - `test_chatraw_lobby_port_refused`: `chatpend_opened_raw(g, s, 1)` closes 0x8 `invalid-path`; no pending record.
  - `test_chatraw_pending_full_busy`: with every pending record taken, `server-busy`.
  - `test_chatraw_wt_join_unchanged`: a WebTransport token-less join of room A still returns 0, and a WebTransport session with `has_path == 0` is never judged by the raw handler.
- [ ] **Step 2: Run** `just test-fast`. Expected: compile errors on the new names.
- [ ] **Step 3: Implement** the four pieces in the files above. `chatadmit_raw` builds a `chatroom_who` with only `room` and `host` set (from `chatpend_query`, the reader the CONNECT path uses). Keep each guard in its own helper (CCN <= 3).
- [ ] **Step 4: Run** `just test-fast`, `just test-room`, `just ccn examples/moqt_chat/server/gate/chatadmit_raw.c examples/moqt_chat/server/gate/chatadmit.c examples/moqt_chat/server/gate/chatpend.c`, `just chat-layers`, `just halstead-check`. Then run the test binary once under valgrind `--track-origins=yes`. Expected: pass, no uninitialized reads.
- [ ] **Step 5: Commit** `feat(moqt_chat): admit raw-QUIC sessions to live open rooms only`

### Task 5: Listener wiring and the authority from `--public-url`

**Ledger rows:** S-006, S-009, S-010, S-022, S-028, S-030, S-034, S-036 (chat half); Q12.

**Files:**
- Modify: `examples/moqt_chat/server/cli/chatcfg.h`, `cli/chatcfg.c` (authority, log line).
- Modify: `examples/moqt_chat/server/srv/chatsrv.h`, `srv/chatsrv_impl.h`, `srv/chatsrv_hub.c`, `srv/chatsrv_session.c`, `examples/moqt_chat/server/main.c`.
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
  ```
- `chatcfg_parse` derives `raw_authority` from the normalized https origin it already keeps in `public_url`: scheme replaced by `moqt`, then `wired_moquri_authority_set`. It dies when that fails. It logs `raw QUIC authority: <host:port>\n` once.
- `chatsrv_init` copies the value and sets `hub.raw_policy.accept_authority = wired_moquri_accept_authority`, `hub.raw_policy.ctx = &v->raw_authority`. `accept_path` stays 0 (decision (a)).
- `chatsrv_on_session_raw` mirrors `chatsrv_on_session`: counts the session, calls `wired_moqt_on_session_raw(&v->hub, s, alpn)`, then `chatpend_opened_raw(&v->gate, s, wired_server_wt_aux(s))`.
- `main.c` sets `id.raw_alpns = chatsrv_raw_alpns(&g_chatsrv)` after `chatsrv_callbacks`.

- [ ] **Step 1: Write the failing tests** in `tests/app/chatsrv_test.c`.
  - `test_chatcfg_raw_authority`: `--public-url` -> canonical authority: `https://hub.example:4433` -> `hub.example:4433`; `https://hub.example` -> `hub.example:443`; `moqt://Hub.Example` -> `hub.example:443`; `moqt://hub.example.:4433` -> `hub.example:4433`; `https://[::1]:4433` -> `[::1]:4433`.
  - `test_chatcfg_raw_authority_accepts`: configured `hub.example:4433`; `wired_moquri_accept_authority` returns 1 for `HUB.example:4433` and `hub.example.:4433`; 0 for `hub.example` (port 443), `other.example:4433`, `user@hub.example:4433`, and the empty value.
  - `test_chatcfg_raw_authority_log`: the captured log (`test_capture.h`) contains `raw QUIC authority: hub.example:4433`.
- [ ] **Step 2: Run** `just test-fast`. Expected: compile error on `raw_authority`.
- [ ] **Step 3: Implement** the cli half, then the srv half and `main.c`.
- [ ] **Step 4: Run** `just test-fast`, `just test-room`, `just ninja examples/moqt_chat/server/wired_server`, `just chat-layers`, `just py-check`. Expected: pass; `chat-layers: ok`.
- [ ] **Step 5: Start the server once** (`--public-url moqt://localhost:<port>`) and confirm the log line. The first raw connection is Task 7.
- [ ] **Step 6: Commit** `feat(moqt_chat): accept raw-QUIC sessions on the main port`

### Task 6: The test client, in a LOCAL clone only

**Ledger rows:** S-001, S-002, S-005, S-008, S-012..S-021, S-038..S-048, S-050, S-065, S-071, S-074.

**No GitHub fork is created and nothing is pushed in this task** (Task 10). The clone's only remote is upstream.

**Files:**
- Local clone: `~/repos/hakkadaikon/moq-go` (upstream https://github.com/floatdrop/moq-go, base `05582430d69fc353c5199afa5f5f1c0e109272ca`, branch `wired-moq-uri`). Touch only `cmd/interop-client`, `internal/dial`, `pkg/moqt/uri`, `pkg/moqt/session/quicconn`.
- Create in wired (gitignored `tasks/`): `tasks/moq-uri/smoke-2026-12-11.md`, `tasks/moq-uri/fork/README.md` (base SHA, build command, toolchain), `tasks/moq-uri/fork/audit.md`, `tasks/moq-uri/fork/NNNN-*.patch`.

**Interfaces:**
- Produces: two binaries kept side by side: `interop-client.upstream` (base SHA, unpatched) and `interop-client` (patched). New flag `-tls-ca <pem file>`.

- [ ] **Step 1: Clone and build the base SHA.** The host has Go 1.22.2; `go.mod` asks for 1.27 with toolchain go1.27.5. Build with `GOTOOLCHAIN=go1.27.5`, or with the repository's Dockerfile if the download is blocked. Record the command that worked and the binary's sha256 in `fork/README.md`. Keep the result as `interop-client.upstream`.
- [ ] **Step 2: Setup-only smoke run, before any patch.** Build the relay with `CONNTABLE_CAP=64 just ninja examples/moqt_interop/wired_server` and start it with `--keylog` and `--qlog`. Run the unpatched client's `setup-only` case with `RELAY_URL=moqt://127.0.0.1:<port>` and `-tls-disable-verify` (allowed here only: the identity checks are not built yet).
  - Expected: the case passes and the relay's log shows a draft-22 raw session.
  - If it fails in TLS or QUIC: stop. Treat it as a wired defect (`superpowers:systematic-debugging`, both ends' logs), not as a reason to patch the client. Record either outcome in `tasks/moq-uri/smoke-2026-12-11.md` with the log paths.
- [ ] **Step 3: Audit.** For every ledger row of this task write one line in `fork/audit.md`: the file:line at the base SHA that meets it (opened and read), or `patch NNNN`. Also read what `client-candidates.md` lists as unread: `pkg/moqt/message/setup.go` (option order, each option once) and the handling of a server SETUP that carries PATH or AUTHORITY.
- [ ] **Step 4: Patches, each test-first (`go test ./...`), one local commit each.**
  - `0001` Send PATH with a zero-length value when the URI has no path and no query (`internal/dial/dial.go:51`). Test `TestQUICOptionsEmptyPath`: for `moqt://h:1` the session options hold a PATH whose value is `""`; for `moqt://h:1/a?b=1` the value is `/a?b=1`; the fragment of `moqt://h:1/a#f` is in neither option; AUTHORITY is `h:1` as written and `H` stays `H` for `moqt://H`.
  - `0002` `-tls-ca <pem>`: the file's certificates become the only roots. Test `TestTLSCARootsOnly`: a server certificate signed by that CA verifies; one signed by another CA fails. `-tls-disable-verify` stays, unused by Task 7.
  - `0003` Identity per draft-jennings-moq-uri-01 sections 4 and 5, in `pkg/moqt/uri`:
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
    // The subject Common Name is never read.
    func VerifyIdentity(u *URI, cert *x509.Certificate) error
    ```
    The dialer sets `InsecureSkipVerify: true` together with a `VerifyConnection` that (1) verifies the chain against the roots with no DNS name and (2) calls `VerifyIdentity`; any error aborts the handshake, so no SETUP is sent. SNI stays the URI host for a name and is absent for an IP literal.
    Tests: `TestCanonicalVectors` runs the vector table the SDK and the frontend share (the one `examples/moqt_chat/frontend/src/lib/__tests__/moqtUri.test.ts` loads), copied into `testdata/`. `TestVerifyIdentity` rows: dNSName `hub.example` vs `moqt://HUB.example./x` ok; CN `hub.example` with no SAN fails; dNSName `*.example` vs `moqt://a.example` fails; iPAddress `127.0.0.1` vs `moqt://127.0.0.1:4433` ok; dNSName `127.0.0.1` vs the same URI fails; iPAddress `::1` vs `moqt://[::1]` ok; URI name `moqt://hub.example:443/room` vs `moqt://hub.example/room?x=1#f` ok and vs `moqt://hub.example/other` fails; a chain from an unknown CA fails even when the name matches.
  - `0004` Refuse before dialing: a host with a non-ASCII byte or a percent-escape that decodes outside printable ASCII (no IDNA conversion, matching the SDK), userinfo, an empty host, a scheme other than `moqt` on this route. Test `TestParseRefusals` with one row each; an A-label host (`xn--...`) parses.
  - `0005` Only if Step 3 found it missing: close the session when the server's SETUP carries AUTHORITY (0x19) or PATH (0x8). Test with a fake server SETUP for each.
- [ ] **Step 5: Verify-only rows, as Go tests where the audit found no existing test:** a `moqt://` URL dials raw QUIC only and an `https://` URL sends neither option (`TestRouteByScheme`); a failed handshake returns an error with no second attempt on another host or transport (`TestNoFallback`); the port defaults to 443 (`TestDefaultPort`); `grep -rn 'LookupSRV\|SVCB\|mdns\|SRVName' .` is empty (recorded in `audit.md`).
- [ ] **Step 6: Export.** `git format-patch -o <wired>/tasks/moq-uri/fork/ 05582430d69fc353c5199afa5f5f1c0e109272ca..wired-moq-uri`. Re-create the clone from the base SHA plus the patch files in a scratch directory and run `go test ./...` there: the patches alone must reproduce the client.
- [ ] **Step 7: Re-run the smoke case with the patched client and `-tls-ca`** against the relay started with a CA-signed certificate (`--cert/--key`, SAN `localhost` and 127.0.0.1) and `RELAY_URL=moqt://localhost:<port>`. Expected: pass without `-tls-disable-verify`. Append to the smoke file.

### Task 7: Acceptance run against moqt_chat, captured and pinned

**Ledger rows:** S-064 and the wire evidence for S-003, S-006, S-013..S-015, S-021..S-025, S-028, S-033..S-035, S-066, S-067, S-038, S-039, S-071.

**Files:**
- Create: `examples/moqt_chat/e2e/scenarios/s37-raw-quic-join.mjs` (needs `WIRED_E2E_MOQGO` and `WIRED_E2E_MOQGO_UPSTREAM`, the two binaries of Task 6; fails with a one-line message when unset).
- Create: `tests/moqgo_golden.h`.
- Test: `tests/app/moqtrun_rawpeer_test.c`, `tests/app/chatgate_test.c`.
- Create (gitignored): `tasks/moq-uri/runs/<date>/<case>/` with `hub.log`, `client.log`, `keylog`, the pcap, the decrypted stream dump and a `README` naming the wired commit, the patch set and both binaries' sha256.

**Interfaces:**
- Consumes: Tasks 1-6.
- Produces: `tests/moqgo_golden.h` arrays `moqgo_alpn[]`, `moqgo_setup_join[]`, `moqgo_setup_auth_room[]`, `moqgo_setup_unknown_room[]`, `moqgo_setup_no_path[]`, `moqgo_setup_empty_path[]`, `moqgo_setup_other_authority[]`, `moqgo_setup_upper_authority[]`, `moqgo_want_setup[]`, and the room id / host hex each PATH names. The header comment follows `tests/app/moqtrun_rawpeer_test.c:3-20`: upstream SHA, patch set, date, command line, capture method.

- [ ] **Step 1: The scenario.** Reuse `e2e/lib/roomsE2e.mjs` (`startRoomServices`, `creator`, `linkOf`, `waitRoomLog`). Issue a leaf from the test CA: ECDSA P-256, valid 10 days (the browser still pins it by hash), SAN dNSName `localhost` and iPAddress 127.0.0.1. Start the hub with `--cert/--key`, `--public-url moqt://localhost:<port>`, `--keylog`, `--qlog`. Then:
  1. A browser (key 9) creates an OPEN room over WebTransport; wait for `moqt room: live`. A second browser key creates an AUTH room.
  2. Run the client's `setup-only` case with `-tls-ca <test CA>` for each row below and collect exit status and output.
- [ ] **Step 2: The cases and what must be observed from the client's side.**

  | Case | Client | RELAY_URL | Client must see | Hub log must show |
  |---|---|---|---|---|
  | join | patched | `moqt://localhost:P/?room=<open>&host=<H>` | pass (server SETUP received) | the room's people count +1, then a leave |
  | upper | patched | `moqt://LOCALHOST:P/?room=<open>&host=<H>` | pass | same |
  | auth-room | patched | `moqt://localhost:P/?room=<auth>&host=<H2>` | closed, application code 0x8 | refused `invalid-path` +1 |
  | unknown-room | patched | a well-formed id that names no room | closed 0x8 | `invalid-path` +1 |
  | no-path | upstream | `moqt://localhost:P` (PATH omitted) | closed 0x8 | `invalid-path` +1 |
  | empty-path | patched | `moqt://localhost:P` (PATH length 0) | closed 0x8 | `invalid-path` +1 |
  | other-authority | patched | `moqt://127.0.0.1:P/?room=<open>&host=<H>` | closed 0x19 | no admission |
  | wrong-name | patched | `moqt://localhost:P/...`, hub restarted with a leaf whose only SAN is `other.test` | handshake aborted by the client, no SETUP sent | no SETUP, no admission |

  The no-path case uses `-tls-disable-verify` only if the upstream binary cannot trust the CA otherwise; say so in the run README. Default port 443 cannot be bound here; it is pinned by Task 6 `TestDefaultPort` and the SDK's `tests/app/moquri_test.c`.
- [ ] **Step 3: Capture.** `tcpdump -i lo udp port P` during each case; decrypt with tshark and the hub's keylog; extract the client's ALPN extension, its control stream's SETUP bytes, the hub's SETUP and the CONNECTION_CLOSE code. If the sandbox denies CAP_NET_RAW, the fallback is one temporary hex probe in `src/app/moqt/run/moqtrun_setup.c` (one file, removed before the commit; `git status` must be clean of it). State a result only when the hub's log and the client's log agree on it.
- [ ] **Step 4: Write `tests/moqgo_golden.h`** from the capture, byte for byte, and the failing tests:
  - `tests/app/moqtrun_rawpeer_test.c`: `test_moqtrun_rawpeer_moqgo_setup` (ALPN gives draft 22; `moqgo_setup_join` decodes with PATH and AUTHORITY each once; the admission request's path equals the captured PATH value; the hub answers `moqgo_want_setup`), `test_moqtrun_rawpeer_moqgo_other_authority` (policy set from `moqt://localhost:<P>`; close 0x19, admission not called), `test_moqtrun_rawpeer_moqgo_upper_authority` (accepted).
  - `tests/app/chatgate_test.c`: a helper puts a live room with the captured id and host into a slot (mode byte given). `test_chatraw_moqgo_join` (0, member added), `test_chatraw_moqgo_auth_room`, `test_chatraw_moqgo_unknown_room`, `test_chatraw_moqgo_no_path`, `test_chatraw_moqgo_empty_path` (each 0x8 `invalid-path`). Each feeds the captured SETUP through `moqctl_setup_take_v` at draft 22 and the resulting request to `chatadmit_session`; the expected code is the one the client reported in Step 2.
- [ ] **Step 5: Run** `just test-fast`, `just test`, `just test-room`, `just js-check`. Expected: pass. A golden test that is red means the code disagrees with the peer: fix the code, never the captured bytes.
- [ ] **Step 6: Commit** `test(moqt): pin moq-go raw-QUIC SETUP bytes for the hub and the chat gate`, then `test(moqt_chat): e2e scenario for a raw-QUIC guest join`.

### Task 8: Feature ledger

**Ledger rows:** all server rows (see Traceability); the client and informational rows as `対象外` lines.

**Files:**
- Create: `docs/features/draft-jennings-moq-uri.md` (stem `MQURI`, format per `docs/features/FORMAT.md`).
- Modify: `docs/features/FORMAT.md` (stem table), `docs/features/README.md` (row and totals, via `python3 scripts/check_features.py --fix`), `docs/features/draft-moq-transport-22.md` (MQ22-076/077 test lines; the `対象外` note near line 1518 that says raw QUIC is checked in-process only).

- [ ] **Step 1: Draft the ledger** (`jp-writer`): server requirements of draft-jennings-moq-uri-01 sections 3.2, 4 and 6.2 that the SDK or moqt_chat implements, plus the already-shipped canonical-form and https-mapping rows of `tasks/loopeng/MoqUri.extract.md` with their `tests/app/moquri_test.c` tests. One sentence per row, the spec section in parentheses, no ledger S-IDs.
- [ ] **Step 2: Attach tests.** Grep every test name before listing it. A row about bytes on the wire is `[x]` only when a `tests/moqgo_golden.h`-fed test or `tests/app/moqtrun_rawpeer_test.c` is on its `- test:` line; otherwise `[~]` with an `- evidence:` line. The rule "the server does not compare SNI with AUTHORITY" is `[~]`: evidence is the `other-authority` and `upper` cases of Task 7 and the absence of any SNI read in `src/app/moqt/`.
- [ ] **Step 3: `対象外`.** Client rules (URI to SETUP options, certificate identity, default port) with "tested in the test client, `docs/verification/interop.md`"; discovery (SVCB, SRV, mDNS, ECH) and operator advice with "the SDK has no resolver and publishes no DNS records".
- [ ] **Step 4: Run** `just features-check`. Expected: pass.
- [ ] **Step 5: Commit** `docs(features): draft-jennings-moq-uri ledger`

### Task 9: Prose docs and closing

**Files:**
- Modify: `examples/moqt_chat/server.md` (the `--public-url` row: it is also the raw-QUIC authority; a short section on raw QUIC: same port, guests join live open rooms with `moqt://host:port/?room=&host=`, the startup log line, the port-mismatch symptom), `examples/moqt_chat/wire.md` (close table: `invalid-path` 0x8 and when; raw sessions never present a token), `examples/moqt_chat/e2e.md` (scenario s37 and its two environment variables).
- Modify: `docs/verification/interop.md` (moq-go draft-22 over raw QUIC: date, upstream SHA, patch list, the Task 7 table, run directory), `docs/security/limitations/scope.md` (rows at lines 22 and 30-32: what is now implemented, what stays out: discovery, raw auth rooms, IDN conversion, wildcard certificates).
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

"verify" = the behaviour exists; the task adds or names the test. No row of the 55 is out of scope.

| S-ID | Task | Note |
|---|---|---|
| S-001, S-002, S-074 | 6, 7 | audit + `TestRouteByScheme`; live in every case |
| S-003 | 7, 8 | verify; `test_moqtrun_raw_ver_from_alpn` + moq-go ALPN golden |
| S-004 | 2, 8 | verify; alert 120 test |
| S-005 | 6 | `TestNoFallback` |
| S-006 | 5, 7 | listener wiring; join case |
| S-007 | 8 | verify; `test_srvrun_raw_peer_without_datagram_closed` |
| S-008 | 6 | `TestDefaultPort` (443 cannot be bound in the live run) |
| S-009, S-028 | 5, 7 | `test_chatcfg_raw_authority*`; upper case |
| S-010 | 5, 9 | startup log line; documented symptom |
| S-011 | 8 | verify; the constant stays 443 |
| S-012..S-014, S-016, S-017, S-021 | 6, 7 | `TestQUICOptionsEmptyPath`; captured bytes |
| S-015 | 6, 7 | patch 0001; empty-path case |
| S-018 | 6 | `TestRouteByScheme` |
| S-019 | 6 | audit, patch 0005 if missing |
| S-020, S-041 | 6 | patch 0004 (non-ASCII host refused: recorded deviation, Q8) |
| S-022, S-034 | 5, 7 | other-authority case and golden |
| S-023, S-025 | 2, 8 | verify; existing malformed tests, run at draft 23 too |
| S-024, S-066, S-067 | 1, 3, 4, 7 | admission request; guest rule; gate; goldens |
| S-026 | 8 | verify; existing WebTransport tests |
| S-027 | 2 | `test_moqtrun_raw_hub_setup_has_no_uri_options` |
| S-029 | 2 | `test_moqraw_no_authority_accepted` (chat closes the gap by requiring PATH) |
| S-030 | 5 | userinfo row of `test_chatcfg_raw_authority_accepts` |
| S-031 | 2 | `test_moqraw_repeat_last_wins` |
| S-032 | 2 | `test_moqraw_path_code_first`; chat ordering in decision (a) |
| S-033, S-035 | 1, 3, 4, 7 | join and auth-room cases |
| S-036 | 2 | `test_moqtrun_raw_goaway_session_uri_empty` |
| S-037 | 8 | `[~]` evidence line |
| S-038, S-039, S-040, S-042..S-046, S-071 | 6, 7 | patch 0003; wrong-name case |
| S-047 | 6 | grep recorded in `audit.md` |
| S-048 | 6, 7 | patch 0002; every live case uses `-tls-ca` |
| S-050 | 6 | grep recorded in `audit.md` |
| S-064 | 7 | `tests/moqgo_golden.h` |
| S-065 | 6, 7 | one URI argument in every case |
| S-049, S-051..S-063, S-068..S-070, S-072, S-073 | out of scope | informational (ruling Q2): discovery, ECH and record-publishing rules bind clients that do discovery and operators; the SDK has no resolver and publishes no records, and the test client resolves A/AAAA only. Listed under `対象外` in Task 8 |

## Open questions

1. Q11, Q12 and Q13 of `tasks/moq-uri/open-questions.md` have no ruling. This plan takes the recommended answers: unlisted `moqt-N` fallback untouched (one line in the ledger), a startup log line instead of a startup error, acceptance on `moqt-22` with the SDK tests also run at 23.
2. The moqt_chat server's connection cap is 20, fixed by the room profile; `CONNTABLE_CAP=64` applies to the `moqt_interop` relay only. Task 7 uses at most 3 connections at a time. If a table-full refusal still shows up, stop and ask before changing `ROOMCONNFLAG`.
3. Decision (d): raw QUIC is on for every moqt_chat deployment, including ones configured with an `https://` `--public-url`. The alternative is to turn it on only for a `moqt://` `--public-url`.
4. Decision (e): `room-full` on raw keeps its own code, which tells a guest that the open room exists. Refusing it as `invalid-path` too would hide that and lose the reason.
5. Decision (a) changes a public hook signature. If that is unwanted, the fallback is a second optional hook `admit_raw` beside `admit`; it leaves two admission paths in the hub.
6. Whether the sandbox allows the Go 1.27.5 toolchain download and `tcpdump` on loopback is unknown until Task 6 Step 1 and Task 7 Step 3; both have a fallback written in the step.
7. Q14 (creating and pushing the fork) waits for the user: Task 10.
