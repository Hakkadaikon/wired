closed (2026-12-04), successor: none — all 9 tasks done (398ae6b..94ee597), side item S1 (scratch Fly image, WIRED_* env, Actions deploy) done

# moqt_chat lobby stats Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.
> Subagents never `git add` / `commit` / push and never edit `tests/run.c` or `justfile`; the coordinator wires `tests/run.c` and makes every commit after the task's gate is green in the same tree. Trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

**Goal:** Before joining, the landing page's join card shows "Rooms <open>/<max>" and "Talking <n>/<max>", published by the hub as an unsigned Nostr-shaped MoQ Object and read on a separate lobby port with its own connection pool.

**Architecture:** `wired_srvrun_opt` gains a second listening socket (`aux_port`) with its own connection cap (`aux_conns`), counted per listener over the shared table; the main listener's cap is `WIRED_CONNTABLE_CAP - aux_conns`, eviction picks only within the arriving listener's pool, and an aux connection may hold one WebTransport session. moqt_chat's table grows 16 -> 20 so participants keep 16. `wired_moqt_publish_blob` may be re-published (same name + alias, later subscribers get the new bytes); the hub re-publishes from its step when (open, people) changes.

**Tech Stack:** libc-free C (unity build tests/run.c), Next.js 16 / React 19 + vitest, puppeteer e2e, Fly.io.

**Spec:** tasks/moqt-chat-lobby-design.md

## Global Constraints

- Event: `{"kind":20312,"created_at":<s>,"pubkey":"","content":"","tags":[["rooms","<open>","<max>"],["people","<n>","<max>"]]}`, field order fixed, no `id`, no `sig`.
- Namespace `wired/moqt_chat/lobby` (3 fields), Track `status`, hub Track Alias `1000` (`CHATROOM_LOBBY_ALIAS`, TS `LOBBY_TRACK_ALIAS = 1000n`).
- Lobby CONNECT `:path` exactly `/?lobby=1`, accepted only on the lobby port.
- Lobby pool 4 connections (`CHATROOM_LOBBY_CONNS 4`); max 1 WebTransport session per aux connection.
- Hub closes each lobby session 10 s after open (`CHATROOM_LOBBY_MS 10000`), code `0x0`, empty reason.
- Open = VERIFYING or LIVE (`chatroom_open`); people = sum of `n` over open rooms; room max = `WIRED_MOQT_CHAT_MAX_ROOMS` (3); people max = `WIRED_MOQT_CHAT_MAX_ROOMS * CHATROOM_PEOPLE` (12).
- `ROOMCONNFLAG` `WIRED_CONNTABLE_CAP=20` (16 participants + 4 lobby).
- Page: fetch on load, every 30 s (`LOBBY_POLL_MS = 30_000`) while visible, once on becoming visible; one in flight; client timeout 5 s (`LOBBY_TIMEOUT_MS = 5_000`).
- Labels (English): `Rooms <open>/<max>`, `Talking <n>/<max>`; unreachable -> both values `—`, no toast.
- `--lobby-port N` default 0 (off); hosted 4434; equal to `--port` is a startup error.
- `NEXT_PUBLIC_LOBBY_URL` default `https://localhost:4434/`; hosted `https://wired-moqt-chat.duckdns.org:4434/`.
- Stats line appends ` lobby=<sessions opened> lobby_busy=<lobby connections refused, pool full>`.

## Review Focus

1. A lobby Initial evicts a participant (or the reverse) when full -> `test_srvrun_aux_evict_stays_in_pool` (Task 2).
2. One lobby connection opens two WT sessions and exhausts the global session cap -> `test_srvrun_aux_one_wt_session` (Task 2).
3. A room member SUBSCRIBEs `status` in its room namespace and gets the lobby blob (blob tracks match by name only) -> `test_chatlobby_member_cannot_sub_status` (Task 5).
4. The 10 s close never fires because `chatroom_admit` drops the pend entry at SETUP -> `test_chatlobby_closes_after_10s_even_after_admit` (Task 5).
5. A cert hash saved for another host is pinned against the hosted lobby URL, so stats stay "—" -> `lobbyPins pins only for the same hostname` (Task 6).
Extra: alias 1000 must sit above every participant alias -> `LOBBY_TRACK_ALIAS is above every participant alias` (Task 6).

## Per-task gate (coordinator, same tree, before each commit)

C tasks: `nix develop -c just` test-fast (and `test` once before push), test-room, ninja, `ninja examples/moqt_chat/server/wired_server`, ccn, lint, fmt-check, halstead-check, docs, wire-check, py-check; count check objects == sources. Frontend/e2e: `nix develop -c just js-check`. Guide changes: `cd guide && pnpm lint && pnpm check && pnpm build`, then `nix develop -c just guide-verify`.

---

### Task 1: SDK — second listening socket (aux listener)

**Files:**
- Create: `src/app/http3/server/srvrun/srvrun_aux.c`
- Modify: `src/transport/io/socket/poll/wait.{h,c}` (replace `poll_wait_readable2`); `srvrun/srvrun.h` (opt fields, accessor); `srvrun_impl.h`; `srvrun_impl_srvrun.h` (env + conn fields); `srvrun_recv.c`, `srvrun_polling.c`, `srvrun_pin.c` (`default_opt`), `srvrun_retry.c` (`srvrun_conn_fresh` sets `c->aux`)
- Test: `tests/transport/poll_test.c`, `tests/app/srvrun_test.c` (positional `wired_srvrun_opt` initializers + new tests)
- Wire: `tests/run.c` `#include "app/http3/server/srvrun/srvrun_aux.c"` next to `srvrun_ghost.c`

**Interfaces (Produces):**
```c
/* wait.h */
#define POLL_WAIT_MAX 3
i64 poll_wait_readable_n(const i64* fds, usz n, u64 timeout_ms); /* 1 any readable, 0 timeout, <0 errno; n > POLL_WAIT_MAX -> -22; fd <= 0 skipped */
/* srvrun.h, appended to wired_srvrun_opt */
u16 aux_port;  /* 0 = none */
u16 aux_conns; /* that listener's slots, 1..WIRED_CONNTABLE_CAP-1 when aux_port; single-process runs only */
int wired_server_wt_aux(wired_wt_session* s); /* 1 when s's connection arrived on aux_port */
/* srvrun_impl_srvrun.h: wired_srvrun_env { i64 aux_fd; u16 aux_cap; }, srvrun_conn { u8 aux; } */
/* srvrun_impl.h */
int srvrun_aux_listen(srvrun_cfg* cfg, const wired_srvrun_opt* opt); /* 0 on bad cap / bind failure */
int srvrun_rx_aux(const srvrun_cfg* cfg);                           /* env->aux_fd && env->rx_fd == env->aux_fd */
usz srvrun_listen_fds(const srvrun_cfg* cfg, i64 fds[POLL_WAIT_MAX]); /* {fd, pref?, aux?} */
```

- [ ] **Step 1: Failing tests**
  - `test_poll_wait_readable_n_any_of_three`: 3 pipes, 1 byte on the third -> `poll_wait_readable_n(fds,3,0)==1`; none written -> `0`; `n=4` -> `-22`.
  - `test_srvrun_listen_fds_order`: `cfg.fd=5`, no pref/aux -> `n==1 && fds[0]==5`; `pref_fd=6` -> `n==2 && fds[1]==6`; `aux_fd=7` -> `n==3 && fds[2]==7`; reset env.
  - `test_srvrun_aux_listen_rejects_bad_cap`: `aux_port=4999, aux_conns=0` -> 0; `aux_conns=WIRED_CONNTABLE_CAP` -> 0; `aux_port=0` -> 1 and `aux_fd==0`.
  - `test_srvrun_aux_open_slot_marks_conn`: `aux_fd=77, rx_fd=77`, `srvrun_open_slot` -> `conns[slot].aux==1 && tx_fd==77`; `rx_fd=0` -> `aux==0`.
- [ ] **Step 2:** `nix develop -c just test-fast` -> build fails (undeclared `poll_wait_readable_n`, `srvrun_listen_fds`).
- [ ] **Step 3: Implement.** Polling/wait paths use `srvrun_listen_fds`; `pref_fd` checks become `srvrun_listen_fds(cfg,f) > 1`; `srvrun_recv_serve` loops `srvrun_recv_serve_one` over the fds (CCN 3); call `srvrun_aux_listen` after `srvrun_pref_listen` in `wired_srvrun_serve_env` (0 -> `srvrun_close_listen(&cfg); return 0;`); `srvrun_close_listen` also closes `aux_fd`; `srvrun_conn_fresh` sets `c->aux = (u8)srvrun_rx_aux(ctx->cfg)`; `wired_server_wt_aux` = `c && c->aux` via `srvrun_session_conn`; trailing `0, 0` on positional initializers.
- [ ] **Step 4:** full C gate; `grep -c 'srvrun_aux.c' tests/run.c` == 1; count check.
- [ ] **Step 5: Commit** `feat(srvrun): second listening socket (wired_srvrun_opt.aux_port)`

### Task 2: SDK — per-listener connection cap

**Files:** Modify `srvrun_aux.c` (pool helpers), `srvrun_claim.c` (`srvrun_claim_slot`), `srvrun_evict.c` (`srvrun_evict_applies`, `srvrun_evict_prefer`, `srvrun_evict_candidate`), `srvrun_wt_slot.c` (`srvrun_wt_no_room`), `srvrun_ghost.c` (`srvrun_send_new_conn_refusal`), `srvrun.h` (`wired_srvrun_wt_usage.aux_refused`, `aux_conns` docs), `srvrun_impl.h`. Test: `tests/app/srvrun_test.c` (`test_srvrun_shutdown_refuses_slot_claim` needs a cfg with env `&g_srvrun_env` instead of 0).

**Interfaces (Produces):**
```c
usz srvrun_pool_cap(const wired_srvrun_env* env, int aux); /* aux ? aux_cap : WIRED_CONNTABLE_CAP - aux_cap */
int srvrun_pool_full(const srvrun_step_ctx* ctx);          /* env->aux_fd && live slots of rx's listener >= its cap */
/* wired_srvrun_wt_usage: u64 aux_refused; new aux_port connections refused because that pool was full */
```
Without `aux_port` nothing changes (all `aux=0`, `srvrun_pool_full` 0).

- [ ] **Step 1: Failing tests** (CAP 4, `aux_cap=1`, `aux_fd=77`; reset env after each):
  - `test_srvrun_aux_pool_full_refuses_aux`: slot 0 live `aux=1`; `rx_fd=77` -> `srvrun_claim_slot(&ctx,dcid,1)==-1`; `rx_fd=0` -> `>=0`.
  - `test_srvrun_aux_main_full_admits_aux`: slots 0-2 live `aux=0`; main Initial -> `-1`; aux Initial -> `==3`.
  - `test_srvrun_aux_evict_stays_in_pool`: `sr_fill_table_busy(table,conns,4500)`, slots 0-2 `aux=0,last_ms=100`, slot 3 `aux=1,last_ms=4500`, now 5000: aux Initial `srvrun_route_or_evict(...)==-1` and slot 0's cid still routes; `conns[3].last_ms=100` -> aux Initial `==3`; main Initial with slots 0-2 at 4500 and slot 3 (aux) at 100 -> `-1`.
  - `test_srvrun_aux_one_wt_session`: conn `aux=1`, `wt_slot_active[0]=1` -> `srvrun_wt_no_room(&cfg,c)==1`; `aux=0` -> `0`.
  - `test_srvrun_aux_refusal_counted`: aux pool full, `rx_fd=77`, `srvrun_send_new_conn_refusal` -> `aux_refused==1`; `rx_fd=0` -> still 1.
- [ ] **Step 2:** `nix develop -c just test-fast` -> build error (no `aux_refused`), then CHECK failures.
- [ ] **Step 3: Implement.** `srvrun_claim_slot`: refuse also when `srvrun_pool_full(ctx)`; `srvrun_evict_applies` uses helper `srvrun_evict_full(ctx)` = table full || pool full; `static int srvrun_evict_eligible(st,i,aux)` = busy && `conns[i].aux==aux`, `srvrun_evict_candidate(st, srvrun_rx_aux(ctx->cfg))`; `srvrun_wt_no_room` uses `srvrun_wt_conn_full(c)` = no free slot || (`c->aux` && active > 0); refusal path adds `srvrun_rx_aux(cfg)` to `aux_refused`.
- [ ] **Step 4:** full C gate.
- [ ] **Step 5: Commit** `feat(srvrun): per-listener connection cap for aux_port`

### Task 3: SDK — blob re-publish contract

**Files:** Modify `src/app/moqt/run/moqtrun.h` (doc of `wired_moqt_publish_blob`), `moqtrun_asm.c` (only if a test fails), `guide/src/content/docs/{en,ja}/moqt/publish.mdx` (drop "once at boot" / 「起動時に一度だけ」). Test: `tests/app/moqtrun_test.c`.

**Interfaces:** signature unchanged. Contract: may be called again with the same name and alias; later subscribers get the new framed bytes; peers already sent are not re-sent; a failed call keeps the previous bytes; the send path copies the framed bytes (wired_moqraw_io), so one wire buffer is enough.

- [ ] **Step 1: Tests**
  - `test_moqtrun_blob_republish_later_subscriber_gets_new`: `moqtrun_test_publish_small_blob(hub,100)`, subscribe `SESS_A`; re-publish "movie" alias 8 with 100 bytes of 0x5a into `g_test_wire2` -> `wl2 > 100`; subscribe `SESS_B`; `moqtrun_test_count_kind(4)==2`; last send `s==SESS_B`, `payload_len==wl2`, `ct_diffn(payload,g_test_wire2,wl2)==0`; SUBSCRIBE_OK alias 8.
  - `test_moqtrun_blob_republish_failure_keeps_old`: publish, re-publish into a 4-byte wire -> 0; subscribe `SESS_B` -> payload equals `g_test_wire`.
- [ ] **Step 2:** `nix develop -c just test-fast` (may already pass; if not, replace only the bytes when `blob_track.in_use` and the name matches).
- [ ] **Step 3:** update the doc comment and both guide pages.
- [ ] **Step 4:** C gate + guide commands + `nix develop -c just guide-verify`.
- [ ] **Step 5: Commit** `docs(moqtrun): wired_moqt_publish_blob may re-publish`

### Task 4: Hub — lobby stats event (pure)

**Files:** Create `examples/moqt_chat/server/room_lobby.c`. Modify `examples/moqt_chat/server/room.h`. Test: `tests/app/chatroom_test.c` (include `room_lobby.c` in its example-source list; tests stay in this file).

**Interfaces (room.h):**
```c
#define CHATROOM_LOBBY_KIND 20312
#define CHATROOM_LOBBY_ALIAS 1000
#define CHATROOM_LOBBY_MS 10000
#define CHATROOM_LOBBY_CONNS 4
#define CHATROOM_LOBBY_PATH "/?lobby=1"
#define CHATROOM_LOBBY_NS "lobby"
#define CHATROOM_LOBBY_TRACK "status"
#define CHATROOM_LOBBY_EVENT_MAX 192
/* chatroom_table: u32 lobby_open, lobby_people; u8 lobby_sent; u64 lobby_opened; */
void chatroom_stats(const chatroom_table* t, u32* open, u32* people);
usz  chatroom_lobby_event(char* out, usz cap, u32 open, u32 people, u64 now_s);
int  chatroom_lobby_changed(chatroom_table* t, u32 open, u32 people); /* 1 and store when first or different */
```

- [ ] **Step 1: Failing tests**
  - `test_chatlobby_event_json`: `(0,0,CHR_T)` -> exactly `{"kind":20312,"created_at":1732400000,"pubkey":"","content":"","tags":[["rooms","0","3"],["people","0","12"]]}`; `(3,3)` -> `...[["rooms","3","3"],["people","3","12"]]}`; `(3,12)` -> `...["people","12","12"]]}`; cap 10 -> 0.
  - `test_chatlobby_stats_counts_open_rooms`: `chr_fill()` -> `3,3`; `chatroom_end(&chr_t,&chr_t.room[0],CHATROOM_END_HOST)` -> `2,2`; `room[1].n=room[2].n=4` -> `2,8`; an ENDING room with `n=2` not counted.
  - `test_chatlobby_changed_once`: `(0,0)` -> 1, again -> 0, `(1,1)` -> 1, after `chr_init()` -> 1.
- [ ] **Step 2:** `nix develop -c just test-fast` -> build error.
- [ ] **Step 3:** implement with `wired_snprintf`, max values from the macros.
- [ ] **Step 4:** C gate.
- [ ] **Step 5: Commit** `feat(moqt_chat): lobby stats event`

### Task 5: Hub — lobby port, admission, rules, 10 s close, publish, counters

**Files:** Modify `room_lobby.c`, `room.h`, `room_pend.c` (`chatroom_opened`, `chatroom_pend_due`), `room_admit.c` (`chatroom_admit`), `room_hooks.c` (`chatroom_authorize_sub`), `room_server.c` (publish on step, `chat_rooms_log`, `chat_lobby_flags`, `chat_rooms_opened`), `moqt_chat.h`, `wired_server.c` (`run_setup` calls `chat_lobby_flags`), `scripts/just/flags.sh` (`ROOMCONNFLAG ... -DWIRED_CONNTABLE_CAP=20`, comment "+4 lobby"), `src/common/profile/moqt_room.h` (comment 16 -> 20). Test: `tests/app/chatroom_test.c` (existing `chatroom_opened` calls get a trailing `, 0`).

**Interfaces:**
```c
/* chatroom_pending gains: u8 lobby; */
void chatroom_opened(chatroom_table* t, wired_wt_session* s, wired_span path, int lobby_port);
int  chatroom_lobby_path(wired_span path);                            /* exactly "/?lobby=1" */
int  chatroom_lobby_of(chatroom_table* t, const wired_wt_session* s); /* a pend entry with lobby */
int  chatroom_lobby_track(const moqctl_ftn* name);                    /* ns wired/moqt_chat/lobby (3 fields) && name "status" */
usz  chatroom_lobby_log(char* line, usz cap, usz n, u64 opened, u64 busy); /* appends " lobby=<o> lobby_busy=<b>" */
void chat_lobby_flags(wired_srvrun_opt* run, u16 main_port, int argc, char** argv); /* dies: > 65535 or == main_port */
```
Rules:
- `chatroom_opened` with `lobby_port`: `/?lobby=1` -> pend entry `lobby=1`, `lobby_opened++`; no pend slot -> `CHATROOM_R_BUSY`; else `no-such-room`. Without `lobby_port`: unchanged (`/?lobby=1` -> `no-such-room`).
- `chatroom_admit` on a lobby entry: return 0, keep the pend entry, do not count `refused[NONE]`.
- `chatroom_pend_due`: a lobby entry is due at `opened_ms + CHATROOM_LOBBY_MS` -> `t->close(ctx,s,CHATROOM_NO_ERROR,empty)` and drop; no SETUP timeout for lobby entries.
- `chatroom_authorize_sub`: lobby session -> `chatroom_lobby_track(name)`; else `chatroom_room_of(...) && name != "status"`. PUBLISH / PUBLISH_NAMESPACE / SUBSCRIBE_NAMESPACE already refuse non-members.
- `chat_rooms_opened(s,path)` passes `wired_server_wt_aux(s)`.
- `chat_rooms_step` after `chatroom_tick`: `chatroom_stats`; if `chatroom_lobby_changed` -> `wired_moqt_publish_blob(hub, "status", CHATROOM_LOBBY_ALIAS, ev, wire)` with `static u8 wire[MOQDATA_BLOB_WIRE_CAP(CHATROOM_LOBBY_EVENT_MAX)]`; the first step publishes 0/3 0/12.
- `chat_lobby_flags`: `--lobby-port` (default 0) -> `run->aux_port`, `run->aux_conns = port ? CHATROOM_LOBBY_CONNS : 0`, log `moqt lobby: port <N>`; called from `run_setup` with `opt->port`.
- `chat_rooms_log` appends `chatroom_lobby_log(..., tab.lobby_opened, wired_server_wt_usage().aux_refused)` before `\n`.

- [ ] **Step 1: Failing tests**
  - `test_chatlobby_path_by_port`: `(CHR_S(1),"/?lobby=1",1)` -> no close, `chatroom_lobby_of`, `lobby_opened==1`; `(CHR_S(2),"/?lobby=1",0)` -> `no-such-room`; `(CHR_S(3),chrfx_path_a1,1)`, `(CHR_S(4),"/",1)`, `(CHR_S(5),"/?lobby=1&x=1",1)` -> `no-such-room`; `chatroom_lobby_path("/?lobby=0")==0`.
  - `test_chatlobby_closes_after_10s_even_after_admit`: open at 1000; `chatroom_admit(...)==0`, no close; tick 6000 -> no close; 10999 -> no close; 11000 -> 1 close, code 0, empty reason, entry gone; `refused[CHATROOM_R_NONE]==0`.
  - `test_chatlobby_sub_only_status`: lobby session -> `chr_sub(S1,"lobby","status")`; not `"lobby","user1"`; not `CHR_RA,"status"`; not `chr_subns(S1,chr_ns("lobby",0,0))`; not `chr_pub(S1,"lobby","status")`; not `chr_pubns(S1,chr_ns("lobby","user1",0))`.
  - `test_chatlobby_member_cannot_sub_status`: after `chr_live_a()`: `chr_sub(S1,CHR_RA,"user2")` true; `CHR_RA,"status"` false; `"lobby","status"` false.
  - `test_chatlobby_log_fields`: `chatroom_lobby_log(line,64,0,2,1)` writes `" lobby=2 lobby_busy=1"`, returns 21.
- [ ] **Step 2:** `nix develop -c just test-fast` -> build errors, then CHECK failures.
- [ ] **Step 3:** implement; every `&&`/`||` in a predicate helper (CCN <= 3).
- [ ] **Step 4:** C gate; smoke: `nix develop -c just ninja examples/moqt_chat/server/wired_server && examples/moqt_chat/server/wired_server --public-url https://localhost:4433 --lobby-port 4434` logs `moqt lobby: port 4434`; `--lobby-port 4433` dies.
- [ ] **Step 5: Commits** `feat(moqt_chat): lobby session on --lobby-port`, `build(moqt_chat): connection table 20 (16 + lobby 4)`

### Task 6: Frontend — lobby client, parse, poller

**Files:** Create `examples/moqt_chat/frontend/src/lib/lobbyClient.ts`, `src/lib/lobbyPoll.ts`, `src/lib/__tests__/lobbyClient.test.ts`, `src/lib/__tests__/lobbyPoll.test.ts`.

**Interfaces:**
```ts
export const LOBBY_KIND = 20312;
export const LOBBY_TRACK_ALIAS = 1000n;
export const LOBBY_NAMESPACE = ["wired", "moqt_chat", "lobby"];
export const LOBBY_TRACK = "status";
export const LOBBY_TIMEOUT_MS = 5_000;
export interface LobbyStats { rooms: number; roomsMax: number; people: number; peopleMax: number }
export function parseLobbyEvent(json: string): LobbyStats | null;
export function lobbyPins(lobbyUrl: string, formUrl: string, certHash: string): string[];
export function fetchLobbyStats(url: string, pins: string[], timeoutMs?: number): Promise<LobbyStats | null>; // never throws; always closes
// lobbyPoll.ts
export const LOBBY_POLL_MS = 30_000;
export function startLobbyPoll(o: { load: () => Promise<LobbyStats | null>; onStats: (s: LobbyStats | null) => void; doc?: Document; intervalMs?: number }): () => void;
```
Client: `new WebTransport(new URL("?lobby=1", url), { ...certHashesToWebTransportOptions(pins), protocols: [MOQT_WT_PROTOCOL] })`; uni stream with `encodeControlFrame(0x2f00n, encodeSetup({ setupOptions: [] }))`; wait for the hub's control stream (`classifyStreamType`), then SUBSCRIBE (0x3n, `encodeSubscribe`) on a bidi stream; read the `subgroup` stream, reject unless `decodeSubgroupHeader(...).trackAlias === LOBBY_TRACK_ALIAS`; `decodeSubgroupObject` -> `parseLobbyEvent(bytesToUtf8(payload))`; `wt.close()`.

- [ ] **Step 1: Failing tests** (`lobbyClient.test.ts`)
  - `parseLobbyEvent valid`: C-vector JSON for 1/3 2/12 -> `{rooms:1,roomsMax:3,people:2,peopleMax:12}`.
  - `parseLobbyEvent rejects` -> `null` for: kind 1; no `people` tag; `["rooms","x","3"]`; `["rooms","4","3"]`; max `"0"`; non-JSON.
  - `lobbyPins pins only for the same hostname`: `("https://localhost:4434/","https://localhost:4433/","ab".repeat(32))` -> `["ab".repeat(32)]`; form `https://other.example:4433/` -> `[]`; empty hash -> `[]`; invalid form URL -> `[]`.
  - `LOBBY_TRACK_ALIAS is above every participant alias`: every id in `CANDIDATE_PARTICIPANT_IDS` x every `NOSTR_TRACKS` track: `nostrTrackAlias(id,t) < LOBBY_TRACK_ALIAS`; `CAMERA_ALIAS_OFFSET + 4n < LOBBY_TRACK_ALIAS`.
  - `fetchLobbyStats reads one object and closes` (fakeWebTransport.ts): URL ends `?lobby=1`; SETUP written; SUBSCRIBE only after the hub control stream; resolves stats; `close` called once.
  - `fetchLobbyStats returns null on close or timeout`: closed before the Object, or fake timers +5000 -> `null`, `close` called.
- [ ] **Step 1b: Failing tests** (`lobbyPoll.test.ts`, fake timers, jsdom): `loads on start` (1 call); `polls every 30 s while visible` (+30 s -> 2, +60 s -> 3); `no poll while hidden` (90 s -> 1); `refetches once on becoming visible` (+1); `one in flight` (pending load, +60 s and visible -> still 1); `stop clears timer and listener`; `onStats(null) on load failure`.
- [ ] **Step 2:** `cd examples/moqt_chat/frontend && pnpm test -- src/lib/__tests__/lobbyClient.test.ts src/lib/__tests__/lobbyPoll.test.ts` -> FAIL (module not found).
- [ ] **Step 3:** implement, reusing `moqtWire.ts` encoders, `certHashesToWebTransportOptions`, `MOQT_WT_PROTOCOL`.
- [ ] **Step 4:** same command PASS; `nix develop -c just js-check`.
- [ ] **Step 5: Commit** `feat(moqt_chat): lobby client and poller`

### Task 7: Frontend — join-card stats block

Visual design via the `example-skills:frontend-design` skill, matching the join card (purple palette in `globals.css`, `Icon` from `icons.tsx`, `InfoTip` from `tooltip.tsx`); the two numbers read as numerator/denominator.

**Files:** Create `src/app/lobbyStats.tsx`, `src/app/__tests__/lobbyStats.test.tsx`. Modify `src/app/joinScreen.tsx` (`<LobbyStats formUrl={props.url} certHash={props.certHash} />` after `.cover__lede`, before `<RoomPicker>`), `src/app/globals.css` (`.lobby*`).

**Interfaces:**
```ts
export const LOBBY_URL = process.env.NEXT_PUBLIC_LOBBY_URL || "https://localhost:4434/";
export function LobbyStatsView({ stats }: { stats: LobbyStats | null | undefined }): JSX.Element; // data-testid "lobby-rooms" / "lobby-talking"
export function LobbyStats({ formUrl, certHash }: { formUrl: string; certHash: string }): JSX.Element; // startLobbyPoll + fetchLobbyStats(LOBBY_URL, lobbyPins(LOBBY_URL, formUrl, certHash))
```
- [ ] **Step 1: Failing tests**: stats `{1,3,2,12}` -> `lobby-rooms` text `"Rooms 1/3"`, `lobby-talking` `"Talking 2/12"`; `null` -> `"Rooms —"`, `"Talking —"`, no `[role=alert]`, no toast; `undefined` -> same `—`; `JoinScreen` renders `lobby-rooms` (`fetchLobbyStats` mocked).
- [ ] **Step 2:** `pnpm test -- src/app/__tests__/lobbyStats.test.tsx` -> FAIL.
- [ ] **Step 3:** implement the component and CSS from the design-skill output.
- [ ] **Step 4:** same command PASS; `nix develop -c just js-check`; `noJapanese.test.ts` still passes.
- [ ] **Step 5: Commit** `feat(moqt_chat): lobby stats on the join card`

### Task 8: e2e scenario

**Files:** Create `examples/moqt_chat/e2e/scenarios/s30-lobby.mjs` (`export const serverArgs = ["--lobby-port", "4434"]`; `export async function run({ browser, pageUrl, serverUrl, rooms, log })` -> `{ report, failures }`; frontend built with default `NEXT_PUBLIC_LOBBY_URL`).

- [ ] **Step 1: Scenario**: viewer page with localStorage `moqt-chat.join = {url: serverUrl, certHash}`; wait (15 s) for `Rooms 0/3` and `Talking 0/12`; `createRoomClient(opts, 1)`; dispatch `visibilitychange` (visible) and wait up to 40 s for `Rooms 1/3` / `Talking 1/12`; hub log has `lobby=` >= 2. Failures: any wait timeout, viewer `pageerror`.
- [ ] **Step 2:** `cd examples/moqt_chat && nix develop -c just e2e-stability s30-lobby` -> FAIL before Tasks 5-7, PASS after (verdict in `tasks/voice-stability/s30-lobby/`).
- [ ] **Step 3:** `nix develop -c just js-check`.
- [ ] **Step 4: Commit** `test(moqt_chat): e2e lobby stats`

### Task 9: Docs, Fly, CI build env

**Files:** Modify `examples/moqt_chat/wire.md` (new 2.4 ロビー: namespace/track, room id 22 chars vs `lobby` 5, alias 1000, event JSON, session rules; 2.3 notes members cannot SUBSCRIBE `status`), `examples/moqt_chat/server.md` (`--lobby-port N | 0(なし)` row; limits 16 + lobby 4, 1 session per lobby connection, 10 s; stats `lobby=`, `lobby_busy=`), `examples/moqt_chat/frontend.md` (stats block; `NEXT_PUBLIC_LOBBY_URL`), `examples/moqt_chat/server/fly.toml` (second `[[services]]` udp 4434->4434, always on; memory comment ~400 MB reserved for 20 slots, keep 512mb), `fly-entry.sh` (`--lobby-port 4434`), `docker-compose.yml`, `Dockerfile` (`EXPOSE 4434/udp`), `.github/workflows/docs.yml` (`NEXT_PUBLIC_LOBBY_URL: https://wired-moqt-chat.duckdns.org:4434/`), `docs/ubiquitous/` (ロビー row if missing).

- [ ] **Step 1:** write the docs in Japanese (である調, .claude/rules/docs-ja.md, no line numbers or counts), polish with yomiyasu.
- [ ] **Step 2:** `nix develop -c just docs`, `nix develop -c just sh-check`, `nix develop -c just js-check`, `sh -n examples/moqt_chat/server/fly-entry.sh`, `just features-check`.
- [ ] **Step 3: Commits** `docs(moqt_chat): lobby wire, server and frontend`, `build(moqt_chat): Fly UDP 4434 lobby service and Pages lobby URL`
- [ ] **Step 4 (no commit):** after push, `fly deploy`, confirm the hosted page shows `Rooms 0/3`; check RSS.

---

## Self-review against the design

Covered: event (Tasks 4-5); transport + re-publish (3, 5); lobby port pool both directions (1, 2, 5); session rules, 10 s close, counters (5); page, polling, unreachable state, URL (6, 7); docs, tests, Fly (3, 8, 9).

Deviations / gaps (accepted):
1. FETCH of lobby/`status` is authorized (the SDK judges FETCH with the same hook); it returns no Objects. Other names are refused.
2. Re-publish runs at the next loop step, so a SUBSCRIBE in the same batch as a change may see the previous numbers (one iteration stale).
3. VERIFYING -> LIVE changes neither number, so it triggers no re-publish.
4. `lobby_busy` counts QUIC-level refusals on the lobby port only.
5. aux listener is single-process only (documented; moqt_chat is single-process).
6. BSS grows by 4 slots (~400 MB reserved); measure RSS after deploy.
7. e2e does not exercise a full lobby pool; C unit tests do.
8. Alias 1000 guarded on the TS side only.
9. Visual design decided in Task 7 by the frontend-design skill.

## Rulings and parked findings (from the SDD ledger)

- Ruling: work on main, coordinator commits and pushes after each task and checks CI — the user's standing workflow for this repo (every item pushed to main, CI checked) — cost if wrong: commits on main instead of a branch, all small and reverted easily.
- Ruling: FETCH of lobby/status is authorized (returns no Objects) though the spec says FETCH is refused — the SDK judges FETCH with the subscribe hook, and the spec's intent (no room data to a viewer) holds — cost if wrong: one extra hook branch later.
- Ruling: VERIFYING -> LIVE triggers no re-publish — neither number changes under the spec's definition of open — cost if wrong: none observable.
- Ruling: user asked (2026-12-04) for a scratch Fly image, env-var config (WIRED_BIND name via /etc/hosts, WIRED_PORT, WIRED_NO_DF, WIRED_PUBLIC_URL, WIRED_LOBBY_PORT), GitHub variables MOQT_CHAT_HOST/PORT/LOBBY_PORT (registered), and a path-filtered GitHub Actions deploy to Fly. Run as side item S1 after Task 1's review, before Task 2; Task 9 then edits fly.toml/[env] and the deploy workflow instead of fly-entry.sh — cost if wrong: Task 9 brief needs a manual adjustment.
- Task 1: minor (deferred): aux_port == port (or pref port) is not rejected in the SDK (SO_REUSEPORT splits flows); Task 5 rejects it in chat_lobby_flags
- Task 1: minor (deferred): srvrun_aux_listen leaves env->aux_cap stale when aux_port == 0 (reset it first)
- Task 1: minor (deferred): "single-process only" note sits on aux_conns, belongs on aux_port (srvrun.h:537-540)
- Task 1: minor (deferred): fixed-port bind CHECKs in poll_test.c:32 / srvrun_test.c:30335 should skip on bind failure like udp_recvmmsg_test.c
- Task 1: minor (deferred): stale "Close the run's sockets" comment above srvrun_close_fd (srvrun_pin.c:111-118); busy_poll + aux path not documented
- Task 1: minor (deferred): aux refusal log merges two reasons ("aux_conns out of range or AF_XDP")
- Side S1: minor (deferred): cert renew job lacks the main-only guard (dispatch from another branch stages secrets, deploy skipped)
- Side S1: minor (deferred): shared concurrency group keeps one pending run, a queued renew can be cancelled by a push deploy (next cron recovers)
- Side S1: minor (deferred): four static copies of ascii_blank remain (h1resp_ws, wtwire_is_blank, rd_ows, sfield_ws)
- Ruling: Task 9 adapts to S1 — lobby port via WIRED_LOBBY_PORT env, deploy workflow rewrites the second UDP service to MOQT_CHAT_LOBBY_PORT, docs.yml builds NEXT_PUBLIC_LOBBY_URL from vars, no fly-entry.sh — cost if wrong: Task 9 brief edit
- Task 2: minor (deferred): aux_refused counts refused Initial datagrams, not connections (retransmits double-count; lobby_busy overstates) — fix the doc
- Task 2: minor (deferred): single-process note not enforced in srvrun_aux_ok (multi-worker = per-worker pools)
- Task 2: minor (deferred): bind-skip in aux tests also hides a real listen regression; connection-refusal counter lives in the WT usage struct
- Task 2: minor (deferred): boot-time aux connection with a >1 s handshake can be evicted by the next aux Initial (existing grace rule, bites more in a 4-slot pool)
- Task 2: minor (deferred): wired_server_wt_occupancy peer_streams/peer_streams_cap still span every connection
- Ruling: Task 3 showed the blob send path copies (moqrawio + srvrun_wtsend roundbuf), so Task 5 uses one wire buffer; plan Task 3/5 text updated — cost if wrong: corrupted lobby objects under rapid change
- Ruling: round 2 re-review done by the coordinator reading the 2-comment diff (no code) — cost if wrong: a doc wording slip
- Task 3: minor (deferred): re-publish alias is not checked against other hub-owned track aliases (moqtrun_own_alias_clash)
- Task 4: minor (deferred): room_lobby.c banner says "Pure" though chatroom_lobby_changed stores; CHATROOM_LOBBY_EVENT_MAX 192 not tied to MAX_ROOMS by an assertion
- Task 5: minor (deferred): --lobby-port 0 is a usage error (cannot disable via flag when WIRED_LOBBY_PORT is set) — Task 9 documents "0 is not allowed"
- Task 5: minor (deferred): a failed chatroom_lobby_event leaves lobby_changed recorded, no retry (cannot happen at 192 bytes today)
- Task 5: minor (deferred): without --lobby-port the main pool cap is 20, not 16 (spare 8) — harmless, note in docs
- Task 6: minor (deferred): wt.protocol not checked; REQUEST_ERROR not read (both end in null after up to 5 s); onStats throw -> unhandled rejection; stream-type varint split across chunks -> null
- Task 7: minor (deferred): below ~360 px the stats row wraps (no overflow)
- Task 8: minor (deferred): fixed lobby port 4434 in e2e; synthetic visibilitychange only
- Task 9: minor (deferred): wire.md says FETCH of status "returns no Object" — the hub answers DOES_NOT_EXIST; frontend.md "restarts only when the hash changes" should say "when the pin in use changes"
- Task 9: minor (deferred): Dockerfile / docker-compose.yml changes under server/** also trigger a Fly redeploy
- Ruling: final-review I1 (a lobby viewer can reopen sessions on one aux connection and hold the 4 lobby slots) is fixed now by closing the aux QUIC connection when its WebTransport session ends — the design promises the pool turns over — cost if wrong: an extra handshake per lobby fetch (already one per fetch)
- Ruling: parked (no second fix wave) — aux_conns doc does not say that ending a session closes the connection with H3_NO_ERROR so the close code/reason never reach the peer; wire.md 2.4 still says lobby closes carry 0x0/empty and no-such-room — cost if wrong: an integrator misreads the close reason on the lobby port (docs only)
- Ruling: parked — srvrun_aux.c comment "free its slot now" (freed after the closing period); hub-close path's single wt_on_session_close not pinned by a test; an aux connection that never opens a session holds a lobby slot until idle timeout — cost if wrong: a stale comment, a missing test, a slot held up to the idle timeout
