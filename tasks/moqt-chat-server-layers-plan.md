# moqt_chat server: layers — design and implementation plan

closed (2026-12-05), successor: none. All six tasks and the final fix wave
are on main (b599561db..71db2352c). Outcome and rulings are at the end.

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development.
> Progress is tracked in `.superpowers/sdd/moqt-chat-server-layers-plan/progress.md`.

**Goal:** Restructure `examples/moqt_chat/server/` into SDK-style layers
(one directory per concern, module-token prefixes, ports, one composition
root) with no behaviour, performance or quality regression.

**Spec:** this file's Design section (the user's request: "SDK のソースコード
のように層分割やデザインパターン的な思考を取り入れてがっつりリファクタリング。
パフォーマンスや品質を落とさず移行しきる").

## Design

### What is wrong today (2775 lines, flat directory)

- `chatroom_table` is a god struct: rooms, tombstones, pending sessions,
  NIP-98 replay cache and parse scratch, policy, clock, ports, counters and
  lobby publish state. `room.h` therefore pulls in `moqtrun.h`, `nip98.h`
  and `https.h` for every file.
- The domain calls upward: `chatroom_tick` calls `chatroom_pend_expire`.
- State is scattered in file statics and function statics (`g_hub`,
  `chat_rooms_tab`, `chat_rooms_nip05`, `chat_rooms_hub`, `g_sessions_*`,
  `g_goaway_uri`, `next_ms`, `sent`, `last_closed`).
- argv/env is read in six files (`wired_server.c`, `room_server.c`,
  `room_nip05_flags.c`, `room_lobby_flags.c`, `relay.c`, `access.c`).
- `relay.c` mixes session lifecycle, the step, GOAWAY and stats.
- Every symbol is `chatroom_*` / `chat_*` regardless of what it belongs to.

### Target layout (dependencies point downward only)

```
examples/moqt_chat/server/
  main.c        wired_main: parse the config, set the server up, run
  cli/          chatcfg_*   argv/env -> one typed chatcfg. The ONLY argv/env
                            readers; dies on bad input. Depends on the SDK only.
  srv/          chatsrv_*   composition root and SDK adapters. The ONLY layer
                            that names wired_moqt_hub / wired_srvrun_opt.
                            One `chatsrv` context owns hub, gate, nip05, stats.
  live/         chatlive_*  the staging ring behind send_uni2 (hot path)
  nip05/        chatnip05_* outbound NIP-05 HTTPS lookups; implements the
                            room's ask port, reports through chatroom_verdict
  gate/         admission and authorization use cases (MoQT control types,
                NIP-98); no hub, no argv
                  chatgate_*  the layer's context and tick
                  chatpend_*  CONNECT query, sessions before SETUP, session kinds
                  chatadmit_* the NIP-98 token at SETUP -> who -> decide/enter
                  chatauth_*  the three authorizers, the lobby track rule
                  chattap_*   the host's 30313 tap
  room/         chatroom_*  the domain: table, rules, seats and id claims,
                            lifecycle, tombstones, occupancy stats, reasons.
                            Ports out: close, ask, event. Includes SDK byte
                            /span primitives only (no moqtrun, nip98, https).
```

Allowed includes: `main -> cli, srv`; `srv -> cli (chatcfg.h), gate, nip05,
live, room`; `nip05 -> room`; `gate -> room`; `room`, `live`, `cli` -> SDK
only. Headers are included from the `examples/` root:
`#include "moqt_chat/server/room/chatroom.h"` (build flag `-Iexamples`).

### Patterns, and where each earns its place

- **Ports and adapters.** The domain already closes sessions and asks for
  NIP-05 through function pointers. They become one `chatroom_ports` table
  (`close`, `ask`, `event`, one `ctx`), like `wired_moqt_io`. `event`
  replaces the domain's direct `wired_log_str` (observer: the server logs
  it; tests leave it 0).
- **Composition root + context object.** `chatsrv` (one static instance,
  defined in `main.c`) owns everything; callbacks get it as `ctx`. No other
  file static or function static holds server state. Exception: the live
  ring in `live/`, because `send_uni2` has no ctx.
- **Parse once.** `chatcfg_parse(argc, argv, &cfg)`; nothing else sees argv.
- **God-struct split.** `chatroom_table` keeps rooms, tombstones, policy,
  clock, ports, tallies. `chatgate` embeds it and owns pending sessions,
  the NIP-98 replay cache, the nostr parse scratch, `public_url`, the
  per-tick verify budget. Lobby publish state moves to `chatsrv`.
- **Table-driven session kinds.** Room and lobby sessions differ in path
  test, timeout and timeout close; one const table in `chatpend` replaces
  the `p->lobby` branches.

Considered and rejected: a State-pattern transition table for the four
room states (three assignments today; a table adds indirection and no
check), an event bus for the step (four ordered calls are clearer), moving
the close-reason table and tallies out of the domain (the kick, refuse and
replace paths count differently; moving them risks the counters).

### Must not change

- Wire behaviour, close codes and reason tokens, log line formats (the e2e
  greps them), flag names, env names, error messages, flag-over-env order.
- Per-object and per-step work: no added indirection in `chatlive_send_uni2`,
  the tap's early track-name test, or the authorizers.
- Every check in `tests/app/chatroom_test.c` (355 CHECK-class lines, 65 test
  functions) survives, renamed or moved but never dropped.

## Global Constraints

- Builds and checks only through `nix develop -c just <recipe>` (4 cores,
  4 GB: no parallel builds). Never call clang/ninja/lizard directly.
- Implementers never `git add`/`commit`/`push`; never touch `tasks/`,
  `.superpowers/` (except their report file), `src/` unless the task says so.
- CCN <= 3, nesting <= 2, cognitive <= 4, Halstead limits, clang-format,
  clang-tidy (`just ccn`, `just halstead-check`, `just fmt-check`,
  `just lint`) hold for every example file.
- Unity build: `tests/run.c` is one TU, so every `static`, typedef and
  macro name must be globally unique. Grep `src/ tests/ examples/` before
  adding a name. A static helper carries its module token.
- libc-free: no standard headers.
- Move code with `git mv` semantics in mind (same content, new path) so
  history follows; do not rewrite function bodies unless the task says so.
- No compatibility shims or forwarding headers (`.claude/rules/no-compat.md`).
- Baseline (2026-12-04, commit b599561db):
  `size examples/moqt_chat/server/wired_server` = text 961401, data 9104,
  bss 402959448; file 1206240 bytes. text may not grow by more than 1%
  (9600 bytes); bss may not grow.
- Gate per task: `just test`, `just test-room` (if the recipe exists under
  that name; see justfile line 54), `just ninja`,
  `just ninja examples/moqt_chat/server/wired_server`, `just ccn`,
  `just halstead-check`, `just fmt-check`, `just lint`, `just view-check`,
  `just sh-check` when a script changed.

## Review Focus

1. A counter or log line that changes value or format (refused tallies,
   `moqt room:` / `moqt rooms:` / `moqt relay` lines).
2. Tick ordering: rooms due end before time moves; pending expiry; the
   verify budget reset.
3. A view that outlives its storage after state moves into `chatsrv`
   (`public_url`, `tap_prefix`, `wt_protocols`, the GOAWAY URI, CA PEM).
4. A test check dropped or weakened during the move.
5. A hot path that gained a pointer hop or a branch.

---

### Task 1: Directory skeleton and build plumbing

Move files, change nothing else but include paths and build globs.

**Files (git mv; contents unchanged except `#include` lines):**

| from | to |
|---|---|
| `wired_server.c` | `main.c` |
| `moqt_chat.h` | `srv/chatsrv.h` |
| `relay.c` | `srv/chatsrv_relay.c` |
| `room_server.c` | `srv/chatsrv_rooms.c` |
| `access.c` | `srv/chatsrv_origin.c` |
| `room_lobby_flags.c` | `cli/chatcfg_lobby.c` |
| `room_nip05_flags.c` | `cli/chatcfg_nip05.c` |
| `live.c` | `live/chatlive.c` |
| `room_nip05.c` | `nip05/chatnip05.c` |
| `room_pend.c` | `gate/chatpend.c` |
| `room_admit.c` | `gate/chatadmit.c` |
| `room_hooks.c` | `gate/chatauth.c` |
| `room_tap.c` | `gate/chattap.c` |
| `room_lobby.c`, `room_lobby.h` | `gate/chatlobby.c`, `gate/chatlobby.h` |
| `room.h` | `room/chatroom.h` |
| `room.c` | `room/chatroom.c` |
| `room_rules.c` | `room/chatroom_rules.c` |
| `room_enter.c` | `room/chatroom_enter.c` |
| `room_life.c` | `room/chatroom_life.c` |

- [ ] `scripts/gen_ninja.sh`: `ex_srcs` finds `*.c` recursively; the
  example binaries, the unity test, the san build, lint, cov and fuzz
  builds that compile example sources get `-Iexamples`.
- [ ] `justfile`: the `ccn` and `halstead-check` default globs also cover
  `examples/*/*/*/*.c` and `.h`; the lint `find` depth covers the new level.
- [ ] Every include of a moved header becomes
  `"moqt_chat/server/<dir>/<file>.h"`; `tests/app/chatroom_test.c` includes
  the moved `.c` files by their new paths.
- [ ] Update every path mention: `examples/moqt_chat/server.md`,
  `README.md`, `docs/`, `guide/`, `.github/workflows/`, `Dockerfile*`,
  `docker-compose.yml`, `scripts/vulnaudit`, `docs/security/vuln-ledger.md`,
  the file-list comment in `chatroom.h` (find them with
  `grep -rn 'room_[a-z0-9_]*\.[ch]\|wired_server\.c\|relay\.c\|live\.c\|access\.c\|moqt_chat\.h\|room\.h'`).
- [ ] Gate; then `size` the binary: text/data/bss identical to baseline
  (file moves only; a difference means something else changed).

### Task 2: `cli/` — parse the configuration once

**Produces:** `cli/chatcfg.h` with `typedef struct chatcfg` and
`void chatcfg_parse(int argc, char** argv, chatcfg* cfg);` (dies on bad
input with today's messages, byte for byte). `chatcfg` carries everything
the six files read today: the driver options (`wired_srvdriver_opt`),
observers (qlog, keylog, cc, cert and key paths), `--san-ipv4`,
`--public-url` (trimmed and validated), `--goaway-uri` (length-checked),
`WIRED_ALLOWED_ORIGINS`, `--lobby-port`, the three `--room-*` durations,
`--room-allow`, and the NIP-05 client options (CA, resolver, e2e pin,
timeout) as the `wired_https_opt` the lookups use.

- [ ] Move every `wired_cliargs_*` / `wired_envp_get` call under `cli/`
  (files `chatcfg.c`, `chatcfg_tls.c`, `chatcfg_room.c`, `chatcfg_nip05.c`,
  `chatcfg_lobby.c`; split further if Halstead file limits require).
  `grep -rn 'argc\|argv\|wired_cliargs\|wired_envp' examples/moqt_chat/server`
  must match only `main.c` (passing them to `chatcfg_parse`) and `cli/`.
- [ ] The rest takes typed values: e.g. `chat_rooms_setup(hub, const chatcfg*)`.
  `chatroom_public_url` (a pure validator) stays testable; move it where
  its test can still reach it.
- [ ] Defaults stay where the domain defines them (`chatroom_init`'s
  lifetimes): the config stores "unset" and the setup applies it, or the
  config is pre-filled from the same constants — no duplicated numbers.
- [ ] Existing flag tests keep passing; add a test for `chatcfg_parse` of
  one flag-over-env case if none exists.
- [ ] Gate; startup log lines unchanged (`moqt lobby: port N`, `moqt rooms: on`).

### Task 3: `srv/` — one context, no scattered statics

**Produces:** `srv/chatsrv.h`:

```c
typedef struct chatsrv chatsrv; /* hub, rooms, nip05, stats, goaway, lobby */
void chatsrv_init(chatsrv* v, const chatcfg* cfg);   /* hub + hooks + ports */
void chatsrv_callbacks(chatsrv* v, wired_srvrun_opt* run);
void chatsrv_log_final(const chatsrv* v);            /* shutdown stats line */
```

- [ ] `chatsrv` owns: `wired_moqt_hub hub`, the room table and NIP-05
  client (as they are after Task 2), the history cache arena, the tap
  prefix bytes, the wt_protocols buffer, session counters, the stats
  timer and "last closed", the GOAWAY URI and "sent" flag, the lobby wire
  buffer. `main.c` defines the single `static chatsrv`.
- [ ] Split `chatsrv_relay.c` by concern: `chatsrv_session.c` (open/close),
  `chatsrv_step.c` (the step), `chatsrv_goaway.c`, `chatsrv_stats.c`
  (both log lines), `chatsrv_lobby.c` (the publisher), `chatsrv_hub.c`
  (hub setup + hook table), `chatsrv_http.c` (the plain HTTP/3 answer),
  `chatsrv_origin.c`.
- [ ] Callbacks registered with `ctx = chatsrv*`, except the SDK's own
  `wired_moqt_on_*` handlers, which keep `&v->hub`.
- [ ] `grep -n '^static [a-z_0-9]* *[a-z_0-9]*\(\[.*\)\? *\(=.*\)\?;' -r
  examples/moqt_chat/server` shows only const tables, the `chatsrv` in
  `main.c` and the live ring. No `static` inside a function body holds
  state (const tables excepted).
- [ ] The step's order is unchanged: hub tick, room tick, lobby publish,
  NIP-05 poll, GOAWAY on shutdown, the 10 s stats.
- [ ] Gate; bss must not grow (the same buffers, now in one struct).

### Task 4: split the domain from the gate

**Produces:**

```c
/* room/chatroom.h */
typedef struct {
  void (*close)(void* ctx, wired_wt_session* s, u32 code, wired_span reason);
  void (*ask)(void* ctx, usz slot, u64 nonce, wired_span nip05, wired_span pubkey);
  /* create / live / leave / end, with today's tail text; 0 = silent */
  void (*event)(void* ctx, const chatroom* r, usz slot, const char* what, const char* tail);
  void* ctx;
} chatroom_ports;

/* gate/chatgate.h */
typedef struct {
  chatroom_table rooms;
  chatpend       pend[WIRED_MOQTRUN_MAX_SESSIONS];
  nip98_replay   replay;
  nostrev        ev;
  u8             buf[2 * CHATROOM_TOKEN_MAX];
  u8             pubhex[CHATROOM_HOST_LEN + 1];
  const char*    public_url;   /* views: public_url=caller */
  u32            verifies;
  u64            lobby_opened;
} chatgate;
void chatgate_init(chatgate* g);
void chatgate_tick(chatgate* g, u64 now_ms, u64 now_s);
```

- [ ] `chatroom_table` keeps: `room[]`, `gone[]`, `gone_next`, `allow`,
  the three durations, `now_ms`, `now_s`, `clock_ms`, `nonce_next`,
  `ports`, `refused[]` (the outcome tallies; `chatroom_refuse` stays).
  `chatroom.h` includes no `moqtrun.h`, `nip98.h`, `https.h`.
- [ ] `chatroom_tick` no longer calls pending expiry. `chatgate_tick` runs
  `chatroom_tick`, then pending expiry, then resets `verifies`. Before
  changing it, prove from the code that pending expiry does not observe
  whether `now_ms`/`now_s` were already advanced; if it does, keep the old
  order by splitting `chatroom_tick` in two.
- [ ] `chatroom_log` becomes the `event` port call; the server's adapter
  prints the identical line (`moqt room: <what> <id6> slot=<i> <tail>`).
  The `log` flag is gone (a 0 `event` is silent).
- [ ] The per-room `taps` budget stays in `chatroom` (a slot reused within
  one tick must start at 0); say so in its comment.
- [ ] Hub hooks get `ctx = chatgate*`; the room's ports get `ctx = chatsrv*`.
  The lobby's "changed" state (`lobby_open`, `lobby_people`, `lobby_sent`)
  moves into `chatsrv` with the publisher.
- [ ] `nip05/` reaches rooms only through `chatroom_awaits` /
  `chatroom_verdict`; the NIP-05 structs and constants leave `chatroom.h`
  for `nip05/chatnip05.h`.
- [ ] Tests: the fixture becomes a `chatgate` (rooms inside); every check
  survives. Count before and after:
  `grep -c 'CHECK\|EXPECT\|ASSERT' tests/app/chatroom_test.c` >= 355.
- [ ] Gate.

### Task 5: module tokens, session kinds, headers and tests per layer

- [ ] Rename by module (public and `static`): `gate/chatpend.c` ->
  `chatpend_*`, `chatadmit.c` -> `chatadmit_*`, `chatauth.c` -> `chatauth_*`,
  `chattap.c` -> `chattap_*`, `chatlobby.c` -> `chatlobby_*`, `nip05/` ->
  `chatnip05_*`, `live/` -> `chatlive_*`, `srv/` -> `chatsrv_*`, `cli/` ->
  `chatcfg_*`; `room/` keeps `chatroom_*`. Constants follow
  (`CHATPEND_SETUP_MS`, `CHATLOBBY_*`, `CHATNIP05_*`...). Grep for
  collisions first.
- [ ] Each layer has one public header naming only what other layers call,
  and `<stem>_impl.h` for helpers shared between that layer's own files.
  A function used by one file is `static` there.
- [ ] `chatpend`: one `static const` table of session kinds
  `{timeout_ms, timeout close}` indexed by the kind the path test
  returns; the `p->lobby` branches in expiry go through it. The lobby's
  admit bypass and subscribe rule read the kind, not a flag.
- [ ] Split `tests/app/chatroom_test.c` by layer into
  `chatroom_test.c` (room/), `chatgate_test.c` (gate/), `chatnip05_test.c`,
  `chatsrv_test.c` (srv/ + cli/), moving test functions verbatim; wire
  them in `tests/run.c` (include, include, call) and
  `scripts/shard_groups.py`. Total checks and test functions >= baseline.
- [ ] Gate, including the full single-TU `just test` (renames).

### Task 6: layering check, docs, proof of no regression

- [ ] `scripts/chat_layers.sh` (POSIX sh, shellcheck clean): fails when a
  file under `room/`, `live/`, `cli/` includes another server layer, when
  `gate/` or `nip05/` includes anything but `room/` (and itself), or when
  `argv`/`wired_cliargs`/`wired_envp` appears outside `main.c` and `cli/`,
  or `wired_moqt_hub`/`wired_srvrun_opt` outside `srv/` and `main.c`.
  `just chat-layers` runs it; CI (`ci.yml`, next to halstead-check) and
  `.claude/rules/build-and-verify.md`'s table list it.
- [ ] `examples/moqt_chat/server.md`: an "Architecture" section — the layer
  table, the dependency rule, the ports, where to add a flag / a rule / a
  hook. Fix every stale file name in `server.md`, `README.md`, `wire.md`,
  `e2e.md`, `docs/`, `guide/`.
- [ ] Proof: `size` vs. baseline (text within +1%, bss not larger); the
  full e2e suite (`examples/moqt_chat/justfile`'s e2e recipe) passes; the
  delivery numbers of the load scenario are recorded next to a run of the
  baseline commit.

## Outcome (2026-12-05)

- Layout as designed: `main.c`, `cli/`, `srv/`, `live/`, `nip05/`,
  `gate/`, `room/`; `just chat-layers` (CI) enforces the dependency rule.
- Size vs. b599561db: text 961865 (+464, +0.05%), data 9096 (-8),
  bss 402959432 (-16).
- Unit checks 355 -> 385+. e2e: 15 room/chat scenarios pass (s15 after
  the harness fix below).
- A/B load, base and new alternated, 3 runs each (4 clients, 50
  messages): 600/600 delivered both; latency p50 76/74/71 ms vs
  75/73/69 ms; p95 138/126/121 vs 130/131/125; the final relay line
  identical.
- Whole-change review: "yes with fixes", no Critical. Fixed: the
  layering script's holes, the `--room-*` validation, three small items.
- s15-image-send failed on main and on the pre-refactor binary: its
  liveness check counted the join card's short lobby WebTransport as a
  dropped session. Fixed in the e2e instrumentation (not a server bug).

## Rulings made without asking

1. Work on main, push per task. Cost if wrong: small commits on main.
2. Task 1 was reviewed by the coordinator reading the diff (pure moves).
3. The order of startup log lines changed (the NIP-05 roots line now
   precedes the certificate fingerprint); texts are identical and the
   readers match by pattern. When several flags are bad at once, which
   error is reported first may differ.
4. `nip05/` also calls the domain's event port, to keep the
   `moqt room: nip05 ...` line identical.
5. `server.md`'s Architecture section is in Japanese, like the file.
6. A `--room-*` value that is present but not a positive number now
   stops the server. Before the refactor only some such values did
   (`0`, and numbers that wrapped negative); `x` or `-5` silently used
   the default. Stricter than before, deliberately. Cost if wrong: a
   deployment passing a non-numeric `--room-*` no longer starts (the
   hosted server passes none).

## Recorded, not changed

- `chatsrv.lobby_port` / `allowed_origins` only carry config from init
  to callbacks; `main.c` writes `chatsrv.cert_store` before init.
- `chatpend_goaway_uri` takes the room table and is called only by srv;
  a few constants sit in `chatgate.h` although one file uses them.
- `cli/chatcfg_nip05.c` parses a port by hand next to
  `wired_cliargs_port`.
- Room tests advance time through `chatgate_tick` (the fixture owns a
  gate); the per-room tap budget and the tallies stay in the domain
  structs (decided in the design).
- srv's step, GOAWAY and stats code is covered by the smoke comparison
  and the e2e, not by unit tests (as before the refactor).
