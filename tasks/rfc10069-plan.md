closed (2026-12-29), successor: docs/features/rfc10069.md (requirements and their tests), docs/verification/interop.md 2.12 to 2.16 (runs), tasks/latency-ledger-2026-12-26.md (what was adopted). All tasks landed; the step boxes below were not ticked one by one.

# Multipath QUIC (RFC 10069) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Each task goes to a quic-coder agent, which edits files and never commits. The coordinator wires `tests/run.c`, runs the gate, updates the requirement ledger and commits.

**Goal:** Let one server connection use several network paths at the same time (RFC 10069), switched off by default, with no change on the wire until the client and the server both offer it.

**Architecture:** A small table maps each path ID to one of a fixed number of slots. Every piece of state that RFC 10069 makes per path (packet numbers, ACKs, loss recovery, congestion control, pacing, path MTU, connection IDs, address) becomes an array indexed by slot. Slot counts are fixed at compile time. The refactoring lands first with only slot 0 in use, then the protocol pieces, and a run can only ask for a second path after the last protocol piece is in.

**Tech Stack:** C with no libc (`-ffreestanding -nostdlib`), hosted unit tests in one translation unit (`tests/run.c`), the `just` recipes, Docker with picoquic as the independent client.

**Prerequisite:** the poll deadline work lands before Task 1. It gives `srvrun` one function per timer that returns when it is due: `srvrun_pto_at_ms`, `srvrun_loss_at_ms`, `srvrun_boot_pto_at_ms`, `srvrun_ack_at_ms`, `srvrun_pace_stream_at_ms`, `srvrun_pace_dg_at_ms`, and `srvrun_poll_timeout_ms` on top of them. This plan extends those functions. At the time of writing they are not committed.

**Spec:** `tasks/specs/rfc10069.txt` is the authority. Requirement IDs (10069-NNN) are defined in `docs/features/rfc10069.md`.

## Global Constraints

- The server never opens a path (RFC 10069 §3). No client role is added.
- `WIRED_PATH_SLOTS` is 4 by default and 1 in the room profile. The option is off by default.
- **Off means unchanged.** While the extension is not negotiated, every datagram the server sends is the same as before the task, and incoming 0x3e and 0x3eXX values are treated as they are today. Each task keeps `test_srvrun_mp_off_wire` (Task 2) green without touching its constant.
- `src/` includes only `common/` headers and other `src/` headers. No standard library headers.
- Per function: CCN <= 3, nesting <= 2, cognitive complexity <= 4, at most 7 parameters, at most 4 exits. Count the branches before writing.
- Every name is global across the repository because of the single translation unit. `grep -rn '<name>' src tests` before adding one. New prefixes in this plan: `mpath_`, `pnkey_`, `srvrun_mp_`, `srvrun_pth_`, `mpfr_`.
- Raw system calls and CPU-specific code stay in `src/common/arch/`.
- Tests use the production buffer sizes, by sharing the constant.
- A test that uses slot 1 or higher, and its call in `main`, stand inside `#if WIRED_PATH_SLOTS > 1`, because the room build has one slot.
- Loops over slots skip `MPATH_FREE` and `MPATH_IDLE` slots before they look at anything else. The new frames are looked for only when the kind mask of the payload (`framewalk_kinds`) has one of their bits.
- All new frames go only in 1-RTT packets.
- Transport parameter `initial_max_path_id` is `0x3e`, its value a varint of at most 2^32-1. Limits are inclusive: a value of 1 permits path IDs 0 and 1.
- Error codes: NO_ERROR `0x0`, APPLICATION_ABANDON_PATH `0x3e`, PATH_RESOURCE_LIMIT_REACHED `0x3e75`, PATH_UNSTABLE_OR_POOR `0x3e76`, NO_CID_AVAILABLE_FOR_PATH `0x3e77`.
- "3 PTO" for anything that covers the whole connection means three times the largest PTO of all paths.
- No compatibility shims. When a public API changes, `examples/` and `guide/` change in the same commit. Until Task 14 there is no public option, no example flag and no guide text for this feature: a run refuses every non-zero `max_paths`, except in a build made with the test switch of Task 4.

### Gate for every task

The coder measures only its own files, because other work may be in the tree:

```sh
just ccn <each file touched>
just ninja build/src/<path>.o      # each .c touched
```

The coordinator then wires new files into `tests/run.c` (production include, test include, call in `main`) and commits only if this passes:

```sh
if just test-fast 2>&1 | grep -q "all tests passed" \
   && just test-room 2>&1 | grep -q "all tests passed" \
   && just ninja >/dev/null 2>&1 && just ccn \
   && [ "$(find src -name '*.c' | wc -l)" = "$(find build/src -name '*.o' | wc -l)" ]; then
    git commit -m "<message given in the task>"
fi
```

`just test-room` is the build with one path slot. Before a push, also run `just test`, `just lint`, `just fmt-check`, `just halstead-check`, `just view-check`, `just fuzz-smoke`, `just docs` and `just features-check`.

A requirement box becomes `[x]` in the commit that adds its test. A requirement that changes bytes on the wire stays `[~]` until the independent proof named in the task has run.

## Review Focus

These inputs are legal or likely, and easy to get wrong. Each has a named test in the task shown.

1. **A slot is reused and its packet numbers start again at 0.** Data queued for resending still remembers "packet 5 of the old path". An ACK for packet 5 of the new path must not drop that data. (Task 13, `test_srvrun_mp_reuse_keeps_requeued`)
2. **The client abandons path 0 first.** Code that assumes "slot 0 is path 0" then sends on a dead path, or applies a plain ACK to the wrong numbers. (Task 13, `test_srvrun_mp_path0_gone`)
3. **A key update happens while one path is silent.** The silent path's next packet may still use the old keys, with a number above every number seen on that path. It must open, and must not count as a failed decryption or a second update. (Task 8, `test_srvloop_mp_ku_silent_path`)
4. **The client never answers PATH_ABANDON and keeps sending on that path.** The server must free the slot, must not reopen the path, and must not send a stateless reset: the client still accepts that path's reset tokens, so a reset ends the whole connection. (Task 13, `test_srvrun_mp_dead_ids_silent`)
5. **Two paths share the client address but use different server sockets.** Batched sending must not put both in one send call. (Task 12, `test_srvrun_mp_stage_splits_fd`)

---

## Design

### Slots and path IDs

The table lives in the new module `mpath`. It holds no addresses, sockets or timers other than a deadline, so it can be tested alone.

- Every path ID the server permits has a slot from the moment it is permitted. With an option of N paths, IDs 0 to N-1 take slots 0 to N-1.
- When a slot is freed, it is given to the next path ID (`local_max + 1`) and MAX_PATH_ID is raised by one. So open paths plus retained paths can never exceed N, however fast the client opens and abandons them.
- A path freed without the client's PATH_ABANDON leaves its issued connection IDs in a record of N paths. While the record is full, freed slots stay `MPATH_FREE` and the limit is not raised.
- A lookup has three results: a slot, "gone" (the ID was used and freed, so the frame is ignored) and "over" (above the limit, so PROTOCOL_VIOLATION).

| State | Meaning |
|---|---|
| `MPATH_FREE` | No path ID assigned (option smaller than the slot count, record full, or IDs exhausted) |
| `MPATH_IDLE` | Permitted, connection IDs issued, no packet seen |
| `MPATH_VALIDATING` | A packet arrived; the client's address is not validated |
| `MPATH_OPEN` | Validated and usable |
| `MPATH_RETAINED` | Abandoned; numbers and issued connection IDs kept until the deadline |

### Packet key

Packet numbers have 62 bits. A packet key is `pn | slot << 62`. Code that remembers sent packets (send sessions, kept frames, probes) stores keys, not numbers. For slot 0 the key equals the number, so nothing changes for a single path. Two bits limit the design to four slots, which a static assertion checks. Keys may be compared for equality or as a range inside one slot; an order comparison across slots is a bug.

The key with all bits set means "unknown, lost". No packet has it, because sending stops below packet number 2^62-1, and an ACK that names such a number is refused as an ACK of an unsent packet, so nothing can match it.

### Current receive slot and send slot

`wired_srvloop` gets two members: `rxp`, the slot of the datagram being processed, and `txp`, the slot the next packet leaves on. Functions that number, seal or acknowledge packets read these instead of taking a new parameter, so their signatures do not change.

`rxp` comes from the connection table lookup, before the step. `txp` has one rule per kind of packet:

| Packet | `txp` |
|---|---|
| Default, set at the start of each step and each timer tick by `srvrun_mp_tx_default`: ACK-only packets, control frames, resent control frames, CONNECTION_CLOSE | `rxp` if that slot is `MPATH_OPEN`, else the lowest open slot that is not skipped (Task 11), else the lowest open slot. A tick has no `rxp` |
| PATH_CHALLENGE and PATH_RESPONSE, with the PATH_ACK that goes with them | The slot they belong to |
| PTO probe, path MTU probe | The slot whose timer fired, or that is being probed |
| PATH_ABANDON | Another open slot; the slot itself only if there is none |
| Stream data and DATAGRAMs | The default until Task 14, then `srvrun_mp_pick` |

Code that sets `txp` for one packet puts the default back afterwards. The default never names a `MPATH_RETAINED` slot. If no slot is open, nothing is sent except the close described in Task 12.

The functions that seal and open packets take a `wired_server`, not a `wired_srvloop`, so they see neither the slots nor the path ID. `wired_server` therefore gets `rx_slot`, `rx_path_id`, `tx_slot` and `tx_path_id`, written from `path[rxp]` and `path[txp]` immediately before each open and each seal.

### Which state is per path

Every member of `srvrun_conn` and `wired_srvloop`, sorted. A member that does not appear is a mistake in this table; Tasks 6 and 7 compare it with the structures again before moving anything.

`wired_srvloop`:

| Members | Kept | Reason |
|---|---|---|
| `tx_pn`, `pn_skipped1`, `pn_skip_next`, `pn_skip_at` | per path | One number space per path |
| `app_rx_pn`, `app_rx_hi`, `app_rx_seen`, `np_hi`, `np_seen` | per path | They compare received numbers |
| `ack_recv`, `app_ack_policy` | per path | Duplicate window and delayed ACK of one number space |
| in `ackst`: `sent`, `largest`, `delay_raw`, `rx_gap`, `rx_ce`, `last_elicit_ms`, `probe_n`, `nonelicit_n`, `pto_count` | per path | Loss recovery and ACK state of one number space |
| in `ackst`: `ackd_pn1`, `ackd_largest`, `ackd_next`, `floor1` | per path, `ackd_pn1` holds keys | They belong to the path being acknowledged. The packet that carried the ACK may have left on another path, so `ackd_pn1` is 1 + its key |
| in `ackst`: `hs_ack_policy`, `ack_defer`, `idle_tx_ms`, `reconfirm_at_ms`, `reconfirm_n`, `rx_fresh` | per connection | Handshake space, one step, idle time, and data progress on any path |
| in `ackst`: `hs_done_pn1` | per connection, holds a key | One frame, sent on some path |
| `ack_lo`, `ack_hi`, `ack_n` | per path, as keys | One packet can acknowledge several paths |
| `ecn_ack_seen`, `ecn_ack_largest`, `ecn_ack_ect0`, `ecn_ack_ect1`, `ecn_ack_ce`, `ecn_ect0`, `ecn_ect1`, `ecn_ce` | per path | ECN is counted and validated per path |
| `cli_scid`, `cli_scid_len` | per path | The client's connection ID in use on the path |
| `step_np_new`, `drop_newer`, `rx_ecn`, `rx_wait_ms` | per connection | They describe the datagram being processed; they belong to `rxp` |
| `path_challenge_rx_data`, `path_challenge_rx_n`, `path_response_data`, `path_response_seen_flag` | per connection | The same; answered and matched on `rxp` in the same step |
| `ncid_rx`, `ncid_rx_n`, `retire_rx`, `retire_rx_n`, `ncid_malformed` | per connection | One step; replaced in Task 1, and reach the pool of the path named in the frame from Task 10 |
| `spare_cid`, `spare_cid_len`, `spare_cid_token`, `spare_cid_in_tp` | per connection | Input of the confirmation packet only; afterwards the issued IDs live in `srvrun_pth` |
| `hs_tx_pn`, `hs_rx_pn`, `hs_rx_hi`, `hs_rx_seen`, `hs_acked`, `hs_rx_elicit`, `rx_admitted`, `now_ms`, `hs_done_sent`, `ticket_sent`, `confirm_frames`, `confirm_frames_len` | per connection | Handshake space, clock and confirmation |
| `h3`, `h3peer`, `ctrl`, `ctrl_overflow`, `ctrl_settings_len`, `streams`, `wt_streams`, `wt_uni_streams`, `wt_uni_closed`, `wt_watch`, `wt_refused`, `wt_refused_n`, `wt_refused_overflow`, `wt_full`, `uni_typed`, `strays`, `closed_stream_id`, `closed_stream_seen`, `local_opened`, `pending_priority`, `qpack_stream_violation`, `peer_wt_initial`, `peer_max_field_section` | per connection | Streams and HTTP/3 do not belong to a path |
| `on_request`, `req_ctx`, `req`, `req_stream_id`, `got_request`, `req_closed`, `send_done`, `resp_external`, `done_slots`, `done_n`, `incomplete_slots`, `incomplete_n`, `malformed_slots`, `frame_unexpected_slots`, `frame_unexpected_n`, `reset_slots`, `reset_slotless_n`, `req_next_id`, `on_body`, `on_body_abort`, `req_frame_error`, `req_body_released`, `peer_resets`, `peer_reset_n`, `peer_reset_count` | per connection | Requests |
| `max_data_seen`, `max_data_seen_flag`, `max_stream_data_*`, `max_streams_uni_seen`, `max_streams_uni_seen_flag`, `streams_blocked_seen_flag`, `streams_blocked_uni_seen_flag`, `peer_stream_limit`, `rxacct`, `rxacct_done`, `rx_conn_bytes`, `rx_max_data`, `rxacct_grant_lost`, `flow_control_violation` | per connection | Flow control covers the connection |
| `rx_datagrams`, `rx_datagram_n`, `we_advertised_max_datagram`, `datagram_violation` | per connection | DATAGRAM frames do not name a path |
| `peer_closed`, `peer_close_code`, `transport_error`, `qlog_path`, `qlog_group` | per connection | Closing and logging |

`srvrun_conn`:

| Members | Kept | Reason |
|---|---|---|
| `peer`, `tx_fd` | per path | The address and the socket are the path |
| `path`, `pcid`, `rx_dcid` | per path | Validation, the client's IDs, and the last server ID the client used on the path |
| `cc`, `hs` (slow start exit), `ecn`, `ackstep` | per path | Congestion state |
| `rtt`, `srtt_ms`, `latest_rtt_ms`, `rtt_from_pn`, `largest_acked`, `loss_time_us` | per path | RTT and loss detection; `rtt_from_pn` and `largest_acked` are numbers of that path |
| `next_send_ms`, `pace_tokens`, `pace_refill_ms` | per path | The pacer follows the path's window and RTT |
| `pmtu`, `pmtu_probe_pn`, `pmtu_probe_size`, `pmtu_probe_sent_ms` | per path | Path MTU |
| `acct_inflight` | per path | Stream bytes in flight count against the path's window |
| `mig` (`cc_from_pn`, `scid`, `spare`, `next`) | per path | A cut-off in the path's numbers, and the sequence numbers of the IDs issued for it |
| `rst` | per connection, holds keys | A kept frame may be resent on any path |
| `resp`, `wtsend` | per connection, hold keys | A stream may use every path; each send session also keeps its in-flight bytes per slot |
| `scid` | per connection | The handshake's ID, used in long headers; its entry as an issued ID is in path 0's `srvrun_pth` |
| `s`, `l` | per connection | `l` as in the first table; in `s` the members named in Tasks 6 and 8 are per path |
| `acct_consumed`, `acct_retired`, `conn_credit`, `data_blocked`, `rx_max_data_advertised`, `stream_limit_advertised`, `uni_stream_limit_advertised`, `peer_uni_stream_limit`, `uni_blocked_sent_at`, `uni_blocked_seen`, `grant_retry_ms`, `grant_retries` | per connection | Flow control |
| `boot`, `boot_*`, `ini_next_pn`, `retry_odcid`, `retry_odcid_len`, `addr_validated`, `peer_at_onertt` | per connection | The handshake runs on path 0 only; its bytes in flight count in path 0's window |
| `ku_rotated_at_ms`, `ku_seen_gen` | per connection | One key phase for all paths |
| `last_ms`, `closing`, `closing_until_ms`, `closing_rx`, `close_pl`, `close_pln`, `goaway_id`, `goaway_sent`, `up`, `gen`, `load`, `cid_err`, `newtok_owed`, `replay` | per connection | Lifetime of the connection |
| `wt`, `wt1`, `wt1_active`, `wt_*`, `wtx`, `peer_reset_seen`, `dg_pending*`, `qenc_*`, `qdec_*`, `prio_order` | per connection | WebTransport, DATAGRAM queue, QPACK, priorities |
| `stat_*`, `metrics_emit_ms`, `qlog_slot`, `tables_dirty`, `aux` | per connection | Statistics and housekeeping; the RTT and window reported are those of the lowest open slot, bytes in flight are the sum |

A zeroed `srvrun_pth` is not a valid start: `pmtu_probe_pn` must be `SRVRUN_PMTU_NO_PROBE`, and the congestion controller, slow start exit and RTT have their own init functions. One function, `srvrun_pth_init`, does this for a new connection and for a reused slot.

### Memory

Computed from the present structure sizes, not measured. Task 7 records the real `sizeof` values.

| Per extra path | Bytes |
|---|---|
| Sent-packet records | 12,336 |
| Rest of the ACK and loss state | 256 |
| Connection IDs received from the client | 480 |
| Path validation state | 344 |
| Congestion control | 272 |
| Path MTU, slow start exit, ECN, RTT, ACK step | 232 |
| Address, duplicate window, ACK policy | 76 |
| Packet numbers, timers, pacer | 270 |
| Rest of the table above (`rx_dcid`, MTU probe, key update numbers, spin bit) | 120 |
| In-flight bytes per send session (81 x 8) | 648 |
| Connection IDs issued by the server | 65 |
| Connection table entry | 60 |
| Received ACK ranges for one step (32 x 16) | 512 |
| Kept frames waiting for an ACK (4 x 96) | 384 |
| Record of connection IDs of unanswered paths | 56 |
| **Total** | **about 16.1 KB** |

Four slots add about 58 KB to each connection: 48 KB for the three extra paths and, once per connection, 10 KB for the 4 extra requeue entries of its 81 send sessions. That is about 233 KB at the default 4 connections and 3.7 MB at 64. The room profile has one slot and stays at today's size, apart from the path table (under 100 bytes).

RFC 10069 §7.1 says resources SHOULD be allocated only after validation. Here the memory is static and exists from the start. The intent, that an unvalidated client cannot make the server spend resources, is met by the fixed slot count, by at most 2 validations at once and by the time limit on each.

### File structure

| File | Responsibility | Task |
|---|---|---|
| `src/transport/packet/frame/frame/mpfr.h`, `mpfr.c` | Codecs of the multipath frames except the ACK body | 2 |
| `src/transport/packet/frame/frame/mpfr_ack.c` | PATH_ACK codec, on top of `ack_encode` / `ack_decode` | 2 |
| `src/common/profile/path_slots.h` | `WIRED_PATH_SLOTS` | 4 |
| `src/transport/conn/path/mpath/mpath.h`, `mpath.c` | Path ID table, limits, status sequence numbers | 5 |
| `src/transport/conn/path/mpath/pnkey.h` | Packet key helpers, `static inline` | 6 |
| `src/app/http3/server/srvloop/srvloop_path.h` | Per-path part of `wired_srvloop` | 6 |
| `src/app/http3/server/srvrun/srvrun_impl_mp.h` | Per-path part of `srvrun_conn` and `srvrun_mp_*` prototypes | 7 |
| `src/app/http3/server/srvloop/dispatch_mp.c` | Reads the multipath frames of a payload | 9, 10, 13, 14 |
| `src/app/http3/server/srvrun/srvrun_mp_cid.c` | Connection IDs per path, MAX_PATH_ID, blocked frames | 10 |
| `src/app/http3/server/srvrun/srvrun_mp_open.c` | Accepting and validating a new path | 12 |
| `src/app/http3/server/srvrun/srvrun_mp_abandon.c` | Abandoning, keeping and freeing a path | 12, 13 |
| `src/app/http3/server/srvrun/srvrun_mp_pick.c` | Choosing the path for the next packet, path status | 14 |

Test files follow the same names under `tests/transport/` and `tests/app/` with the suffix `_test.c`. `srvrun` files are changing at the moment, so this plan names functions there, not lines. Find each with `grep -rn '<function>(' src/app/http3/server`.

### Order of the tasks

```mermaid
flowchart LR
  T1[1 CID burst fix] --> T2[2 frames]
  T2 --> T3[3 nonce] --> T4[4 parameter] --> T5[5 table]
  T5 --> T6[6 srvloop state] --> T7[7 srvrun state]
  T7 --> T8[8 key update] --> T9[9 PATH_ACK] --> T10[10 CIDs]
  T10 --> T11[11 recovery] --> T12[12 new path] --> T13[13 abandon]
  T13 --> T14[14 enable] --> T15[15 hardening] --> T16[16 AF_XDP]
  T16 -. separate stage .-> T17[17 schedulers]
```

Tasks run one after another; most touch the same `srvrun` structures. A compile-time constant, `SRVRUN_PATHS_READY`, holds the largest `max_paths` a run may ask for: 0 from Task 4, `WIRED_PATH_SLOTS` only in Task 14. In between, only a build with the test switch may use 1. Key update over all paths (Task 8) is therefore in place before a second path can exist outside a unit test.

---

### Task 1: Apply every NEW_CONNECTION_ID and RETIRE_CONNECTION_ID of a step

This is a bug today, independent of multipath. A step keeps at most `WIRED_SRVLOOP_NCID_RX` (4) frames of each type and drops the rest without an error, although the packet is acknowledged, so the client never sends them again.

**Files:**
- Modify: `src/app/http3/server/srvloop/srvloop_wt.h:30` (the limit), `:841` (`ncid_rx`), `:851` (`retire_rx`)
- Modify: `src/app/http3/server/srvloop/dispatch_ncid.c:48` (`gather_one_ncid`), `:76` (`gather_one_retire`)
- Modify: `src/app/http3/server/srvloop/srvloop_step_reset.c`, `src/app/http3/server/srvloop/srvloop_init.c`
- Modify: `src/app/http3/server/srvrun/srvrun_dcid.c` (`srvrun_path_take_cids`), `src/app/http3/server/srvrun/srvrun_own_cid.c` (`srvrun_path_take_retires`), `src/app/http3/server/srvrun/srvrun_live.c` (`srvrun_live_prepare`), `src/app/http3/server/srvrun/srvrun_reconfirm.c` (`srvrun_path_step`)
- Test: `tests/app/srvloop_test.c`, `tests/app/srvrun_test.c`

**Interfaces:**
- Consumes: `int peercid_add(peercid* p, const ncid_frame* f)`.
- Produces, replacing `ncid_rx`, `ncid_rx_n`, `retire_rx` and `retire_rx_n` in `wired_srvloop`:
  - `peercid* pcid;` set by the owner when a connection slot is opened; null means the frames are checked and dropped (tests without an owner). Task 10 replaces it by one pool per slot, chosen by the path the frame names
  - `int ncid_err;` the first non-zero result of `peercid_add` in the step
  - `u8 ncid_seen;` 1 when any arrived in the step
  - `u64 own_seq[WIRED_SRVLOOP_OWN_CIDS]; u8 own_n;` the server's live sequence numbers, written by the owner before the step (`WIRED_SRVLOOP_OWN_CIDS` is 3, the three IDs of a connection table entry)
  - `u8 retire_hit;` bit i set when `own_seq[i]` was retired in the step
  - `u64 retire_hi; u8 retire_seen;` the highest sequence number named, for the "never issued" check

**RFC:** RFC 9000 §5.1.1, §5.1.2, §19.15, §19.16. **Requirements:** none of RFC 10069.

- [ ] **Step 1: Write the failing tests**

  One payload with seven NEW_CONNECTION_ID frames, each `18 <seq> <retire prior to> 08 <8 bytes of seq> <16 bytes of seq>`: sequences 1, 2, 3 with Retire Prior To 0, then 4, 5, 6, 7 with Retire Prior To 4. This is legal with an active_connection_id_limit of 4.

  - `test_srvrun_ncid_burst`: after the step, `peercid_take_retire` has produced 0, 1, 2, 3 (four RETIRE_CONNECTION_ID frames sent), and the pool holds 4, 5, 6 and 7. `sr_close_code` reports no close.
  - `test_srvrun_ncid_burst_dup`: sequence 1 sent six times, then sequence 2: both are in the pool, no close.
  - `test_srvrun_ncid_first_step`: NEW_CONNECTION_ID with sequence 1 in the datagram of the first live step: the pool holds the handshake's ID and sequence 1 after the step.
  - `test_srvrun_ncid_burst_over`: sequences 1, 1, 1, 2, 3, 4, all with Retire Prior To 0: closed with CONNECTION_ID_LIMIT_ERROR (0x9), because 0 to 4 are five active IDs. Today only the first four frames are kept (1, 1, 1, 2) and nothing happens.
  - `test_srvrun_retire_burst`: six RETIRE_CONNECTION_ID frames in one payload, `19 01` five times and then `19 02`, after the server has issued 1 and 2: both are replaced.
  - `test_srvrun_retire_burst_unissued`: `19 01` four times and then `19 3f`: closed with PROTOCOL_VIOLATION (0xa).

- [ ] **Step 2: Run `just test-fast`.** Expected: the new tests fail on their assertions, except `test_srvrun_ncid_first_step`, which passes today and guards Step 3.
- [ ] **Step 3: Implement.** First move the call of `srvrun_path_seed` from `srvrun_path_step` to `srvrun_live_prepare`, before the step. It clears the pool (`peercid_init`), so running it after the step would wipe IDs that the packet's ACK has already confirmed. It needs no arrival address. Then `gather_one_ncid` calls `peercid_add` at once and keeps the first error. `gather_one_retire` updates `retire_hi` and `retire_hit`. `srvrun_path_take_cids` keeps its call to `srvrun_path_move` with the send path taken before the step, because the pool now changes during the step. Delete the define at `srvloop_wt.h:30`.
- [ ] **Step 4: Update** `test_srvloop_ncid_latched` and `test_srvloop_ncid_malformed` to the new members, keeping what they check.
- [ ] **Step 5: Gate, commit** `fix(srvrun): apply every connection ID frame of a step (RFC 9000 19.15)`

**Independent proof:** the interop runner's `rebind-port`, `rebind-addr` and `connectionmigration` cases stay as they were with the picoquic, ngtcp2 and quic-go clients.

---

### Task 2: Frame codecs, frame kinds and table sizes

**Files:**
- Create: `src/transport/packet/frame/frame/mpfr.h`, `mpfr.c`, `mpfr_ack.c`
- Modify: `src/transport/packet/frame/frame/dispatch.h`, `dispatch.c` (`frame_classify`), `permit.c`
- Modify: `src/transport/packet/frame/pipeline/framewalk.c`, `framewalk.h`
- Modify: `src/app/http3/server/srvloop/srvloop_validate.c:41` and `:58`, `src/app/http3/server/srvloop/srvloop_rxacct_frame.c:150`
- Modify: `src/transport/qmux/frame/qxfr.c:40`, `src/transport/qmux/conn/qxconn.c`
- Modify: `fuzz/fuzz_frames.c` (it includes each codec by name)
- Test: `tests/transport/mpfr_test.c`, `tests/transport/framewalk_test.c`, `tests/transport/qxfr_test.c`, `tests/app/srvrun_mp_test.c`

**Interfaces:**
- Consumes: `ack_encode`, `ack_decode`, `ack_frame`, `ncid_frame`, `ncid_check`.
- Produces, in `mpfr.h`. Encoders return the bytes written, 0 if they do not fit; decoders return the bytes read, 0 if malformed:

```c
#define MPFR_PATH_ACK 0x3e
#define MPFR_PATH_ACK_ECN 0x3f
#define MPFR_PATH_ABANDON 0x3e75
#define MPFR_PATH_STATUS_BACKUP 0x3e76
#define MPFR_PATH_STATUS_AVAILABLE 0x3e77
#define MPFR_PATH_NEW_CONNECTION_ID 0x3e78
#define MPFR_PATH_RETIRE_CONNECTION_ID 0x3e79
#define MPFR_MAX_PATH_ID 0x3e7a
#define MPFR_PATHS_BLOCKED 0x3e7b
#define MPFR_PATH_CIDS_BLOCKED 0x3e7c

/* Every frame that is a type and one or two varints. v[1] is 0 for the
 * one-value types. */
typedef struct { u64 type; u64 v[2]; } mpfr_pair;
usz mpfr_pair_encode(u8* out, usz cap, const mpfr_pair* f);
usz mpfr_pair_decode(const u8* p, usz n, mpfr_pair* f);
usz mpfr_ncid_encode(u8* out, usz cap, u64 path_id, const ncid_frame* f);
usz mpfr_ncid_decode(const u8* p, usz n, u64* path_id, ncid_frame* f);
usz mpfr_ack_encode(u8* out, usz cap, u64 path_id, const ack_frame* f);
usz mpfr_ack_decode(const u8* p, usz n, u64* path_id, ack_frame* f);
```

  - Nine kinds after `FK_RESET_STREAM_AT`, in this order: `FK_PATH_ACK` (both types), `FK_PATH_ABANDON`, `FK_PATH_STATUS_BACKUP`, `FK_PATH_STATUS_AVAILABLE`, `FK_PATH_NEW_CONNECTION_ID`, `FK_PATH_RETIRE_CONNECTION_ID`, `FK_MAX_PATH_ID`, `FK_PATHS_BLOCKED`, `FK_PATH_CIDS_BLOCKED`. `FK_KIND_COUNT` goes from 23 to 32.
  - `u8 mp_on;` in `wired_srvloop`, 0 for every connection until Task 4.

**RFC:** §4, §4.1 to §4.7. **Requirements:** 10069-069, 10069-070, 10069-075, 10069-076, 10069-081, 10069-086, 10069-089, 10069-092, 10069-097, 10069-098, 10069-102, 10069-123, 10069-124

- [ ] **Step 1: Record today's traffic before changing anything.** Add `test_srvrun_mp_off_wire` to `tests/app/srvrun_mp_test.c`. It drives the `sr_sl_fixture` connection through: handshake confirmation, one GET with a 4,000-byte body, an ACK, the loss of one packet and its resend, a PING, an address change with its PATH_CHALLENGE round trip, and a close. It opens each datagram the server sends with the client keys, and feeds the SHA-256 of all payloads in order. Random fields (issued connection IDs, reset tokens, challenge data, address tokens) are set to zero first, and packets are identified by position, because the server skips packet numbers at random. Record the digest from the commit before this task as `MP_OFF_WIRE_SHA256`. Run it 100 times to show it is stable.
- [ ] **Step 2: Size the tables first, with no new kind.** `SRVLOOP_HAS_COUNT`, `SRVLOOP_STREAM_DIR` and `RXACCT_BY_KIND` are indexed by frame kind but sized `FK_RESET_STREAM_AT + 1` with no check, so a new kind would read past their end. Size all three `[FK_KIND_COUNT]`. Do the same for `on[]` in `qxfr_kind_class`. Kind masks stay `u32`: 32 kinds fill it exactly. Add next to the masks in `framewalk.c`:

```c
_Static_assert(FK_KIND_COUNT <= 32, "a kind mask is a u32");
```

  Run the gate and commit this step alone: `refactor(frame): size every kind table by FK_KIND_COUNT`

- [ ] **Step 3: Write the failing codec tests** in `mpfr_test.c`. Each checks encode, decode, and that every shorter prefix is rejected:

| Frame | Bytes |
|---|---|
| PATH_ACK path 3, largest 54321, delay 0, 1 extra range, first range 2, gap 1, length 3 | `3e 03 80 00 d4 31 00 01 02 01 03` |
| PATH_ACK with ECN, path 1, largest 10, delay 5, first range 10, counts 11, 0, 2 | `3f 01 0a 05 00 0a 0b 00 02` |
| PATH_ABANDON path 0, NO_ERROR | `7e 75 00 00` |
| PATH_ABANDON path 1, PATH_UNSTABLE_OR_POOR | `7e 75 01 7e 76` |
| PATH_STATUS_BACKUP path 2, sequence 5 | `7e 76 02 05` |
| PATH_STATUS_AVAILABLE path 2, sequence 6 | `7e 77 02 06` |
| PATH_NEW_CONNECTION_ID path 1, sequence 0, Retire Prior To 0, length 8 | `7e 78 01 00 00 08`, `a0` to `a7`, `b0` to `bf` (30 bytes) |
| PATH_RETIRE_CONNECTION_ID path 1, sequence 0 | `7e 79 01 00` |
| MAX_PATH_ID 2 | `7e 7a 02` |
| MAX_PATH_ID 2^32-1 | `7e 7a c0 00 00 00 ff ff ff ff` |
| PATHS_BLOCKED 2 | `7e 7b 02` |
| PATH_CIDS_BLOCKED path 1, next sequence 2 | `7e 7c 01 02` |

  Malformed: connection ID length 0 and 21; a first range larger than the largest acknowledged (`3e 00 01 00 00 02`); a range count larger than the bytes left (`3e 00 05 00 3f 00`).

- [ ] **Step 4: Write the failing behaviour tests.**
  - `test_srvloop_mp_off_unknown`: with `mp_on` 0, each frame above in a 1-RTT packet closes with FRAME_ENCODING_ERROR (0x7), as today.
  - `test_srvloop_mp_on_level`: with the extension negotiated, each frame in an Initial or Handshake packet closes with PROTOCOL_VIOLATION, also before the handshake completes. `mp_on` of `wired_srvloop` is still 0 then, so the check for these packets takes the negotiated state as its own argument; Task 4 passes the flag of `sdrv`.
  - `test_framewalk_mp_eliciting`: PATH_ACK is not ack-eliciting; the other eight kinds are.
  - `test_framewalk_mp_probing`: a packet with only PATH_CHALLENGE and PATH_NEW_CONNECTION_ID is a probe; any other new kind makes it non-probing.
  - `test_qxfr_mp_unknown`: in QMux each new type keeps the unknown-type verdict and error it has today.
- [ ] **Step 5: Run `just test-fast`.** Expected: `mpfr_*` undeclared.
- [ ] **Step 6: Implement.** The 0x3eXX types do not fit the direct index in `KIND_OF`; classify them by a range check on `0x3e75` to `0x3e7c` and a second small table. `mpfr_ack_encode` writes the type and path ID, then the body `ack_encode` produces without its own type byte. When `mp_on` is 0, the payload check treats the nine kinds as `FK_UNKNOWN`. In QMux give all nine the `QXFR_UNKNOWN` verdict and the `qxconn_rx_bad` handler, and update the static assertions in both files to name `FK_PATH_CIDS_BLOCKED`.
- [ ] **Step 7: Gate, commit** `feat(frame): multipath frame codecs (RFC 10069 4)`

**Independent proof:** the bytes above were produced by a separate Python program written from the RFC's figures, not by this code. Real picoquic packets follow in Tasks 10 and 15.

---

### Task 3: Path ID in the AEAD nonce

**Files:**
- Modify: `src/transport/packet/protect/protect_suite/aead_suite.h`, `aead_suite.c:9` (`suite_nonce`)
- Modify: the four places that build an `aead_suite_op`: `protect.c` (line 96), `vpn_open.c` (line 99), and in `hspkt` `unprotect.c` (`aead_open_suite`) and `onertt.c` (`onertt_seal_suite`)
- Modify every initializer of the three structures, writing the 0 out. The build uses `-Wextra -Werror`, which rejects an initializer that leaves the new member out:
  - in `src/app/http3/server/`: `srvloop/send.c`, `srvloop/recv_onertt.c`, `srvrun/srvrun_closing.c`; and `src/transport/stream/data/appdata/app_send.c`
  - in `tests/transport/`: `aead_suite_test.c`, `onertt_test.c`; in `tests/tls/`: `xkeys_test.c`, `srvcauth_test.c`; in `tests/app/`: `srvloop_test.c`, `srvrun_test.c`, `h3_loopback_test.c`, `srvthreads_datagram_test.c`
- Test: `tests/transport/aead_suite_test.c`, `tests/transport/onertt_test.c`

**Interfaces:**
- Produces: a last member `u32 path_id;` in `aead_suite_op`, `hspkt_onertt_desc` and `hspkt_onertt_open_desc`. Task 6 fills it with the real path ID. `suite_nonce(const u8* iv, u32 path_id, u64 pn, u8 nonce[12])`.

**RFC:** §2.4. **Requirements:** 10069-019, 10069-020

- [ ] **Step 1: Write the failing tests**
  - `test_aead_suite_mp_nonce` (RFC 10069 Figure 3): IV `6b26114b9cba2b63a9e8dd4f`, path 3, packet number 54321 gives nonce `6b2611489cba2b63a9e8097e`. `suite_nonce` is `static`, and the single translation unit makes it callable here.
  - `test_onertt_mp_seal`: the keys, header and payload of RFC 9001 Appendix A.5 (packet number 654360564, payload `01`), sealed on several paths and opened again:

| Path | Protected packet |
|---|---|
| 0 | `4cfe4189655e5cd55c41f69080575d7999c25a5bfb` (the RFC 9001 value) |
| 1 | `50b3b597fd625181f437d28926c29c961ca448bc88` |
| 3 | `4b12ceaccc28ac6be04d623997f23ee26485ba3432` |

  - `test_onertt_mp_wrong_path`: the path 1 packet does not open with path ID 0 or 3.
- [ ] **Step 2: Run `just test-fast`.** Expected: no member `path_id`.
- [ ] **Step 3: Implement.** XOR the path ID, big-endian, into nonce bytes 0 to 3. Packet number bytes stay as they are, since the two bits between them are 0 for any legal number.
- [ ] **Step 4: Check the speed.** Run the repository's existing packet protection benchmark before and after. The path ID adds four XORs; a difference above noise is a bug.
- [ ] **Step 5: Gate, commit** `feat(protect): path ID in the 1-RTT nonce (RFC 10069 2.4)`

**Independent proof:** the RFC's own nonce, and the path 1 and path 3 packets. A separate Python ChaCha20-Poly1305, which also reproduces the published path 0 packet, computed those two.

---

### Task 4: Transport parameter, option and negotiation

**Files:**
- Create: `src/common/profile/path_slots.h`
- Modify: `src/common/profile/moqt_room.h`
- Modify: `src/tls/ext/tparam/tparam.h`, `src/tls/ext/stp/server_tp.h`, `server_tp.c`
- Modify: `src/tls/handshake/core/sdrv/sdrv_ch_tp.c`, and `sdrv_impl.h` in the same directory
- Modify: `src/app/http3/server/srvboot/srvboot.h`, `srvboot.c` (`srvboot_set_limits`), `scripts/just/flags.sh`, `srvrun_pin.c` (`srvrun_start_ok`)
- Modify: `src/app/http3/server/srvloop/srvloop_validate.c` (the level check of Task 2)
- Test: `tests/tls/server_tp_test.c`, `tests/app/srvrun_mp_test.c`

**Interfaces:**
- Produces:
  - `WIRED_PATH_SLOTS`: 4, or 1 with `WIRED_PROFILE_MOQT_ROOM`; can be overridden; asserted to be 1 to 4
  - `u32 max_paths;` in `wired_srvboot_id`: 0 is off; N permits path IDs 0 to N-1. Its comment says "reserved, leave 0" until Task 14, and a run refuses anything else
  - `u32 max_paths;` in `stp_limits`: 0 omits the parameter
  - in `sdrv`: `u8 mp_on; u64 peer_max_path_id;`
  - `int sdrv_ch_check_max_path_id(sdrv* s, const u8* ch_msg, usz ch_len);` listed after `sdrv_ch_check_iscid`
  - in `srvrun_impl_cfg.h`: `WIRED_TEST_MAX_PATHS`, 0 unless the build sets it, and `#define SRVRUN_PATHS_READY WIRED_TEST_MAX_PATHS`. A run whose `max_paths` is 0 takes `WIRED_TEST_MAX_PATHS` instead. `TEST_MAX_PATHS=1 just ninja ...` sets it through `scripts/just/flags.sh`, in the way `CONNTABLE_CAP` is set today. This is only for the picoquic run before Task 14, which removes it

**RFC:** §2, §2.1. **Requirements:** 10069-001, 10069-002, 10069-003, 10069-004, 10069-005, 10069-008, 10069-009, 10069-010, 10069-011

- [ ] **Step 1: Write the failing tests**
  - `test_stp_mp_param`: `max_paths` 1 emits `3e 01 00`; 4 emits `3e 01 03`; 0 emits nothing and leaves every byte of the block as before.
  - `test_sdrv_mp_param`: with the option on, client bytes `3e 08 c0 00 00 00 ff ff ff ff` are accepted; `3e 08 c0 00 00 01 00 00 00 00` ends the handshake with TRANSPORT_PARAMETER_ERROR (0x8).
  - `test_sdrv_mp_empty_cid`: a client that offers the parameter with a zero-length source connection ID is closed with PROTOCOL_VIOLATION.
  - `test_sdrv_mp_off_ignored`: with the option off, both bad cases above are ignored like any unknown parameter.
  - `test_sdrv_mp_not_offered`: with the option on and no client parameter, the server's block has no 0x3e and `mp_on` is 0.
  - `test_srvrun_mp_gate`: a run with `max_paths` above `SRVRUN_PATHS_READY` or above `WIRED_PATH_SLOTS` is refused, and so are any non-zero `max_paths` with `scid_len` 0 and more than one path over AF_XDP. Task 16 lifts the last one.
  - `test_stp_mp_not_remembered`: `stp_remembered` returns the same seven values with `max_paths` 4 as with 0.
  - `test_aead_suite_mp_iv12`: every cipher suite the server can select has a 12-byte nonce, so the short-nonce error of §2.1 cannot arise.
- [ ] **Step 2: Run `just test-fast`.** Expected: undeclared `max_paths`.
- [ ] **Step 3: Implement.** The server answers with the parameter only when the client sent it. The checks run only when the option is on, so do not add an unconditional row to the range table in `tpcheck.c`. `mp_on` is copied to `wired_srvloop.mp_on` when the handshake completes; the level check for Initial and Handshake packets reads the flag in `sdrv`, which is set as soon as the ClientHello is parsed. Extend `test_srvloop_mp_on_level` with a real handshake: a PATH_ABANDON in the client's Handshake packet with Finished closes with PROTOCOL_VIOLATION.
- [ ] **Step 4: Gate, commit** `feat(tls): negotiate initial_max_path_id (RFC 10069 2.1)`

**Independent proof:** waits for Task 10, the first point at which a test build may enable the option.

---

### Task 5: The path table

**Files:**
- Create: `src/transport/conn/path/mpath/mpath.h`, `mpath.c`
- Test: `tests/transport/mpath_test.c`

**Interfaces:**
- Consumes: `WIRED_PATH_SLOTS`.
- Produces:

```c
#define MPATH_ID_MAX 0xffffffffull
#define MPATH_GONE (-1) /* used and finished: ignore the frame */
#define MPATH_OVER (-2) /* above our limit: PROTOCOL_VIOLATION */

typedef struct {
  u32 id;
  u8  st;           /* MPATH_FREE ... MPATH_RETAINED */
  u8  abandon_tx;   /* our PATH_ABANDON was sent */
  u8  abandon_rx;   /* the client's was received */
  u8  peer_backup;  /* what the client says about this path */
  u8  local_backup; /* what we say about it */
  u64 peer_status_next; /* lowest status sequence number still accepted */
  u64 local_status_seq; /* next one to send */
  u64 free_at_ms;       /* MPATH_RETAINED only */
} mpath_slot;

typedef struct {
  mpath_slot slot[WIRED_PATH_SLOTS];
  u64 local_max;    /* largest path ID we permit */
  u64 peer_initial; /* the client's transport parameter */
  u64 peer_max;     /* its largest MAX_PATH_ID so far */
  u8  n;            /* slots in use: max_paths */
} mpath;

void mpath_init(mpath* m, u32 max_paths, u64 peer_initial);
int  mpath_find(const mpath* m, u64 path_id); /* slot, GONE or OVER */
u64  mpath_limit(const mpath* m);             /* min(local_max, peer_max) */
int  mpath_peer_max(mpath* m, u64 v);         /* 0 = PROTOCOL_VIOLATION */
int  mpath_peer_status(mpath* m, int slot, u64 seq, int backup); /* 1 = applied */
u64  mpath_local_status(mpath* m, int slot, int backup); /* sequence to send */
void mpath_retain(mpath* m, int slot, u64 free_at_ms);
void mpath_free(mpath* m, int slot);
int  mpath_raise(mpath* m); /* give one free slot the next ID; 1 = raised */
int  mpath_count(const mpath* m, u8 st);
```

**RFC:** §2.1, §3.3, §3.4, §4, §4.3, §4.6, §7.1. **Requirements:** 10069-006, 10069-007, 10069-052, 10069-062, 10069-071, 10069-072, 10069-082, 10069-083, 10069-084, 10069-093, 10069-095, 10069-120, 10069-136

- [ ] **Step 1: Write the failing tests**
  - `test_mpath_init`: `max_paths` 4 and client value 1: slots 0 to 3 hold IDs 0 to 3, slot 0 is `MPATH_OPEN`, `mpath_limit` is 1. Client value 0: `mpath_limit` is 0.
  - `test_mpath_find`: ID 3 is slot 3; ID 4 is `MPATH_OVER`; after freeing slot 1, ID 1 is `MPATH_GONE` and ID 4 is still `MPATH_OVER`; after `mpath_raise`, ID 4 is slot 1.
  - `test_mpath_peer_max`: with initial 2: 1 is refused, 2 is accepted and changes nothing, 5 raises, 4 is then accepted and ignored, 2^32 is refused.
  - `test_mpath_status`: sequence 0 applies; 0 again is ignored; 7 applies; 6 is ignored; sequences on another path are independent; an `MPATH_IDLE` path accepts a status; one local counter covers both frame types and gives 0, 1, 2.
  - `test_mpath_churn`: open, free and raise 1,000 times in turn: open plus retained never exceeds 4, `local_max` ends at 1003, no ID appears twice.
  - `test_mpath_last_id`: at `local_max` 2^32-1, `mpath_raise` returns 0 and the freed slot stays `MPATH_FREE`. With `max_paths` 2, slots 2 and 3 never get an ID.
- [ ] **Step 2: Run `just test-fast`.** Expected: `mpath.h` not found.
- [ ] **Step 3: Implement** as described under "Slots and path IDs". `mpath_find` compares with `local_max` first and then scans.
- [ ] **Step 4: Gate, commit** `feat(mpath): path ID table (RFC 10069 3)`

**Independent proof:** the limits and examples of §2.1 and §4.6. Nothing here reaches the wire yet.

---

### Task 6: Per-path state in the receive loop, and packet keys

A refactoring. Only slot 0 is used, and no behaviour changes.

**Files:**
- Create: `src/app/http3/server/srvloop/srvloop_path.h`, `src/transport/conn/path/mpath/pnkey.h`
- Modify: `src/app/http3/server/srvloop/srvloop_wt.h` and the `srvloop` files that use the moved members
- Modify: `src/app/http3/server/srvloop/send.c`, `recv_onertt.c`, `srvloop_sent.c`, `srvloop_note.c`; `src/tls/handshake/roles/server/server.h`, `server.c`; `srvrun_path_chal.c`, `srvrun_http.c` (spin bit)
- Modify: `srvrun_sess.c` (`srvrun_sess_log_room`), `srvrun_pump.c` (`srvrun_has_requeued`), `srvrun_impl_protos3b.h` (`srvrun_wtsend_has_work`)
- Modify: `src/app/http3/server/sendsess/sendsess.h` and its `.c` files
- Test: `tests/transport/mpath_test.c`, `tests/app/srvloop_test.c`, the send session tests

**Interfaces:**
- Produces:

```c
static inline u64 pnkey_of(int slot, u64 pn); /* pn | (u64)slot << 62 */
static inline int pnkey_slot(u64 key);
static inline u64 pnkey_pn(u64 key);
```

  - `srvloop_path path[WIRED_PATH_SLOTS]; u8 rxp; u8 txp;` in `wired_srvloop`. `srvloop_path` holds `u32 path_id` and every member marked "per path" in the first table of "Which state is per path". `ackst` is split: its per-path members move, the others stay in `wired_srvloop`.
  - `u8 rx_slot, tx_slot; u32 rx_path_id, tx_path_id;` in `wired_server`. `srvloop_send_onertt_rec` writes the `tx` pair and the step writes the `rx` pair, each just before the call that seals or opens. `send.c` and `recv_onertt.c` pass the path ID to the nonce. During the handshake all four are 0.
  - `spin_rx`, `spin_off` and `spin_rand` in `wired_server` become arrays of `WIRED_PATH_SLOTS`: RFC 9000 §17.4 keeps the spin bit per path and connection ID.
  - `ack_lo`, `ack_hi` and `ack_n` are in `srvloop_path`, 32 ranges per slot, as keys.
  - in `wired_sendsess`: `usz inflight_len[WIRED_PATH_SLOTS]`. `wired_sendsess_inflight_bytes(s)` stays the sum; new: `usz wired_sendsess_inflight_slot(const wired_sendsess* s, int slot)`.
  - `usz wired_sendsess_requeue_slot(wired_sendsess* s, int slot);` moves the slot's in-flight entries to the requeue and keeps their keys, so that a late ACK still removes them. What does not fit stays in flight; the caller repeats the call (Task 11).
  - `usz wired_sendsess_forget(wired_sendsess* s, int slot);` for a slot that will be reused: every remembered key of the slot becomes "unknown", in the requeue and in the log, and in-flight entries move to the requeue. Entries that do not fit, because the requeue is full, stay in the log with the "unknown, lost" key. No ACK matches them, and loss detection and probes skip them. Returns how many entries it changed.
  - An entry left in the log this way keeps `inflight` 1 and stays in `inflight_n` until it is taken. So `sendsess_free_slot` does not give its place to another packet, and `wired_sendsess_reclaim_base` does not release its bytes for new data. Only its length leaves `inflight_len[slot]`. A new member `usz lost_n` tells `wired_sendsess_take` that such entries exist.
  - The "unknown, lost" key is all ones, which `pnkey_slot` would read as slot 3, so such an entry belongs to no slot. Every function that works per slot (`requeue_slot`, `forget`, `inflight_slot`, the probe, the loss pass) tests for the lost key before it calls `pnkey_slot`, and taking the entry does not change any `inflight_len`: its length already left at `forget`.
  - `requeue` and `requeue_pn` get 4 more entries than the log: `SENDSESS_REQUEUE_CAP` = the log size + 4 when `WIRED_PATH_SLOTS` is above 1, else the log size (with one slot no path is freed for reuse, so lost entries never arise). It is used wherever the requeue is filled (`sendsess_requeue`, `sendsess_copy`, `wired_sendsess_untake`). At most 130 slices exist when new data stops being taken and each splits into at most two pieces, so with one slice still unsplit there are at most 259 pieces, one less than the two arrays hold, and a slice can always be split. A static assertion checks that the largest slice is at most twice the smallest chunk.
  - `wired_sendsess_take` returns them before the requeue, which frees their place in the log. In the other order a full log would stop them for good: `srvrun_pump_gate_ok` sends nothing without a free place in the log. An entry longer than the chunk is split, so it is taken only when the requeue has room for the rest. `wired_sendsess_untake` puts the slice back into the log in the same form if the requeue is full; today it would drop it.
  - `srvrun_sess_log_room` is also 1 when such an entry can be taken now. `srvrun_has_requeued` and `srvrun_wtsend_has_work` are also 1 while `lost_n` is not 0.
  - `int wired_sendsess_pto_probe(wired_sendsess* s, int slot);` looks for the oldest entries of that slot only. `wired_sendsess_detect_lost` keeps its signature: its `largest_acked` is a key, and entries of another slot are skipped.
  - `largest_acked` and `has_acked` in `wired_sendsess` are removed. Nothing reads them outside `sendsess_note_largest`, and a maximum over several slots has no meaning. The checks of them in `sendsess_test.c` and `srvrun_test.c` go too.

**RFC:** §1, §2.4. **Requirements:** 10069-115

- [ ] **Step 1: Write the failing tests**
  - `test_pnkey`: slot 0 gives the number itself; slot 3 with 2^62-1 gives all ones; both parts come back.
  - `test_sendsess_mp_ack`: the same number 5 sent on slots 0 and 1 for different slices: an ACK of key(1, 5) removes only the second.
  - `test_sendsess_mp_detect`: number 100 acknowledged on slot 1 does not mark number 5 of slot 0 lost.
  - `test_sendsess_mp_forget`: after `wired_sendsess_forget(s, 1)`, slot 1 slices are queued for resending, slot 0 slices are untouched, and an ACK of key(1, 5) changes nothing.
  - `test_sendsess_mp_forget_full`: a full log on slot 1 and a full requeue (`SENDSESS_REQUEUE_CAP`), then `wired_sendsess_forget(s, 1)`: ACKs of key(1, 0) to key(1, 200) remove nothing, `wired_sendsess_inflight_slot(s, 1)` is 0, the session is not done, and `srvrun_pump_gate_ok` allows sending. Then take and `wired_sendsess_sent` on slot 0 in turn, acknowledging as the log fills: all slices come out once each, after every step the four slot counts and their sum equal the bytes really in flight, no entry is overwritten before it was taken, and `wired_sendsess_ring_room` does not grow past the lowest offset still waiting.
  - `test_sendsess_mp_forget_untake`: with both arrays full, a lost entry is taken and given back with `wired_sendsess_untake`: the next take returns it again. One longer than the chunk is not taken until the requeue has room.
  - `test_sendsess_mp_requeue`: after `wired_sendsess_requeue_slot(s, 1)` an ACK of key(1, 5) removes that slice from the requeue.
  - `test_sendsess_mp_inflight`: 1,000 bytes on slot 0 and 300 on slot 1 give 1000, 300 and the sum 1300; an ACK, a loss and a new arm keep all three right.
  - `test_sendsess_mp_probe`: a probe for slot 1 copies slot 1's two oldest slices, although slot 0 has older ones.
  - `test_srvloop_mp_nonce_used`: slots 0 and 1 carry path IDs 0 and 5. A packet sealed with `txp` 1 opens only with path ID 5, and one sealed by the client for path 5 opens with `rxp` 1 and not with `rxp` 0. The first 1-RTT packet after the handshake uses path ID 0.
  - `test_srvloop_mp_spin`: a spin bit received on slot 1 is not sent on slot 0.
  - `test_srvrun_mp_pn_limit`: slot 1 at packet number `PN_LIMIT` while slot 0 is at 10: the connection ends without a CONNECTION_CLOSE. At `PN_LIMIT` - 1 it does not.
  - `test_srvloop_mp_numbers`: with `txp` 1 the first packet number is 0 while slot 0 stays at its own number; a duplicate check on slot 1 does not see slot 0's numbers.
- [ ] **Step 2: Run `just test-fast`.** Expected: undeclared names.
- [ ] **Step 3: Move the members** in small commits, one group at a time (send numbers, receive numbers, ACK policy, recovery state, ECN). Receive members become `l->path[l->rxp]`. `l->tx_pn` becomes `l->path[l->txp].tx_pn` where a packet is numbered and sealed (every `tx_pn++`, and the skipped-number ring in `srvloop_sent.c`). It is a different slot in these places:

| Place | Slot |
|---|---|
| `srvloop_validate.c`, the check for numbers never sent | The one the ACK is for |
| `srvrun_feed.c`, the two ECN checks | The one the ACK is for |
| `srvrun_pace.c` (`srvrun_hystart_ack`) | The one the ACK is for |
| `srvrun_qlog.c` (`srvrun_rtt_update`, `rtt_from_pn`) | The one the ACK is for |
| `srvrun_path_cc.c` (`srvrun_path_cc_restart`, `cc_from_pn`) | The one whose address changed |
| `srvrun_pmtu.c`, the probe's number | The one being probed |
| `srvrun_rst.c`, both places | `txp`, stored as a key |
| `srvrun_free.c` (`srvrun_silent_due`) | Every slot: one at the limit ends the connection |

   Tests are edited only for the new member path and the removed members. No expected value in an existing test may change.
- [ ] **Step 4: Review every order comparison.** In `wired_sendsess_detect_lost` and each caller, skip entries of another slot before comparing. List the comparisons checked in the commit message.
- [ ] **Step 5: Gate, commit** the last group as `refactor(srvloop): packet numbers and ACK state per path slot`

**Independent proof:** `test_srvrun_mp_off_wire` unchanged, `just test-room` green, and the existing throughput benchmark within noise.

---

### Task 7: Per-path state in the connection loop

A refactoring. Only slot 0 is used, and no behaviour changes. No requirement is closed here.

**Files:**
- Create: `src/app/http3/server/srvrun/srvrun_impl_mp.h`
- Modify: `srvrun_impl_srvrun.h` and the `srvrun` files that use the moved members
- Test: `tests/app/srvrun_mp_test.c`

**Interfaces:**
- Produces: `srvrun_pth pth[WIRED_PATH_SLOTS]; mpath mp;` in `srvrun_conn`. `srvrun_pth` holds every member marked "per path" in the second table of "Which state is per path", and the two connection IDs the server issued for the path. Path 0's spare is copied there from `spare_cid` when it is issued. `acct_inflight` is filled from `wired_sendsess_inflight_slot`, and `srvrun_bytes_in_flight(c, slot)` adds that slot's sent record, plus the handshake's bytes for path 0.
- `void srvrun_pth_init(const srvrun_cfg* cfg, srvrun_pth* p);` the start values, also used in `srvrun_conn_fresh`.
- `void srvrun_mp_tx_default(srvrun_conn* c, int in_step);` sets `txp` by the default rule in the Design section.
- `static inline srvrun_pth* srvrun_rx_pth(srvrun_conn* c)` and `srvrun_tx_pth(srvrun_conn* c)` read `c->l.rxp` and `c->l.txp`.
- Functions that work on one path take a slot: `srvrun_pto_deadline_ms(c, slot, pto_count)`, `srvrun_pto_at_ms(c, slot)`, `srvrun_loss_at_ms(c, slot)`, `srvrun_pace_stream_at_ms(c, slot)`, `srvrun_pace_dg_at_ms(c, slot, len)`. `srvrun_poll_timeout_ms` takes the earliest over all slots.
- `u64 srvrun_mp_max_pto_ms(const srvrun_conn* c);` the largest PTO over `MPATH_OPEN` and `MPATH_VALIDATING` slots.

- [ ] **Step 1: Write the failing tests**
  - `test_srvrun_mp_size`: `sizeof(srvloop_path) + sizeof(srvrun_pth)` is below 16 KB. This runs in both builds. Print the sizes and put them in the Memory table above.
  - `test_srvrun_mp_pth_init`: a used `srvrun_pth` after `srvrun_pth_init` equals one of a new connection, byte for byte.
  - `test_srvrun_mp_max_pto`: with slot 0 at 50 ms and slot 1 at 400 ms smoothed RTT, the result is slot 1's PTO; when slot 1 is `MPATH_RETAINED`, slot 0's.
- [ ] **Step 2: Run `just test-fast`.** Expected: undeclared names.
- [ ] **Step 3: Move the members** group by group, one commit each: congestion control and pacer; RTT and timers; path MTU; validation and client connection IDs; address and socket. `views:` comments move with their members (`just view-check`).
- [ ] **Step 4: Name the callers that need a connection-wide PTO.** These use `srvrun_mp_max_pto_ms`: `srvrun_ku_discard_stale`, the wait before the next key update, the closing time in `srvrun_close_send`, and the idle timeout floor in `srvrun_idle_ms`. The timers of the connection that pace one kind of frame (`grant_retry_ms`, `reconfirm_at_ms`, the blocked signals in `srvrun_pump.c`, `due_ms` of a kept frame) use the PTO of the slot the frame is sent on. `srvrun_blocked_due` asks whether anything is in flight, and needs the sum over all slots. With one path all of these are equal.
- [ ] **Step 5: Gate, commit** the last group as `refactor(srvrun): recovery and path state per path slot`

**Independent proof:** the same as Task 6, plus the full interop runner with the quic-go, ngtcp2 and picoquic clients, with the same result table as before.

---

### Task 8: Key update over all paths

This must land before any task that can create a second path.

**Files:**
- Modify: `src/app/http3/server/srvloop/recv_onertt.c` (`kurx_peek`, `kurx_pick_other`, `kurx_took_cur`, `kurx_took_old`, `kurx_took_next`), `src/app/http3/server/srvloop/send.c`
- Modify: `src/tls/handshake/roles/server/server.h`, `server.c`
- Modify: `src/app/http3/server/srvrun/srvrun_sess_pto.c`
- Test: `tests/app/srvloop_test.c`, `tests/app/srvrun_mp_test.c`

**Interfaces:**
- Produces: `ku_cur_lo`, `ku_cur_hi` and `ku_send_lo_pn` in `wired_server` become arrays of `WIRED_PATH_SLOTS`, indexed by `rx_slot` and `tx_slot` (Task 6). `ku_auth_fail` and `ku_send_count` stay single: the AEAD limits count all paths together.

**RFC:** §2.5, §2.6, §7.3; RFC 9001 §6. **Requirements:** 10069-021, 10069-022, 10069-024, 10069-117

- [ ] **Step 1: Write the failing tests** (a second slot is set up directly in the table):
  - `test_srvloop_mp_ku_other_path`: path 0 has received numbers up to 1000. A packet with the new Key Phase bit and number 3 on path 1 opens with the next keys. Comparing it with path 0's numbers would pick the old keys.
  - `test_srvloop_mp_ku_silent_path`: the client updates on path 0. A delayed packet on path 1 still has the old Key Phase bit and a number above all seen on path 1. It opens with the kept old keys, `ku_auth_fail` stays 0, and no further update starts.
  - `test_srvloop_mp_ku_error_same_path`: on one path, old keys on a number above one already received with the new keys closes with KEY_UPDATE_ERROR (0xe). The same numbers on two different paths do not.
  - `test_srvrun_mp_ku_ack_any`: the server's update counts as acknowledged when a packet sealed with the new keys is acknowledged on any path.
  - `test_srvrun_mp_ku_own_update`: the server starts an update and sends packet 40 on path 1 with the new keys. The client's first packet with the new keys arrives on path 0: `ku_send_lo_pn` of path 1 stays 40, and an ACK of packet 40 confirms the update.
  - `test_srvrun_mp_ku_wait`: with PTOs of 50 ms and 400 ms, old keys are kept, and the next update is refused, until 1200 ms.
  - `test_srvrun_mp_closing_time`: with the same PTOs the closing state lasts 1200 ms.
  - `test_srvloop_mp_aead_limits`: failed opens on two paths add up in one counter, and so do sealed packets.
- [ ] **Step 2: Run `just test-fast`.** Expected: assertion failures.
- [ ] **Step 3: Implement.** The rule for a packet whose Key Phase bit differs from the current one, on slot p:

| Kept old keys | Packets of the current keys already seen on p | Number | Try |
|---|---|---|---|
| none | any | any | next |
| yes | none | any | old |
| yes | some | not above the highest of them | old |
| yes | some | above the highest of them | next |

  Only one key is tried per packet, so timing does not depend on the outcome. The two rotations stay separate, each for all slots: new receive keys (`server_ku_derive_next`) reset `ku_cur_lo` and `ku_cur_hi`, and new send keys (`srvloop_ku_rotate_send`) reset `ku_send_lo_pn`. When the client answers an update the server started, only the first happens; resetting `ku_send_lo_pn` there would forget that packets with the new keys are already out. For one path this is today's rule. A packet that opens with the old keys although its number is above the lowest one seen with the current keys closes with KEY_UPDATE_ERROR, as today (`kurx_took_old`); `test_srvloop_recv_key_selection_table` keeps its rows. The second row is right because a client may not start another update while old keys are still kept; a client that does loses that packet and sends it again.
- [ ] **Step 4: Gate, commit** `feat(srvloop): key update over all paths (RFC 10069 2.5)`

**Independent proof:** the interop runner's `keyupdate` case stays green. A picoquic run with a key update on two paths is part of Task 14.

---

### Task 9: PATH_ACK

**Files:**
- Create: `src/app/http3/server/srvloop/dispatch_mp.c`
- Modify: `src/app/http3/server/srvloop/respond_app.c`, `srvloop_close.c` (`srvloop_collect_acks`, `srvloop_take_ack`), `srvloop_validate.c` (`srvloop_ack_unsent`, `srvloop_ack_past_sent`), `srvloop_opened.c` (`step_acks`), `srvloop_sent.c` (`srvloop_sent_frame`, `srvloop_ackd_note`, `srvloop_ackd_on_acked`)
- Modify: `srvrun_feed_acks`, `srvrun_feed_ack_range`, `srvrun_feed_ecn` in `srvrun`
- Test: `tests/app/srvloop_mp_test.c`, `tests/app/srvrun_mp_test.c`

**Interfaces:**
- Consumes: `mpfr_ack_encode`, `mpfr_ack_decode`, `mpath_find`, `pnkey_of`.
- Produces: `const mpath* mp;` in `wired_srvloop`, set by the owner. `int srvloop_mp_ack_slot(const wired_srvloop* l, const framewalk_item* fr);` returns the slot an ACK or PATH_ACK is for, or `MPATH_GONE` / `MPATH_OVER`. An ACK in a 1-RTT packet is for path ID 0, found through `mpath_find`, not assumed to be slot 0.

**RFC:** §2.3, §4.1; RFC 9000 §13.1, §13.4. **Requirements:** 10069-015, 10069-016, 10069-017, 10069-018, 10069-073, 10069-074, 10069-122

- [ ] **Step 1: Write the failing tests**
  - `test_srvloop_mp_ack_form`: with `mp_on` 1, the acknowledgement of 1-RTT packet 0 starts `3e 00 00`; with `mp_on` 0 it starts `02 00`. Initial and Handshake acknowledgements start `02` in both. A 0-RTT packet acknowledged after the handshake is in a PATH_ACK for path 0.
  - `test_srvloop_mp_ack_two`: one packet with PATH_ACK for path 0 (numbers 0 to 5) and for path 1 (0 to 2) frees exactly those packets of each path.
  - `test_srvloop_mp_ack_plain`: a plain ACK received on path 1 applies to path 0.
  - `test_srvloop_mp_ack_unsent`: a PATH_ACK of a number never sent on that path, or of one skipped on purpose, closes with PROTOCOL_VIOLATION, even when path 0 did send that number.
  - `test_srvloop_mp_ack_ids`: a PATH_ACK for a finished path is ignored; for an ID over the limit it closes with PROTOCOL_VIOLATION.
  - `test_srvloop_mp_ack_ecn`: ECT(0) packets on path 1 are counted only in path 1's frame (type 0x3f). A client that reports fewer marks for path 1 than were acknowledged turns ECN off on path 1 only.
  - `test_srvloop_mp_ack_floor`: our packet 50 on path 0 carries a PATH_ACK for path 1 and is lost. The client acknowledges our packet 50 of path 1: path 1's `floor1` does not move, and the next PATH_ACK for path 1 still has all its ranges. When the client acknowledges packet 50 of path 0, path 1's `floor1` rises and path 0's does not.
  - `test_srvloop_mp_ack_floor_two`: one packet carries PATH_ACK frames for paths 0 and 1. Its acknowledgement raises both floors.
  - `test_srvloop_mp_ack_txp`: a packet arrives on a path still being validated and nothing else is due: its PATH_ACK leaves on the open path.
- [ ] **Step 2: Run `just test-fast`.** Expected: assertion failures.
- [ ] **Step 3: Implement.** ACK building already chooses ranges that fit the packet. The path ID costs up to 8 bytes more, and the type stays one byte, so add this to the reserved room only when `mp_on`. `dispatch_mp.c` returns at once when the payload's kind mask has none of the new kinds. Each path keeps its own delayed ACK timer, and one packet may carry one acknowledgement per path.

  What the server may stop reporting (`floor1`) involves two paths. `srvloop_sent_kind` keeps one Largest Acknowledged per slot instead of one in all, filled from ACK and PATH_ACK frames, and `srvloop_ackd_note` makes one entry in the ring of each slot that was acknowledged, with the key of the packet that carried it. `srvloop_ackd_on_acked` gets a range of keys, compares it with the rings of all slots, and raises `floor1` only on the slot whose ring has the entry.
- [ ] **Step 4: Gate, commit** `feat(srvloop): PATH_ACK (RFC 10069 4.1)`

**Independent proof:** picoquic accepts our PATH_ACK in the Task 10 run.

---

### Task 10: Connection IDs per path

**Files:**
- Create: `src/app/http3/server/srvrun/srvrun_mp_cid.c`
- Modify: `src/transport/conn/lifecycle/conntable/conntable.h`, `conntable.c`, `conntable_hash.c`
- Modify: `src/app/http3/server/srvloop/dispatch_mp.c`, `respond_confirm.c` (`append_ncid_frame`)
- Modify: `srvrun_own_cid.c`, `srvrun_dcid.c`, `srvrun_claim.c` (`srvrun_find_slot`), `srvrun_impl_rst.h`, `srvrun_impl_cfg.h`
- Modify: `src/transport/conn/cid/peercid/peercid.h`, `peercid.c`
- Modify: `srvrun_peer_reset.c`
- Test: `tests/transport/conntable_test.c`, `tests/transport/peercid_test.c`, `tests/app/srvrun_mp_test.c`

**Interfaces:**
- Produces:
  - `typedef struct { int slot; u8 path; } conntable_hit;` returned by `conntable_find`; `slot` is -1 when nothing matches
  - each table entry holds `1 + 2 * WIRED_PATH_SLOTS` IDs: the client's first Destination Connection ID, and two issued IDs for each path. `conntable_set_path_cid(t, cap, i, path, which, cid, cid_len)` replaces `conntable_set_alt2` and `conntable_set_cid`. It does not rebuild the index: `conntable_commit(t, cap)` does, once after a batch, so issuing IDs for four paths costs one rebuild
  - `CONNTABLE_HB` is `(4 * ids + 2) / 3`: 4 for one path slot, as today, and 12 for four
  - `void srvrun_mp_issue(const srvrun_step_ctx* ctx, srvrun_conn* c);` issues what is missing up to `mpath_limit`, lowest path ID first
  - `void srvrun_mp_send_max(const srvrun_cfg* cfg, srvrun_conn* c);` sends MAX_PATH_ID
  - the single `pcid` pointer of Task 1 becomes `peercid* pcid[WIRED_PATH_SLOTS]`; NEW_CONNECTION_ID goes to the pool of path 0, and PATH_NEW_CONNECTION_ID to that of the path it names. `own_seq`, `retire_hit` and `retire_hi` become per slot in the same way
  - in `peercid`: the reset token flag is set for every ID that came in a frame and cleared by `peercid_init` for the handshake's ID. Today it is `seq != 0`, which is wrong for paths 1 and up: their sequence 0 comes in a frame with a token. The pools of those paths start zeroed. `peercid_init` with an empty ID would mark them as "client uses no IDs" and refuse every frame

**RFC:** §2.2, §3.2, §4.4 to §4.7; RFC 9000 §5.1, §19.15, §19.16. **Requirements:** 10069-012, 10069-013, 10069-039, 10069-040, 10069-041, 10069-042, 10069-043, 10069-044, 10069-045, 10069-046, 10069-047, 10069-049, 10069-050, 10069-087, 10069-088, 10069-090, 10069-091, 10069-094, 10069-096, 10069-099, 10069-100, 10069-101, 10069-114, 10069-116, 10069-125, 10069-128, 10069-129, 10069-131, 10069-132, 10069-135, 10069-140, 10069-141

- [ ] **Step 1: Write the failing table tests**
  - `test_conntable_mp_find`: IDs of paths 0 and 3 of one connection return the same slot with path 0 and 3; after one is replaced, the old ID no longer matches.
  - `test_conntable_mp_full`: with every connection and every ID in use, each lookup still succeeds, and a missing ID ends its search.
  - `test_conntable_mp_batch`: eight IDs set and one `conntable_commit`: all are found, and the index was rebuilt once.
  - `test_peercid_mp_token`: a zeroed pool given sequence 0 with a token matches a stateless reset with that token. A pool made with `peercid_init` does not match on the handshake's ID.
- [ ] **Step 2: Write the failing issue tests** (client value 1, so paths 0 and 1 are allowed)
  - `test_srvrun_mp_issue`: after confirmation path 0's spare is announced with `7e 78 00 01 ...`. Path 1 gets sequences 0 and 1. Path 2 gets nothing. All IDs differ.
  - `test_srvrun_mp_issue_raise`: the client sends `7e 7a 02`: path 2 gets its two IDs. A second identical frame does nothing.
  - `test_srvrun_mp_issue_pref`: the connection ID in preferred_address is sequence 1 of path 0, and the server does not announce it again.
  - `test_srvrun_mp_retire`: `7e 79 01 00` replaces only path 1's ID, with sequence 2, and changes no packet number or congestion state. `7e 79 01 05` closes with PROTOCOL_VIOLATION. `19 01` applies to path 0.
  - `test_srvrun_mp_rpt_wait`: the server does not raise Retire Prior To for a path while an earlier one is unanswered on that path.
- [ ] **Step 3: Write the failing receive tests**
  - `test_srvrun_mp_ncid`: the 30-byte frame of Task 2 puts sequence 0 into path 1's pool and leaves path 0's alone. Retire Prior To on path 1 retires only path 1's IDs. A lower Retire Prior To than before is ignored. Retire Prior To above the sequence number closes with FRAME_ENCODING_ERROR.
  - `test_srvrun_mp_ncid_limit`: a fifth active ID on path 1 closes with CONNECTION_ID_LIMIT_ERROR; four on each of two paths are fine.
  - `test_srvrun_mp_ncid_dup`: the same connection ID on paths 0 and 1 closes with PROTOCOL_VIOLATION. A repeat of the same frame does not, and adds nothing to the pool. The comparison covers only IDs still held, and a frame for an abandoned path is ignored before it.
  - `test_srvrun_mp_ncid_late`: after Retire Prior To 3 on path 1, a late frame with sequence 1 does not become active and is answered with `7e 79 01 01`; the same frame again gets no second answer.
  - `test_srvrun_mp_retire_self`: PATH_RETIRE_CONNECTION_ID never travels in a packet whose Destination Connection ID is the one it retires. An ID the server stops using is retired.
  - `test_srvrun_mp_max_low`: with a client parameter of 2, `7e 7a 01` closes with PROTOCOL_VIOLATION, and so does 2^32.
  - `test_srvrun_mp_blocked`: `7e 7b 00` is accepted; `7e 7b 09` closes with PROTOCOL_VIOLATION. `7e 7c 01 02` is accepted, while `7e 7c 01 03` closes with PROTOCOL_VIOLATION, because the next sequence number is 2.
  - `test_srvrun_mp_max_resend`: after two raises, the loss of the packet with the first sends nothing; the loss of the second sends the newer value again.
- [ ] **Step 4: Run `just test-fast`.** Expected: undeclared names, then assertion failures.
- [ ] **Step 5: Implement.**
  - `srvrun_find_slot` sets `c->l.rxp` from the table result before the step.
  - Every ID is drawn with `srvrun_issue_cid`, for paths 1 and up too. It writes the worker's routing byte into the ID, which both the UDP steering and the AF_XDP hand-over need.
  - The check for a stateless reset from the client (`peercid_reset_match`) asks the pool of every slot that is not free.
  - The 48-byte buffer in the reissue code is too small: the largest PATH_NEW_CONNECTION_ID with a 32-bit path ID is 2+8+8+8+1+20+16 = 63 bytes. Use `SRVRUN_RST_PL` (64).
  - Add `4 * (WIRED_PATH_SLOTS - 1)` kept-frame entries. A newer MAX_PATH_ID or status frame replaces the older kept one of the same kind and path.
  - With `mp_on`, path 0 uses the path forms too. Without it, nothing changes.
- [ ] **Step 6: Run with the test switch.** Build with `TEST_MAX_PATHS=1` and do picoquic run A. A normal build still refuses every non-zero `max_paths`. Known gap of the test build until Tasks 13 and 14: PATH_ABANDON and the status frames are decoded and then ignored. Run A must not use them.
- [ ] **Step 7: Gate, commit** `feat(srvrun): connection IDs per path (RFC 10069 3.2)`

**Independent proof:** picoquic run A (see "The picoquic run"): the extension is negotiated with one path.

---

### Task 11: Loss detection, congestion control, pacing and path MTU per path

**Files:**
- Modify in `srvrun`: `srvrun_pto_probe.c`, `srvrun_recover.c`, `srvrun_recover_delay.c`, `srvrun_persistent.c`, `srvrun_pace.c`, `srvrun_pmtu.c`, `srvrun_polling.c`, `srvrun_slice.c`, `srvrun_close.c` (`srvrun_rst_retry`), `srvrun_pump.c`
- Test: `tests/app/srvrun_mp_test.c`

**Interfaces:**
- Consumes: `srvrun_pth`, `pnkey_slot`, `wired_sendsess_forget`.
- Produces: `usz srvrun_mp_chunk(const srvrun_conn* c);` the largest stream payload that fits every usable path. The timer wait covers every slot. `srvrun_pto_requeue_all` takes a slot.
- `int srvrun_mp_other_open(const srvrun_conn* c, int slot);` an open slot other than this one, preferring one that is not skipped, or -1.
- `u8 skipped;` in `srvrun_pth`.

**RFC:** §5.3 to §5.8; RFC 9002. **Requirements:** 10069-106, 10069-107, 10069-109, 10069-110, 10069-134

- [ ] **Step 1: Write the failing tests** (second slot set to `MPATH_OPEN` by a test helper, `sr_mp_open(c, slot)`)
  - `test_srvrun_mp_cwnd`: path 0's window is full: nothing new goes out on it, while path 1 still sends. A loss on path 1 halves only path 1's window.
  - `test_srvrun_mp_rtt`: a PATH_ACK for path 1 received on path 0 updates path 1's RTT only.
  - `test_srvrun_mp_loss`: three later packets acknowledged on path 1 do not make a path 0 packet lost.
  - `test_srvrun_mp_pto`: path 1's timer fires: only path 1's data is queued again and only path 1's PTO count rises. The poll timeout is the earliest timer of all slots.
  - `test_srvrun_mp_skip`: path 1 has data in flight and stops answering. After its second PTO in a row, with path 0 open, its unacknowledged slices and kept frames leave on path 0, new data does not use path 1, and path 1 still sends PING probes. An ACK for a path 1 packet ends the skipping. With path 1 as the only open path nothing is skipped. The same with a FIN without data as the only thing in flight on path 1: it leaves on path 0.
  - `test_srvrun_mp_skip_full`: the same with a full log, 128 slices in flight on path 1. The requeue is filled beforehand so that the first move has room for only 126. All 128 slices leave on path 0 before path 1's third PTO.
  - `test_srvrun_mp_skip_late_ack`: an ACK for a slice moved this way arrives before the slice is sent again: it is not sent.
  - `test_srvrun_mp_pmtu`: path 0 at 1452 bytes and path 1 at 1200: no datagram on path 1 exceeds 1200, including data first sent on path 0. A lost MTU probe on path 1 does not change path 0.
  - `test_srvrun_mp_persistent`: persistent congestion looks at one path's packets only.
  - `test_srvrun_mp_delay_cc`: path 1's acknowledgements alternate between arriving on path 0 (10 ms) and on path 1 (200 ms). Path 1's RTT uses every new acknowledgement, whichever path carried it. When the acknowledgements move from path 1 to a slower path, BBR keeps path 1's minimum RTT until `BBR_RTPROP_WIN_MS` has passed, then takes the first new sample. A smaller sample replaces it at once.
- [ ] **Step 2: Run `just test-fast`.** Expected: assertion failures.
- [ ] **Step 3: Implement.** Every new acknowledgement gives an RTT sample for the path that sent the data, so the sample is that path's delay out plus the return delay of the path that carried the acknowledgement.

  A path that stops answering must not hold up the others. A PTO only copies two slices and leaves the rest in flight, so: when a path's PTO count reaches 2 and another path is open, set `skipped`, make its kept frames due at once with their full number of tries, and give the path no new data. While a slot is `skipped`, whatever its byte count (a FIN without data has none), `srvrun_pump_sess` calls `wired_sendsess_requeue_slot` for every send session whose `inflight_n` is not 0 at the start of each pass, before `srvrun_acct_resync`. One call is not enough, because a full requeue leaves slices behind. This holds for every path policy. From then on its PTO timer sends only PINGs. The first ACK for one of its packets clears `skipped`. If every open path is skipped, the one with the lowest PTO count is used. What happens when the path's PTO budget runs out needs PATH_ABANDON and follows in Task 12. Kept frames are always resent on `txp` by the default rule, not on the path they were first sent on.

  Known limit: when the acknowledgements move to a slower path during the first slow start, the slow start exit (HyStart++) may end it early. That costs speed, not correctness. Each path keeps the existing congestion controller, with no coupling between paths.
- [ ] **Step 4: Gate, commit** `feat(srvrun): loss recovery and congestion control per path (RFC 10069 5)`

**Independent proof:** picoquic runs B and C in Task 14 with 1% loss on one path.

---

### Task 12: Accept a new path

**Files:**
- Create: `src/app/http3/server/srvrun/srvrun_mp_open.c`, `srvrun_mp_abandon.c`
- Modify in `srvrun`: `srvrun_live.c`, `srvrun_path.c`, `srvrun_path_chal.c`, `srvrun_path_cc.c`, `srvrun_rebind.c`, `srvrun_stage.c`, `srvrun_free.c` (idle time), `srvrun_amp.c`, `srvrun_dcid.c`, `srvrun_pto_probe.c`, `srvrun_close.c` (`srvrun_rst_retry`)
- Test: `tests/app/srvrun_mp_test.c`

**Interfaces:**
- Produces:
  - `#define SRVRUN_MP_VALIDATING_MAX 2`
  - `void srvrun_mp_on_packet(const srvrun_step_ctx* ctx, srvrun_conn* c, wired_mspan dg);` called after decryption and the duplicate check
  - `void srvrun_mp_abandon(const srvrun_step_ctx* ctx, srvrun_conn* c, int slot, u64 err);` sends PATH_ABANDON once, on another open path if there is one, and starts retention. If no other path is open, it puts PATH_ABANDON and CONNECTION_CLOSE in one packet on this path and enters the closing state. Task 13 adds the receiving side

**RFC:** §2.2, §3.1, §3.1.1, §3.1.2, §3.2.2, §4.2.1, §5.1 to §5.3, §5.9, §7.2; RFC 9000 §8, §9. **Requirements:** 10069-014, 10069-025, 10069-026, 10069-027, 10069-028, 10069-029, 10069-030, 10069-031, 10069-032, 10069-033, 10069-034, 10069-035, 10069-036, 10069-037, 10069-048, 10069-054, 10069-056, 10069-078, 10069-079, 10069-080, 10069-103, 10069-104, 10069-105, 10069-108, 10069-111, 10069-112, 10069-113, 10069-127

- [ ] **Step 1: Write the failing opening tests**
  - `test_srvrun_mp_open` (RFC Figure 4): the client sends PATH_CHALLENGE on path 1 from a new address in a 1200-byte datagram. The reply goes to the address the challenge came from, from the socket that received it, with path 1's connection ID, packet number 0, a PATH_RESPONSE with the same 8 bytes, a PATH_CHALLENGE and a PATH_ACK for path 1, padded to 1200 bytes. The client's PATH_RESPONSE makes the path `MPATH_OPEN`.
  - `test_srvrun_mp_open_plain`: the first packet on path 2 has only a PING, and path 1 was never used: accepted.
  - `test_srvrun_mp_open_same_addr`: path 1 from path 0's address is a separate path, and its address counts as validated.
  - `test_srvrun_mp_open_amp`: a 50-byte first packet: at most 150 bytes go to that address until it is validated, and the full-size challenge follows once enough bytes have arrived.
  - `test_srvrun_mp_open_keeps_others`: opening path 1 changes nothing in slot 0: address, window, RTT, validation state.
  - `test_srvrun_mp_open_garbage`: a datagram with path 1's connection ID that fails decryption changes no state.
  - `test_srvrun_mp_never_opens`: an idle connection with a free path ID and issued IDs never sends on a path the client did not use, and a preferred address does not cause one either.
- [ ] **Step 2: Write the failing refusal tests** (exact PATH_ABANDON bytes, received on path 0)
  - `test_srvrun_mp_refuse_limit`: a third path while two are being validated: `7e 75 03 7e 75`, and no PATH_RESPONSE.
  - `test_srvrun_mp_open_cid_late`: the client sent no ID for path 1 yet: the slot stays IDLE and nothing refuses the path (§3.1 allows waiting, §4.2.1 allows refusing). Once the ID has arrived, the client's next PATH_CHALLENGE opens the path. `test_srvrun_mp_open_cid_never`: a client that never sends an ID gets only ACKs.
  - `test_srvrun_mp_validate_fails`: no PATH_RESPONSE before the validation time limit: `7e 75 01 7e 76`.
- [ ] **Step 3: Write the failing tests for changes inside a path**
  - `test_srvrun_mp_migrate`: path 1 moves to a new address: same path ID, packet numbers continue, a new connection ID from path 1's pool, the window and RTT of path 1 start again after validation, and path 0 is untouched. A changed connection ID with the same address keeps the window.
  - `test_srvrun_mp_rebind_same_id`: packets alternate between paths 0 and 1, then path 1's port changes (a NAT rebinding) while the client keeps the same server ID on it and has given only one ID for path 1. The server follows to the new port with that ID.
  - `test_srvrun_mp_pref_addr`: a client that moves path 0 to the preferred address stays on path ID 0.
  - `test_srvrun_mp_frames_any_path`: STREAM, MAX_DATA and RESET_STREAM have the same effect on path 1 as on path 0.
  - `test_srvrun_mp_idle`: packets on path 1 alone keep the connection alive; with none on any path it times out.
  - `test_srvrun_mp_stage_splits_fd`: two paths with the same peer address and different sockets give two send calls, each on its own socket.
  - `test_srvrun_mp_budget`: path 1 never answers: when its PTO budget (`SRVRUN_PTO_MAX`) is used up, `7e 75 01 7e 76` leaves on path 0 and the connection lives on. When path 0 is the only open path, the connection ends as it does today. A kept frame that runs out of tries on path 1 does not end the connection while path 0 is open.
- [ ] **Step 4: Run `just test-fast`.** Expected: assertion failures.
- [ ] **Step 5: Implement.** The existing validation code (`pathsel`, `srvrun_path_challenge`, `srvrun_path_answer`) runs on the slot's own state. `srvrun_path_exempt` lifts the 3x limit while `seeded` is 0, which is meant for the handshake path only. So a slot other than the handshake's starts with `seeded` 1 and no valid address, and `srvrun_path_seed` is never called for it. If the address equals the validated one of an open path, it is entered as valid. `rx_dcid` is compared and stored per slot, or `srvrun_dcid_kept` would fail whenever two paths take turns. The slot's spin bit values are drawn anew. In `srvrun_pto_slot` and `srvrun_rst_retry`, an exhausted budget calls `srvrun_mp_abandon` with PATH_UNSTABLE_OR_POOR if another path is open. `srvrun_stage_same_peer` also compares the socket. Global address-change handling (`srvrun_rebind_due`) applies to `rxp` only.
- [ ] **Step 6: Gate, commit** `feat(srvrun): accept client-opened paths (RFC 10069 3.1)`

**Independent proof:** the interop runner's `rebind-port`, `rebind-addr` and `connectionmigration` cases, which use the changed code with one path. Two real paths follow in Task 14.

---

### Task 13: Abandon a path and free its slot

**Files:**
- Modify: `src/app/http3/server/srvrun/srvrun_mp_abandon.c`, `src/app/http3/server/srvloop/dispatch_mp.c`
- Modify in `srvrun`: `srvrun_evict.c` (`srvrun_sreset_permitted`), `srvrun_busy_poll.c` (`srvrun_note_ghost`), `srvrun_impl_cid.h`, `srvrun_peer_reset.c`, `srvrun_close.c`, `srvrun_live.c` (`srvrun_closing_rx`)
- Test: `tests/app/srvrun_mp_test.c`

**Interfaces:**
- Consumes: `srvrun_mp_abandon`, `mpath_retain`, `mpath_free`, `mpath_raise`, `wired_sendsess_forget`, `srvrun_mp_issue`, `srvrun_mp_send_max`.
- Produces: `void srvrun_mp_tick(const srvrun_step_ctx* ctx, srvrun_conn* c);` frees slots whose time is over. `mpath_dead dead[WIRED_PATH_SLOTS]` in `mpath` (the frame dispatcher reaches it there), one entry for each path freed without the client's PATH_ABANDON: the path ID, its two issued connection IDs and their lengths. `int srvrun_mp_dead_hit(const srvrun_step_ctx* ctx, wired_span dcid);` is 1 when a live connection has that ID in its record.

**RFC:** §3.4, §3.4.1 to §3.4.3, §4.2, §5.9, §7.3; RFC 9000 §10. **Requirements:** 10069-023, 10069-055, 10069-057, 10069-058, 10069-059, 10069-060, 10069-061, 10069-063, 10069-064, 10069-065, 10069-066, 10069-067, 10069-068, 10069-077, 10069-118, 10069-119, 10069-121, 10069-126, 10069-130, 10069-133, 10069-137, 10069-138, 10069-139

How long an abandoned path is kept, in units of that path's PTO at the moment it is abandoned:

| Case | Kept until |
|---|---|
| Client's PATH_ABANDON received | 3 PTO after receiving it |
| Sent by us, no answer yet | 3 PTO after sending; then the state is freed, the connection stays open, and only the issued connection IDs are recorded |
| The same, but the record is full | 3 PTO after sending; then the connection is closed with NO_ERROR |
| Answer arrives while kept | 3 PTO after the answer |
| Answer arrives after the state was freed | The record of connection IDs is kept until 3 PTO after the answer |

- [ ] **Step 1: Write the failing tests**
  - `test_srvrun_mp_abandon_rx` (RFC Figure 5): `7e 75 00 00` arrives on path 1. The server answers `7e 75 00 00` on path 1, sends nothing more on path 0, and acknowledges path 0's outstanding packets with a PATH_ACK for path 0 sent on path 1. Path 0's client IDs are dropped without PATH_RETIRE_CONNECTION_ID frames.
  - `test_srvrun_mp_abandon_again`: a second PATH_ABANDON for the path gets no second answer, and only the loss of ours sends it again.
  - `test_srvrun_mp_abandon_codes`: the codes 0x3e, 0x3e75 to 0x3e77, 0x1234 and 2^62-1 all close the path.
  - `test_srvrun_mp_abandon_unused`: PATH_ABANDON for a permitted path never used is answered, not an error, and its slot is freed later.
  - `test_srvrun_mp_abandon_last`: PATH_ABANDON for the only open path: one packet with our PATH_ABANDON and CONNECTION_CLOSE (NO_ERROR), then the closing state. The same happens when the server gives up its only path. Packets that arrive in the closing state do not make the server send the close again, because the path is abandoned.
  - `test_srvrun_mp_abandon_silent`: nothing leaves on a path after the packet that carries its PATH_ABANDON.
  - `test_srvrun_mp_retain`: until 3 PTO have passed, packets on the path are decrypted and acknowledged over another path, and do not reopen it. No stateless reset is sent.
  - `test_srvrun_mp_unanswered`: our PATH_ABANDON is never answered: at 3 PTO minus 1 ms the slot is kept; at 3 PTO it is freed, MAX_PATH_ID is raised by one (`7e 7a 04` with four slots), new IDs are issued and the connection stays open.
  - `test_srvrun_mp_dead_ids_silent`: a late datagram for the freed path must not end the connection. Send one of 1200 bytes with each of the path's two issued IDs. Nothing is sent in reply. As the check that matters, search every datagram the server sent in the test for the stateless reset tokens of those IDs (derived with the server's reset seed): none ends with one. An ID no connection ever had still gets a stateless reset.
  - `test_srvrun_mp_dead_ids_reused_slot`: the same after the slot has carried two further paths that were answered. The record belongs to the path ID, not to the slot.
  - `test_srvrun_mp_dead_ids_answered`: the client's PATH_ABANDON for the freed path arrives late: it is processed although the path ID is gone, with no reply and no error, and its record entry is removed 3 PTO after that arrival. At 3 PTO minus 1 ms a packet with those IDs is still dropped silently. After that a reset for them is harmless, because the client has retired them.
  - `test_srvrun_mp_dead_ids_full`: four unanswered paths fill the record: MAX_PATH_ID is not raised for the fourth. When one entry is removed, the limit rises. A fifth unanswered path with the record full closes the connection with NO_ERROR, not before 3 PTO after our PATH_ABANDON.
  - `test_srvrun_mp_free_lost`: data in flight on the path when it is freed is sent again on another path.
  - `test_srvrun_mp_reuse_keeps_requeued`: a slice lost as packet 5 of path 1 waits for resending; the slot becomes path 4, which sends its own packet 5; the ACK of that packet does not remove the waiting slice.
  - `test_srvrun_mp_reuse_nonce`: no pair of path ID and packet number is sealed twice across a reuse, and the first number of path 4 is 0.
  - `test_srvrun_mp_reuse_floor`: packet 5 of path 1 carried a PATH_ACK for path 0; the slot becomes path 4, and the ACK of path 4's own packet 5 does not raise path 0's `floor1`.
  - `test_srvrun_mp_path0_gone`: path 0 is abandoned and its slot reused. Traffic, key update, close and idle timeout work on path 1. A plain ACK frame is now ignored.
  - `test_srvrun_mp_reset`: a stateless reset token of any live client ID on any path ends the connection. A token of a retired ID or of an abandoned path does not.
  - `test_srvrun_mp_close_any`: CONNECTION_CLOSE received on path 1 closes the connection. Our own CONNECTION_CLOSE goes to an open path, never to a retained one.
  - `test_srvrun_mp_ghost_ids`: after a connection with four paths has closed, a late packet with any of its eight issued IDs gets no stateless reset, also when a second such connection closes right after it.
  - `test_srvrun_mp_abandon_forged`: a packet with PATH_ABANDON that fails authentication changes nothing.
- [ ] **Step 2: Run `just test-fast`.** Expected: assertion failures.
- [ ] **Step 3: Implement freeing in this order:** `wired_sendsess_forget` on every send session of the connection; for kept frames whose `pn` is a key of this slot, set it to all ones and make them due (0 would mean packet 0 of slot 0); set `hs_done_pn1` to a number no packet gets if it names the slot, so that HANDSHAKE_DONE counts as lost (0 would forget it); clear the `ackd_pn1` entries with a key of this slot in the rings of all slots; if the client never answered, record its two IDs in `mp_dead`; take its IDs out of the connection table; reset `srvloop_path` and `srvrun_pth`; `mpath_free`; then, if the record has room, `mpath_raise`, `srvrun_mp_send_max` and `srvrun_mp_issue`. A connection teardown needs no such reset: the slot is zeroed when it is claimed again. `srvrun_sreset_permitted` asks `srvrun_mp_dead_hit` before it spends from the reset budget; `srvrun_sreset_applies` has no context and stays as it is. `srvrun_closing_rx` sends nothing if the path was abandoned. The list of recently closed connections (`SRVRUN_GHOST_SLOTS`, 8 IDs) takes two IDs per connection today; with eight per connection it would forget the one before, so it becomes `8 * WIRED_PATH_SLOTS`. That lookup runs only for a datagram that matched no connection, and visits at most two IDs per slot and connection.
- [ ] **Step 4: Gate, commit** `feat(srvrun): abandon and reuse paths (RFC 10069 3.4)`

**Independent proof:** picoquic run C in Task 14, in which one network is removed.

---

### Task 14: Choose the path and enable more than one

**Files:**
- Create: `src/app/http3/server/srvrun/srvrun_mp_pick.c`
- Modify: `src/app/http3/server/srvrun/srvrun.h` (`wired_srvrun_opt`), `srvrun_impl_cfg.h`, `srvrun_pump.c`, `srvrun_dgring_send.c`
- Modify: `srvboot.h` (the comment of `max_paths`), `scripts/just/flags.sh` (remove the test switch)
- Modify: `examples/word_list/wired_server.c` (`app_transport_tuning`): `--max-paths N`, `--path-policy N`
- Modify: `guide/src/content/docs/en/quic/server-flags.mdx`, `guide/src/content/docs/en/concepts/limits.mdx`, and the same two pages under `ja`
- Test: `tests/app/srvrun_mp_test.c`

**Interfaces:**
- Produces, in `srvrun.h`:

```c
/** wired_srvrun_opt.path_policy: lowest RTT whose window has room, so a
 * large transfer spills over to the other paths. */
#define WIRED_PATH_POLICY_RTT 0
/** One path at a time; another only when it fails. */
#define WIRED_PATH_POLICY_FAILOVER 1
```

  - in `wired_srvrun_opt`: `u8 path_policy;`
  - `int srvrun_mp_pick(const srvrun_conn* c, u32 tried);` the next slot for new data that is not in the bit set `tried`, or -1. The window and the pacer are asked by the caller, which goes on to the next slot when they refuse (`srvrun_mp_pump`, `srvrun_mp_dg_slot` in `srvrun_mp_spread.c`)
  - `SRVRUN_PATHS_READY` and `WIRED_TEST_MAX_PATHS` are removed, and `max_paths` becomes a public option: 0 and 1 leave the parameter out, `WIRED_PATH_SLOTS` is the most

**RFC:** §3.3, §4.3, §5.5. **Requirements:** 10069-051, 10069-053, 10069-085

- [ ] **Step 1: Write the failing tests**
  - `test_srvrun_mp_pick_rtt`: paths of 20 ms and 80 ms: the first is chosen; with its window full, the second; with both full, -1. An unvalidated or retained path is never chosen, and a skipped one (Task 11) only when every open path is skipped.
  - `test_srvrun_mp_pick_backup`: after `7e 76 00 00`, path 0 is not used while path 1 is available, even when path 1's window is full. When all are backup, one of them is used.
  - `test_srvrun_mp_pick_failover`: with the failover policy path 1 carries no data until path 0 is skipped (two PTOs in a row without an ACK, Task 11); then all data moves. When path 0 answers again, data stays on path 1.
  - `test_srvrun_mp_pick_dead`: with the default policy, path 0 dies in the middle of a 1 MB response: the response completes on path 1, and no gap is longer than three PTOs of path 0 plus one round trip of path 1. One PTO plus its doubled second is where three comes from.
  - `test_srvrun_mp_status_tx`: on that move the server sends PATH_STATUS_BACKUP for path 0 and PATH_STATUS_AVAILABLE for path 1, each with that path's next sequence number. A lost older status is not sent again; the newest is.
  - `test_srvrun_mp_control_any`: ACK-only packets and control frames follow the default rule for `txp`, and a probe goes to the path whose timer fired; none of them asks `srvrun_mp_pick`.
  - `test_srvrun_mp_stream_two_paths`: a 1 MB response over two paths with 5% loss on each arrives complete and in order.
- [ ] **Step 2: Run `just test-fast`.** Expected: undeclared names.
- [ ] **Step 3: Implement.** With one open path `srvrun_mp_pick` returns it at once, so the single-path cost is one comparison. The datagram ring calls the same function.
- [ ] **Step 4: Remove `SRVRUN_PATHS_READY`** and update `test_srvrun_mp_gate`. Do this only when Tasks 1 to 13 are committed. The example flags and the guide pages change in the same commit.
- [ ] **Step 5: Gate, commit** `feat(srvrun): use several paths at once (RFC 10069 3.3)`

**Independent proof:** picoquic runs B, C and D below. The requirements left at `[~]` in Tasks 2 to 13 become `[x]` when they pass.

---

### Task 15: Tokens, fuzzing, recorded packets and a second client

**Files:**
- Modify: `src/transport/conn/cid/retrytoken/newtoken.h` and its `.c`; `srvrun_newtok_bind`, `srvrun_newtok_make`, `srvrun_newtok_ok` in `srvrun`
- Modify: `fuzz/fuzz_frames.c`, `fuzz/fuzz_onertt.c`
- Create: `tests/picoquic_mp_golden.h`; Test: `tests/app/srvrun_mp_test.c`, `tests/transport/retrytoken_test.c`
- Modify: `docs/features/rfc10069.md`, `docs/verification/interop.md`

**RFC:** §3.1.3, §8. **Requirements:** 10069-038

- [ ] **Step 1: Token for several addresses.** A NEW_TOKEN sent after a new address is validated covers every client address validated on the connection, at most `WIRED_PATH_SLOTS`, newest first. `test_srvrun_mp_token`: after paths from addresses A and B, the token sent on B is accepted from A and from B, and refused from C. With `WIRED_PATH_SLOTS` 1 or the option off, the token has today's length and content. Check that the longer token still fits `SRVRUN_RST_PL`, and raise that constant if it does not.
- [ ] **Step 2: Recorded packets.** From run B, take the traffic capture and the server's key log. Store in `tests/picoquic_mp_golden.h`: the 1-RTT secret, and picoquic's first packet on path 1, a PATH_ACK, a PATH_NEW_CONNECTION_ID and a PATH_ABANDON packet. `test_mp_picoquic_packets` opens each with its path ID and checks the decoded fields against picoquic's own log. This makes one side of the test a real client.
- [ ] **Step 3: Fuzzing.** Add the new decoders to `fuzz_frames.c`, and a mode of `fuzz_onertt.c` with `mp_on` 1 and four slots. `just fuzz-smoke`, then `just fuzz-ci 600`.
- [ ] **Step 4: A second client.** Repeat runs A to C with noq v1.7.0. It is not on the test machine, so its container has to be built first. If it cannot be built, write "not run" in the results, with the reason.
- [ ] **Step 5: Documents.** Set the boxes and test lines in the requirement ledger, add the runs to `docs/verification/interop.md`, then `just features-check`.
- [ ] **Step 6: Gate, commit** each step separately, `feat(token)`, `test(mp)`, `docs(features)`.

---

### Task 16: Several paths over AF_XDP

Task 4 refuses more than one path over AF_XDP. This task allows it for one case: only the client has several addresses, and the server has one interface with one IP address of each family.

What is there already, read in the source:

- `srvxdp_tx.c` takes the peer's MAC address and the server's own IP from a cache keyed by the peer's IP. Each client address therefore gets its own entry, learned from the first frame that comes from it. `srvxdp_rx_deliver` fills the cache of the worker that owns the connection, also for a datagram another worker handed over, so replies on a new path leave from the owner.
- `srvxdp_fwd.c` reads the owning worker from the routing byte at the start of the Destination Connection ID of a short-header packet. It holds for the IDs of paths 1 and up only because Task 10 draws them with `srvrun_issue_cid`. IDs shorter than `NCID_ROUTE_MIN_LEN` carry no routing byte.
- A preferred address is already withdrawn over AF_XDP (`srvrun_pref_wanted`), so it cannot bring in a second server address. One run has one `xdp` driver, bound to one interface.

What has to change: the cache has 64 entries and replaces them in turn. A connection now needs up to four, so with 64 connections it would drop entries in use, and `wired_srvxdp_send` then drops the packet without an error.

What stays as it is: the cache keeps one own IP for each peer IP, and the last packet wins. If a client reaches a second server IP from the same address, replies leave with the wrong source address until its next packet to the first IP arrives. This setup is not supported. The server does not drop such packets: entries never expire and are learned before authentication, so one old or forged packet could lock a client out.

**Files:**
- Modify: `src/transport/io/xdp/xdpmac/xdpmac.h`, `xdpmac.c`
- Modify: `srvrun_pin.c` (`srvrun_start_ok`)
- Modify: `scripts/xdp_smoke.sh`, `.github/workflows/xdp.yml`, both `limits.mdx` pages of the guide
- Test: `tests/transport/xdpmac_test.c`, `tests/transport/srvxdp_test.c`, `tests/app/srvrun_mp_test.c`

**Interfaces:**
- Produces:
  - `XDPMAC_CAP` is the larger of 64 and `WIRED_CONNTABLE_CAP * WIRED_PATH_SLOTS`

**RFC:** §3.1, §5.1. **Requirements:** none of its own; it extends Tasks 4, 10 and 12 to a second driver.

- [ ] **Step 1: Write the failing tests** (none of them needs root; `srvxdp_test.c` already simulates the rings)
  - `test_xdpmac_mp_cap`: `WIRED_CONNTABLE_CAP * WIRED_PATH_SLOTS` peers are learned one after another, and every one is still found.
  - `test_srvxdp_mp_two_addrs`: one client reaches the server from two IPs with two MAC addresses. A reply to each carries that IP's MAC and the server's IP.
  - `test_srvxdp_mp_fwd`: a short-header packet with an ID issued for path 1 through `srvrun_issue_cid`, received on queue 1 from an address not seen before, is delivered by the owner on queue 0. The owner can then send to that address.
  - `test_srvrun_mp_gate`: `max_paths` 4 over AF_XDP is accepted. It is refused with an ID length below `NCID_ROUTE_MIN_LEN`, because packets of a second path may arrive on another queue.
- [ ] **Step 2: Run `just test-fast`.** Expected: undeclared names and the old refusal.
- [ ] **Step 3: Implement.** The cache is searched from the start for each packet. At the default 4 connections its size stays 64. Say in `xdpmac.h` that the size is not a guarantee: forged source addresses and addresses left behind by a migration take entries too, as they do today, and a dropped entry comes back with the client's next packet. For large tables measure the send path before and after; if it is slower beyond noise, start the search at a slot taken from a hash of the address.
- [ ] **Step 4: Two paths over a veth pair.** Add a second part to `scripts/xdp_smoke.sh`: the client's interface gets a second address (10.99.0.3), the server runs with `--max-paths 2 --root`, and picoquic from the image named in "The picoquic run" downloads a 20 MB file with `-M -A 10.99.0.3/<interface index>`. Start its container with `--network none` and move the client end of the veth pair into its network namespace. The part passes on criteria 1, 2, 4 and 5 of "The picoquic run", with at least 10% of the bytes on each path.
- [ ] **Step 5: Let CI run it.** Loading the BPF program needs root, so the script runs in the `veth-smoke` job of `.github/workflows/xdp.yml` and not on the development machine. Until that job has passed, the result is "not run".
- [ ] **Step 6: Guide.** In both `limits.mdx` pages: several paths over AF_XDP need a server with one interface and one IP address of each family. A second server IP on the interface is not supported, and the server cannot detect it at the start.
- [ ] **Step 7: Gate, commit** `feat(srvxdp): several client addresses per connection (RFC 10069 3.1)`

**Independent proof:** the picoquic download in the `veth-smoke` job.

---

### Task 17: Compare schedulers

A separate stage. It closes no requirement, the feature is complete without it, and it starts only after Task 16. It ends in a decision, not necessarily in code.

- [x] **Step 1: Fix the measurement before the candidates.** Client: picoquic with two paths. Networks, set with `tc netem` in the containers: equal (50 Mbit/s, 20 ms each); unequal delay (20 ms and 100 ms); unequal rate (50 and 5 Mbit/s); loss (0% and 2%); one path removed after 2 seconds. Load: one 50 MB file, and 200 responses of 20 KB. Ten runs each. Report the median and the spread of the completion time, and the longest gap without progress.
- [x] **Step 2: Measure the references:** the better single path alone, and failover.
- [x] **Step 3: Measure the four candidates**, one at a time, in `srvrun_mp_pick.c`:

| Candidate | Rule | Expected weak point |
|---|---|---|
| Lowest RTT | The default of Task 14 | A slow path holds back the end of a response |
| Rate-aware | The path on which the packet is expected to arrive first, from its RTT, bytes in flight and pacing rate; it may wait for the fast path | Depends on a good rate estimate |
| Redundant | The last window of a response goes out on both paths | Spends bandwidth twice |
| Stream affinity | A stream stays on one path until that path is skipped; new streams go to the path with the most free window | One large stream cannot use both paths |

- [x] **Step 4: Decide.** Change the default only if a candidate is better than the spread on at least one network and not worse on any other. Record the table either way. Remove candidates that lose.

**Result:** no candidate is adopted; the default stays the lowest RTT and failover stays an option. Six networks, three loads, ten runs each, against picoquic; the table and the reasons are in `docs/verification/interop.md`, section 2.14. Rate-aware and even spreading finish one large file 20-34 % sooner on two networks, mostly because one stream may have 128 packets in flight over all paths together: on these two networks (equal and silent), the lowest RTT gains most of the same with 256. They delay live media on the silent network by about half. Redundancy cuts the worst delay of live media to a quarter when a path is lost, and in return sends that load almost twice (6 MB again; 0.57 MB with a path removed). Failover takes 778 ms for the 200 small files on the equal network, the lowest RTT 464 ms. A large response now has a log of its own with 512 packets (`WIRED_SENDSESS_WIDE`), measured in section 2.15: a 20 MB file takes 4.7 s and not 12.7 s at 50 Mbit/s and 100 ms, and live media beside a file waits longer (p95 37 ms and not 21 ms at 50 Mbit/s and 20 ms).

---

## The picoquic run

**Image:** `privateoctopus/picoquic@sha256:4d1da8e8557cbe526fda8ea7741ff9278aafb7f7c37d3f96a3e38441cfd9ccce`. Its normal entry point needs the interop simulator, so start the client program directly. The server is a static binary and runs in any image, here in the same one.

**Setup.** `$W` is an empty log directory, with `www/`, `certs/`, `dl/` and `qlog/` in it.

```sh
just ninja examples/word_list/wired_server
IMG=privateoctopus/picoquic@sha256:4d1da8e8557cbe526fda8ea7741ff9278aafb7f7c37d3f96a3e38441cfd9ccce
head -c 20000000 /dev/urandom > "$W/www/f20m"
docker network create --subnet 172.31.1.0/24 mpa
docker network create --subnet 172.31.2.0/24 mpb

docker create --name mpsrv --network mpa --ip 172.31.1.10 -v "$W:/w" \
  -v "$PWD/examples/word_list/wired_server:/wired_server:ro" \
  --entrypoint /wired_server "$IMG" \
  --port 4433 --root /w/www --cert /w/certs/cert.pem --key /w/certs/priv.key \
  --max-paths 4 --qlog-file /w/qlog/server.sqlog --keylog-file /w/server.keys
docker network connect --ip 172.31.2.10 mpb mpsrv
docker start mpsrv

docker create --name mpcli --network mpa --ip 172.31.1.20 -v "$W:/w" \
  --entrypoint /picoquic/picoquicdemo "$IMG" \
  -M -A "172.31.2.20/$IFINDEX/172.31.2.10" -a hq-interop -n localhost \
  -o /w/dl -q /w/qlog -l /w/client.log -L 172.31.1.10 4433 /f20m
docker network connect --ip 172.31.2.20 mpb mpcli
docker start -a mpcli; echo "client exit $?" | tee "$W/client.exit"
```

This is the setup of run A, which used a server built with `TEST_MAX_PATHS=1` (Task 4). Runs B to D did not use containers: `picoquicdemo` was copied out of the image and run with the server in two network namespaces under `unshare -Urn`, joined by veth pairs with `tc netem`. That needs neither root nor a second Docker network, and it allows loss, a link that goes down and NAT on one path. What the program has no option for (abandoning a path, a third path later, a path status) was called in the running process with gdb. The commands and results are in `docs/verification/interop.md`, section 2.12.

`IFINDEX` is the index of the client's interface on network `mpb`; read it from `ip -o addr` in a throwaway container attached the same way. Record traffic with `tcpdump -i any -w` in the server's network namespace. That needs root, and Task 15 needs it once. Remove both containers and both networks at the end.

| Run | From task | Difference from the setup above | Must also show |
|---|---|---|---|
| A | 10 | Server built with `TEST_MAX_PATHS=1` and started without `--max-paths`; no `-A` | PATH_ACK and PATH_NEW_CONNECTION_ID for path 0 in both directions |
| B | 14 | none; then once more with 1% loss on `mpb` (`tc netem`) and `-u 200` for a key update | Data packets with path ID 1 from the server, both paths carrying at least 10% of the bytes |
| C | 14 | `docker network disconnect mpa mpcli` 1 second into a 200 MB download | The download completes on path 1, and no gap is longer than 5 seconds |
| D | 14 | Server without `--max-paths`; client still with `-M -A` | No multipath frame and no 0x3e parameter from the server |

**A run passes only when all of these hold:**

1. The client's exit code is 0 and `sha256sum` of the file in `dl/` equals the one in `www/`.
2. picoquic's log shows our `initial_max_path_id` with the expected value (run D: absent).
3. The client's log and the traffic capture agree: the datagrams the server sent from its address on `mpb` appear in the client's log as packets received with path ID 1, apart from lost ones. Our own log does not name the path.
4. No CONNECTION_CLOSE with an error code on either side, and no packet that picoquic reports as failing decryption.
5. What the "Must also show" column asks for is in picoquic's log, not only in ours.
6. The log directory is kept, and `docs/verification/interop.md` names it together with the server's commit.

Anything else is a failure or "not run". A missing log means "not run". This image's program does not contain the name `path_cids_blocked`, so PATH_CIDS_BLOCKED stays covered by unit tests only, and the results must say so.

The interop runner has no multipath case. After Tasks 7, 10, 12 and 14, run its `rebind-port`, `rebind-addr`, `connectionmigration`, `keyupdate`, `ecn`, `retry` and `zerortt` cases with the option off and compare the table with the one before the task.

## What this plan does not implement

Every numbered requirement in `docs/features/rfc10069.md` belongs to one task above; none is dropped. These parts of the RFC are outside this server:

| Part | Reason |
|---|---|
| Opening paths, validating the server's address, giving up on a server that does not answer (§3.1) | Client behaviour; the SDK has no QUIC client role |
| Not opening a path to the handshake address after disable_active_migration, and not using both server addresses (§2.2) | Client behaviour |
| Delaying a PATH_RESPONSE when short of resources (§3.1) | Optional; the server abandons the path instead |
| Closing the connection as soon as PATH_ABANDON is not answered (§3.4) | Optional; the server frees the path and keeps the connection, unless its record of such paths is full |
| Waiting about 1 PTO for a new path when the last one is abandoned (§3.4) | Optional. The server waits only when the client's next path is being validated already, until the validation ends; otherwise it closes at once |
| Coupled congestion control (§5.3) | Guidance; separate controllers meet the requirement. Two paths over one bottleneck may take more than one connection's share |
| Sending PATHS_BLOCKED and PATH_CIDS_BLOCKED (§4.7) | The first is for the side that opens paths, the second is optional |
| Paths over AF_XDP to several server interfaces, or to several server IPs on one interface | One driver serves one interface, and its address cache keeps one own IP for each peer IP. Several client addresses are supported (Task 16) |
| An application call that abandons a path, or a callback that reports path changes | Not requested; APPLICATION_ABANDON_PATH is only received |

## Open points for the coordinator

1. **Status frames that name the limit itself.** §4.3 says a status may be sent for a path "below the maximum path ID limit", while §2.1 and §4 treat the limit as allowed. The plan accepts it and never needs to send it.
2. **How long an unanswered path is kept.** The RFC counts 3 PTO from receiving PATH_ABANDON and leaves the unanswered case open. The plan counts from sending ours. It closes the connection only when more paths go unanswered than the record holds (Task 13).
3. **Slots are allocated before validation** (§7.1, a SHOULD). See "Memory" for why this is acceptable.
