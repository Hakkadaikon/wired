# BBRv3 (draft-ietf-ccwg-bbr-07) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Each task goes to a quic-coder agent, which edits files and never commits. The coordinator wires `tests/run.c`, runs the gate, commits and pushes.

**Goal:** Replace the SDK's BBR v1 with BBRv3 as specified by draft-ietf-ccwg-bbr-07. CUBIC stays the default.

**Architecture:** Three layers. (1) The sent-packet record keeps a snapshot per packet, and a delivery-rate sampler (`drate`) turns acknowledged packets into one rate sample per server step. (2) `bbr3` is a pure state machine over that sample: no clock, no RNG, no server types; the caller passes time, bytes in flight and a random word. (3) `srvrun` feeds both and reads back `cwnd` and a pacing rate. BBR v1 (`cc/bbr.c`, `bbr.h`) is deleted in the task that switches the wiring over.

**Spec:** `tasks/specs/draft-ietf-ccwg-bbr-07.txt` is the authority. Requirement IDs (BBR-NNN) are defined in `docs/features/draft-ietf-ccwg-bbr.md`; its `note:` lines give the reading where the draft contradicts itself. Each task's tests cover the IDs of its sections; the report lists ID and test name, and the coordinator ticks them.

## Global Constraints

- **Off means unchanged.** With CUBIC or NewReno the server sends the same datagrams at the same times as before.
- **No more memory per connection for the packet record:** `sizeof(sentmeta_pkt)` stays 48 bytes.
- `src/` includes only `common/` headers and other `src/` headers. No libc. Integer arithmetic only.
- Per function: CCN <= 3, nesting <= 2, cognitive complexity <= 4, at most 7 parameters, at most 4 exits. Count branches before writing.
- Every name is global (single translation unit): grep `src tests` before adding one. New prefixes: `drate_`, `bbr3_`, `BBR3_`.
- Units: bytes; microseconds (`u64`, monotonic); bandwidth in bytes per second. Gains in percent. "Infinity" is `~(u64)0` (`BBR3_INF`); never multiply or add to it.
- Per-packet snapshots are `u32` and are compared by wrapping subtraction from the current 64-bit counter. A packet in flight for more than 2^32 us (71 minutes) or 4 GiB of later data is outside this range; the idle and loss timers end it long before.
- Constants (draft sections 2.5 to 2.16): StartupPacingGain 277, DrainPacingGain 50, PROBE_DOWN 90, CRUISE and REFILL 100, UP 125; cwnd gain 200, UP 225, PROBE_RTT 50; pacing margin 1; LossThresh 2; Beta 70; Headroom 15; MinPipeCwnd 4 packets; StartupFullLossCnt 6; MinRTTFilterLen 10 s; ProbeRTTDuration 200 ms; MaxBwFilterLen 2 cycles; ExtraAckedFilterLen 10 rounds.
- `C.has_selective_acks` is always true in QUIC: the branch for connections without it is not written.
- Comments cite the draft section, e.g. `draft-ietf-ccwg-bbr-07 5.3.3.9`.
- No compatibility shims. When a public value or comment changes, `examples/` and `guide/` (ja and en) change in the same commit.

## Decisions the draft leaves open

- **One sample per server step.** All ACK frames of a step count as one ACK (as `srvrun_ackstep` does).
- **Clock:** `srvrun_step_us`, frozen for the step. `P.send_time` is that value. `wired_srvloop` gets `now_us`, set wherever `now_ms` is set.
- **Where the sampler lives:** a `drate` in each `srvloop_path`, beside its sent-packet record, so the one place that records a packet can take the snapshot. Only packets that count as in flight touch it; an ACK-only packet does not.
- **Order within a step, per path:** recorded and unrecorded ACKs; `bbr3_on_spurious`; ECN; losses; the in-flight resync; `drate_finish`; `bbr3_on_ack` at the place of `srvrun_cc_tick`, and only if the step acknowledged bytes or undid a loss response; `bbr3_on_persistent`. `RS.lost` is computed in `drate_finish`, after the loss pass, from the snapshot's `lost`.
- **Loss source:** `srvrun_rec_check`, before `sentmeta_reclaim`, because that pass sees every packet (STREAM, DATAGRAM, control) and still has the snapshot. Left out: packets not in flight; packets below `mig.cc_from_pn`; PMTU probes (RFC 9000 14.4), flagged in the record when sent.
- **Packets the full record refused** (over `SENTMETA_CAP` in flight): STREAM slices count in `delivered` and `lost` by their payload (found in the session pass, before `srvrun_rec_detect`), with their send time, so the send clock advances and recovery can end. Refused DATAGRAM and control packets are counted nowhere, today as after this change: recorded in `docs/security/feature-gaps.md` or the limitations page.
- **Initial rate (5.6.2):** no RTT sample means srtt 0, never the estimator's seed value. The rate is computed again once, at the first sample. Without that, STARTUP would be paced from 1 ms and never slow down.
- **min_rtt for the interval check** is the sampler's own microsecond minimum, not the millisecond-based RTT estimator.
- **C.is_cwnd_limited:** the send pass reports it when data is ready and the next packet does not fit in the window, also while the pacer is closed (2.2 asks whether `cwnd` was fully used). `bbr3` latches it per round.
- **Application-limited (4.1.2.4)** for BBR: nothing left to send, no resend queued, room in the window, and nothing blocked by the peer's credit (4.1.1.3.1 treats receiver limits as network limits). This is a separate condition from `cc.app_limited`.
- **Gains** follow from the state by the table in 5.6.1, in one function; they are not stored. The pseudocode never sets them for the PROBE_BW states.
- **Where text and pseudocode disagree the pseudocode wins:** DRAIN is not capped by `inflight_longterm`; an app-limited loss in PROBE_UP ends the phase without changing `inflight_longterm`. `CheckStartupHighLoss` also sets `full_bw_now`, as A.2 expects. `IsTimeToCruise` uses `max_bw`.
- **InflightAtLoss:** the prefix is 0 when earlier losses already exceed 2%.
- **Undo state is saved once per recovery episode,** when InLossRecovery() turns true, as the text of 5.5.11.1 says. The pseudocode saves on the first loss of every round, and the next lost packet after an exit from PROBE_UP would wipe `undo_state`.
- **A lost packet uses its own sample,** not the RS of the ACK. An ACK that delivers nothing leaves the model alone.
- **UpdateRound()** compares `RS.prior_delivered`. A sample without a reliable rate does not count as a round without growth.
- **Idle restart** paces at `bw` less the 1% margin (pseudocode), and DRAIN ends when `round_count > drain_start_round + 3`.
- **64 KBytes** (5.6.3) is 65536.
- **min_rtt expires only once there is a sample,** so a path opened early does not start in PROBE_RTT.
- **Precautionary exit from PROBE_UP** compares the bytes in flight before the ACK, with one packet of slack. After the ACK they are always below `inflight_longterm`, which caps `cwnd`, and the rule would never fire.
- **The full-pipe estimator is also reset when `inflight_longterm` grows.** In the order of the pseudocode the bound has already passed `cwnd` when IsTimeToGoDown() looks, and with large ACKs the probe would end as a plateau.
- **At least one round between probes** (5.3.3.8.3), also for a BDP below one packet: a PROBE_DOWN that ends before its round never starts a new cycle for `max_bw`, which then cannot fall. The count starts at 0 or 1, so the floor is 2.
- **InLossRecovery():** from the first loss until a packet sent after it is acknowledged (RFC 9002 7.3.2), kept inside `bbr3`.
- **RTO:** QUIC has none. On persistent congestion `cwnd` becomes BBR's minimum window, MinPipeCwnd (RFC 9002 7.6.2; its 2 packets are a recommendation). The state was already saved when the losses were noted and is not saved again. The recovery ends there (RFC 9002 B.8), so a later loss begins a new episode, which can be undone on its own; `prior_cwnd` falls too, so neither an ACK nor the end of PROBE_RTT brings the old window back, but an undo does. The full-pipe estimate and the round's loss count start over, so the outage does not end STARTUP. A PTO alone changes nothing (RFC 9002 6.2).
- **ECN (3.7: CE MUST be treated as congestion):** `ecn_track_on_counts` returns whether the CE count rose, and `srvrun` calls `bbr3_on_ce`: the loss note of 5.5.10.2, and while a bandwidth probe is checked for loss it ends the probe as too much loss does; `inflight_longterm` is not raised again while that episode's recovery lasts. Known limit: marks alone never end STARTUP, whose exit also needs more than 2% of bytes lost.
- **Randomness:** `rng_bytes` seeds one word, drawn only when BBR is chosen; `bbr3` steps it with xorshift. It spreads probe times and is not a secret.
- **TargetInflight() in rounds** is compared in packets: bytes divided by `mss`.
- **Send quantum:** the pacer's bucket stays as it is; `send_quantum` is computed for the offload budget only.

## Review Focus

- A connection that is mostly idle or sends little (voice, chat): its samples are application-limited and must not lower `max_bw`, end STARTUP, or start PROBE_RTT after idling.
- A server step that is late or carries many ACKs: the interval must not become 0 or shorter than min_rtt.
- The path changes (migration) or several paths are open: each path has its own sampler and model, and a new path starts clean.
- A flow with more than `SENTMETA_CAP` packets in flight: bandwidth must not be underestimated.
- 32-bit snapshot wrap on a long-lived connection: a sample taken across the wrap is right.

### Gate for every task

The coder measures its own files only (`just ccn <files>`, `just ninja build/src/<path>.o`). The coordinator commits only if this passes:

```sh
if just test-fast 2>&1 | grep -q "all tests passed" \
   && just test-room 2>&1 | grep -q "all tests passed" \
   && just ninja >/dev/null 2>&1 && just ccn \
   && [ "$(find src -name '*.c' | wc -l)" = "$(find build/src -name '*.o' | wc -l)" ]; then
    git commit -m "<message>"
fi
```

Before a push also: `just test`, `just lint`, `just fmt-check`, `just halstead-check`, `just view-check`, `just fuzz-smoke`, `just docs`, `just features-check`.

---

### Task 1: Snapshot per packet, and the delivery-rate sampler

**Files:** Create `src/transport/recovery/congestion/drate/drate.h`, `drate.c`, `tests/transport/drate_test.c`. Modify `src/transport/recovery/rtx/sentmeta/record.h`, `record.c`, `src/app/http3/server/srvloop/srvloop_sent.c` (zero snapshot), `tests/transport/sentmeta_test.c`.

**Produces** (draft 4.1.2):

```c
typedef struct {     /* P: low 32 bits of counters and times, 24 bytes */
  u32 delivered, lost, delivered_us, first_sent_us, sent_us;
  u32 tx_inflight;   /* C.inflight with this packet, rounded up to even;
                        bit 0: app-limited */
} drate_snap;
typedef struct {     /* C */
  u64 delivered, lost, delivered_us, first_sent_us;
  u64 app_limited;   /* 0 = not limited */
  u64 min_rtt_us;    /* ~0 before a sample */
} drate;
typedef struct {     /* RS, one per step */
  int has_data, app_limited;
  u64 rate;          /* bytes/s; 0 = no reliable sample */
  u64 rtt_us;        /* ~0 = none */
  u64 delivered, prior_delivered, newly_acked, lost, tx_inflight;
  u64 prior_lost, send_elapsed_us, ack_elapsed_us, last_pn, last_sent_us;
} drate_sample;
void drate_init(drate* d, u64 now_us); /* both clocks start now */
void drate_on_sent(drate* d, u64 now_us, u64 inflight_before, u32 bytes, drate_snap* out);
void drate_begin(drate_sample* rs);
void drate_on_acked(drate* d, drate_sample* rs, u64 pn, u32 bytes, const drate_snap* p, u64 now_us);
void drate_on_acked_bare(drate* d, drate_sample* rs, u64 bytes, u64 sent_us, u64 now_us);
void drate_on_lost(drate* d, u64 bytes);
void drate_finish(drate* d, drate_sample* rs);
void drate_mark_limited(drate* d, u64 inflight);
```

`sentmeta_pkt` and `sentmeta_out` get `drate_snap snap` and `u8 probe` (a PMTU probe). `sent_bytes` and `held` become `u16` (the largest packet is 1452), the flags `u8`.

- [ ] Tests, one per rule: `sizeof(sentmeta_pkt) == 48` and the snapshot reads back; the interval is the longer of send and ACK time; an interval below min_rtt gives no rate; the newest packet of the step decides; the app-limited mark clears once `delivered` passes it; sending into an empty network restarts both clocks; packets in flight across `drate_init` give no false rate; all ACKs at one instant do not raise the rate above the send rate; bare ACKs advance the send clock; a sample across a 2^32 wrap of bytes and of time.
- [ ] Implement. No behaviour change in the server.

### Task 2: Model and control parameters

**Files:** Create under `src/transport/recovery/congestion/bbr3/`: `bbr3.h`, `bbr3_impl.h`, `bbr3_model.c` (5.5.1 to 5.5.9, `BoundBWForModel`), `bbr3_ctl.c` (5.6, gains by state, Save/RestoreCwnd). Test: `tests/transport/bbr3_ctl_test.c`.

**Produces:**

```c
typedef struct { u64 now_us, inflight; } bbr3_now;
void bbr3_init(bbr3* b, u64 now_us, u64 init_cwnd, u64 mss, u32 seed); /* no RTT yet */
void bbr3_set_mss(bbr3* b, u64 mss);
u64  bbr3_cwnd(const bbr3* b);
u64  bbr3_pacing_bps(const bbr3* b); /* bytes/s */
u64  bbr3_bw(const bbr3* b);         /* bytes/s; 0 before a sample */
```

- [ ] Tests: rounds; both max filters and their window lengths; min_rtt; the initial rate is redone at the first RTT sample; the pacing rate never falls before the pipe was full; the 1% margin; cwnd grows by at most the acknowledged bytes; each volume cap; the 4-packet floor; no overflow at 10 Gbit/s and 1 s.
- [ ] Implement.

### Task 3: Loss response

**Files:** Create `bbr3_loss.c` (5.3.1.3, 5.5.10). Test: `tests/transport/bbr3_loss_test.c`.

**Produces:** `void bbr3_on_lost(bbr3* b, const drate* d, u64 bytes, const drate_snap* p, const bbr3_now* n);` (`p` = 0 for a packet without a snapshot; `d->lost` already includes it).

- [ ] Tests: 2% threshold on both sides; `InflightAtLoss` with hand-computed numbers, and with earlier losses above 2%; short-term bounds shrink by at most 0.7 per round and only outside probing; STARTUP ends on loss only with 6 events, a full round in recovery and over 2%.
- [ ] Implement.

### Task 4: State machine

**Files:** Create `bbr3_state.c` (STARTUP, DRAIN, PROBE_RTT, idle restart, the `UpdateOnACK` order), `bbr3_probe.c` (5.3.3). Test: `tests/transport/bbr3_test.c`, `tests/transport/bbr3_probe_test.c`.

**Produces:**

```c
void bbr3_on_ack(bbr3* b, drate* d, const drate_sample* rs, const bbr3_now* n);
void bbr3_on_send(bbr3* b, const drate* d, const bbr3_now* n);  /* 5.4.1, before drate_on_sent */
void bbr3_note_cwnd_limited(bbr3* b);
```

- [ ] Tests: every transition and the condition that prevents it; a path opened early and first used after more than 10 s does not start in PROBE_RTT; `inflight_longterm` grows by 1, 2, 4, 8 packets per round in PROBE_UP; precautionary probing in both directions; the plateau exit fires while the pacer, not the window, holds data; PROBE_RTT needs both 200 ms and a round, and is skipped after idling.
- [ ] Implement.

### Task 5: Undo, persistent congestion, CE

**Files:** Create `bbr3_undo.c`. Test: `tests/transport/bbr3_undo_test.c`.

**Produces:**

```c
void bbr3_on_spurious(bbr3* b, const drate* d);
void bbr3_on_persistent(bbr3* b);
void bbr3_on_ce(bbr3* b, const drate* d, const drate_sample* rs, const bbr3_now* n);
u32  bbr3_loss_episode(const bbr3* b); /* changes when a new one starts */
```

- [ ] Tests: undo returns to STARTUP or REFILL and restores the bounds, also after persistent congestion; an episode with a CE mark is not undone; CE lowers the bounds outside probing and ends a probe.
- [ ] Implement.

### Task 6: Path simulator and the draft's test cases

**Files:** Create `tests/transport/bbr3_sim.h` (bottleneck rate, delay, tail-drop buffer, ACK aggregation, token-bucket policer, application rate; fixed seed, event-driven, virtual time, packets as aggregates on fast paths), `tests/transport/bbr3_draft_test.c`.

- [ ] One test per case A.1 to A.22, named `test_bbr3_a01_...` to `test_bbr3_a22_...`, asserting the numbers the case gives (A.1: `max_bw` within 2% of the simulated rate; A.16: down to the new rate after two cycles).
- [ ] A sweep from 64 kbit/s to 10 Gbit/s and 1 ms to 1 s: utilisation after STARTUP above 90% without loss and with a buffer of one BDP, except where the BDP is under 4 packets.
- [ ] An application-limited flow close to the path's rate: how long PROBE_UP lasts (the estimator skips limited samples; the reviewer's simulation showed phases of 8 s) and what it does to the queue. Run it also with idle gaps that keep refreshing `min_rtt`, so that not even PROBE_RTT ends the phase. Both must fail on a bound: with a buffer of one BDP no loss, and a standing queue (median over a second) never above half a BDP; if the draft's rules cannot meet it, record the measured value and why.
- [ ] The simulator calls `bbr3_note_cwnd_limited` when data waits and the window is full, also while the pacer is closed.
- [ ] The whole file runs in under 5 s. Bugs found go back to the task that owns the code.

### Task 7: Feed the sampler in the server, v1 still in control

**Files:** Modify `srvloop_path.h`, `srvloop_sent.c`, and in `srvrun/`: `srvrun_live.c`, `srvrun_loss_timer.c`, `srvrun_pto_probe.c`, `srvrun_closing.c` (`now_us`), `srvrun_feed.c`, `srvrun_reap.c`, `srvrun_recover.c`, `srvrun_persistent.c`, `srvrun_sess.c`, `srvrun_sess_pto.c`, `srvrun_path_cc.c`, `srvrun_retry.c`. Test: `tests/app/srvrun_drate_test.c`.

- [ ] First record a digest of (time, size) of a CUBIC and a NewReno run with a pinned RNG on the base commit; it must not change in this task or the next three.
- [ ] Tests: STREAM, DATAGRAM, control and refused packets reach `delivered` and `lost` once each; PMTU probes, ACK-only packets and packets from before a migration do not; two paths have separate samplers; the step order above.
- [ ] Implement.

### Task 8: Switch the controller

**Files:** Modify `cc/cc.h`, `cc.c`, `ccloss.c`, `ecn.c`, `ecn.h`, `srvrun_bbr.c`, `srvrun_qlog.c`, `srvrun_impl_mp.h`, `srvrun.h` (comment at the bandwidth estimate), the tests that set v1 fields. Delete `cc/bbr.c`, `cc/bbr.h`, `tests/transport/bbr_test.c`.

- [ ] Tests: every Review Focus line through `srvrun`; `wired_server_wt_est_kbps` returns the model's bandwidth; migration and a second path start a clean model; with data waiting, the window full and the pacer closed, the note still arrives and `inflight_longterm` grows (the condition is `srvrun_cwnd_fits`, not `srvrun_cwnd_has_room`, which is 1 during a PTO probe).
- [ ] Implement.

### Task 9: Pace by the model's rate

**Files:** Modify `srvrun_pace.c`, `srvrun_pace_refill.c`, `srvrun_impl_mp.h`.

- [ ] Tests: a rate of 7920 bytes/s is met within 1% over 10 s (today bytes per ms truncates 12% away); BBR is paced below 1 ms RTT and before the first RTT sample; the CUBIC and NewReno digest is unchanged.
- [ ] Implement: bytes per second with a carried remainder for BBR.

### Task 10: Spurious loss detection

**Files:** Create `src/transport/recovery/rtx/lostring/lostring.h`, `.c`; modify `srvrun_recover.c`. Test: `tests/transport/lostring_test.c`, `tests/app/srvrun_rec_test.c`.

- [ ] A ring of the last 16 packets declared lost (key, bytes, episode), for BBR paths, cleared on migration. An ACK of one counts its bytes as delivered (2.2 SHOULD) but never in `ackstep.cc_bytes`. When every packet of the current episode was delivered after all, call `bbr3_on_spurious`, and run `bbr3_on_ack` in that step even if the late ACK is all it holds, because that is what caps the restored window; never for an episode of more than 16 losses or with a CE mark.
- [ ] Tests: reordering beyond the threshold with a later ACK undoes the response; one real loss in the episode prevents it. Measure how long STARTUP takes when an episode of more than 16 losses proves spurious (the reviewer saw up to 7 s) and find the cause.

### Task 11: Documents

- [ ] `docs/features/draft-ietf-ccwg-bbr.md` boxes with their tests, `docs/design/specs.md`, `docs/design/transport.md` 5.1 (states, table, diagram), `docs/security/feature-gaps.md` and limitations, the guide's `handshake-knobs` page (ja, en), `memory.md` if the connection size changed.

### Task 12: Measurement and independent peers

- [ ] Same machine, same seeds, three choices: BBR v1 (base commit), BBRv3, CUBIC. Paths: no loss, 1% and 5% random loss, 100 ms delay with a shallow buffer, a rate limit that drops to a tenth. Report time to finish 20 MB, retransmitted bytes, queueing delay, and the voice delay of the chat scenario `--cc bbr`.
- [ ] The transfer, loss and goodput cases of the interop runner with at least two third-party clients and the server on BBR.
- [ ] Record results in this file. If BBRv3 is worse than v1 anywhere, say so there and in the report to the user.
