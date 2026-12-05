# moqt_chat video latency — plan

closed (2026-12-06), successor: none. Open items at the end of Results.

Status: reviewed (2026-12-05; 2 blocking + 8 should-fix folded in). Task 1 was a security fix; it is on main
(`effeb6335`) and the advisory GHSA-jcvc-8mgg-pq58 is published, so this
file is committed from now on.

**Request (user, 2026-12-05):** reduce video (camera / screen share) delay;
proceed as proposed: (1) settle the hub's relay-resource question first,
(2) measure today's video latency and freezes, (3) add a delivery timeout
from the frontend and measure again.

**Scope:** the hub (`src/app/moqt/run/`, SDK C), the frontend
(`examples/moqt_chat/frontend/`) and the e2e (`examples/moqt_chat/e2e/`).
No wire-format change beyond sending parameters the protocol already
defines.

## What is there today (investigation 2026-12-05, file:line in the SDD notes)

- Video (camera and screen) is sent as one Group per uni stream: a
  keyframe every 2 s (`KEYFRAME_INTERVAL_MS`) starts a new Group on a new
  stream; the delta frames follow on the same stream. A write that does
  not finish in 1 s (`SCREEN_WRITE_TIMEOUT_MS`) aborts the stream (a
  RESET), drops the rest of that Group, and the next frame is encoded as
  a keyframe on a new Group.
- The hub relays video on the lossy path with `newest_group_only`: when a
  newer Group arrives, a subscriber's older Group stream is reset.
- Delivery timeouts: the hub parses OBJECT_DELIVERY_TIMEOUT (0x02) and
  SUBGROUP_DELIVERY_TIMEOUT (0x06) from SUBSCRIBE, REQUEST_UPDATE, PUBLISH
  and track properties, takes the minimum, and resets late streams with
  DELIVERY_TIMEOUT. The frontend sends none today. Limit: on the lossy
  path a Group's age is measured from its arrival at the hub, so a
  backlog between the hub and a slow subscriber is handled by the
  existing busy-shed (8 refused sends), not by the timeout.
- Measurement: the e2e measures gaps between decoded frames (p99, stall
  count) but not end-to-end latency (the sender sets `timestampUs: 0`);
  `startUdpProxy` can add loss and delay but has no bandwidth cap; the
  client does not count its own stream resets.
- Task 1's subject (hub relay resources after a publisher's stream
  reset): see the SDD notes; summary for this file once fixed.

## Design (revised after review, 2026-12-05)

### Task 1: hub relay resources after a publisher's stream reset

Details, failure scenarios, the release order and the test list: the
private notes (`.superpowers/sdd/moqt-video-latency-plan/task-1-brief.md`
plus `review-findings.md`). In short:

- On a publisher's RESET_STREAM of a relayed data stream, release what
  the FIN / poisoned paths release, once, in the poisoned path's order
  (subscribers' copies reset, ring returned, entry freed last); a ring
  already returned early is not touched again.
- A per-publisher-session cap on shared rings, so one session cannot hold
  the hub-wide pool (beyond the cap: the lossy path, as when the pool is
  empty).
- Before the fix: reproduce the symptom once locally (uncommitted), keep
  the evidence in the private notes.
- Verification: a small TLA+ model of one relay entry, one ring, two
  subscribers and the pool count (events: data, FIN, publisher reset,
  subscriber STOP_SENDING, newer Group, re-PUBLISH, retire, ring early
  return, drain), checking "every resource released exactly once" and
  "no subscriber copy left open after the publisher's stream ended";
  its counterexamples become TDD rows. Then TDD in C.
- Public text (commit messages) states the functional change only.

### Task 2: measure where video delay comes from

- Latency without a wire change: the sender's tap records `{seq, t}` at
  encode input (the frame `seq` is already on the wire, u16); the
  receiver puts the seq into the decoder input's local timestamp, gets
  it back on the decoded frame and taps `{seq, t}` at draw time; the e2e
  joins them on one `Date.now()` epoch (the voice metrics do the same).
- Counters: sender stream resets; viewer-side stream resets by error
  code (DELIVERY_TIMEOUT vs stale cut); hub `stat_relay_*`,
  `stat_timeout_reset`.
- Network shapes in `startUdpProxy`: a per-direction bottleneck with a
  bounded queue and a drain rate (`next_free = max(now, next_free) +
  bytes*8/rate`; tail-drop above a queue limit of 100 or 500 ms), so a
  slow uplink shows as delay then loss, as on a real link; the proxy
  reports its effective throughput and drops per run. Profiles: clean;
  80 ms delay; 1 % loss; 2 % loss + 40 ms jitter; an uplink cap below
  the measured video throughput (two queue limits).
- One scenario (`s32-video-latency`), two clients, fixed time per
  profile, a table: latency p50/p95/max, freezes, resets by cause,
  hub stats, proxy throughput and drops. Baseline recorded after Task 1.
- Find where the delay sits: sender queue, hub-to-viewer send buffer,
  viewer.

### Task 3: cut the delay where Task 2 finds it

Chosen from Task 2's numbers, each kept only if it improves p95 latency
or freezes without hurting the clean profile:

- `KEYFRAME_INTERVAL_MS` 2000 -> 1000 (halves the freeze after a reset;
  more bits).
- `SCREEN_WRITE_TIMEOUT_MS` 1000 -> a measured value.
- Sender bitrate that steps down on resets / backlog drops and back up
  slowly (the encoder is already `latencyMode: "realtime"`; bitrate is
  fixed by pixel count today).
- A delivery timeout (PUBLISH track property) only if Task 2 shows
  objects older than T at the hub: on the lossy video path the hub's age
  is measured from arrival and objects are forwarded at once, so it is
  not expected to fire (review B1). Its timer table (32, silent when
  full) gets a stat if it is used.
- An age check at the hub's send buffer toward a slow viewer (SDK) if
  the delay sits there.

### Task 4: docs and close

`frontend.md` / `server.md` / `e2e.md`, the results table, the plan
closed; the private notes summarised here once the fix is public.

## Global constraints

- C in `src/`: libc-free, CCN <= 3, nesting <= 2, unity-build unique
  names, the three-point gate plus `fmt-check`, `lint`, `fuzz-smoke` (a
  `src/` API change can break a fuzz harness), `just test-room`.
- Frontend: `just js-check` (CCN <= 10, Halstead).
- Builds and e2e one at a time (4 cores, 4 GB).
- Tests first. Never overwrite a test file.
- Nothing about Task 1's weakness in public text (commit messages, issues,
  this file) until the fix is pushed; then per the owner's decision.

## Review focus

1. Every exit of a relay entry and a shared ring releases it exactly once
   (no double release on reset-then-FIN, reset-then-retire).
2. A reset by one publisher cannot make another participant's data
   undeliverable or degrade it (shared ring, subscriber stream credit).
3. The latency stamp does not change decoding (timestamps are
   monotonic per decoder? check what WebCodecs requires).
4. The rate cap in the proxy is accurate enough that results are
   comparable between runs.
5. The timeout value does not raise freezes on a clean network.

## Tasks

- [x] Task 1: hub relay resources after a stream reset (C, SDK). (done, see Results)
- [x] Task 2: measurement (seq taps, reset counters, proxy bottleneck,
  s32, baseline, where the delay sits). (done, see Results)
- [x] Task 3: cut the delay where Task 2 finds it; measure again. (done, see Results)
- [x] Task 4: docs, results, close. (done, see Results)

## Results

### Task 1: relay resources after a publisher stream reset — done 2026-12-06

- Commits `effeb6335` (the fix) and `7e5809d9e` (a transport bug found
  on the way, below); pushed, deployed to Fly, advisory
  GHSA-jcvc-8mgg-pq58 published (severity low, availability only).
- Fix: a publisher RESET_STREAM releases what FIN releases, once
  (subscribers' copies reset -> ring returned unless returned early ->
  entry freed last); at most 2 shared rings per publisher session
  (`MOQTRUN_REL_SESSION_RINGS`, beyond it the lossy path,
  `stat_rel_capped`); an idle, caught-up ring is returned after
  `WIRED_MOQTREL_STALL_MS` through the early-return path.
- Verification: a TLA+ model (`tasks/loopeng/moqt/relay-reset/`): the
  old code violates "released after the stream ends" and "no copy left
  open" (7 traces); the fix passes all properties over ~249k states;
  5 semantic mutants of the fix are caught. The model was stopped before
  the mechanical mutation pass (judged not worth the time; see the
  conversation). Each trace became a C test; RED before, GREEN after.
- Review changed the cap from 1 to 2: with 1, a second chat message or
  attachment sent while the first one's ring was still draining went
  lossy and could be silently lost.
- Found while checking e2e s13 (5 % loss) failing 3 of 5 runs: not the
  fix but a transport bug. A retransmitted head (offset 0) of a
  WebTransport uni stream claimed a second slot; each resend leaked one
  until the connection closed; at the 12-slot limit a new stream's data
  was acknowledged and discarded (a screen share froze ~4 s). Fixed in
  `7e5809d9e` (look the live slot up first, as the bidi path does), with
  a counter `wtuni_full` and a metrics-record buffer sized for its worst
  case (408 bytes; it was 256). After the fix s13 at 5 % loss passed
  5 of 5 with no stall.
- Size: text +368 bytes for the hub fix.

### Task 2: measurement — done 2026-12-06

- Commit `5d5f1a36a`. Send taps at encode input and render taps at draw
  time joined on the wire seq (no wire change); per-direction bottleneck
  in `udpProxy`; scenario `s32-video-latency`.
- Incident: the first full run (unconstrained) hung the 4 GB machine
  (last log line: the scenario's two Chromium processes starting; no
  OOM record; a reset 24 min later). Since then s32 runs one profile at
  a time inside `systemd-run --user --scope -p MemoryMax=1800M -p
  MemorySwapMax=0`; every profile then passed with 2.3-2.7 GB left free.
- Baseline, user1 -> user2, 45 s per profile, seed 1, uplink cap 555 kbps
  (70 % of the clean uplink, ~780 kbps):

  | profile | track | latency p50/p95 ms | delivered | longest freeze | sender resets |
  | --- | --- | --- | --- | --- | --- |
  | clean | screen | 38 / 357 | 100 % | 0.3 s | 0 |
  | clean | camera | 8 / 105 | 100 % | 0.2 s | 0 |
  | 80 ms one way | screen / camera | 198 / 269, 170 / 200 | 100 % | 0.2 s | 0 |
  | 1 % loss | screen / camera | 31 / 229, 14 / 93 | 100 % | 0.3 s | 0 |
  | 2 % loss + 40 ms jitter | screen | 511 / 1396 | 67 % | 0.9 s | 0 |
  | 2 % loss + 40 ms jitter | camera | 378 / 915 | 77 % | 0.5 s | 0 |
  | uplink cap, 100 ms queue | screen / camera | 1737 / 2896, 2101 / 2824 | 50 % / 29 % | 13 s | 82 / 509 |
  | uplink cap, 500 ms queue | screen / camera | 1787 / 2951, 2277 / 2999 | 53 % / 31 % | 2 s | 150 / 332 |

  Hub relay counters (relay_full, rel_capped, dropped) stayed 0 except 1
  relay_full in the 100 ms cap run.
- Where the delay sits: (1) the sender, by far: with an uplink below
  the video bitrate the latency reaches 2-3 s although the network queue
  holds at most 0.1-0.5 s, so the rest waits in the browser's send
  buffer; the encoder keeps its fixed bitrate, writes time out after
  1 s, the stream is reset and a new (larger) keyframe follows; (2) not
  the hub (its counters are 0, so a hub delivery timeout cannot help);
  (3) loss with reordering costs 0.5-1.4 s and 25-33 % of frames
  (QUIC retransmission waits and Group-level drops); (4) on a clean
  network screen share has a 0.36 s tail (large keyframes).
- Decision for Task 3: sender bitrate adaptation (step down on a write
  timeout / reset / backlog, step back up slowly), for screen and
  camera. Rejected: a shorter keyframe interval (more large frames on a
  thin uplink), a hub delivery timeout (nothing waits at the hub).

### Task 3: sender bitrate adaptation — done 2026-12-06

- `src/lib/bitrateControl.ts` (AIMD: a rejected send cuts the encoder's
  target bitrate by 0.7, at most once a second; after 4 s without a
  rejection it rises by 5 % of the max every 2 s; floors 250 kbps for the
  full-size screen, 150 kbps for the camera and the screen's lo variant;
  max = the existing pixel-count value), wired per lane in
  `screenSharePipeline.ts` (bitrate-only `configure()` when the target
  changes, no forced keyframe; the counter `<track>.bitrate.<variant>`).
- Measured (s32, 45 s, 555 kbps uplink cap, one run each, before = the
  Task 2 baseline from another time, so n = 1 and not interleaved):

  | profile | track | p50/p95 ms | delivered | longest freeze | sender resets |
  | --- | --- | --- | --- | --- | --- |
  | cap, 500 ms queue | screen | 1787/2951 -> 1180/2586 | 53 -> 77 % | 2.1 -> 1.6 s | 150 -> 46 |
  | cap, 500 ms queue | camera | 2277/2999 -> 1513/2654 | 31 -> 48 % | 2.1 -> 1.3 s | 332 -> 188 |
  | clean | screen / camera | 38/357 -> 27/72, 8/105 -> 8/32 | 100 % | unchanged | 0 (controller never acted) |
  | 2 % loss + 40 ms jitter | screen / camera | 511/1396 -> 450/1150, 378/915 -> 396/1078 | 67 -> 77, 77 -> 72 % | 0.9 -> 1.2, 0.5 -> 0.9 s | 0 (never acted; run-to-run noise) |

  Kept: delivery and resets improve clearly on the capped link; nothing
  changes where no send is rejected. Not solved: p95 stays ~2.6 s,
  because a rejection is a late, sparse signal and the target climbs back
  to the max (at the end camera 1000 kbps, screen 969 kbps on a 555 kbps
  link). A faster backlog signal (WebTransport `getStats()`) is the next
  step. Every rejection measured under the cap was a write error, none a
  1 s timeout; the cause of those errors is not investigated.
- Found, pre-existing and separate (100 ms queue profile, also with the
  controller disabled): under the cap the sender's Chrome closes the QUIC
  connection, and after the automatic rejoin that participant's video is
  never relayed again (freezes of 30-37 s to the end of the run). Next
  item to investigate.
- Not verified: whether Chrome emits a keyframe on a bitrate-only
  reconfigure (a `shortcut:` comment marks it); the hardware-encoder
  path.
- `just js-check` green, 1639 unit tests; one review pass (no defects;
  comments corrected).

### Follow-up fixes found by the measurements — done 2026-12-06

- `8bb74b602` (frontend): on a thin uplink the hub's uni-stream limit is
  used up and Chrome rejects `createUnidirectionalStream` at once; the
  client retried per chunk and requested a keyframe each time, ~200
  STREAMS_BLOCKED/s, until Chrome closed the connection (quic_error
  124). A creation failure now backs off 300 ms and resumes at a
  keyframe; video waits for its PUBLISH. STREAMS_BLOCKED in the capped
  run: 2897 -> 11; no quic_error 124.
- `0f42c9083` (frontend): an automatic rejoin (also GOAWAY, id-in-use
  retry, the Rejoin button) stopped screen share and camera and nothing
  restarted them or said so. The capture now stays running and is
  re-published on the new session; Leave stops it; a rejoin that gives
  up, a refused PUBLISH or a GOAWAY to another origin stops it with a
  warning. New e2e `s33-share-survives-rejoin` (video back 1.7-2.3 s
  after the drop).
- `089649ac6` (hub): a stream the hub could not take (relay table full,
  track retire or re-PUBLISH, refused FETCH, unknown alias, slot
  overflow, a second split head) was not recorded, so its next bytes
  were read as a fresh head and the honest publisher's session was
  closed with 0x200. Such streams are now recorded per peer (sized to
  the peer's uni-stream bound) and sent STOP_SENDING; later bytes are
  discarded. Not a security issue (only the sender's own session).
- e2e s13 failed 2 of 9 with the hub fix vs 0 of 7 without; an
  instrumented run showed the fix's paths never fire in s13 (hub
  behaviour identical), the ~3 s gaps come from two consecutive missing
  Groups on a CPU-saturated 4-core machine; p ~0.07, not significant.

## Open items

- Thin uplink: p95 latency stays ~3 s and delivery 30-70 %: the bitrate
  controller reacts to rejected sends, a late signal, and climbs back to
  the max. Next: a backlog signal from WebTransport `getStats()`.
- A second SUBGROUP header split across packets while one is pending
  gets STOP_SENDING (EXCESSIVE_LOAD) instead of being held: the Group is
  lost (no session close any more). Not seen in any run. Fix: hold it, or
  record without STOP while the header is incomplete.
- Video e2e on this 4 GB / 4-core machine: run one at a time inside
  `systemd-run --user --scope -p MemoryMax=1800M -p MemorySwapMax=0`;
  CPU saturation gives 2-3 s gaps unrelated to the code.
- Not verified: whether Chrome emits a keyframe on a bitrate-only
  reconfigure; Firefox/Safari WebCodecs timestamp handling.

## Decisions made without asking

- Kept the bitrate controller on n = 1 per profile (clear delivery and
  reset gains on the capped link, no change where no send is rejected).
  Cost if wrong: revert one commit.
- Stopped the TLA+ mutation pass early (the fix had passed and 5
  semantic mutants were caught). Cost: less assurance on spec strength.
- A screen share does not follow a GOAWAY to another origin (privacy);
  the camera does. Cost: a sharer redirected by the operator restarts
  the share by hand.
