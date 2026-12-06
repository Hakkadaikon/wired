# moqt_chat: keep voice alive on a congested uplink (plan)

**Goal:** when a sender's uplink carries less than its video bitrate, video
quality drops instead of voice disappearing and video lag growing.

## Evidence (2026-12-06, production, 4 Chrome windows on one PC, camera + image background)

- Hub, 10 s windows: `dg_sent` +750..1150 (expected ~6000 = 4 senders x
  50 voice frames/s x 3 receivers), `dropped=0 dg_dropped=0 dg_evicted=0`.
  Voice stopped arriving AT the hub: the loss is on the senders' side.
- Video lag grew to many seconds. Closing two windows (half the uplink
  load, half the CPU) brought both back.
- Camera bitrate: screenBitrate clamps to >= 1 Mbps (lib/screenSharePipeline.ts
  MIN_BITRATE); 4 windows send >= 4 Mbps of video on one home uplink.
- Not yet distinguished: uplink congestion (Chrome expiring queued voice
  datagrams behind video) vs. sender main-thread starvation (the mic's
  encoder output never written). Task 1 makes this visible; Task 2 fixes
  the uplink case.

## Why the current control does not react

lib/bitrateControl.ts cuts only on a REJECTED send (sendGate failure /
SCREEN_WRITE_TIMEOUT_MS). On a congested link Chrome accepts every stream
write into its own QUIC send buffer, so writes resolve, no cut happens,
the buffer (and video lag) grows, and voice datagrams queued behind it
expire inside the browser. `MAX_SEND_BACKLOG` only bounds frames the page
still holds, not the bytes Chrome holds.

## Plan review (2026-12-06) — changes adopted

- RTT excess is a weak primary signal: the e2e bottleneck tail-drops at
  `queueMs` (udpProxy.mjs), AQM/BBR keep RTT flat on real links, and minRtt
  is a lifetime minimum (a path change leaves a permanent excess). Primary
  signals: `datagrams.expiredOutgoing`, `estimatedSendRate`; RTT secondary.
- Count voice at three points (encoder output, sendGate coalesce-drop,
  write done): sendGate's latest-wins drops are invisible at the client.
- A lower bitrate does not drain bytes Chrome already holds; congestion must
  also take the existing reset path (moqtScreenClient.ts abort ->
  onStreamReset -> keyframe).
- Red on today's code is unproven: the write-timeout reset may already cut
  the camera under s32's cap. Pass bar: camera target <= cap - ~60 kbps
  (voice) and voice delivery >= 90 %.
- Chrome's actual getStats() fields are unknown (TS lib has no
  WebTransportStats). Hence Task 0.
- Screen-share lo lane (350 kbps, SSTS band) is not cut.

### Task 0: measure before building

- `e2e/scenarios/s34-voice-uplink-cap.mjs`: 2 participants, user1 camera +
  mic, user1 uplink (flow 0) capped at 800 kbps with an explicit queueMs.
  Through the e2e WebTransport instrumentation (no app change) dump
  `wt.getStats()` every 1 s for user1, plus user2's received voice frames
  per second and user1's camera bitrate target / reset count from the
  existing video taps. Run on today's main: is voice lost, which stats
  fields Chrome fills, do they move under the cap.
- Tasks 1-2 below are fixed after Task 0's numbers (signal choice,
  thresholds, whether the reset path already fires).

### Task 0 result (report: .superpowers/sdd/moqt-chat-uplink-congestion-plan/task0-report.md)

- Chrome 155 has NO `WebTransport.getStats()`: Tasks 1's stats signal is
  dead. The existing write-timeout reset is the only congestion signal.
- 800 kbps never congests (fake camera encodes 400-525 kbps): voice 100 %.
- 300 kbps (red): voice 0.1-0.4 % delivered. The reset path does fire and
  cuts the camera to 178 kbps (< cap), yet the bottleneck stays pinned at
  300 kbps with tail drops and voice never returns. The sender also hands
  only 30-40 of 50 voice frames/s to sendOpusFrame.
- Hypothesis: the uplink is filled by video Chrome already holds. On a new
  Group the previous stream is `close()`d (FIN, moqtScreenClient.ts
  sendVideoChunk), so every closed Group's buffered bytes still drain, and
  voice datagrams wait behind them and expire.

### Task 0b: experiment loop (replaces Tasks 1-2 until a variant goes green)

Measure s34 at 300 kbps for each variant, one change at a time:
- A: on a new Group, `abort()` the previous Group's stream instead of
  `close()` when its last write has not resolved (still backlogged).
- B: abort the previous Group's stream always.
- C: A plus count where voice frames die on the sender (sendGate coalesce
  vs datagram write wait time) to explain the 30-40 frames/s.
Keep the variant that restores voice delivery >= 90 % with the least
change; then write its unit tests (TDD order for the kept change).

### Task 1 (superseded: no getStats in Chrome 155): uplink stats sampler

- `src/lib/uplinkMonitor.ts`, pure:
  `type UplinkSample = { at: number; smoothedRtt?: number; minRtt?: number; expiredOutgoing?: number; lostOutgoing?: number; voiceSent: number }`
  and `uplinkCongested(prev: UplinkSample, cur: UplinkSample): boolean`:
  true when `cur.smoothedRtt - cur.minRtt > UPLINK_RTT_EXCESS_MS` (150) or
  `expiredOutgoing` / `lostOutgoing` grew since `prev`. Missing fields
  (older Chrome, Firefox) never signal.
- `moqtClient.ts`: `uplinkStats(): Promise<Partial<UplinkSample> | undefined>`
  reading `wt.getStats()` (feature-detected; RTT fields in ms, convert if the
  browser reports another unit — check Chrome's actual field names/units
  against its WebTransportStats IDL and cite it in a comment).
- Voice: count datagrams/stream objects written by moqtVoiceClient
  (`voiceSent`).
- Hook: poll every `UPLINK_POLL_MS` (500) while connected; log one
  `console.info("[uplink] rtt=... minRtt=... expired=+n lost=+n voiceSent=+n/s")`
  line every 10 s (the manual repro reads it; voiceSent well under 50/s
  with no expired growth = main-thread starvation, not the uplink).
- Tests: uplinkCongested truth table (rtt excess boundary 150 ms,
  counters growing, missing fields, first sample).

### Task 2: cut video on uplink congestion

- `ScreenSharePipeline` gains `congested(): void` applying
  `bitrateCongested(lane.rate, Date.now())` to every lane (same path as a
  rejected send, so hold/quiet/raise rules are shared).
- The hook calls it on the camera pipeline and the screen-share pipeline
  whenever a poll is congested. The quiet period then blocks raises while
  congestion persists.
- Camera floor stays SMALL_MIN_BITRATE (150 kbps): with 0.7 cuts every
  1 s, 1 Mbps reaches the floor in ~6 s.
- Tests: pipeline test that `congested()` lowers the configured encoder
  bitrate once per BITRATE_HOLD_MS and raises resume only after
  BITRATE_QUIET_MS without congestion; hook-level wiring covered by a
  unit test of the poll step if the hook's Halstead budget allows,
  otherwise extract the step into the lib (as drainDue was).

### Task 3: e2e — voice survives a capped uplink

- New `e2e/scenarios/s34-voice-uplink-cap.mjs` reusing s32's bottleneck
  (flow 0 = user1 -> hub): 2 participants, user1 camera on + mic, uplink
  capped at 800 kbps (below the camera's 1 Mbps start). Pass when, after a
  10 s settle, user2 receives >= 90 % of user1's voice frames over 30 s and
  user1's camera target has dropped below the cap.
- Run red on main first (record the numbers), green after Tasks 1-2. Video
  e2e: one at a time inside the memory cap (MemoryMax=1800M, >= 1500 MB
  available).

## Out of scope

- Moving segmentation/compositing off the main thread (Worker): separate,
  only if Task 1's log shows starvation.
- Hub-side priority between voice datagrams and video streams: the hub
  dropped nothing.

## Verification

- `pnpm test`, `pnpm check`, `just js-check`; s34 red then green; s1 and
  s32 once (no regression); manual 4-window repro reading the `[uplink]`
  log lines.

## Progress

- [x] Task 0 — s34 scenario, f4b223c48 (logs: .superpowers/sdd/moqt-chat-uplink-congestion-plan/task0-runs/)
- [~] Task 0b — kept variant D, 4fcc2416e: voice datagram outgoingMaxAge
  100 ms; s34 at 300 kbps 0.1-0.5 % -> 68.4 % (still under the 90 % bar).
  A (abort backlogged Group): stream writes resolve at once, never fired,
  0.2 %. B (abort always): 0.5 %, the cap stayed full, resets stopped.
  C (count): the sender's missing frames are sendGate coalesce drops; a
  congested datagram write waits 5-50 ms (< 5 ms uncongested, 99.8 %).
  E (D + cut video on slow writes): 72.8 %, not distinct from D in one run.
  s1-voice-clean PASS after D. Report: task0b-report.md.
- [ ] Remaining 32 %: tail drops at the cap while the camera target climbs
  back above it (stream writes never time out). Candidate signal: the voice
  datagram write wait (5-50 ms congested). Decide after the manual repro.
- [ ] Task 1 / 2 — superseded (no getStats in Chrome 155)
- [ ] deploy + manual 4-window repro
