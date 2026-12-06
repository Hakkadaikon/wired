# moqt_chat voice drain: catch up after a stall (plan)

**Goal:** a receiver whose voice playback fell behind (gray quality lamp,
audio stopped) recovers by itself instead of staying stuck until a rejoin.

## Evidence (2026-12-06, production, 4 Chrome windows on one PC, camera + background on)

- Hub log, 10 s windows: `sessions=4 dropped=0 dg_dropped=0 dg_evicted=0`,
  `dg_sent` +~6000/10 s = 4 senders x 50 frames/s x 3 receivers. The hub
  delivered every voice datagram.
- Every peer's quality lamp gray (loss > 2 % or play lag > 150 ms,
  lib/voiceQuality.ts). Tab CPU ~66 %, GPU process ~52 %: not saturated.
- Rejoining ONE window made that window's lamps green and its audio play;
  the other three stayed gray. The stuck state is per-receiver state that a
  rejoin resets (jitter buffer, drain loop, playback sink).
- Not observed: whether loss or lag tripped the lamp, the jitter target.
  The plan fixes every receive-side mechanism that can hold either.

## Root causes (the plan review reproduced 1 and 2 with a copy of jitterBuffer.ts)

1. **Cursor chase after a stall** (lib/jitterBuffer.ts `steadyStep`). During
   a stall the buffer (cap 8) overflows and evicts the oldest seqs, so the
   cursor's expected seq never arrives. With `buf.length >= target` the
   step reports ONE lost per tick, while each new arrival evicts and moves
   the buffer's oldest seq on by one: the gap never closes. Measured: target
   8, a 1 s stall, then exact 20 ms pulls -> every later window 100 % lost.
2. **The drain pulls once per timer fire, not per 20 ms elapsed**
   (hooks/useMoqtChat.ts `startDrainLoop`). A chained 20 ms timeout fires
   every ~21-25 ms, and a hidden window's timers are throttled to 1 s. With
   the target raised to the cap the burst (`buf.length > target + EXCESS`)
   cannot fire, so pulls run below the 50 frames/s arrival, the buffer
   overflows and 1 follows.
3. **Playback lag never shrinks** (lib/playbackSink.ts). The sink's
   scheduled backlog falls only on an underrun; after any catch-up burst it
   stays near its 200 ms cap (MAX_LAG_S), above the lamp's 150 ms threshold,
   and adds that much voice latency for the rest of the session.

## Tasks

### Task 1: jump the cursor past evicted seqs

- `steadyStep`: when the expected seq is not buffered and is serially
  older than `oldest(buf)` (it was evicted or never arrives), report one
  `lost` for it and move the cursor to just before `oldest(buf)`, so the
  next emission plays the oldest buffered frame. Existing behavior for a
  gap inside the buffered range is unchanged.
- Tests (`src/lib/__tests__/jitterBufferPull.test.ts`): target raised to
  the cap by late pushes, a 500 ms stall (25 frames pushed, no pulls), then
  one pull per 20 ms: the lost count stops growing within 3 ticks and every
  later pull is a `frame`. Red on today's code.

### Task 2: drain by elapsed time

- Create `src/lib/drainClock.ts`:
  `createDrainClock(intervalMs: number, maxTicks: number): { ticksDue(nowMs: number): number }`.
  First call returns 1. Later calls return `floor((now - last) / intervalMs)`
  and advance `last` by that many intervals (the remainder carries). Over
  `maxTicks`: return `maxTicks`, set `last = now`. An early fire returns 0.
- `useMoqtChat.ts`: the tick runs `drainAndDecode` for every sender
  `ticksDue(performance.now())` times, `maxTicks = 50` (1 s, the
  hidden-window timer floor). Camera tick and screen-stall checks stay once
  per fire.
- Tests: `src/lib/__tests__/drainClock.test.ts` (first call 1; exact
  multiples; 25 ms fires give 50 +-1 ticks per 1000 ms; early fire 0; a
  5000 ms gap gives `maxTicks` and resyncs).
  `src/lib/__tests__/voiceDrainCatchUp.test.ts`: `JitterBufferManager(own, 8)`
  with the target raised to the cap, one frame pushed every 20 ms for 30 s,
  the timer firing every 23 ms, pulls driven by the clock: at least 98 % of
  pushed frames come out as `frame`. One pull per fire (today's loop): below
  that.

### Task 3: cap the playback backlog at 100 ms

- `playbackSink.ts`: `MAX_LAG_S` 0.2 -> 0.1. A frame that would push the
  backlog past it is dropped (existing rule), so a catch-up burst is
  trimmed instead of becoming permanent latency, and the lag stays under
  the lamp's 150 ms.
- Tests: update the existing cap-boundary test(s) to the new value
  (5 back-to-back 20 ms frames fit, the 6th is skipped).

## Out of scope (recorded, not fixed here)

- Video lag with background on: segmenter + compositor run on the main
  thread per frame (lib/videoSourceController.ts `send`). Worker move is a
  separate plan.
- An AudioWorklet drain (immune to timer throttling). Bigger; Task 2 removes
  the deficit without it.
- Sender/receiver audio clock drift: Task 3's cap bounds its effect.

## Verification

- `pnpm test`, `pnpm check`, `just js-check`.
- e2e s1-voice-clean and s3-voice-loss once each, under the memory cap.
- The 4-window manual repro on production after deploy.

## Progress

- [x] Task 1 — a459d4cb8 (deviation, reviewed: the jump fires only on a
  lost at a full buffer, plus a second emission while full at the cap;
  the plan's wider rule broke 2 PLC tests and collapsed ordinary loss runs)
- [x] Task 2 — 4d835facc
- [x] Task 3 — f4613d644
- [x] Unit 1698 pass, biome, js-check; e2e s1-voice-clean PASS,
  s3-voice-loss PASS (skipped 3/3657 plays at the 100 ms cap)
- [~] Deploy, then the 4-window manual repro (pending: user)

Notes from the review: a main-thread freeze over 100 ms now catches up by
dropping frames at the sink (audio skips, the lamp recovers); a seq that
arrives after the jump counts as late and raises the target by one.
