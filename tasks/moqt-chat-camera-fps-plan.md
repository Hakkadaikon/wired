# moqt_chat: adapt the camera frame rate to CPU and uplink (plan)

**Goal:** the camera sends as many frames per second as the sender's
machine and uplink can carry: smoother video on a fast machine with a good
link, fewer frames (voice protected) on a slow or congested one.

## Context

- Camera frames are paced to 10 fps (de4bc1935, videoSourceController
  `createPacer`, FRAME_RATE from screenSharePipeline); background
  processing runs in a worker with one frame in flight (b38aa2b62).
- Sender bitrate control (lib/bitrateControl.ts) already cuts on rejected
  sends and raises after a quiet period; screenBitrate(w, h, fps) scales
  the max bitrate with fps.
- Real 4-window call after the worker (2026-12-07): main thread free
  (500 fires / 10 s), voice 500 sent / 10 s, video lag reduced.

## Design

- Steps: 5, 10, 15, 30 fps. Start at 10.
- Pure controller `src/lib/frameRateControl.ts`:
  `type FpsState`, `fpsInit(): FpsState`,
  `fpsSample(s: FpsState, sample: FpsSample, now: number): FpsState` where
  `FpsSample = { busyMs: number; dropped: number; congested: boolean }`
  summarises the last window: `busyMs` = mean per-frame processing time
  (worker round trip when a background is on, else encode() to output),
  `dropped` = frames dropped because the processor or encoder was still
  busy (videoSourceController's one-in-flight drop, pipeline's backedUp
  drop), `congested` = the camera lane's bitrate is below its max or was
  cut within BITRATE_QUIET_MS.
  - Down one step at once when `dropped > 0`, or `busyMs > 0.8 * period`,
    or `congested`; then hold 2 s.
  - Up one step after 5 s with `dropped == 0`, `busyMs < 0.5 * next period`
    and not congested.
- Wiring (camera only; screen share stays at FRAME_RATE for text):
  capture asks `frameRate: { ideal: 30 }`; the pacer reads the current
  period; the camera pipeline reconfigures the encoder framerate and the
  bitrate max (screenBitrate(w, h, fps) via bitrateWithMax) when fps
  changes; one sample per second.
- Expose the current fps through the existing video taps
  (`videoSet("camera.fps", n)`) for e2e and the manual check.

## Plan review (2026-12-07) — adopted, overrides the Design above

- B1: drop the `congested` signal. Fewer frames at the same bitrate target
  does not lower the bits sent (VP8 makes each frame larger); the uplink is
  already handled by bitrateControl, and "target < max" would hold for
  ~16 s after one cut and pin the fps at 5. A send-backlog drop
  (`lane.unsent > MAX_SEND_BACKLOG`) still counts as `dropped`.
- B2: `dropped` is counted directly (a counter), not inferred from `null`:
  the worker processor's one-in-flight drop and the pipeline's backedUp
  drop. NOT the pacer's intentional skips, NOT the worker's `none` answer.
- B3: no encoder reconfigure and no bitrate-max coupling (configure passes
  no framerate; the camera's max is clamped to 1 Mbps at every step).
- Rules: down one step on `dropped > 0` in the window (hold 2 s); up one
  step after 5 s with `dropped == 0` and `busyMs < 0.5 * next period`.
  `busyMs` = worker round trip with a background; with no background,
  `busyMs = 0` (encode latency in realtime mode does not measure main
  thread load).
- M3: capture follows the step with `track.applyConstraints({ frameRate:
  { ideal: fps } })` (ideal only) instead of capturing 30 fps always; the
  pacer stays as the guard.
- M5: test a pacer period change mid-stream and the `camera.fps` tap.
- M6: first measure the fake camera's real fps in e2e; if it cannot reach
  30, the e2e bar is "fps rises above 10" only when the device allows.

## Tasks

1. frameRateControl.ts + tests (every rule's boundary: 0.8/0.5 thresholds,
   hold 2 s, up after 5 s, floor 5, ceiling 30, congestion).
2. Wiring: pacer period from the controller, sample collection (busyMs,
   dropped, congested), encoder reconfigure + bitrate max, fps tap. Tests:
   controller/pipeline units with fakes.
3. e2e: s35 reports `camera.fps` over time; with the image background on
   this box the fps settles at a step where its PASS bar still holds; with
   `--background=none` the fps rises above 10. Run both once (memory cap
   rules). s22 once.

## Verification

`pnpm test`, `pnpm check`, `pnpm build`, `just js-check`; s35 (image and
none), s22; manual call reading `camera.fps` is optional.

## Progress

- [x] Task 1 — a0d581061
- [x] Task 2 — b90b76ae4. Rulings during implementation: a frame arriving
  while the worker is busy is not a drop and does not use the pacer's
  slot (counting it pinned the image background at 2.5 fps); down also on
  worker round trip > 0.8 x period; capture never asked below 10 fps
  (5 fps capture made the worker wait on a 200 ms grid: 79 decoded vs 102).
- [x] Task 3 — dfd10125a. s35 image: fps 10 -> 5, 102 decoded / 30 s
  (HEAD 100), PASS. s35 none: 10 -> 15 -> 30, 598 decoded (fake camera
  gives 20 fps here), worst lateness up to 46 ms at 30 (bar 50), PASS.
  s22 PASS. Unit 1754, check, build, js-check green.
  Report: .superpowers/sdd/moqt-chat-camera-fps-plan/impl-report.md
