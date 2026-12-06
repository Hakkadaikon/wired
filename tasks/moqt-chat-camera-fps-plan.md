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

- [ ] Task 1
- [ ] Task 2
- [ ] Task 3
