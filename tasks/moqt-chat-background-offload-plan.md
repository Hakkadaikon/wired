# moqt_chat: take camera background processing off the main thread (plan)

**Goal:** a call with camera + background (blur/image) leaves the page's
main thread free, so voice capture/send/playout and video keep real time.

## Evidence (2026-12-06, production, 4 windows on one PC, camera + image, window in front)

- Console probe in one window: a 20 ms setInterval fired 38 and 97 times
  per 10 s (expect ~450), worst lateness 457 / 379 ms. Voice handed to
  sendOpusFrame 15-107 per 10 s (expect 500), received 60-154 (expect 1500).
- Hub: voice ingress fell from ~5600 to ~1000 per 10 s within a minute of
  the cameras starting; the hub dropped nothing.
- Cause in code: `getUserMedia({ video: true })` (lib/videoSourceController.ts)
  delivers ~30 fps; every frame is segmented (MediaPipe segmentForVideo,
  synchronous incl. the mask readback getAsFloat32Array + a per-pixel JS
  loop), composited in WebGL and preview-drawn ON THE MAIN THREAD
  (videoSourceController `send` -> `composite`). The encoder uses 10 fps
  (screenSharePipeline FRAME_RATE), so 2/3 of that work is thrown away.

## Plan review (2026-12-06) — adopted

- B1: FRAME_RATE is only an encoder hint; pushFrame encodes every frame
  unless backed up. At 30 fps the page runs segment + composite + 2 VP8
  encodes (hi/lo) + chunking + the 3 remote decoders' drawImage at 30 fps.
  Task 1 alone cuts the send-side main-thread load to ~1/3.
- B2: MediaPipe in a module worker needs `FilesetResolver.forVisionTasks(dir, true)`
  and `vision_wasm_module_internal.{js,wasm}` copied by `vendor:assets`;
  try a worker start as the first step of Task 2.
- B3: the pump guard keeps its state per pump (not per controller), lets a
  backwards timestamp through (file loop, source switch), first frame
  passes, and paces with `next = max(next + period, ts)` (no 5 ms margin
  that halves a jittery 10 fps).
- M1: constraint `frameRate: { ideal: 10 }` only (max is mandatory ->
  OverconstrainedError on some cameras).
- M2: an async result is pushed only if still `frameAction === "composite"`,
  the same processor is held, and the pipeline exists; otherwise closed.
- M3: no in-thread fallback (the app is Chromium-only: WebTransport,
  MediaStreamTrackProcessor) — delete the in-thread path.
- M5: `new VideoFrame(canvas)` and getAsFloat32Array are synchronous GPU
  readbacks — they move to the worker with Task 2.
- M8: `close` makes the worker close any held frame before terminating.
- Task 3 thresholds are set from the measured red and green numbers, not
  fixed in advance. Order: s35 red on main -> Task 1 -> measure -> Task 2
  -> measure (both tasks run; the user asked for both).

## Tasks

### Task 1: process at the encoder's frame rate

- Capture constraint: `video: { frameRate: { ideal: 10, max: 10 } }`
  (one constant shared with screenSharePipeline's FRAME_RATE; export it).
- Pump guard (cameras may ignore the constraint): `send()` drops a frame
  (closes it, no segment/composite/preview/push) when less than
  `1000 / FRAME_RATE - 5` ms (95 ms) passed since the last frame it
  processed, using the frame timestamp (µs) and falling back to
  performance.now() when absent.
- Tests (videoSourceController tests): frames every 33 ms -> about one in
  three reaches the processor and pushFrame; frames every 100 ms -> all;
  getUserMedia receives the frameRate constraint.

### Task 2: background processing in a Worker

- Worker entry `src/lib/background.worker.ts`: owns the segmenter
  (loadSegmenter, MediaPipe) and the compositor on an OffscreenCanvas
  (WebGL2), loads the background image itself (createImageBitmap from the
  same URL). Message protocol (typed in `src/lib/backgroundWorkerProtocol.ts`):
  `init {basePath, imageUrl}` -> `ready | failed`; `frame {frame: VideoFrame
  (transferred), mode}` -> `out {frame: VideoFrame (transferred)} | none`;
  `contextLost`; `close`.
- Main side `createWorkerBackgroundProcessor(...)` implements the
  controller's processor contract asynchronously: at most ONE frame in
  flight; a frame arriving while one is in flight is closed (latest wins);
  the result is previewed and pushed when it comes back. A worker error,
  `failed`, or `contextLost` reports onFail (the controller's existing
  segmenterLost path) and closes the worker.
- The controller's `composite`/`send` become async-safe (a frame result
  may arrive after the source changed or the controller left: close it).
- Fallback: if `Worker`, `OffscreenCanvas` WebGL2 or VideoFrame transfer is
  unavailable, keep today's in-thread processor.
- Bundling: follow the Next.js version in node_modules/next/dist/docs for
  worker files (`new Worker(new URL("./background.worker.ts", import.meta.url), { type: "module" })`
  or what the docs require); MediaPipe wasm/model paths stay under
  `${basePath}/mediapipe` (public/, copied by vendor:assets).
- Tests: the main-side proxy with a fake Worker (one in flight, drop
  closes, ready/failed/contextLost, late result after leave closes the
  frame); the worker's message handler as a pure function with injected
  segmenter/compositor fakes.

### Task 3: e2e — the main thread stays free

- New `e2e/scenarios/s35-camera-background.mjs`: 2 participants, user1
  camera + image background + mic; inject a 20 ms setInterval probe in
  user1's page; 10 s settle, 30 s window. Pass when user1's probe fires
  >= 400 times per 10 s with worst lateness < 100 ms, user1 hands >= 450
  voice frames per 10 s to sendOpusFrame (voiceTap send), and user2
  decodes user1's camera. Red on main first (record numbers), green after.
- Video e2e: one run at a time, MemoryMax=1800M, >= 1500 MB available.

## Verification

`pnpm test`, `pnpm check`, `pnpm build` (worker bundling), `just js-check`;
s35 red then green; s22-camera and s1 once; manual 4-window repro with the
console probe (tick / send).

## Progress

- [x] Task 1 — de4bc1935 (s35 unchanged on this box: the background took
  ~240 ms a frame, so the camera ran at ~4 fps and there was nothing to pace)
- [x] Task 2 — b38aa2b62. Deviation: a classic worker, not a module worker
  (Turbopack's worker bootstrap calls importScripts; module worker run gave
  0 camera frames), default vision_wasm_internal kept. Review: spec ok,
  quality approved; minors M-1/M-2 fixed in-commit; M-3 (no timeout if the
  worker never answers), M-4 (worker-side unhandled rejection not reported),
  M-6 (throughput ~4.3 -> ~3.4 fps on this box, one frame in flight) open.
- [x] Task 3 — 36d2329a1 + 2bc8169dc. s35 image background: 44 -> 500 fires,
  22 -> 500 voice frames per 10 s, lateness ~250 -> 5-11 ms (final tree,
  PASS). s22-camera PASS after ff1448849 (its tile-name check predated the
  NIP-24 nickname change). Unit 1723 pass, check, build, js-check green.
- [~] deploy + manual 4-window repro (pending: user)
