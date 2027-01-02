import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FPS_START } from "../frameRateControl";
import {
	createVideoSourceController,
	type FrameLike,
	frameStep,
	isStale,
	type PipelineLike,
	playLoopedVideo,
	type SourceHandle,
	type VideoSourceDeps,
} from "../videoSourceController";

const flush = () => new Promise((r) => setTimeout(r, 0));

// A track whose processor yields the frames the test pushes, and ends on stop().
function fakeTrack() {
	const queue: unknown[] = [];
	let wake: (() => void) | null = null;
	const track = {
		stopped: false,
		stop: vi.fn(() => {
			track.stopped = true;
			wake?.();
		}),
		push(frame: unknown) {
			queue.push(frame);
			wake?.();
		},
		reader: {
			async read(): Promise<{ value: unknown; done: boolean }> {
				for (;;) {
					if (track.stopped) return { value: undefined, done: true };
					if (queue.length) return { value: queue.shift(), done: false };
					await new Promise<void>((r) => {
						wake = r;
					});
				}
			},
		},
	};
	return track;
}

type Track = ReturnType<typeof fakeTrack>;

// Each setup() restarts the clock; frames are 100 ms (one FPS_START
// period) apart, so the pacing guard lets every one through.
let clockUs = 1000;
function frame(name: string, timestamp?: number) {
	const ts = timestamp ?? clockUs;
	if (timestamp === undefined) clockUs += 100_000;
	return { name, timestamp: ts, close: vi.fn() };
}

function deferred<T>() {
	let resolve!: (v: T) => void;
	let reject!: (e: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

function setup(over: Partial<VideoSourceDeps> = {}) {
	clockUs = 1000;
	const camera = fakeTrack();
	const file = fakeTrack();
	const pipeline = {
		pushFrame: vi.fn(),
		requestKeyframe: vi.fn(),
		congested: vi.fn(),
		stop: vi.fn(),
	};
	const fileStop = vi.fn(() => file.stop());
	const views: { source: string; background: string; error: string | null }[] =
		[];
	// each acquisition hands over a live track, as a fresh one would be
	const deps: VideoSourceDeps = {
		getUserMedia: vi.fn(async () => {
			camera.stopped = false;
			return { getVideoTracks: () => [camera] };
		}),
		playFile: vi.fn(async () => {
			file.stopped = false;
			return { track: file, stop: fileStop };
		}),
		defaultFileUrl: "/videos/sample.mp4",
		makeProcessor: (track) => ({
			readable: { getReader: () => (track as Track).reader },
		}),
		loadBackground: vi.fn(async () => ({
			process: async (f: FrameLike) => ({
				name: `comp(${(f as { name: string }).name})`,
				timestamp: 0,
				close: vi.fn(),
			}),
			stop: vi.fn(),
		})),
		startPipeline: vi.fn(async () => pipeline),
		publish: vi.fn(async () => {}),
		unpublish: vi.fn(),
		drawPreview: vi.fn(),
		onChange: (v) => views.push(v),
		...over,
	};
	const ctl = createVideoSourceController(deps);
	const pushed = () =>
		pipeline.pushFrame.mock.calls.map((c) => (c[0] as { name: string }).name);
	const view = () => views.at(-1);
	return { ctl, deps, camera, file, fileStop, pipeline, pushed, view };
}

describe("videoSourceController", () => {
	it("camera on publishes and pushes raw frames with a preview", async () => {
		const t = setup();
		t.ctl.toggle("camera");
		await flush();
		expect(t.deps.getUserMedia).toHaveBeenCalledWith({
			video: { frameRate: { ideal: FPS_START } },
			audio: false,
		});
		expect(t.deps.publish).toHaveBeenCalledTimes(1);
		t.camera.push(frame("c1"));
		await flush();
		expect(t.pushed()).toEqual(["c1"]);
		expect(t.deps.drawPreview).toHaveBeenCalledTimes(1);
		expect(t.view()).toEqual({
			source: "camera",
			background: "none",
			error: null,
		});
	});

	it("an image background drops frames until the segmenter is ready, then composites", async () => {
		const seg =
			deferred<Awaited<ReturnType<VideoSourceDeps["loadBackground"]>>>();
		const t = setup({ loadBackground: vi.fn(() => seg.promise) });
		t.ctl.toggle("camera");
		t.ctl.setBackground("image");
		await flush();
		const raw = frame("c1");
		t.camera.push(raw);
		await flush();
		expect(t.pushed()).toEqual([]);
		expect(raw.close).toHaveBeenCalled();
		seg.resolve({
			process: async (f) => ({
				name: `comp(${(f as { name: string }).name})`,
				timestamp: 0,
			}),
			stop: vi.fn(),
		});
		await flush();
		const c2 = frame("c2");
		t.camera.push(c2);
		await flush();
		expect(t.pushed()).toEqual(["comp(c2)"]);
		expect(c2.close).toHaveBeenCalled();
		expect(t.view()?.background).toBe("image");
	});

	it("changing the background keeps the camera and its track", async () => {
		const t = setup();
		t.ctl.toggle("camera");
		await flush();
		t.ctl.setBackground("blur");
		t.ctl.setBackground("none");
		await flush();
		expect(t.deps.getUserMedia).toHaveBeenCalledTimes(1);
		expect(t.camera.stop).not.toHaveBeenCalled();
	});

	it("switching to the file stops the camera track and pushes file frames", async () => {
		const t = setup();
		t.ctl.toggle("camera");
		await flush();
		t.ctl.toggle("file");
		expect(t.camera.stop).toHaveBeenCalled();
		await flush();
		expect(t.deps.playFile).toHaveBeenCalledWith("/videos/sample.mp4");
		expect(t.pipeline.requestKeyframe).toHaveBeenCalled();
		expect(t.deps.publish).toHaveBeenCalledTimes(1);
		t.file.push(frame("f1"));
		await flush();
		expect(t.pushed()).toEqual(["f1"]);
		expect(t.view()?.source).toBe("file");
	});

	it("a picked file plays that url; toggling again goes back to the sample", async () => {
		const t = setup();
		t.ctl.pickFile("blob:x");
		await flush();
		expect(t.deps.playFile).toHaveBeenLastCalledWith("blob:x");
		t.ctl.toggle("file");
		expect(t.fileStop).toHaveBeenCalled();
		t.ctl.toggle("file");
		await flush();
		expect(t.deps.playFile).toHaveBeenLastCalledWith("/videos/sample.mp4");
	});

	it("a getUserMedia that resolves after off is stopped and never published", async () => {
		const gum = deferred<{ getVideoTracks: () => Track[] }>();
		const t = setup({ getUserMedia: vi.fn(() => gum.promise) });
		t.ctl.toggle("camera");
		t.ctl.toggle("camera");
		gum.resolve({ getVideoTracks: () => [t.camera] });
		await flush();
		expect(t.camera.stop).toHaveBeenCalled();
		expect(t.deps.publish).not.toHaveBeenCalled();
		expect(t.view()?.source).toBe("off");
	});

	it("a getUserMedia that resolves after switching to the file is stopped", async () => {
		const gum = deferred<{ getVideoTracks: () => Track[] }>();
		const t = setup({ getUserMedia: vi.fn(() => gum.promise) });
		t.ctl.toggle("camera");
		t.ctl.toggle("file");
		gum.resolve({ getVideoTracks: () => [t.camera] });
		await flush();
		expect(t.camera.stop).toHaveBeenCalled();
		t.file.push(frame("f1"));
		await flush();
		expect(t.pushed()).toEqual(["f1"]);
	});

	it("off unpublishes and stops the track, the pipeline and the segmenter", async () => {
		const stop = vi.fn();
		const t = setup({
			loadBackground: vi.fn(async () => ({ process: async () => null, stop })),
		});
		t.ctl.toggle("camera");
		t.ctl.setBackground("blur");
		await flush();
		t.ctl.toggle("camera");
		expect(t.camera.stop).toHaveBeenCalled();
		expect(t.pipeline.stop).toHaveBeenCalled();
		expect(t.deps.unpublish).toHaveBeenCalledTimes(1);
		expect(stop).toHaveBeenCalled();
		// the track this off stopped ending is not a failure
		await flush();
		expect(t.view()).toMatchObject({ source: "off", error: null });
	});

	it("a camera failure shows an error and returns to off", async () => {
		const t = setup({
			getUserMedia: vi.fn(async () => {
				throw new Error("denied");
			}),
		});
		t.ctl.toggle("camera");
		await flush();
		expect(t.view()).toEqual({
			source: "off",
			background: "none",
			error: "Camera could not be started",
		});
		expect(t.deps.publish).not.toHaveBeenCalled();
	});

	it("a file failure shows its own error", async () => {
		const t = setup({
			playFile: vi.fn(async () => {
				throw new Error("bad mp4");
			}),
		});
		t.ctl.toggle("file");
		await flush();
		expect(t.view()?.error).toBe("Video file could not be played");
	});

	it("a pipeline that fails to start turns the source off with an error", async () => {
		const t = setup({
			startPipeline: vi.fn(async () => {
				throw new Error("no encoder");
			}),
		});
		t.ctl.toggle("camera");
		await flush();
		expect(t.camera.stop).toHaveBeenCalled();
		expect(t.view()?.source).toBe("off");
		expect(t.view()?.error).toBe("Video could not be published");
	});

	it("a publish that rejects turns the source off with a publish error", async () => {
		const t = setup({
			publish: vi.fn(async () => {
				throw new Error("announce refused");
			}),
		});
		t.ctl.toggle("file");
		await flush();
		expect(t.fileStop).toHaveBeenCalled();
		expect(t.pipeline.stop).toHaveBeenCalled();
		expect(t.view()).toEqual({
			source: "off",
			background: "none",
			error: "Video could not be published",
		});
	});

	it("a publish that resolves after off is withdrawn again", async () => {
		const pub = deferred<void>();
		const t = setup({ publish: vi.fn(() => pub.promise) });
		t.ctl.toggle("camera");
		await flush();
		t.ctl.toggle("camera");
		expect(t.deps.unpublish).toHaveBeenCalledTimes(1);
		pub.resolve();
		await flush();
		expect(t.deps.unpublish).toHaveBeenCalledTimes(2);
	});

	it("an encode error turns the source off and stays until the next selection", async () => {
		let encodeError = () => {};
		const t = setup({
			startPipeline: vi.fn(async (onError: () => void) => {
				encodeError = onError;
				return t.pipeline;
			}),
		});
		t.ctl.toggle("camera");
		await flush();
		encodeError();
		expect(t.camera.stop).toHaveBeenCalled();
		t.ctl.setBackground("blur");
		expect(t.view()).toEqual({
			source: "off",
			background: "blur",
			error: "Video could not be encoded",
		});
		t.ctl.toggle("camera");
		expect(t.view()?.error).toBeNull();
	});

	it("an encode error of a stopped pipeline does not touch the next one", async () => {
		let encodeError = () => {};
		const t = setup({
			startPipeline: vi.fn(async (onError: () => void) => {
				encodeError = onError;
				return t.pipeline;
			}),
		});
		t.ctl.toggle("camera");
		await flush();
		const old = encodeError;
		t.ctl.toggle("camera");
		t.ctl.toggle("camera");
		await flush();
		old();
		expect(t.view()).toMatchObject({ source: "camera", error: null });
	});

	it("a processor that cannot be made turns the source off with a frames error", async () => {
		const t = setup({
			makeProcessor: () => {
				throw new Error("no MediaStreamTrackProcessor");
			},
		});
		t.ctl.toggle("camera");
		await flush();
		expect(t.camera.stop).toHaveBeenCalled();
		expect(t.view()).toMatchObject({
			source: "off",
			error: "Video frames stopped",
		});
	});

	it("a pushFrame that throws turns the source off with a frames error", async () => {
		const t = setup();
		t.pipeline.pushFrame.mockImplementation(() => {
			throw new Error("encoder closed");
		});
		t.ctl.toggle("camera");
		await flush();
		t.camera.push(frame("c1"));
		await flush();
		expect(t.view()).toMatchObject({
			source: "off",
			error: "Video frames stopped",
		});
	});

	it("a preview that throws does not stop the frame going out", async () => {
		const t = setup({
			drawPreview: vi.fn(() => {
				throw new Error("canvas");
			}),
		});
		t.ctl.toggle("camera");
		await flush();
		t.camera.push(frame("c1"));
		await flush();
		expect(t.pushed()).toEqual(["c1"]);
		expect(t.view()).toMatchObject({ source: "camera", error: null });
	});

	it("a frame before the pipeline exists is closed, not pushed", async () => {
		const p = deferred<PipelineLike>();
		const t = setup({ startPipeline: vi.fn(() => p.promise) });
		t.ctl.toggle("camera");
		await flush();
		const early = frame("early");
		t.camera.push(early);
		await flush();
		expect(early.close).toHaveBeenCalled();
		p.resolve(t.pipeline);
		await flush();
		expect(t.pushed()).toEqual([]);
	});

	it("the held camera ending by itself turns the source off", async () => {
		const t = setup();
		t.ctl.toggle("camera");
		await flush();
		t.camera.stop(); // unplugged: the track ends without the controller
		await flush();
		expect(t.view()).toMatchObject({
			source: "off",
			error: "Video frames stopped",
		});
		expect(t.deps.unpublish).toHaveBeenCalled();
	});

	it("a camera without a video track fails and holds nothing", async () => {
		const makeProcessor = vi.fn();
		const t = setup({
			getUserMedia: vi.fn(async () => ({ getVideoTracks: () => [] })),
			makeProcessor,
		});
		t.ctl.toggle("camera");
		await flush();
		expect(t.view()).toMatchObject({
			source: "off",
			error: "Camera could not be started",
		});
		expect(makeProcessor).not.toHaveBeenCalled();
		expect(t.deps.publish).not.toHaveBeenCalled();
	});

	it("an off while the pipeline is starting stops that pipeline", async () => {
		const p = deferred<PipelineLike>();
		const t = setup({ startPipeline: vi.fn(() => p.promise) });
		t.ctl.toggle("camera");
		await flush();
		t.ctl.toggle("camera");
		p.resolve(t.pipeline);
		await flush();
		expect(t.pipeline.stop).toHaveBeenCalled();
		expect(t.deps.publish).not.toHaveBeenCalled();
	});

	it("leave cleans up and ignores later picks", async () => {
		const t = setup();
		t.ctl.toggle("camera");
		await flush();
		t.ctl.leave();
		expect(t.camera.stop).toHaveBeenCalled();
		expect(t.deps.unpublish).toHaveBeenCalled();
		t.ctl.toggle("camera");
		expect(t.deps.getUserMedia).toHaveBeenCalledTimes(1);
	});

	it("a segmenter that loads after leave is stopped", async () => {
		const seg =
			deferred<Awaited<ReturnType<VideoSourceDeps["loadBackground"]>>>();
		const t = setup({ loadBackground: vi.fn(() => seg.promise) });
		t.ctl.toggle("camera");
		t.ctl.setBackground("blur");
		t.ctl.leave();
		const stop = vi.fn();
		seg.resolve({ process: async () => null, stop });
		await flush();
		expect(stop).toHaveBeenCalled();
	});

	it("a background failure reported after it was ready withholds frames and shows an error", async () => {
		let fail = () => {};
		const stop = vi.fn();
		const t = setup({
			loadBackground: vi.fn(async (onFail: () => void) => {
				fail = onFail;
				return { process: async () => ({ name: "comp", timestamp: 0 }), stop };
			}),
		});
		t.ctl.toggle("camera");
		t.ctl.setBackground("blur");
		await flush();
		fail();
		expect(stop).toHaveBeenCalled();
		t.camera.push(frame("c1"));
		await flush();
		expect(t.pushed()).toEqual([]);
		expect(t.view()?.error).toBe("Background effect could not be loaded");
	});

	it("a lost background after reselecting the camera still withholds frames", async () => {
		let fail = () => {};
		const t = setup({
			loadBackground: vi.fn(async (onFail: () => void) => {
				fail = onFail;
				return {
					process: async () => ({ name: "comp", timestamp: 0 }),
					stop: vi.fn(),
				};
			}),
		});
		t.ctl.toggle("camera");
		t.ctl.setBackground("blur");
		await flush();
		t.ctl.toggle("file");
		t.ctl.toggle("camera");
		await flush();
		fail();
		t.camera.push(frame("c1"));
		await flush();
		expect(t.pushed()).toEqual([]);
		expect(t.view()?.error).toBe("Background effect could not be loaded");
	});

	it("a lost report from a background already released changes nothing", async () => {
		let fail = () => {};
		const t = setup({
			loadBackground: vi.fn(async (onFail: () => void) => {
				fail = onFail;
				return {
					process: async () => ({ name: "comp", timestamp: 0 }),
					stop: vi.fn(),
				};
			}),
		});
		t.ctl.toggle("camera");
		t.ctl.setBackground("blur");
		await flush();
		t.ctl.setBackground("none");
		const before = t.view();
		fail();
		expect(t.view()).toBe(before);
		t.camera.push(frame("c1"));
		await flush();
		expect(t.pushed()).toEqual(["c1"]);
	});

	it("after a background load failure, background none clears the error and raw frames flow", async () => {
		const t = setup({
			loadBackground: vi.fn(async () => {
				throw new Error("wasm");
			}),
		});
		t.ctl.toggle("camera");
		t.ctl.setBackground("blur");
		await flush();
		expect(t.view()?.error).toBe("Background effect could not be loaded");
		t.ctl.setBackground("none");
		expect(t.view()?.error).toBeNull();
		t.camera.push(frame("c1"));
		await flush();
		expect(t.pushed()).toEqual(["c1"]);
	});

	it("the preview draws exactly the pushed (composited) frame, never a dropped one", async () => {
		const seg =
			deferred<Awaited<ReturnType<VideoSourceDeps["loadBackground"]>>>();
		const t = setup({ loadBackground: vi.fn(() => seg.promise) });
		t.ctl.toggle("camera");
		t.ctl.setBackground("blur");
		await flush();
		t.camera.push(frame("dropped"));
		await flush();
		expect(t.deps.drawPreview).not.toHaveBeenCalled();
		seg.resolve({
			process: async (f) => ({
				name: `comp(${(f as { name: string }).name})`,
				timestamp: 0,
			}),
			stop: vi.fn(),
		});
		await flush();
		t.camera.push(frame("c2"));
		await flush();
		const drawn = vi.mocked(t.deps.drawPreview).mock.calls.map((c) => c[0]);
		expect(drawn).toEqual(t.pipeline.pushFrame.mock.calls.map((c) => c[0]));
		expect(drawn).toEqual([{ name: "comp(c2)", timestamp: 0 }]);
	});

	it("a reopened send stream asks the running pipeline for a keyframe", async () => {
		const t = setup();
		t.ctl.requestKeyframe();
		t.ctl.toggle("camera");
		await flush();
		t.pipeline.requestKeyframe.mockClear();
		t.ctl.requestKeyframe();
		expect(t.pipeline.requestKeyframe).toHaveBeenCalledTimes(1);
		t.ctl.requestKeyframe(true); // a viewer's request stays one
		expect(t.pipeline.requestKeyframe).toHaveBeenLastCalledWith(true);
	});

	it("a full uplink reaches the running pipeline", async () => {
		const t = setup();
		t.ctl.congested("hi"); // nothing runs yet
		t.ctl.toggle("camera");
		await flush();
		t.ctl.congested("hi");
		expect(t.pipeline.congested.mock.calls).toEqual([["hi"]]);
	});

	it("mp4 audio is never processed: only the player's video track is read", async () => {
		const makeProcessor = vi.fn((track: unknown) => ({
			readable: { getReader: () => (track as Track).reader },
		}));
		const t = setup({ makeProcessor });
		t.ctl.toggle("file");
		await flush();
		expect(makeProcessor).toHaveBeenCalledExactlyOnceWith(t.file);
	});
});

// Completions that arrive after the source moved on.
describe("videoSourceController pacing at FPS_START", () => {
	// Pushes camera frames `stepMs` apart (from t=0) and returns how many
	// reached the processor and the pipeline, and the frames.
	async function paced(n: number, stepMs: number) {
		const process = vi.fn(async (f: FrameLike) => f);
		const t = setup({
			loadBackground: vi.fn(async () => ({ process, stop: vi.fn() })),
		});
		t.ctl.toggle("camera");
		t.ctl.setBackground("image");
		await flush();
		const frames = Array.from({ length: n }, (_, i) =>
			frame(`c${i}`, i * stepMs * 1000),
		);
		for (const f of frames) t.camera.push(f);
		await flush();
		return { t, frames, processed: process.mock.calls.length };
	}

	it("a 30 fps camera reaches the processor and pipeline at FPS_START", async () => {
		const { t, frames, processed } = await paced(30, 33);
		// 0, 99 (< 100: dropped) ... the cadence keeps every third frame
		expect(processed).toBe(10);
		expect(t.pushed()).toHaveLength(10);
		expect(t.deps.drawPreview).toHaveBeenCalledTimes(10);
		for (const f of frames) expect(f.close).toHaveBeenCalled();
	});

	it("a camera at FPS_START keeps every frame", async () => {
		const { processed } = await paced(10, 100);
		expect(processed).toBe(10);
	});

	it("a backwards timestamp (file loop) is let through", async () => {
		const t = setup();
		t.ctl.toggle("file");
		await flush();
		for (const ts of [5_000_000, 5_033_000, 0, 33_000])
			t.file.push(frame(`f${ts}`, ts));
		await flush();
		expect(t.pushed()).toEqual(["f5000000", "f0"]);
	});

	it("each source paces on its own: the file's first frame passes", async () => {
		const t = setup();
		t.ctl.toggle("camera");
		await flush();
		t.camera.push(frame("c", 1_000_000));
		await flush();
		t.ctl.toggle("file");
		await flush();
		t.file.push(frame("f", 1_050_000));
		await flush();
		expect(t.pushed()).toEqual(["c", "f"]);
	});

	it("a frame without a timestamp is paced by performance.now()", async () => {
		const now = vi.spyOn(performance, "now");
		const t = setup();
		t.ctl.toggle("camera");
		await flush();
		for (const [name, ms] of [
			["a", 0],
			["b", 50],
			["c", 100],
		] as const) {
			now.mockReturnValue(ms);
			t.camera.push({ name, close: vi.fn() });
			await flush();
		}
		now.mockRestore();
		expect(t.pushed()).toEqual(["a", "c"]);
	});
});

// frameRateControl.ts driven from the pump: one sample per second of the
// performance.now() clock, the pacer and the capture following the step.
describe("videoSourceController adaptive frame rate", () => {
	const taps = globalThis as { __wiredVideoCounters?: Record<string, number> };
	let nowMs = 0;
	const fps = () => taps.__wiredVideoCounters?.["camera.fps"];

	beforeEach(() => {
		nowMs = 0;
		vi.spyOn(performance, "now").mockImplementation(() => nowMs);
		taps.__wiredVideoCounters = {};
	});
	afterEach(() => {
		vi.restoreAllMocks();
		taps.__wiredVideoCounters = undefined;
	});

	// Camera frames every `stepMs` over [fromMs, toMs), one read each; the
	// number that reached the pipeline.
	async function feed(
		t: ReturnType<typeof setup>,
		fromMs: number,
		toMs: number,
		stepMs = 33,
	) {
		const before = t.pipeline.pushFrame.mock.calls.length;
		for (let ms = fromMs; ms < toMs; ms += stepMs) {
			nowMs = ms;
			t.camera.push(frame(`c${ms}`, ms * 1000));
			await flush();
		}
		return t.pipeline.pushFrame.mock.calls.length - before;
	}

	async function camera(over: Partial<VideoSourceDeps> = {}) {
		const t = setup(over);
		const applyConstraints = vi.fn(async () => {
			throw new Error("OverconstrainedError");
		});
		Object.assign(t.camera, { applyConstraints });
		t.ctl.toggle("camera");
		await flush();
		return { t, applyConstraints };
	}

	it("starts at 10 fps on the tap and asks the camera for it", async () => {
		const { t } = await camera();
		expect(fps()).toBe(10);
		expect(t.deps.getUserMedia).toHaveBeenCalledWith({
			video: { frameRate: { ideal: FPS_START } },
			audio: false,
		});
		expect(await feed(t, 0, 1000)).toBe(10);
	});

	it("no drops and no background: steps up to 15 then 30, pacer and capture follow", async () => {
		const { t, applyConstraints } = await camera();
		// a 30 fps source, fed without gaps (each range ends on its step)
		await feed(t, 0, 33 * 158); // 5214 ms
		expect(fps()).toBe(15);
		expect(applyConstraints).toHaveBeenLastCalledWith({
			frameRate: { ideal: 15 },
		});
		// 2 s at 15 fps, +-1 for where the cadence falls
		const at15 = await feed(t, 33 * 158, 33 * 218);
		expect(Math.abs(at15 - 30)).toBeLessThanOrEqual(1);
		await feed(t, 33 * 218, 33 * 318); // 10494 ms
		expect(fps()).toBe(30);
		// a rejected constraint keeps the source running
		expect(t.view()).toMatchObject({ source: "camera", error: null });
		const at30 = await feed(t, 33 * 318, 33 * 378);
		expect(Math.abs(at30 - 60)).toBeLessThanOrEqual(1);
	});

	it("a frame the pipeline drops (backlog) steps down to 5 fps", async () => {
		const t = setup();
		t.pipeline.pushFrame.mockReturnValue(true);
		t.ctl.toggle("camera");
		await flush();
		await feed(t, 0, 1100, 100);
		expect(fps()).toBe(5);
		expect(await feed(t, 1100, 3100, 100)).toBe(10);
	});

	it("stepping down to 5 fps keeps the capture at 10 fps", async () => {
		const { t, applyConstraints } = await camera();
		t.pipeline.pushFrame.mockReturnValue(true);
		await feed(t, 0, 1100, 100);
		expect(fps()).toBe(5);
		// a slower capture would make a busy worker wait on a 200 ms grid
		expect(applyConstraints).toHaveBeenLastCalledWith({
			frameRate: { ideal: 10 },
		});
	});

	it("a frame arriving while the worker is busy is closed, not counted", async () => {
		const process = vi.fn(() => new Promise<FrameLike | null>(() => {}));
		const { t } = await camera({
			loadBackground: vi.fn(async () => ({ process, stop: vi.fn() })),
		});
		t.ctl.setBackground("image");
		await flush();
		const busy = frame("busy", 100_000);
		t.camera.push(frame("c", 0));
		t.camera.push(busy);
		await flush();
		await feed(t, 200, 1200, 100);
		expect(process).toHaveBeenCalledOnce();
		expect(busy.close).toHaveBeenCalled();
		expect(fps()).toBe(10);
	});

	it("a busy frame does not use up the pacer's cadence", async () => {
		const results: ReturnType<typeof deferred<FrameLike | null>>[] = [];
		const process = vi.fn(() => {
			results.push(deferred<FrameLike | null>());
			return (results.at(-1) as (typeof results)[0]).promise;
		});
		const { t } = await camera({
			loadBackground: vi.fn(async () => ({ process, stop: vi.fn() })),
		});
		t.ctl.setBackground("image");
		await flush();
		await feed(t, 0, 165); // c0 to the worker; c33..c132 while busy
		nowMs = 140;
		results[0].resolve(null);
		await flush();
		await feed(t, 165, 166);
		// c132 did not move the cadence to 200 ms: the next frame goes through
		expect(process.mock.calls.map((c) => (c as unknown[])[0])).toMatchObject([
			{ name: "c0" },
			{ name: "c165" },
		]);
	});

	it.each([
		[10, 15],
		[40, 10],
		[90, 5],
	])(
		"a %i ms worker round trip at 10 fps -> %i fps after 5 s",
		async (busyMs, want) => {
			const process = vi.fn(async (f: FrameLike) => {
				nowMs += busyMs;
				return f;
			});
			const { t } = await camera({
				loadBackground: vi.fn(async () => ({ process, stop: vi.fn() })),
			});
			t.ctl.setBackground("image");
			await flush();
			await feed(t, 0, 5100, 100);
			expect(fps()).toBe(want);
		},
	);
});

describe("videoSourceController late completions", () => {
	it("an encode error while the next source is still coming turns it off; the late file is stopped", async () => {
		let encodeError = () => {};
		const play = deferred<SourceHandle>();
		const t = setup({
			startPipeline: vi.fn(async (onError: () => void) => {
				encodeError = onError;
				return t.pipeline;
			}),
			playFile: vi.fn(() => play.promise),
		});
		t.ctl.toggle("camera");
		await flush();
		t.ctl.toggle("file");
		expect(t.camera.stopped).toBe(true);
		encodeError();
		expect(t.deps.unpublish).toHaveBeenCalledOnce();
		expect(t.view()).toMatchObject({
			source: "off",
			error: "Video could not be encoded",
		});
		const stop = vi.fn();
		t.file.push(frame("late"));
		play.resolve({ track: t.file, stop });
		await flush();
		expect(stop).toHaveBeenCalledOnce();
		expect(t.pipeline.pushFrame).not.toHaveBeenCalled();
		expect(t.view()?.source).toBe("off");
	});

	it("an old publish rejecting after off and a reselect leaves the new source alone", async () => {
		const old = deferred<void>();
		const publish = vi.fn(() => old.promise);
		const t = setup({ publish });
		t.ctl.toggle("camera");
		await flush();
		t.ctl.toggle("camera");
		publish.mockImplementation(async () => {});
		t.ctl.toggle("camera");
		await flush();
		old.reject(new Error("announce refused"));
		await flush();
		expect(t.view()).toEqual({
			source: "camera",
			background: "none",
			error: null,
		});
	});

	it("a frame read in flight when the source is released is closed, not pushed", async () => {
		const read = deferred<{ value: unknown; done: boolean }>();
		const t = setup({
			makeProcessor: () => ({
				readable: { getReader: () => ({ read: () => read.promise }) },
			}),
		});
		t.ctl.toggle("camera");
		await flush();
		t.ctl.toggle("camera");
		const late = frame("late");
		read.resolve({ value: late, done: false });
		await flush();
		expect(late.close).toHaveBeenCalled();
		expect(t.pushed()).toEqual([]);
	});
});

// The worker's composited frame comes back later; it goes out only if the
// frame would still go out composited through the same processor.
describe("videoSourceController async background results", () => {
	async function inFlight(over: Partial<VideoSourceDeps> = {}) {
		const results: ReturnType<typeof deferred<FrameLike | null>>[] = [];
		const procs: { stop: () => void }[] = [];
		const t = setup({
			loadBackground: vi.fn(async () => {
				const p = {
					process: vi.fn(() => {
						results.push(deferred<FrameLike | null>());
						return (results.at(-1) as (typeof results)[0]).promise;
					}),
					stop: vi.fn(),
				};
				procs.push(p);
				return p;
			}),
			...over,
		});
		t.ctl.toggle("camera");
		t.ctl.setBackground("image");
		await flush();
		const raw = frame("c1");
		t.camera.push(raw);
		await flush();
		const comp = { name: "comp", timestamp: 0, close: vi.fn() };
		const finish = async () => {
			results[0].resolve(comp);
			await flush();
		};
		return { t, raw, comp, finish, procs, results };
	}

	it("the input is closed at once; the result is previewed and pushed when it comes back", async () => {
		const { t, raw, finish } = await inFlight();
		expect(raw.close).toHaveBeenCalled();
		expect(t.pushed()).toEqual([]);
		await finish();
		expect(t.pushed()).toEqual(["comp"]);
		expect(t.deps.drawPreview).toHaveBeenCalledOnce();
	});

	it.each([
		[
			"the source was turned off",
			(t: ReturnType<typeof setup>) => t.ctl.toggle("camera"),
		],
		[
			"the background became none",
			(t: ReturnType<typeof setup>) => t.ctl.setBackground("none"),
		],
		["the controller left", (t: ReturnType<typeof setup>) => t.ctl.leave()],
	])("a result arriving after %s is closed, not pushed", async (_, move) => {
		const { t, comp, finish } = await inFlight();
		move(t);
		await finish();
		expect(comp.close).toHaveBeenCalled();
		expect(t.pushed()).toEqual([]);
	});

	it("no result (no mask, busy worker) pushes nothing", async () => {
		const { t, results } = await inFlight();
		results[0].resolve(null);
		await flush();
		expect(t.pushed()).toEqual([]);
		expect(t.deps.drawPreview).not.toHaveBeenCalled();
	});

	it("a result from a processor since replaced is closed", async () => {
		const { t, comp, finish, procs } = await inFlight();
		t.ctl.setBackground("none");
		t.ctl.setBackground("blur");
		await flush();
		expect(procs).toHaveLength(2);
		await finish();
		expect(comp.close).toHaveBeenCalled();
		expect(t.pushed()).toEqual([]);
	});

	it("a pushFrame that throws on a composited frame turns the source off with a frames error", async () => {
		const { t, finish } = await inFlight();
		t.pipeline.pushFrame.mockImplementation(() => {
			throw new Error("encoder closed");
		});
		await finish();
		expect(t.view()).toMatchObject({
			source: "off",
			error: "Video frames stopped",
		});
	});
});

describe("playLoopedVideo", () => {
	function fakeVideo(play = async () => {}) {
		const video = {
			src: "",
			loop: false,
			muted: false,
			play: vi.fn(play),
			pause: vi.fn(),
			removeAttribute: vi.fn(),
			load: vi.fn(),
			captureStream: vi.fn(() => ({
				getVideoTracks: () => [videoTrack],
				getTracks: () => [videoTrack, audioTrack],
			})),
		};
		const videoTrack = { stop: vi.fn() };
		const audioTrack = { stop: vi.fn() };
		return { video, videoTrack, audioTrack };
	}

	it("plays muted and looped and hands over only the video track", async () => {
		const v = fakeVideo();
		const h = await playLoopedVideo(v.video, "/videos/sample.mp4", vi.fn());
		expect(v.video).toMatchObject({
			muted: true,
			loop: true,
			src: "/videos/sample.mp4",
		});
		expect(h.track).toBe(v.videoTrack);
	});

	it("stop ends every captured track, unloads, and revokes a picked file's url", async () => {
		const v = fakeVideo();
		const revoke = vi.fn();
		const h = await playLoopedVideo(v.video, "blob:x", revoke);
		h.stop();
		expect(v.videoTrack.stop).toHaveBeenCalled();
		expect(v.audioTrack.stop).toHaveBeenCalled();
		expect(v.video.pause).toHaveBeenCalled();
		expect(revoke).toHaveBeenCalledWith("blob:x");
	});

	it("the bundled sample's url is not revoked", async () => {
		const v = fakeVideo();
		const revoke = vi.fn();
		(await playLoopedVideo(v.video, "/videos/sample.mp4", revoke)).stop();
		expect(revoke).not.toHaveBeenCalled();
	});

	it("a play failure unloads and revokes, then rejects", async () => {
		const v = fakeVideo(async () => {
			throw new Error("decode");
		});
		const revoke = vi.fn();
		await expect(playLoopedVideo(v.video, "blob:y", revoke)).rejects.toThrow();
		expect(revoke).toHaveBeenCalledWith("blob:y");
		expect(v.video.load).toHaveBeenCalled();
	});

	it("a capture without a video track unloads and revokes, then rejects", async () => {
		const v = fakeVideo();
		v.video.captureStream.mockReturnValue({
			getVideoTracks: () => [],
			getTracks: () => [v.audioTrack],
		});
		const revoke = vi.fn();
		await expect(playLoopedVideo(v.video, "blob:z", revoke)).rejects.toThrow();
		expect(revoke).toHaveBeenCalledWith("blob:z");
		expect(v.video.load).toHaveBeenCalled();
	});
});

describe("frameStep", () => {
	it.each([
		[true, true, "fail"],
		[true, false, "end"],
		[false, false, "close"],
		[false, true, "send"],
	] as const)("done=%s held=%s -> %s", (done, held, want) => {
		expect(frameStep(done, held)).toBe(want);
	});
});

describe("isStale", () => {
	const stale = { kind: "releaseStale", source: "camera", gen: 2 } as const;
	it.each([
		["no effects", [], false],
		["a releaseStale for this source and gen", [stale], true],
		["one for another gen", [{ ...stale, gen: 1 }], false],
		["one for another source", [{ ...stale, source: "file" }], false],
		["other effects only", [{ kind: "publish" }, { kind: "keyframe" }], false],
	] as const)("%s", (_name, effects, want) => {
		expect(isStale(effects, "camera", 2)).toBe(want);
	});
});

describe("videoSourceController onFrame", () => {
	it("onFrame sees what goes out and nothing else: never a raw frame under a background", async () => {
		const seg =
			deferred<Awaited<ReturnType<VideoSourceDeps["loadBackground"]>>>();
		const seen: string[] = [];
		const t = setup({
			loadBackground: vi.fn(() => seg.promise),
			onFrame: (f) => {
				expect(f.close).not.toHaveBeenCalled();
				seen.push((f as { name: string }).name);
			},
		});
		const push = async (name: string) => {
			t.camera.push(frame(name));
			await flush();
		};
		t.ctl.toggle("camera");
		await flush();
		await push("plain");
		t.ctl.setBackground("blur");
		await push("loading");
		seg.resolve({
			process: async (f) =>
				(f as { name: string }).name === "failed"
					? null
					: {
							name: `comp(${(f as { name: string }).name})`,
							timestamp: 0,
							close: vi.fn(),
						},
			stop: vi.fn(),
		});
		await flush();
		await push("behind");
		await push("failed");
		expect(seen).toEqual(["plain", "comp(behind)"]);
		expect(seen).toEqual(t.pushed());
	});
});
