import { afterEach, describe, expect, it, vi } from "vitest";
import {
	attachRemoteAudio,
	createDirectPlayback,
	type FrameSource,
	readFrames,
} from "../directPlayback";

const track = (id: string) => ({ id }) as unknown as MediaStreamTrack;
const TRACKS = {
	audio: track("audio"),
	camera: track("camera"),
	screen: track("screen"),
};
const tick = () => new Promise((r) => setTimeout(r, 0));

type Frame = { close: ReturnType<typeof vi.fn> };
const frame = () => ({ close: vi.fn() }) as unknown as VideoFrame & Frame;

// A frame source fed by hand.
function fakeSource() {
	const waiting: ((r: { value?: VideoFrame; done: boolean }) => void)[] = [];
	const cancel = vi.fn(async () => {
		for (const w of waiting.splice(0)) w({ done: true });
	});
	const reader = {
		read: () => new Promise((r) => waiting.push(r as never)),
		cancel,
	};
	return {
		source: {
			readable: { getReader: () => reader },
		} as unknown as FrameSource,
		cancel,
		give: async (f: VideoFrame) => {
			waiting.shift()?.({ value: f, done: false });
			await tick();
		},
	};
}

describe("readFrames", () => {
	it("hands each frame over once, and nothing after stop", async () => {
		const s = fakeSource();
		const got: unknown[] = [];
		const stop = readFrames(s.source, (f) => got.push(f));
		const [a, b] = [frame(), frame()];
		await s.give(a);
		const handOver = s.give(b); // already on its way when stop comes
		stop();
		await handOver;
		expect(got).toEqual([a]);
		expect(a.close).not.toHaveBeenCalled(); // its taker's job
		expect(b.close).toHaveBeenCalledTimes(1);
		expect(s.cancel).toHaveBeenCalledTimes(1);
	});

	it("a source that fails just ends", async () => {
		const reader = {
			read: () => Promise.reject(new Error("gone")),
			cancel: async () => {},
		};
		const source = { readable: { getReader: () => reader } };
		readFrames(source as unknown as FrameSource, () => {});
		await tick();
	});
});

const fakeAudio = () => ({
	setOpen: vi.fn((_open: boolean) => {}),
	level: () => 42,
	close: vi.fn(() => {}),
});

describe("createDirectPlayback", () => {
	function setup() {
		const audio: Record<string, ReturnType<typeof fakeAudio>> = {};
		const sources: Record<string, ReturnType<typeof fakeSource>> = {};
		const onFrame = vi.fn();
		const play = createDirectPlayback({
			attachAudio: (peer) => {
				audio[peer] = fakeAudio();
				return audio[peer];
			},
			makeSource: (t) => {
				sources[t.id] = fakeSource();
				return sources[t.id].source;
			},
			onFrame,
		});
		return { play, audio, sources, onFrame };
	}

	it("routes each video track's frames under its kind", async () => {
		const s = setup();
		s.play.attach("user2", TRACKS);
		const [a, b] = [frame(), frame()];
		await s.sources.camera.give(a);
		await s.sources.screen.give(b);
		expect(s.onFrame.mock.calls).toEqual([
			["user2", "camera", a],
			["user2", "screen", b],
		]);
	});

	it("opens and closes the peer's audio, and reads its level", () => {
		const s = setup();
		s.play.setAudioOpen("user2", true); // not there yet: nothing
		expect(s.play.level("user2")).toBe(0);
		s.play.attach("user2", TRACKS);
		s.play.setAudioOpen("user2", true);
		expect(s.audio.user2.setOpen.mock.calls).toEqual([[true]]);
		expect(s.play.level("user2")).toBe(42);
	});

	it("a new connection's tracks replace the old ones", () => {
		const s = setup();
		s.play.attach("user2", TRACKS);
		const { audio, sources } = {
			audio: s.audio.user2,
			sources: { ...s.sources },
		};
		s.play.attach("user2", TRACKS);
		expect(audio.close).toHaveBeenCalledTimes(1);
		expect(sources.camera.cancel).toHaveBeenCalledTimes(1);
		expect(sources.screen.cancel).toHaveBeenCalledTimes(1);
		expect(s.audio.user2.close).not.toHaveBeenCalled();
	});

	it("detach and close release everything once", () => {
		const s = setup();
		s.play.attach("user2", TRACKS);
		s.play.attach("user3", TRACKS);
		s.play.detach("user2");
		s.play.detach("user2");
		s.play.close();
		expect(s.audio.user2.close).toHaveBeenCalledTimes(1);
		expect(s.audio.user3.close).toHaveBeenCalledTimes(1);
	});

	it("without a way to read frames the audio still plays", () => {
		const s = setup();
		const play = createDirectPlayback({
			attachAudio: () => ({ setOpen: () => {}, level: () => 1, close() {} }),
			makeSource: () => {
				throw new Error("unsupported");
			},
			onFrame: s.onFrame,
		});
		expect(() => play.attach("user2", TRACKS)).not.toThrow();
		expect(play.level("user2")).toBe(1);
	});
});

describe("attachRemoteAudio", () => {
	afterEach(() => void vi.unstubAllGlobals());

	function setup() {
		const gain = {
			value: 0,
			cancelScheduledValues: vi.fn(),
			setValueAtTime: vi.fn(),
			linearRampToValueAtTime: vi.fn(),
		};
		const node = (more = {}) => ({
			connect: vi.fn(),
			disconnect: vi.fn(),
			...more,
		});
		const source = node();
		const gainNode = node({ gain });
		const analyser = node({
			fftSize: 0,
			getFloatTimeDomainData: (a: Float32Array) => a.fill(0.5),
		});
		const ctx = {
			currentTime: 7,
			createGain: () => gainNode,
			createAnalyser: () => analyser,
			createMediaStreamSource: vi.fn(() => source),
		};
		const element = {
			muted: false,
			srcObject: null as unknown,
			play: vi.fn(async () => {}),
			pause: vi.fn(),
		};
		vi.stubGlobal(
			"MediaStream",
			class {
				constructor(readonly tracks: unknown[]) {}
			},
		);
		const dest = node();
		const handle = attachRemoteAudio(
			ctx as never,
			dest as never,
			TRACKS.audio,
			() => element as never,
		);
		return { gain, gainNode, source, analyser, element, dest, handle };
	}

	it("is silent at first, on a muted element that keeps Chrome decoding", () => {
		const s = setup();
		expect(s.gain.value).toBe(0);
		expect(s.element.muted).toBe(true);
		expect(s.element.play).toHaveBeenCalled();
		expect(s.source.connect).toHaveBeenCalledWith(s.analyser);
		expect(s.source.connect).toHaveBeenCalledWith(s.gainNode);
		expect(s.gainNode.connect).toHaveBeenCalledWith(s.dest);
	});

	it("opens and closes over a 20 ms ramp from where it is", () => {
		const s = setup();
		s.handle.setOpen(true);
		expect(s.gain.setValueAtTime).toHaveBeenLastCalledWith(0, 7);
		expect(s.gain.linearRampToValueAtTime).toHaveBeenLastCalledWith(1, 7.02);
		s.gain.value = 0.4;
		s.handle.setOpen(false);
		expect(s.gain.setValueAtTime).toHaveBeenLastCalledWith(0.4, 7);
		expect(s.gain.linearRampToValueAtTime).toHaveBeenLastCalledWith(0, 7.02);
	});

	it("reads the level while open only", () => {
		const s = setup();
		expect(s.handle.level()).toBe(0);
		s.handle.setOpen(true);
		expect(s.handle.level()).toBeGreaterThan(0);
	});

	it("close disconnects and lets the element go", () => {
		const s = setup();
		s.handle.close();
		expect(s.source.disconnect).toHaveBeenCalled();
		expect(s.gainNode.disconnect).toHaveBeenCalled();
		expect(s.element.pause).toHaveBeenCalled();
		expect(s.element.srcObject).toBeNull();
	});
});
