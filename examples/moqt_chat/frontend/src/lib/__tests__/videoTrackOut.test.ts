import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createVideoTrackOut, type VideoTrackOutDeps } from "../videoTrackOut";

// Every frame made, and how often it was closed.
const frames: FakeFrame[] = [];
class FakeFrame {
	closed = 0;
	constructor(
		readonly id: string,
		readonly timestamp = 0,
		readonly displayWidth = 640,
		readonly displayHeight = 480,
	) {
		frames.push(this);
	}
	clone() {
		return new FakeFrame(`${this.id}'`, this.timestamp);
	}
	close() {
		this.closed++;
	}
}
const frame = (id: string, ts = 0) => new FakeFrame(id, ts) as never;

function fakeGenerator() {
	const written: FakeFrame[] = [];
	const writer = {
		desiredSize: 1 as number | null,
		write: vi.fn(async (f: FakeFrame) => {
			written.push(f);
			f.close(); // a sink closes what it takes
		}),
		close: vi.fn(async () => {}),
	};
	const stop = vi.fn();
	const track = { kind: "video", contentHint: "", stop };
	const deps: VideoTrackOutDeps = {
		makeGenerator: () =>
			({ track, writable: { getWriter: () => writer } }) as never,
		makeCanvas: () => {
			throw new Error("not with a generator");
		},
		retime: (f, ts) =>
			new FakeFrame(`${(f as never as FakeFrame).id}@`, ts) as never,
	};
	return { written, writer, track, deps };
}

function fakeCanvas() {
	const drawn: unknown[] = [];
	const track = { kind: "video", contentHint: "", stop: vi.fn() };
	const canvas = {
		width: 0,
		height: 0,
		getContext: () => ({
			drawImage: (f: FakeFrame) => void drawn.push(f.id),
		}),
		captureStream: () => ({ getVideoTracks: () => [track] }),
	};
	const deps: VideoTrackOutDeps = {
		makeGenerator: () => undefined,
		makeCanvas: () => canvas as never,
		retime: () => {
			throw new Error("not with a canvas");
		},
	};
	return { drawn, track, canvas, deps };
}

beforeEach(() => {
	vi.useFakeTimers();
	frames.splice(0);
});
afterEach(() => void vi.useRealTimers());

describe("createVideoTrackOut with a track generator", () => {
	it("writes a clone and leaves the frame to its owner", () => {
		const g = fakeGenerator();
		const out = createVideoTrackOut({}, g.deps);
		out.push(frame("a"));
		expect(out.track).toBe(g.track);
		expect(g.written.map((f) => f.id)).toEqual(["a'"]);
		expect(frames.map((f) => [f.id, f.closed])).toEqual([
			["a", 0],
			["a'", 1],
		]);
	});

	it("drops a frame while the track is backed up", () => {
		const g = fakeGenerator();
		const out = createVideoTrackOut({}, g.deps);
		g.writer.desiredSize = 0;
		out.push(frame("a"));
		expect(g.written).toHaveLength(0);
		expect(frames).toHaveLength(1);
	});

	it("closes the clone of a write that fails", async () => {
		const g = fakeGenerator();
		const out = createVideoTrackOut({}, g.deps);
		g.writer.write.mockRejectedValueOnce(new Error("stopped"));
		out.push(frame("a"));
		await vi.advanceTimersByTimeAsync(0);
		expect(frames.map((f) => f.closed)).toEqual([0, 1]);
	});

	it("sets the content hint", () => {
		const g = fakeGenerator();
		createVideoTrackOut({ contentHint: "detail" }, g.deps);
		expect(g.track.contentHint).toBe("detail");
	});

	it("repeats the last frame of a still picture, with time going on", async () => {
		const g = fakeGenerator();
		const out = createVideoTrackOut({ repeatMs: 1000 }, g.deps);
		out.push(frame("a", 5_000_000));
		await vi.advanceTimersByTimeAsync(2000);
		expect(g.written.map((f) => [f.id, f.timestamp])).toEqual([
			["a'", 5_000_000],
			["a'@", 6_000_000],
			["a'@", 7_000_000],
		]);
	});

	it("does not repeat while frames come", async () => {
		const g = fakeGenerator();
		const out = createVideoTrackOut({ repeatMs: 1000 }, g.deps);
		for (let i = 0; i < 20; i++) {
			out.push(frame(`${i}`));
			await vi.advanceTimersByTimeAsync(200);
		}
		expect(g.written).toHaveLength(20);
	});

	it("without repeatMs it keeps no frame", async () => {
		const g = fakeGenerator();
		createVideoTrackOut({}, g.deps).push(frame("a"));
		await vi.advanceTimersByTimeAsync(10_000);
		expect(g.written).toHaveLength(1);
	});

	it("close stops the track, and every frame of ours was closed once", async () => {
		const g = fakeGenerator();
		const out = createVideoTrackOut({ repeatMs: 1000 }, g.deps);
		out.push(frame("a"));
		out.push(frame("b"));
		await vi.advanceTimersByTimeAsync(2500);
		out.close();
		out.push(frame("c"));
		await vi.advanceTimersByTimeAsync(5000);
		expect(g.track.stop).toHaveBeenCalledTimes(1);
		expect(g.written).toHaveLength(4);
		const ours = frames.filter((f) => !["a", "b", "c"].includes(f.id));
		expect(ours.map((f) => f.closed)).toEqual(ours.map(() => 1));
	});
});

describe("createVideoTrackOut with a canvas", () => {
	it("draws the frame at its own size", () => {
		const c = fakeCanvas();
		const out = createVideoTrackOut({ contentHint: "motion" }, c.deps);
		out.push(frame("a"));
		expect(out.track).toBe(c.track);
		expect(c.track.contentHint).toBe("motion");
		expect(c.drawn).toEqual(["a"]);
		expect([c.canvas.width, c.canvas.height]).toEqual([640, 480]);
		expect(frames.map((f) => f.closed)).toEqual([0]);
	});

	it("repeats the picture and closes what it kept", async () => {
		const c = fakeCanvas();
		const out = createVideoTrackOut({ repeatMs: 1000 }, c.deps);
		out.push(frame("a"));
		await vi.advanceTimersByTimeAsync(1000);
		expect(c.drawn).toEqual(["a", "a'"]);
		out.close();
		expect(c.track.stop).toHaveBeenCalledTimes(1);
		expect(frames.map((f) => f.closed)).toEqual([0, 1]);
	});
});
