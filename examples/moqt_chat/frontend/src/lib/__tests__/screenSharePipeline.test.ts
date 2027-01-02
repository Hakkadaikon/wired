import { afterEach, describe, expect, it, vi } from "vitest";
import { BITRATE_QUIET_MS } from "../bitrateControl";
import type { MoqtChatClient } from "../moqtClient";
import { MoqtScreenClient } from "../moqtScreenClient";
import {
	decodeScreenObjectMessage,
	encodeScreenObjectMessage,
	type ScreenChunk,
} from "../moqtScreenWire";
import { decodeSubgroupHeader } from "../moqtWire";
import {
	type ScreenSharePipeline,
	screenBitrate,
	startScreenSharePipeline,
} from "../screenSharePipeline";

type Track = {
	stop: () => void;
	listeners: Record<string, (() => void)[]>;
	addEventListener: (type: string, cb: () => void) => void;
	fireEnded: () => void;
	contentHint?: string;
	getSettings?: () => { width?: number; height?: number };
};

function fakeTrack(settings?: { width: number; height: number }): Track {
	const listeners: Record<string, (() => void)[]> = {};
	return {
		stop: vi.fn(),
		listeners,
		addEventListener: (type, cb) => {
			listeners[type] ??= [];
			listeners[type].push(cb);
		},
		fireEnded: () => {
			for (const cb of listeners.ended ?? []) cb();
		},
		...(settings ? { getSettings: () => settings } : {}),
	};
}

function fakeGetDisplayMedia(track: Track) {
	return vi.fn(async () => ({ getVideoTracks: () => [track] }));
}

// Synchronously invokes `output` with a fixed-size fake chunk on every
// encode() call -- avoids needing a real VideoFrame/decoder round trip
// (task brief: "so you don't need real video frames").
function fakeEncoder(chunkByteLength: number) {
	let errorCb: (e: unknown) => void = () => {};
	const configureCalls: unknown[] = [];
	const encodeCalls: { frame: unknown; opts: unknown }[] = [];
	let closed = false;
	const ctor = vi.fn(function (
		this: unknown,
		init: {
			output: (c: unknown, m: unknown) => void;
			error: (e: unknown) => void;
		},
	) {
		errorCb = init.error;
		return {
			configure: vi.fn((config: unknown) => configureCalls.push(config)),
			encode: vi.fn((frame: unknown, opts: unknown) => {
				encodeCalls.push({ frame, opts });
				const bytes = new Uint8Array(chunkByteLength).fill(0xab);
				init.output(
					{
						byteLength: bytes.length,
						type: (opts as { keyFrame?: boolean } | undefined)?.keyFrame
							? "key"
							: "delta",
						copyTo: (dst: Uint8Array) => dst.set(bytes),
					},
					{},
				);
			}),
			close: vi.fn(() => {
				closed = true;
			}),
		};
	});
	return {
		ctor,
		configureCalls,
		encodeCalls,
		isClosed: () => closed,
		fail: (e: unknown) => errorCb(e),
	};
}

// Lets the previous frame's send settle, as the ~100 ms between real
// captured frames does: frames pushed in one tick pile up as a send backlog.
const nextFrameTick = () => new Promise((r) => setTimeout(r, 0));

function fakeFrame(size?: { codedWidth: number; codedHeight: number }) {
	return { close: vi.fn(), timestamp: 0, ...size };
}

describe("screenSharePipeline", () => {
	it("calls getDisplayMedia with the spec'd constraints", async () => {
		const track = fakeTrack();
		const getDisplayMedia = fakeGetDisplayMedia(track);
		const encoder = fakeEncoder(10);
		await startScreenSharePipeline({
			getDisplayMedia,
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: vi.fn(),
		});
		expect(getDisplayMedia).toHaveBeenCalledWith({
			video: { width: 1920, height: 1080, frameRate: 10 },
			audio: false,
		});
	});

	it("marks the captured track as detail (text/UI) content", async () => {
		const track = fakeTrack();
		await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(track),
			VideoEncoderCtor: fakeEncoder(10).ctor as never,
			sendVideoFrame: vi.fn(),
		});
		expect(track.contentHint).toBe("detail");
	});

	it("marks the captured track with the given contentHint (camera: motion)", async () => {
		const track = fakeTrack();
		await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(track),
			VideoEncoderCtor: fakeEncoder(10).ctor as never,
			sendVideoFrame: vi.fn(),
			contentHint: "motion",
		});
		expect(track.contentHint).toBe("motion");
	});

	it("passes a given contentHint to the encoder too (a pushed frame has no track)", async () => {
		const given = fakeEncoder(10);
		await startScreenSharePipeline({
			getDisplayMedia: async () => ({ getVideoTracks: () => [] }),
			VideoEncoderCtor: given.ctor as never,
			sendVideoFrame: vi.fn(),
			contentHint: "motion",
		});
		expect(given.configureCalls[0]).toMatchObject({ contentHint: "motion" });
		const none = fakeEncoder(10);
		await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
			VideoEncoderCtor: none.ctor as never,
			sendVideoFrame: vi.fn(),
		});
		expect(none.configureCalls[0]).not.toHaveProperty("contentHint");
	});

	it("configures the encoder for vp8 realtime at 720p's bitrate until a frame reports its size", async () => {
		const track = fakeTrack();
		const encoder = fakeEncoder(10);
		await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(track),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: vi.fn(),
		});
		expect(encoder.configureCalls[0]).toMatchObject({
			codec: "vp8",
			width: 1280,
			height: 720,
			bitrate: 1_105_920,
			latencyMode: "realtime",
		});
	});

	it("configures the encoder to the track's own size and stamps it on the keyframe", async () => {
		const track = fakeTrack({ width: 405, height: 720 });
		const encoder = fakeEncoder(10);
		const sent: ScreenChunk[] = [];
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(track),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: async (chunks) => {
				sent.push(...chunks);
			},
		});
		expect(encoder.configureCalls[0]).toMatchObject({
			width: 405,
			height: 720,
		});
		pipeline.pushFrame(fakeFrame());
		await new Promise((r) => setTimeout(r, 0));
		expect(sent[0]).toMatchObject({ width: 405, height: 720 });
	});

	it("sizes the encoder by the frame's visible size, not its padded coded size", async () => {
		const encoder = fakeEncoder(10);
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: vi.fn(),
		});
		pipeline.pushFrame({
			...fakeFrame({ codedWidth: 480, codedHeight: 290 }),
			displayWidth: 480,
			displayHeight: 270,
		});
		expect(encoder.configureCalls.at(-1)).toMatchObject({
			width: 480,
			height: 270,
		});
	});

	it("reconfigures and forces a keyframe when a frame arrives at a new size", async () => {
		const track = fakeTrack();
		const encoder = fakeEncoder(10);
		const sent: ScreenChunk[] = [];
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(track),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: async (chunks) => {
				sent.push(...chunks);
			},
		});
		pipeline.pushFrame(fakeFrame({ codedWidth: 1280, codedHeight: 720 }));
		pipeline.pushFrame(fakeFrame({ codedWidth: 1280, codedHeight: 720 }));
		expect(encoder.configureCalls.length).toBe(1);
		expect(encoder.encodeCalls[1].opts).toEqual({ keyFrame: false });

		await nextFrameTick();
		pipeline.pushFrame(fakeFrame({ codedWidth: 720, codedHeight: 1280 }));
		await new Promise((r) => setTimeout(r, 0));
		expect(encoder.configureCalls.length).toBe(2);
		expect(encoder.configureCalls[1]).toMatchObject({
			width: 720,
			height: 1280,
			bitrate: screenBitrate(720, 1280),
		});
		expect(encoder.encodeCalls[2].opts).toEqual({ keyFrame: true });
		expect(sent.at(-1)).toMatchObject({
			keyframe: true,
			width: 720,
			height: 1280,
		});
	});

	it("splits an encoded frame into <=480-byte pieces and sends them in one sendVideoFrame call", async () => {
		const sendVideoFrame = vi.fn(async (_: ScreenChunk[]) => {});
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
			VideoEncoderCtor: fakeEncoder(1000).ctor as never,
			sendVideoFrame,
		});
		pipeline.pushFrame(fakeFrame());
		await new Promise((r) => setTimeout(r, 0));

		expect(
			sendVideoFrame.mock.calls.map(([chunks]) =>
				chunks.map((c) => c.data.length),
			),
		).toEqual([[480, 480, 40]]);
	});

	it("a frame still queued when the share stops is not sent: the next share may own the transport", async () => {
		const resolvers: (() => void)[] = [];
		const sendVideoFrame = vi.fn(
			() => new Promise<void>((resolve) => resolvers.push(resolve)),
		);
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
			VideoEncoderCtor: fakeEncoder(10).ctor as never,
			sendVideoFrame,
		});
		pipeline.pushFrame(fakeFrame());
		pipeline.pushFrame(fakeFrame());
		await nextFrameTick();
		pipeline.stop();
		resolvers[0]();
		await nextFrameTick();
		expect(sendVideoFrame).toHaveBeenCalledTimes(1);
	});

	it("the 2 s keyframe cadence does not follow a wall clock that is set back", async () => {
		vi.useFakeTimers();
		try {
			const encoder = fakeEncoder(10);
			const pipeline = await startScreenSharePipeline({
				getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
				VideoEncoderCtor: encoder.ctor as never,
				sendVideoFrame: vi.fn(),
			});
			pipeline.pushFrame(fakeFrame());
			vi.setSystemTime(Date.now() - 3_600_000);
			await vi.advanceTimersByTimeAsync(2000);
			pipeline.pushFrame(fakeFrame());
			expect(encoder.encodeCalls[1].opts).toEqual({ keyFrame: true });
		} finally {
			vi.useRealTimers();
		}
	});

	it("round-trips sent chunks through the wire codec with matching seq/idx/count/flags", async () => {
		const track = fakeTrack();
		const encoder = fakeEncoder(500); // -> 2 pieces
		const sent: ScreenChunk[] = [];
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(track),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: async (chunks) => {
				sent.push(...chunks);
			},
		});
		pipeline.pushFrame(fakeFrame());
		await new Promise((r) => setTimeout(r, 0));

		const decoded = sent.map(
			(c) => decodeScreenObjectMessage(encodeScreenObjectMessage(c)).chunk,
		);
		expect(decoded[0]).toMatchObject({
			seq: 0,
			idx: 0,
			count: 2,
			keyframe: true,
		});
		expect(decoded[1]).toMatchObject({
			seq: 0,
			idx: 1,
			count: 2,
			keyframe: true,
		});
	});

	it("carries width/height/codec only on the idx=0 keyframe chunk", async () => {
		const track = fakeTrack();
		const encoder = fakeEncoder(500); // -> 2 pieces
		const sent: ScreenChunk[] = [];
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(track),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: async (chunks) => {
				sent.push(...chunks);
			},
		});
		pipeline.pushFrame(fakeFrame());
		await new Promise((r) => setTimeout(r, 0));

		expect(sent[0].width).toBe(1280);
		expect(sent[0].height).toBe(720);
		expect(sent[0].codec).toBe("vp8");
		expect(sent[1].width).toBeUndefined();
		expect(sent[1].height).toBeUndefined();
		expect(sent[1].codec).toBeUndefined();
	});

	it("does not attach width/height/codec on a non-keyframe chunk even at idx=0", async () => {
		const track = fakeTrack();
		const encoder = fakeEncoder(10);
		const sent: ScreenChunk[] = [];
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(track),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: async (chunks) => {
				sent.push(...chunks);
			},
		});
		// First pushFrame forces a keyframe (cadence timer just started); a
		// second frame right after should not, since <2s has elapsed.
		pipeline.pushFrame(fakeFrame());
		await new Promise((r) => setTimeout(r, 0));
		sent.length = 0;
		pipeline.pushFrame(fakeFrame());
		await new Promise((r) => setTimeout(r, 0));

		expect(sent[0].keyframe).toBe(false);
		expect(sent[0].codec).toBeUndefined();
	});

	it("serializes cross-frame sends: frame N+1 doesn't start sending until frame N is done", async () => {
		// Regression test for a dropped frame: real WebCodecs can fire a
		// second output() before the first frame's send has drained
		// through gatedSend (e.g. under backpressure). Here we invoke the
		// captured output callback directly, twice, without awaiting between --
		// simulating that race deterministically instead of relying on a
		// synchronous fake encoder (which structurally cannot exercise it).
		const track = fakeTrack();
		// Typed as `null` on both sides of `:` (not inferred) so TS keeps the
		// full union across the closure below instead of narrowing this `let`
		// to the literal type `null` -- a known TS control-flow-analysis gap
		// when the reassignment happens inside a passed-in callback.
		let outputCb: ((chunk: unknown, metadata: unknown) => void) | null = null as
			| ((chunk: unknown, metadata: unknown) => void)
			| null;
		const ctor = vi.fn(function (
			this: unknown,
			init: {
				output: (c: unknown, m: unknown) => void;
				error: (e: unknown) => void;
			},
		) {
			outputCb = init.output;
			return {
				configure: vi.fn(),
				encode: vi.fn(),
				close: vi.fn(),
			};
		});

		const sendOrder: string[][] = [];
		const resolvers: (() => void)[] = [];
		const sendVideoFrame = vi.fn((chunks: ScreenChunk[]) => {
			sendOrder.push(chunks.map((c) => `${c.seq}:${c.idx}`));
			return new Promise<void>((resolve) => {
				resolvers.push(resolve);
			});
		});

		await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(track),
			VideoEncoderCtor: ctor as never,
			sendVideoFrame,
		});

		const bytes = new Uint8Array(500).fill(0xab); // -> 2 pieces per frame
		const chunkLike = (keyFrame: boolean) => ({
			byteLength: bytes.length,
			type: keyFrame ? "key" : "delta",
			copyTo: (dst: Uint8Array) => dst.set(bytes),
		});

		// Frame 0's output fires, then frame 1's output fires immediately after
		// -- before frame 0's first gatedSend promise has resolved.
		outputCb?.(chunkLike(true), {});
		outputCb?.(chunkLike(true), {});
		await new Promise((r) => setTimeout(r, 0));

		// Only frame 0 should have started sending so far.
		expect(sendOrder).toEqual([["0:0", "0:1"]]);

		resolvers[0](); // resolve frame 0's send
		await new Promise((r) => setTimeout(r, 0));

		// Only now should frame 1 begin.
		expect(sendOrder).toEqual([
			["0:0", "0:1"],
			["1:0", "1:1"],
		]);
	});

	it("requestKeyframe() makes the next frame a keyframe even inside the 2 s cadence", async () => {
		const track = fakeTrack();
		const encoder = fakeEncoder(10);
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(track),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: vi.fn(),
		});
		pipeline.pushFrame(fakeFrame());
		pipeline.pushFrame(fakeFrame());
		expect(encoder.encodeCalls[1].opts).toEqual({ keyFrame: false });
		pipeline.requestKeyframe();
		await nextFrameTick();
		pipeline.pushFrame(fakeFrame());
		expect(encoder.encodeCalls[2].opts).toEqual({ keyFrame: true });
		await nextFrameTick();
		pipeline.pushFrame(fakeFrame());
		expect(encoder.encodeCalls[3].opts).toEqual({ keyFrame: false });
	});

	it("encodes nothing while the hub serves nobody, and goes on with a keyframe", async () => {
		const encoder = fakeEncoder(10);
		let active = true;
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: vi.fn(),
			hubActive: () => active,
		});
		const push = async () => {
			const frame = fakeFrame();
			const dropped = pipeline.pushFrame(frame);
			await nextFrameTick();
			expect(frame.close).toHaveBeenCalledOnce();
			return dropped;
		};
		await push();
		active = false;
		expect(await push()).toBe(false); // not a sign of a busy uplink
		expect(await push()).toBe(false);
		expect(encoder.encodeCalls).toHaveLength(1);
		active = true;
		await push();
		await push();
		expect(encoder.encodeCalls.map((c) => c.opts)).toEqual([
			{ keyFrame: true },
			{ keyFrame: true },
			{ keyFrame: false },
		]);
	});

	it("drops (and closes) a frame while more than 2 are queued in the encoder", async () => {
		const track = fakeTrack();
		const encoder = fakeEncoder(10);
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(track),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: vi.fn(),
		});
		const instance = encoder.ctor.mock.results[0].value as {
			encodeQueueSize?: number;
		};
		instance.encodeQueueSize = 3;
		const frame = fakeFrame();
		// true: dropped (the camera's frame rate control counts it)
		expect(pipeline.pushFrame(frame)).toBe(true);
		expect(encoder.encodeCalls.length).toBe(0);
		expect(frame.close).toHaveBeenCalledTimes(1);
		instance.encodeQueueSize = 2;
		expect(pipeline.pushFrame(fakeFrame())).toBe(false);
		expect(encoder.encodeCalls.length).toBe(1);
	});

	it("drops (and closes) a frame while more than 1 encoded frame waits to be sent", async () => {
		const track = fakeTrack();
		const encoder = fakeEncoder(10);
		const resolvers: (() => void)[] = [];
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(track),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: () =>
				new Promise<void>((resolve) => resolvers.push(resolve)),
		});
		pipeline.pushFrame(fakeFrame()); // sending
		pipeline.pushFrame(fakeFrame()); // queued behind it
		const frame = fakeFrame();
		expect(pipeline.pushFrame(frame)).toBe(true);
		expect(encoder.encodeCalls.length).toBe(2);
		expect(frame.close).toHaveBeenCalledTimes(1);
		for (let i = 0; i < 2; i++) {
			await new Promise((r) => setTimeout(r, 0));
			resolvers.shift()?.();
		}
		await new Promise((r) => setTimeout(r, 0));
		pipeline.pushFrame(fakeFrame());
		expect(encoder.encodeCalls.length).toBe(3);
	});

	it("a refused getDisplayMedia goes to onError and rejects", async () => {
		const onError = vi.fn();
		const err = new Error("denied");
		await expect(
			startScreenSharePipeline({
				getDisplayMedia: vi.fn(async () => {
					throw err;
				}),
				VideoEncoderCtor: fakeEncoder(10).ctor as never,
				sendVideoFrame: vi.fn(),
				onError,
			}),
		).rejects.toBe(err);
		expect(onError).toHaveBeenCalledWith(err);
	});

	it("an encoder error goes to onEncodeError", async () => {
		const encoder = fakeEncoder(10);
		const onEncodeError = vi.fn();
		await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: vi.fn(),
			onEncodeError,
		});
		encoder.fail("boom");
		expect(onEncodeError).toHaveBeenCalledWith("boom");
	});

	it("stops the encoder and sending when the captured track fires 'ended'", async () => {
		const track = fakeTrack();
		const encoder = fakeEncoder(10);
		const sendVideoFrame = vi.fn(async () => {});
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(track),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame,
		});

		track.fireEnded();

		expect(encoder.isClosed()).toBe(true);
		expect(pipeline.stopped).toBe(true);

		pipeline.pushFrame(fakeFrame());
		await new Promise((r) => setTimeout(r, 0));
		expect(sendVideoFrame).not.toHaveBeenCalled();
	});

	describe("e2e taps (window.__wiredVideoSendTap / __wiredVideoCounters)", () => {
		type G = {
			__wiredVideoSendTap?: unknown[];
			__wiredVideoCounters?: Record<string, number>;
		};
		const g = globalThis as G;
		afterEach(() => {
			vi.restoreAllMocks();
			delete g.__wiredVideoSendTap;
			delete g.__wiredVideoCounters;
		});

		it("taps each sent frame's seq with the time it went into the encoder", async () => {
			g.__wiredVideoSendTap = [];
			const pipeline = await startScreenSharePipeline({
				getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
				VideoEncoderCtor: fakeEncoder(10).ctor as never,
				sendVideoFrame: vi.fn(),
			});
			vi.spyOn(Date, "now").mockReturnValue(1000);
			pipeline.pushFrame(fakeFrame());
			await nextFrameTick();
			vi.spyOn(Date, "now").mockReturnValue(1100);
			pipeline.pushFrame(fakeFrame());
			expect(g.__wiredVideoSendTap).toEqual([
				{ track: "screen", variant: "hi", seq: 0, t: 1000 },
				{ track: "screen", variant: "hi", seq: 1, t: 1100 },
			]);
		});

		it("names the camera's frames and keyframes by its track", async () => {
			g.__wiredVideoSendTap = [];
			g.__wiredVideoCounters = {};
			const pipeline = await startScreenSharePipeline({
				getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
				VideoEncoderCtor: fakeEncoder(10).ctor as never,
				sendVideoFrame: vi.fn(),
				track: "camera",
			});
			pipeline.pushFrame(fakeFrame());
			expect(g.__wiredVideoSendTap).toMatchObject([{ track: "camera" }]);
			expect(g.__wiredVideoCounters).toEqual({ "camera.keyframe": 1 });
		});

		it("counts forced keyframes and keyframe requests", async () => {
			g.__wiredVideoCounters = {};
			const pipeline = await startScreenSharePipeline({
				getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
				VideoEncoderCtor: fakeEncoder(10).ctor as never,
				sendVideoFrame: vi.fn(),
			});
			pipeline.pushFrame(fakeFrame()); // the first frame is a keyframe
			await nextFrameTick();
			pipeline.pushFrame(fakeFrame()); // within 2 s: a delta
			await nextFrameTick();
			pipeline.requestKeyframe();
			pipeline.pushFrame(fakeFrame());
			expect(g.__wiredVideoCounters).toEqual({
				"screen.keyframe": 2,
				"screen.keyframeRequested": 1,
			});
		});
	});

	describe("screenBitrate", () => {
		it("scales with the pixel rate: 720p10 is ~1.1 Mbps, 1080p10 is ~2.5 Mbps", () => {
			expect(screenBitrate(1280, 720)).toBe(1_105_920);
			expect(screenBitrate(1920, 1080)).toBe(2_488_320);
		});

		it("clamps to 1 Mbps below and 4 Mbps above", () => {
			expect(screenBitrate(640, 360)).toBe(1_000_000);
			expect(screenBitrate(3840, 2160)).toBe(4_000_000);
		});
	});
});

describe("over MoqtScreenClient", () => {
	afterEach(() => vi.useRealTimers());

	// A running share: the Groups it opened a stream for, `run` its frames for
	// `ms`, `ask` a viewer's request.
	async function sharing() {
		vi.useFakeTimers({ now: 0 }); // Groups count from the clock
		const groups: bigint[] = []; // of the streams opened
		const createUnidirectionalStream = vi.fn(async () => {
			let first = true;
			const write = async (wire: Uint8Array) => {
				if (first) groups.push(decodeSubgroupHeader(wire).header.groupId);
				first = false;
			};
			return { getWriter: () => ({ write, close: async () => {} }) };
		});
		const publishTrack = vi.fn<MoqtChatClient["publishTrack"]>(
			async () => true,
		);
		const chat = {
			localId: "user1",
			webTransport: { createUnidirectionalStream },
			publishTrack,
			publishNamespace: async () => ({ cancel: () => {} }),
		} as unknown as MoqtChatClient;
		const share: { current?: ScreenSharePipeline } = {};
		const screen = new MoqtScreenClient(chat, {
			onScreenFrame: vi.fn(),
			onNewGroupRequest: () => share.current?.requestKeyframe(true),
		});
		await screen.publishScreenTrack();
		share.current = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
			VideoEncoderCtor: fakeEncoder(10).ctor as never,
			sendVideoFrame: (c, group) => screen.sendVideoFrame(c, { group }),
			sendLoVideoFrame: () => {},
			loActive: () => false,
			allocateGroup: () => screen.allocateGroup(),
		});
		const run = async (ms: number) => {
			for (let t = 0; t < ms; t += 100) {
				share.current?.pushFrame(fakeFrame());
				await vi.advanceTimersByTimeAsync(100);
			}
		};
		const ask = (group: bigint) => publishTrack.mock.calls[0][2]?.(group);
		return { groups, createUnidirectionalStream, run, ask };
	}

	it("a Group that got no stream is replaced in about a second, though a viewer's request for it counts as met", async () => {
		const { groups, createUnidirectionalStream, run, ask } = await sharing();
		await run(2000);
		createUnidirectionalStream.mockRejectedValueOnce(new Error("no credit"));
		await run(100); // Group 1 has a keyframe but no stream
		ask(1n);
		await run(1500);
		expect(groups).toEqual([0n, 2n]);
	});

	it("ten viewers that join Group 0 within a second cost one keyframe", async () => {
		const { groups, run, ask } = await sharing();
		await run(1000);
		for (let i = 0; i < 10; i++) {
			ask(1n); // the Group after the one their histories hold
			await run(100);
		}
		await run(900);
		expect(groups).toEqual([0n, 1n]);
	});

	it("a viewer's request gets a keyframe 1 s after the last one, none when the regular one is near", async () => {
		const { groups, run, ask } = await sharing();
		await run(200);
		ask(0n);
		await run(800);
		expect(groups).toEqual([0n]);
		await run(1600);
		expect(groups).toEqual([0n, 1n]);
		ask(0n);
		await run(400);
		expect(groups).toEqual([0n, 1n]);
		await run(100);
		expect(groups).toEqual([0n, 1n, 2n]);
	});
});

describe("bitrate adaptation (bitrateControl.ts)", () => {
	const g = globalThis as { __wiredVideoCounters?: Record<string, number> };
	afterEach(() => {
		vi.restoreAllMocks();
		delete g.__wiredVideoCounters;
	});
	const at = (ms: number) => vi.spyOn(performance, "now").mockReturnValue(ms);
	const failOnce = () =>
		vi
			.fn()
			.mockRejectedValueOnce(new Error("reset"))
			.mockResolvedValue(undefined);
	// 720p10's max, its cut, and one raise step.
	const MAX = 1_105_920;
	const CUT = Math.round(MAX * 0.7);

	it("a send reset reconfigures the encoder at a lower bitrate, same size, no forced keyframe", async () => {
		const encoder = fakeEncoder(10);
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: failOnce(),
		});
		at(1000);
		pipeline.pushFrame(fakeFrame());
		await nextFrameTick();
		expect(encoder.configureCalls.at(-1)).toMatchObject({
			width: 1280,
			height: 720,
			bitrate: CUT,
		});
		at(1100);
		pipeline.pushFrame(fakeFrame());
		expect(encoder.encodeCalls[1].opts).toEqual({ keyFrame: false });
	});

	it("raises the bitrate back after a quiet period", async () => {
		const encoder = fakeEncoder(10);
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: failOnce(),
		});
		at(1000);
		pipeline.pushFrame(fakeFrame());
		await nextFrameTick();
		at(1000 + BITRATE_QUIET_MS - 1);
		pipeline.pushFrame(fakeFrame());
		expect(encoder.configureCalls.at(-1)).toMatchObject({ bitrate: CUT });
		await nextFrameTick();
		at(1000 + BITRATE_QUIET_MS);
		pipeline.pushFrame(fakeFrame());
		expect(encoder.configureCalls.at(-1)).toMatchObject({
			bitrate: CUT + Math.round(MAX * 0.05),
		});
	});

	it.each([
		["screen", 250_000],
		["camera", 150_000],
	] as const)("%s adapts down to its floor (%i bps)", async (track, floor) => {
		const encoder = fakeEncoder(10);
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: vi.fn().mockRejectedValue(new Error("reset")),
			track,
		});
		for (let i = 0; i < 10; i++) {
			at(i * 1000);
			pipeline.pushFrame(fakeFrame());
			await nextFrameTick();
		}
		expect(encoder.configureCalls.at(-1)).toMatchObject({ bitrate: floor });
	});

	it("records the current target on __wiredVideoCounters when the hook is set", async () => {
		g.__wiredVideoCounters = {};
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
			VideoEncoderCtor: fakeEncoder(10).ctor as never,
			sendVideoFrame: failOnce(),
			track: "camera",
		});
		at(1000);
		pipeline.pushFrame(fakeFrame());
		await nextFrameTick();
		expect(g.__wiredVideoCounters).toMatchObject({
			"camera.bitrate.hi": CUT,
		});
	});

	it("a reset that lands after stop() does not touch the closed encoder", async () => {
		const encoder = fakeEncoder(10);
		let reject: (e: unknown) => void = () => {};
		const pipeline = await startScreenSharePipeline({
			getDisplayMedia: fakeGetDisplayMedia(fakeTrack()),
			VideoEncoderCtor: encoder.ctor as never,
			sendVideoFrame: () =>
				new Promise<void>((_, rej) => {
					reject = rej;
				}),
		});
		pipeline.pushFrame(fakeFrame());
		await nextFrameTick();
		pipeline.stop();
		reject(new Error("reset"));
		await nextFrameTick();
		expect(encoder.configureCalls.length).toBe(1);
	});
});
