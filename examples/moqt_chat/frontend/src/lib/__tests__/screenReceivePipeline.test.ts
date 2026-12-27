import { describe, expect, it, vi } from "vitest";
import { createScreenReceivePipeline } from "../screenReceivePipeline";
import { videoStamp } from "../screenTap";

const PEER = "user2";
const PEER2 = "user3";
// jsdom has no WebCodecs; a fake stand-in for the injected
// EncodedVideoChunkCtor keeps this file's own no-DOM-required guarantee.
const FakeEncodedVideoChunk = vi.fn(function (
	this: unknown,
	init: { type: string; timestamp: number; data: Uint8Array },
) {
	return init;
}) as unknown as new (init: {
	type: "key" | "delta";
	timestamp: number;
	data: Uint8Array;
}) => unknown;

function frame(
	keyframe: boolean,
	extra: Partial<{ width: number; height: number; codec: string }> = {},
) {
	return {
		data: new Uint8Array([1, 2, 3]),
		keyframe,
		width: extra.width ?? 1280,
		height: extra.height ?? 720,
		codec: extra.codec ?? "vp8",
	};
}

function fakeDecoder(behavior: "ok" | "error" | "throw" = "ok") {
	let outputCb: ((f: unknown) => void) | null = null;
	let errorCb: ((e: unknown) => void) | null = null;
	const configureCalls: unknown[] = [];
	const decodeCalls: unknown[] = [];
	const ctor = vi.fn(function (
		this: unknown,
		init: {
			output: (f: unknown) => void;
			error: (e: unknown) => void;
		},
	) {
		outputCb = init.output;
		errorCb = init.error;
		return {
			configure: vi.fn((config: unknown) => configureCalls.push(config)),
			decode: vi.fn((chunk: unknown) => {
				decodeCalls.push(chunk);
				if (behavior === "throw")
					throw new DOMException("closed codec", "InvalidStateError");
				if (behavior === "error") errorCb?.(new Error("bad vp8"));
				else outputCb?.({ decoded: true });
			}),
		};
	});
	return { ctor, configureCalls, decodeCalls };
}

describe("onNeedKeyframe", () => {
	function start(behavior: "ok" | "error" | "throw" = "ok") {
		const need = vi.fn();
		const pipeline = createScreenReceivePipeline({
			VideoDecoderCtor: fakeDecoder(behavior).ctor as never,
			EncodedVideoChunkCtor: FakeEncodedVideoChunk,
			onFrame: vi.fn(),
			onNeedKeyframe: need,
		});
		const push = (keyframe: boolean, seq?: number, who = PEER) =>
			pipeline.handleFrame(who, { ...frame(keyframe), seq });
		return { need, push };
	}

	it("names the sender of a delta no keyframe came before", () => {
		const { need, push } = start();
		push(false, 4);
		expect(need.mock.calls).toEqual([[PEER]]);
	});

	it("fires when the decoder reports an error or throws", () => {
		for (const behavior of ["error", "throw"] as const) {
			const { need, push } = start(behavior);
			push(true, 0);
			expect(need.mock.calls).toEqual([[PEER]]);
		}
	});

	it("fires on a delta that skips a frame, not on the ones around it", () => {
		const { need, push } = start();
		push(true, 5);
		push(false, 6);
		expect(need).not.toHaveBeenCalled();
		push(false, 8);
		expect(need).toHaveBeenCalledTimes(1);
		push(false, 9);
		push(true, 20); // a keyframe needs nothing before it
		push(false, 21);
		expect(need).toHaveBeenCalledTimes(1);
	});

	it("follows the u16 seq over its wrap and each sender on its own", () => {
		const { need, push } = start();
		push(true, 0xffff);
		push(true, 40, PEER2);
		push(false, 0);
		push(false, 41, PEER2);
		expect(need).not.toHaveBeenCalled();
	});

	it("an older Group's late tail is no gap", () => {
		const { need, push } = start();
		push(true, 10);
		push(false, 8);
		push(false, 11);
		expect(need).not.toHaveBeenCalled();
	});
});

describe("screenReceivePipeline", () => {
	it("drops a delta frame arriving before any keyframe (WaitKey)", () => {
		const decoder = fakeDecoder();
		const onFrame = vi.fn();
		const pipeline = createScreenReceivePipeline({
			VideoDecoderCtor: decoder.ctor as never,
			EncodedVideoChunkCtor: FakeEncodedVideoChunk,
			onFrame,
		});

		pipeline.handleFrame(PEER, frame(false));

		expect(decoder.ctor).not.toHaveBeenCalled();
		expect(decoder.decodeCalls).toHaveLength(0);
		expect(onFrame).not.toHaveBeenCalled();
	});

	it("configures the decoder and transitions to Decoding on a keyframe", () => {
		const decoder = fakeDecoder();
		const onFrame = vi.fn();
		const pipeline = createScreenReceivePipeline({
			VideoDecoderCtor: decoder.ctor as never,
			EncodedVideoChunkCtor: FakeEncodedVideoChunk,
			onFrame,
		});

		pipeline.handleFrame(
			PEER,
			frame(true, { width: 1280, height: 720, codec: "vp8" }),
		);

		expect(decoder.configureCalls[0]).toEqual({
			codec: "vp8",
			codedWidth: 1280,
			codedHeight: 720,
			optimizeForLatency: true,
		});
		expect(pipeline.stateFor(PEER)).toBe("Decoding");
		expect(onFrame).toHaveBeenCalledWith(PEER, { decoded: true });
	});

	it("feeds both keyframe and delta frames to decode() while Decoding", () => {
		const decoder = fakeDecoder();
		const pipeline = createScreenReceivePipeline({
			VideoDecoderCtor: decoder.ctor as never,
			EncodedVideoChunkCtor: FakeEncodedVideoChunk,
			onFrame: vi.fn(),
		});

		pipeline.handleFrame(PEER, frame(true));
		pipeline.handleFrame(PEER, frame(false));
		pipeline.handleFrame(PEER, frame(false));

		expect(decoder.decodeCalls).toHaveLength(3);
		expect(decoder.ctor).toHaveBeenCalledTimes(1); // configured once, not rebuilt per frame
	});

	it("returns to WaitKey when the decoder's error callback fires, dropping subsequent deltas", () => {
		const decoder = fakeDecoder("error");
		const onFrame = vi.fn();
		const pipeline = createScreenReceivePipeline({
			VideoDecoderCtor: decoder.ctor as never,
			EncodedVideoChunkCtor: FakeEncodedVideoChunk,
			onFrame,
		});

		pipeline.handleFrame(PEER, frame(true)); // decode() invokes error callback synchronously here
		expect(pipeline.stateFor(PEER)).toBe("WaitKey");

		pipeline.handleFrame(PEER, frame(false));
		expect(decoder.decodeCalls).toHaveLength(1); // the delta after the error was dropped, not decoded
	});

	it("returns to WaitKey when decoder.decode() throws synchronously", () => {
		const decoder = fakeDecoder("throw");
		const onDecodeError = vi.fn();
		const pipeline = createScreenReceivePipeline({
			VideoDecoderCtor: decoder.ctor as never,
			EncodedVideoChunkCtor: FakeEncodedVideoChunk,
			onFrame: vi.fn(),
			onDecodeError,
		});

		expect(() => pipeline.handleFrame(PEER, frame(true))).not.toThrow();
		expect(pipeline.stateFor(PEER)).toBe("WaitKey");
		expect(onDecodeError).toHaveBeenCalledTimes(1);
	});

	it("re-enters Decoding once a new keyframe arrives after an error (liveness)", () => {
		const decoder = fakeDecoder("throw");
		const pipeline = createScreenReceivePipeline({
			VideoDecoderCtor: decoder.ctor as never,
			EncodedVideoChunkCtor: FakeEncodedVideoChunk,
			onFrame: vi.fn(),
		});

		pipeline.handleFrame(PEER, frame(true)); // throws -> back to WaitKey
		expect(pipeline.stateFor(PEER)).toBe("WaitKey");

		decoder.ctor.mockImplementationOnce(function (
			this: unknown,
			init: {
				output: (f: unknown) => void;
				error: (e: unknown) => void;
			},
		) {
			return {
				configure: vi.fn(),
				decode: vi.fn(() => init.output({ decoded: true })),
			};
		});
		pipeline.handleFrame(PEER, frame(true)); // new keyframe must reach Decoding
		expect(pipeline.stateFor(PEER)).toBe("Decoding");
	});

	// A decoder with WebCodecs' state attribute.
	function statefulDecoder() {
		const configure = vi.fn();
		const instances: { state: string; fail: () => void }[] = [];
		const ctor = vi.fn(function (
			this: unknown,
			init: { error: (e: unknown) => void },
		) {
			const self = {
				state: "unconfigured",
				configure: (config: unknown) => {
					configure(config);
					self.state = "configured";
				},
				decode: vi.fn(),
				fail: () => {
					self.state = "closed";
					init.error(new Error("bad vp8"));
				},
			};
			instances.push(self);
			return self;
		});
		const pipeline = createScreenReceivePipeline({
			VideoDecoderCtor: ctor as never,
			EncodedVideoChunkCtor: FakeEncodedVideoChunk,
			onFrame: vi.fn(),
		});
		return { ctor, configure, instances, pipeline };
	}

	it("does not configure again on a keyframe of the same codec and size", () => {
		const { configure, pipeline } = statefulDecoder();
		pipeline.handleFrame(PEER, frame(true));
		pipeline.handleFrame(PEER, frame(true));
		expect(configure).toHaveBeenCalledTimes(1);
		pipeline.handleFrame(PEER2, frame(true)); // another sender's decoder
		expect(configure).toHaveBeenCalledTimes(2);
	});

	it.each([
		["width", { width: 640 }],
		["height", { height: 360 }],
		["codec", { codec: "vp09.00.10.08" }],
	])(
		"configures the same decoder again when the %s changes",
		(_what, change) => {
			const { ctor, configure, pipeline } = statefulDecoder();
			pipeline.handleFrame(PEER, frame(true));
			pipeline.handleFrame(PEER, frame(true, change));
			expect(configure).toHaveBeenCalledTimes(2);
			expect(ctor).toHaveBeenCalledTimes(1);
		},
	);

	it("configures again after an error, and after the decoder lost its configuration", () => {
		const { ctor, configure, instances, pipeline } = statefulDecoder();
		pipeline.handleFrame(PEER, frame(true));
		instances[0].fail();
		pipeline.handleFrame(PEER, frame(true));
		expect(ctor).toHaveBeenCalledTimes(2);
		expect(configure).toHaveBeenCalledTimes(2);
		instances[1].state = "unconfigured"; // reset()
		pipeline.handleFrame(PEER, frame(true));
		expect(ctor).toHaveBeenCalledTimes(2);
		expect(configure).toHaveBeenCalledTimes(3);
	});

	it("gives each sender its own decoder and state (independent tiles)", () => {
		const decoder = fakeDecoder();
		const pipeline = createScreenReceivePipeline({
			VideoDecoderCtor: decoder.ctor as never,
			EncodedVideoChunkCtor: FakeEncodedVideoChunk,
			onFrame: vi.fn(),
		});

		pipeline.handleFrame(PEER, frame(true));
		pipeline.handleFrame(PEER2, frame(false)); // PEER2 still WaitKey

		expect(pipeline.stateFor(PEER)).toBe("Decoding");
		expect(pipeline.stateFor(PEER2)).toBe("WaitKey");
		expect(decoder.ctor).toHaveBeenCalledTimes(1);
	});

	it("closes and drops a sender's decoder on teardown", () => {
		const decoder = fakeDecoder();
		const closeSpy = vi.fn();
		decoder.ctor.mockImplementationOnce(function (
			this: unknown,
			init: {
				output: (f: unknown) => void;
				error: (e: unknown) => void;
			},
		) {
			return {
				configure: vi.fn(),
				decode: vi.fn(() => init.output({ decoded: true })),
				close: closeSpy,
			};
		});
		const pipeline = createScreenReceivePipeline({
			VideoDecoderCtor: decoder.ctor as never,
			EncodedVideoChunkCtor: FakeEncodedVideoChunk,
			onFrame: vi.fn(),
		});

		pipeline.handleFrame(PEER, frame(true));
		pipeline.closeSender(PEER);

		expect(closeSpy).toHaveBeenCalledTimes(1);
		expect(pipeline.stateFor(PEER)).toBe("WaitKey"); // fresh state if the sender comes back
	});

	it("stamps the wire seq and variant into the chunk timestamp (0 without a seq)", () => {
		const decoder = fakeDecoder();
		const pipeline = createScreenReceivePipeline({
			VideoDecoderCtor: decoder.ctor as never,
			EncodedVideoChunkCtor: FakeEncodedVideoChunk,
			onFrame: vi.fn(),
		});

		pipeline.handleFrame(PEER, frame(true));
		pipeline.handleFrame(PEER, { ...frame(false), seq: 5 });
		pipeline.handleFrame(PEER, { ...frame(false), seq: 6, variant: "lo" });

		expect(
			decoder.decodeCalls.map((c) => (c as { timestamp: number }).timestamp),
		).toEqual([0, 5, videoStamp(6, "lo")]);
	});
});
