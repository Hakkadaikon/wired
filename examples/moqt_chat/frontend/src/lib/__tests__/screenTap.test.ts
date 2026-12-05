import { afterEach, describe, expect, it } from "vitest";
import {
	resetCode,
	screenTap,
	stampOf,
	videoCount,
	videoSendTap,
	videoStamp,
} from "../screenTap";

type G = {
	__wiredScreenTap?: unknown[];
	__wiredVideoSendTap?: unknown[];
	__wiredVideoCounters?: Record<string, number>;
};
const g = globalThis as G;

afterEach(() => {
	delete g.__wiredScreenTap;
	delete g.__wiredVideoSendTap;
	delete g.__wiredVideoCounters;
});

describe("videoStamp / stampOf", () => {
	it("round-trips the u16 wire seq and the variant through a decoder timestamp", () => {
		for (const seq of [0, 1, 65535])
			for (const variant of ["hi", "lo"] as const)
				expect(stampOf(videoStamp(seq, variant))).toEqual({ seq, variant });
	});

	it("hi is the bare seq, so a plain seq timestamp reads back as hi", () => {
		expect(videoStamp(7)).toBe(7);
		expect(stampOf(7)).toEqual({ seq: 7, variant: "hi" });
	});

	it("a frame without a timestamp reads as hi seq 0", () => {
		expect(stampOf(undefined)).toEqual({ seq: 0, variant: "hi" });
	});
});

describe("resetCode", () => {
	it("is a WebTransportError's streamErrorCode, 'null' when the browser gives none", () => {
		expect(resetCode({ streamErrorCode: 2 })).toBe("2");
		expect(resetCode({ streamErrorCode: 0 })).toBe("0");
		expect(resetCode({ streamErrorCode: null })).toBe("null");
	});

	it("is 'other' for anything that is not a stream error (a bad chunk)", () => {
		expect(resetCode(new Error("bad"))).toBe("other");
		expect(resetCode(undefined)).toBe("other");
	});
});

describe("videoCount / videoSendTap", () => {
	it("count and push only while the e2e installed their globals", () => {
		videoCount("screen.sendReset");
		videoSendTap({ track: "screen", variant: "hi", seq: 1, t: 5 });
		expect(g.__wiredVideoCounters).toBeUndefined();
		expect(g.__wiredVideoSendTap).toBeUndefined();
		g.__wiredVideoCounters = {};
		g.__wiredVideoSendTap = [];
		videoCount("screen.sendReset");
		videoCount("screen.sendReset");
		videoSendTap({ track: "screen", variant: "hi", seq: 1, t: 5 });
		expect(g.__wiredVideoCounters).toEqual({ "screen.sendReset": 2 });
		expect(g.__wiredVideoSendTap).toEqual([
			{ track: "screen", variant: "hi", seq: 1, t: 5 },
		]);
	});
});

describe("screenTap", () => {
	it("taps the frame's visible size, its stamped seq/variant and the wall clock", () => {
		g.__wiredScreenTap = [];
		const before = Date.now();
		screenTap(
			"user1",
			{
				codedWidth: 1280,
				codedHeight: 736,
				displayWidth: 1280,
				displayHeight: 720,
				timestamp: videoStamp(9, "lo"),
			},
			42,
		);
		const [e] = g.__wiredScreenTap as {
			wall: number;
		}[];
		expect(e).toEqual({
			senderId: "user1",
			width: 1280,
			height: 720,
			t: 42,
			seq: 9,
			variant: "lo",
			wall: expect.any(Number),
		});
		expect(e.wall).toBeGreaterThanOrEqual(before);
	});
});
