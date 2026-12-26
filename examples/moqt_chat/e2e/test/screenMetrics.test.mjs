import assert from "node:assert/strict";
import { test } from "node:test";
import {
	frameTimes,
	freezeStats,
	screenGapStats,
	videoLatencyStats,
} from "../lib/screenMetrics.mjs";

// Tap event shape (screenTap.ts): { senderId, width, height, t }, t in ms.

test("screenGapStats: per-sender frame gaps, p99 and stalls at/over the threshold", () => {
	const entries = [
		...[0, 100, 200, 3200, 3300].map((t) => ({ senderId: "a", t })),
		...[0, 100].map((t) => ({ senderId: "b", t })),
	];
	const r = screenGapStats(entries, 3000);
	assert.equal(r.a.frames, 5);
	assert.equal(r.a.gapP99Ms, 3000);
	assert.equal(r.a.stalls, 1);
	assert.equal(r.b.stalls, 0);
	assert.equal(r.b.gapP99Ms, 100);
});

test("screenGapStats: a sender with one frame has no gaps and no stalls", () => {
	const r = screenGapStats([{ senderId: "a", t: 5 }], 3000);
	assert.deepEqual(r.a, { frames: 1, gapP99Ms: null, stalls: 0 });
	assert.deepEqual(screenGapStats([], 3000), {});
});

// Send tap (screenTap.ts videoSendTap): { track, variant, seq, t } per
// sender; receive tap: { senderId, track, variant, seq, wall } per viewer
// (track added by the scenario). t and wall share the Date.now() epoch.
const send = (track, variant, seq, t) => ({ track, variant, seq, t });
const recv = (senderId, track, variant, seq, wall) => ({
	senderId,
	track,
	variant,
	seq,
	wall,
});

test("videoLatencyStats: render - send per frame, frames sent vs rendered, per pair and track", () => {
	const r = videoLatencyStats(
		{
			user1: [
				send("screen", "hi", 0, 1000),
				send("screen", "hi", 1, 1100),
				send("screen", "hi", 2, 1200),
				send("camera", "hi", 0, 1000),
			],
		},
		{
			user2: [
				recv("user1", "screen", "hi", 0, 1030),
				recv("user1", "screen", "hi", 2, 1250),
				recv("user1", "camera", "hi", 0, 1010),
			],
		},
	);
	assert.deepEqual(r["user1->user2 screen/hi"], {
		sent: 3,
		rendered: 2,
		matched: 2,
		p50: 30,
		p95: 50,
		p99: 50,
		max: 50,
	});
	assert.equal(r["user1->user2 camera/hi"].max, 10);
});

test("videoLatencyStats: a reused u16 seq joins the latest send before the render", () => {
	const r = videoLatencyStats(
		{
			a: [
				send("screen", "hi", 65535, 0),
				send("screen", "hi", 0, 100),
				send("screen", "hi", 0, 6_553_700), // seq wrapped around
			],
		},
		{
			b: [
				recv("a", "screen", "hi", 0, 150),
				recv("a", "screen", "hi", 0, 6_553_720),
			],
		},
	);
	assert.equal(r["a->b screen/hi"].max, 50);
	assert.equal(r["a->b screen/hi"].p50, 20);
});

test("videoLatencyStats: variants join separately; a pair with nothing rendered still shows", () => {
	const r = videoLatencyStats(
		{
			a: [send("screen", "hi", 4, 100), send("screen", "lo", 4, 100)],
			b: [],
		},
		{ b: [recv("a", "screen", "lo", 4, 170)], a: [] },
	);
	assert.equal(r["a->b screen/lo"].max, 70);
	assert.deepEqual(r["a->b screen/hi"], {
		sent: 1,
		rendered: 0,
		matched: 0,
		p50: null,
		p95: null,
		p99: null,
		max: null,
	});
	assert.equal(Object.keys(r).length, 2); // a frame rendered with no send never pairs
});

test("videoLatencyStats: a render with no send before it is rendered but not matched", () => {
	const r = videoLatencyStats(
		{ a: [send("screen", "hi", 1, 500)] },
		{ b: [recv("a", "screen", "hi", 1, 400)] },
	);
	assert.equal(r["a->b screen/hi"].rendered, 1);
	assert.equal(r["a->b screen/hi"].matched, 0);
});

test("frameTimes: one row per sent frame with its draw time, null when never drawn", () => {
	const rows = frameTimes(
		[
			send("camera", "hi", 0, 1000),
			send("screen", "lo", 0, 1010),
			send("screen", "hi", 0, 1010),
			send("camera", "hi", 0, 9000), // seq wrapped around
		],
		[
			recv("user1", "camera", "hi", 0, 1100),
			recv("user1", "screen", "lo", 0, 1210),
			recv("user1", "camera", "hi", 0, 9050),
			recv("user1", "camera", "hi", 7, 1200), // sent before the window
		],
	);
	assert.deepEqual(rows, [
		["camera", "hi", 0, 1000, 1100],
		["screen", "lo", 0, 1010, 1210],
		["screen", "hi", 0, 1010, null],
		["camera", "hi", 0, 9000, 9050],
	]);
});

test("freezeStats: render gaps over 500 / 1000 ms, the window's edges included", () => {
	const at = (...walls) => walls.map((wall) => ({ wall }));
	assert.deepEqual(freezeStats(at(1100, 1200, 2300), 1000, 3000), {
		over500: 2, // 1200 -> 2300 and 2300 -> 3000 (the window's end)
		over1000: 1,
		longestMs: 1100,
	});
	// Nothing rendered: the whole window is one freeze, not none.
	assert.deepEqual(freezeStats([], 0, 5000), {
		over500: 1,
		over1000: 1,
		longestMs: 5000,
	});
	// Exactly 500 is not over it.
	assert.equal(freezeStats(at(500), 0, 1000).over500, 0);
});
