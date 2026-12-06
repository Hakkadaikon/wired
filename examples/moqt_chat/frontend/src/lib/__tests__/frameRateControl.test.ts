import { describe, expect, it } from "vitest";
import {
	FPS_HOLD_MS,
	FPS_UP_AFTER_MS,
	type FpsState,
	fpsInit,
	fpsSample,
} from "../frameRateControl";

const quiet = { busyMs: 0, dropped: 0 };
const drop = { busyMs: 0, dropped: 1 };
const at = (fps: number, now = 0): FpsState => ({
	...fpsInit(now),
	fps,
});

describe("frameRateControl", () => {
	it("starts at 10 fps", () => {
		expect(fpsInit(0).fps).toBe(10);
	});

	it.each([
		[30, 15],
		[15, 10],
		[10, 5],
		[5, 5],
	])("a drop at %i fps steps down to %i at once", (fps, want) => {
		expect(fpsSample(at(fps), drop, 1000).fps).toBe(want);
	});

	it("holds FPS_HOLD_MS after a step down", () => {
		const s = fpsSample(at(30), drop, 1000);
		expect(fpsSample(s, drop, 1000 + FPS_HOLD_MS - 1).fps).toBe(15);
		expect(fpsSample(s, drop, 1000 + FPS_HOLD_MS).fps).toBe(10);
	});

	it("steps up after FPS_UP_AFTER_MS of quiet windows, not before", () => {
		const s = fpsInit(0);
		expect(fpsSample(s, quiet, FPS_UP_AFTER_MS - 1).fps).toBe(10);
		const up = fpsSample(s, quiet, FPS_UP_AFTER_MS);
		expect(up.fps).toBe(15);
		// the quiet period restarts at the step
		expect(fpsSample(up, quiet, 2 * FPS_UP_AFTER_MS - 1).fps).toBe(15);
		expect(fpsSample(up, quiet, 2 * FPS_UP_AFTER_MS).fps).toBe(30);
	});

	it("a drop restarts the quiet period", () => {
		const s = fpsSample(at(5), drop, 3000);
		expect(fpsSample(s, quiet, 3000 + FPS_UP_AFTER_MS - 1).fps).toBe(5);
		expect(fpsSample(s, quiet, 3000 + FPS_UP_AFTER_MS).fps).toBe(10);
	});

	it("a drop inside the hold still restarts the quiet period", () => {
		const s = fpsSample(fpsSample(at(5), drop, 0), drop, 4000);
		expect(fpsSample(s, quiet, FPS_UP_AFTER_MS).fps).toBe(5);
	});

	// up from 10 needs busyMs < 0.5 * (1000 / 15) = 33.33 ms
	it.each([
		[33.3, 15],
		[33.34, 10],
	])(
		"busy %f ms per frame at 10 fps -> %i after the quiet period",
		(busyMs, want) => {
			expect(
				fpsSample(at(10), { busyMs, dropped: 0 }, FPS_UP_AFTER_MS).fps,
			).toBe(want);
		},
	);

	it("a busy window restarts the quiet period", () => {
		const s = fpsSample(at(10), { busyMs: 40, dropped: 0 }, 4000);
		expect(fpsSample(s, quiet, FPS_UP_AFTER_MS).fps).toBe(10);
		expect(fpsSample(s, quiet, 4000 + FPS_UP_AFTER_MS).fps).toBe(15);
	});

	it("30 fps is the ceiling", () => {
		expect(fpsSample(at(30), quiet, 60_000).fps).toBe(30);
	});

	it("no hold after a step up: a drop right after it steps down", () => {
		const up = fpsSample(fpsInit(0), quiet, FPS_UP_AFTER_MS);
		expect(fpsSample(up, drop, FPS_UP_AFTER_MS + 1).fps).toBe(10);
	});

	// the worker cannot keep up: busyMs > 0.8 * the current period
	it.each([
		[10, 80, 10],
		[10, 80.01, 5],
		[30, 26.66, 30],
		[30, 26.67, 15],
		[5, 500, 5],
	])("at %i fps a %f ms round trip -> %i", (fps, busyMs, want) => {
		expect(fpsSample(at(fps), { busyMs, dropped: 0 }, 1000).fps).toBe(want);
	});

	it("a slow-worker step down holds FPS_HOLD_MS too", () => {
		const slow = { busyMs: 200, dropped: 0 };
		const s = fpsSample(at(30), slow, 1000);
		expect(fpsSample(s, slow, 1000 + FPS_HOLD_MS - 1).fps).toBe(15);
		expect(fpsSample(s, slow, 1000 + FPS_HOLD_MS).fps).toBe(10);
	});
});
