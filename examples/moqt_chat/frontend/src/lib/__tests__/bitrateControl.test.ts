import { describe, expect, it } from "vitest";
import {
	BITRATE_CUT_FACTOR,
	BITRATE_HOLD_MS,
	BITRATE_QUIET_MS,
	BITRATE_RAISE_EVERY_MS,
	BITRATE_RAISE_FRACTION,
	bitrateCongested,
	bitrateInit,
	bitrateTick,
	bitrateWithMax,
} from "../bitrateControl";

const MAX = 1_000_000;
const MIN = 250_000;
const STEP = MAX * BITRATE_RAISE_FRACTION;

describe("bitrateControl", () => {
	it("starts at the max", () => {
		expect(bitrateInit(MAX, MIN).target).toBe(MAX);
	});

	it("cuts by BITRATE_CUT_FACTOR on congestion", () => {
		const b = bitrateCongested(bitrateInit(MAX, MIN), 0);
		expect(b.target).toBe(MAX * BITRATE_CUT_FACTOR);
	});

	it("takes one step per burst: a second congestion within the hold window keeps the target", () => {
		const one = bitrateCongested(bitrateInit(MAX, MIN), 0);
		const burst = bitrateCongested(one, BITRATE_HOLD_MS - 1);
		expect(burst.target).toBe(one.target);
		const next = bitrateCongested(burst, BITRATE_HOLD_MS);
		expect(next.target).toBe(Math.round(one.target * BITRATE_CUT_FACTOR));
	});

	it("never goes below the floor", () => {
		let b = bitrateInit(MAX, MIN);
		for (let i = 0; i < 10; i++) b = bitrateCongested(b, i * BITRATE_HOLD_MS);
		expect(b.target).toBe(MIN);
	});

	it("does not raise within the quiet period after congestion (even one inside a hold window)", () => {
		const one = bitrateCongested(bitrateInit(MAX, MIN), 0);
		const burst = bitrateCongested(one, 500);
		expect(bitrateTick(burst, BITRATE_QUIET_MS).target).toBe(one.target);
		expect(bitrateTick(burst, 500 + BITRATE_QUIET_MS).target).toBe(
			one.target + STEP,
		);
	});

	it("raises additively, one step per BITRATE_RAISE_EVERY_MS", () => {
		const cut = bitrateCongested(bitrateInit(MAX, MIN), 0);
		const up1 = bitrateTick(cut, BITRATE_QUIET_MS);
		expect(up1.target).toBe(cut.target + STEP);
		const early = bitrateTick(
			up1,
			BITRATE_QUIET_MS + BITRATE_RAISE_EVERY_MS - 1,
		);
		expect(early.target).toBe(up1.target);
		const up2 = bitrateTick(early, BITRATE_QUIET_MS + BITRATE_RAISE_EVERY_MS);
		expect(up2.target).toBe(cut.target + 2 * STEP);
	});

	it("caps the raise at the max", () => {
		let b = bitrateCongested(bitrateInit(MAX, MIN), 0);
		for (let t = BITRATE_QUIET_MS; t < 60_000; t += BITRATE_RAISE_EVERY_MS)
			b = bitrateTick(b, t);
		expect(b.target).toBe(MAX);
	});

	it("leaves an uncongested target at the max", () => {
		expect(bitrateTick(bitrateInit(MAX, MIN), 100_000).target).toBe(MAX);
	});

	it("cuts on congestion right after a raise (a raise does not open a hold window)", () => {
		const cut = bitrateCongested(bitrateInit(MAX, MIN), 0);
		const up = bitrateTick(cut, BITRATE_QUIET_MS);
		const again = bitrateCongested(up, BITRATE_QUIET_MS + 1);
		expect(again.target).toBe(Math.round(up.target * BITRATE_CUT_FACTOR));
	});

	it("is deterministic: the same events give the same state", () => {
		const run = () =>
			bitrateTick(bitrateCongested(bitrateInit(MAX, MIN), 7), 9_000);
		expect(run()).toEqual(run());
	});

	describe("bitrateWithMax (the frame size changed)", () => {
		it("follows the new max while not adapted", () => {
			expect(bitrateWithMax(bitrateInit(MAX, MIN), 2 * MAX).target).toBe(
				2 * MAX,
			);
		});

		it("keeps an adapted target, clamped to a smaller max", () => {
			const cut = bitrateCongested(bitrateInit(MAX, MIN), 0);
			expect(bitrateWithMax(cut, 2 * MAX)).toMatchObject({
				target: cut.target,
				max: 2 * MAX,
			});
			expect(bitrateWithMax(cut, 600_000).target).toBe(600_000);
		});
	});
});
