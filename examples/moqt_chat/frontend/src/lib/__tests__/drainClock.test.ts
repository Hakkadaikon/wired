import { describe, expect, it } from "vitest";
import { createDrainClock } from "../drainClock";

describe("drainClock", () => {
	it("the first call is due one tick", () => {
		expect(createDrainClock(20, 50).ticksDue(1234)).toBe(1);
	});

	it("exact multiples of the interval are due that many ticks", () => {
		const c = createDrainClock(20, 50);
		c.ticksDue(0);
		expect(c.ticksDue(20)).toBe(1);
		expect(c.ticksDue(60)).toBe(2);
		expect(c.ticksDue(120)).toBe(3);
	});

	it("25 ms fires give 50 +-1 ticks per 1000 ms (the remainder carries)", () => {
		const c = createDrainClock(20, 50);
		c.ticksDue(0);
		let ticks = 0;
		for (let t = 25; t <= 1000; t += 25) ticks += c.ticksDue(t);
		expect(Math.abs(ticks - 50)).toBeLessThanOrEqual(1);
	});

	it("an early fire is due no tick", () => {
		const c = createDrainClock(20, 50);
		c.ticksDue(0);
		expect(c.ticksDue(19)).toBe(0);
		expect(c.ticksDue(20)).toBe(1);
	});

	it("a gap over maxTicks is capped and resyncs to now", () => {
		const c = createDrainClock(20, 50);
		c.ticksDue(0);
		expect(c.ticksDue(5000)).toBe(50);
		expect(c.ticksDue(5019)).toBe(0);
		expect(c.ticksDue(5020)).toBe(1);
	});
});
