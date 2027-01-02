import { describe, expect, it } from "vitest";
import type { LinkRow } from "../linkStats";
import { newRelief, type Relief, relieve, relievedBps } from "../lossRelief";

const row = (lossNow: number, rttMs: number): LinkRow => ({
	kind: "camera",
	dir: "out",
	packets: 100,
	lost: 0,
	nack: 0,
	pli: 0,
	lossNow,
	rttMs,
});

// The share of 1000 bit/s left after a reading every 2 s for `ms`.
function shareAfter(ms: number, r: LinkRow, from: Relief = newRelief()) {
	let state = from;
	for (let t = 0; t <= ms; t += 2000) state = relieve(state, r, t);
	return relievedBps(state, 1000);
}

describe("lossRelief", () => {
	it("gives the whole share at first", () => {
		expect(relievedBps(newRelief(), 1_500_000)).toBe(1_500_000);
	});

	it.each([
		["loss on a long path", 0.05, 150, 700],
		["a little less loss", 0.049, 150, 1000],
		["a path not quite as long", 0.05, 149, 1000],
	])("one reading of %s", (_, loss, rtt, left) => {
		expect(shareAfter(0, row(loss, rtt))).toBe(left);
	});

	it("stops at half the share", () => {
		expect(shareAfter(60_000, row(0.5, 800))).toBe(500);
	});

	it("is back at the whole share within half a minute without loss", () => {
		let state = newRelief();
		for (const t of [0, 2000, 4000]) state = relieve(state, row(0.1, 200), t);
		for (let t = 6000; t <= 8000; t += 2000)
			state = relieve(state, row(0, 200), t);
		expect(relievedBps(state, 1000)).toBeLessThan(600);
		for (let t = 10_000; t <= 34_000; t += 2000)
			state = relieve(state, row(0, 200), t);
		expect(relievedBps(state, 1000)).toBe(1000);
	});

	it("a browser that reports no loss keeps the share", () => {
		const { lossNow, rttMs, ...bare } = row(0, 0);
		expect(shareAfter(10_000, bare)).toBe(1000);
	});
});
