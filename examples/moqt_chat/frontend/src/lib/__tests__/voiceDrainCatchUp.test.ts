import { describe, expect, it } from "vitest";
import { createDrainClock } from "../drainClock";
import { JitterBufferManager } from "../jitterBuffer";

const OWN = "AAAAAAAA";
const B = "BBBBBBBB";

// 30 s of one frame per 20 ms into a buffer whose target sits at the cap,
// with the drain timer firing late (every 23 ms). Returns the share of
// pushed frames that came out of pull() as `frame`.
function playedShare(pullsPerFire: (nowMs: number) => number): number {
	const jb = new JitterBufferManager(OWN, 8);
	let seq = 0;
	for (let i = 0; i < 10; i++) {
		jb.push(B, seq++);
		jb.pull(B);
		jb.push(B, 0); // stale: counted late, raises the target
	}
	jb.pull(B);
	expect(jb.targetDepth(B)).toBe(8);
	let pushed = 0;
	let played = 0;
	for (let t = 1; t <= 30_000; t++) {
		if (t % 20 === 0) {
			jb.push(B, seq++);
			pushed++;
		}
		if (t % 23 !== 0) continue;
		for (let n = pullsPerFire(t); n > 0; n--) {
			played += jb.pull(B).filter((r) => r.type === "frame").length;
		}
	}
	return played / pushed;
}

describe("voice drain catch-up", () => {
	it("pulls driven by elapsed time play at least 98 % of the frames", () => {
		const clock = createDrainClock(20, 50);
		expect(playedShare((t) => clock.ticksDue(t))).toBeGreaterThanOrEqual(0.98);
	});

	it("one pull per late timer fire plays below 98 %", () => {
		expect(playedShare(() => 1)).toBeLessThan(0.98);
	});
});
