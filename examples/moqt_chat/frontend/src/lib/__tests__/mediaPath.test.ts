import { describe, expect, it } from "vitest";
import {
	hubNeeded,
	newPathState,
	PATH_HOLD_MS,
	type PathInput,
	type PathState,
	pathStep,
} from "../mediaPath";
import type { Kind } from "../rtcSignal";

const TICK = 20;

// Drives one pathStep per tick. Each source delivers one item per `every`
// ms while it is on.
function sim(kind: Kind, every = 20) {
	let now = 1000;
	let state: PathState = newPathState();
	const input: PathInput = { connected: true, directN: 0, hubN: 0 };
	return {
		input,
		get src() {
			return state.src;
		},
		/** Runs for `ms`; the time of the first change, from the start. */
		run(ms: number, on: { direct?: boolean; hub?: boolean }, tick = TICK) {
			const from = now;
			const before = state.src;
			let changed: number | undefined;
			while (now < from + ms) {
				const prev = now;
				now += tick;
				const n = Math.floor(now / every) - Math.floor(prev / every);
				if (on.direct && n > 0) {
					input.directN += n;
					input.directAt = now;
				}
				if (on.hub) input.hubN += n;
				state = pathStep(state, kind, { ...input }, now);
				if (state.src !== before) changed ??= now - from;
			}
			return changed;
		},
	};
}

const BOTH = { direct: true, hub: true };
const HUB = { hub: true };
const DIRECT = { direct: true };
const NONE = {};

describe("pathStep: audio", () => {
	it("starts on the hub and stays there without direct packets", () => {
		const s = sim("audio");
		expect(s.src).toBe("hub");
		expect(s.run(5000, HUB)).toBeUndefined();
	});

	it("goes direct after 10 direct packets", () => {
		// The first tick only sets the mark.
		expect(sim("audio").run(1000, BOTH)).toBe(220);
	});

	it("does not go direct on packets that trickle in", () => {
		// 50 ms apart: 6 in 300 ms.
		const s = sim("audio", 50);
		expect(s.run(5000, BOTH)).toBeUndefined();
	});

	it("does not go direct on a link that is not connected", () => {
		const s = sim("audio");
		s.input.connected = false;
		expect(s.run(5000, BOTH)).toBeUndefined();
	});

	it("does not go direct on packets that ended", () => {
		const s = sim("audio");
		s.input.connected = false;
		s.run(300, BOTH);
		s.run(150, NONE);
		s.input.connected = true;
		expect(s.run(1000, NONE)).toBeUndefined();
	});

	it("is back on the hub 150 ms after the direct packets stop", () => {
		const s = sim("audio");
		s.run(1000, BOTH);
		expect(s.run(1000, HUB)).toBe(160);
	});

	it("is back on the hub at once when the link is not connected", () => {
		const s = sim("audio");
		s.run(1000, BOTH);
		s.input.connected = false;
		expect(s.run(1000, BOTH)).toBe(TICK);
	});

	it("takes mute, silence on both ways, for no loss", () => {
		const s = sim("audio");
		s.run(1000, BOTH);
		expect(s.run(60_000, NONE)).toBeUndefined();
		expect(s.run(1000, BOTH)).toBeUndefined();
		expect(s.src).toBe("direct");
	});

	it("stays direct when only the hub fails", () => {
		const s = sim("audio");
		s.run(1000, BOTH);
		expect(s.run(5000, DIRECT)).toBeUndefined();
	});

	it("still works with a hidden page's one tick per second", () => {
		const s = sim("audio");
		expect(s.run(5000, BOTH, 1000)).toBe(2000);
		expect(s.run(5000, BOTH, 1000)).toBeUndefined();
		expect(s.run(5000, HUB, 1000)).toBe(1000);
	});
});

describe.each([
	["camera", 1500],
	["screen", 2000],
] as const)("pathStep: %s", (kind, limit) => {
	it("goes direct on the first decoded frame", () => {
		const s = sim(kind, 100);
		expect(s.run(1000, HUB)).toBeUndefined();
		expect(s.run(1000, BOTH)).toBe(100);
	});

	it(`is back on the hub ${limit} ms after the last direct frame`, () => {
		const s = sim(kind, 100);
		s.run(1000, DIRECT);
		// The hub sends nothing while everybody is direct: no proof needed.
		expect(s.run(5000, NONE)).toBe(limit);
	});

	it("is back on the hub at once when the link is not connected", () => {
		const s = sim(kind, 100);
		s.run(1000, DIRECT);
		s.input.connected = false;
		expect(s.run(1000, DIRECT)).toBe(TICK);
	});
});

describe("pathStep: hold-off", () => {
	it.each(["audio", "camera", "screen"] as const)(
		"%s does not return to direct within 3 s of a fallback",
		(kind) => {
			const s = sim(kind);
			s.run(1000, BOTH);
			s.input.connected = false;
			s.run(TICK, BOTH);
			s.input.connected = true;
			expect(s.run(5000, BOTH)).toBe(PATH_HOLD_MS);
		},
	);
});

describe("pathStep: every sequence of conditions", () => {
	// All the ways the two sources and the link can go, in 500 ms steps.
	const steps = [true, false].flatMap((connected) =>
		[true, false].flatMap((direct) =>
			[true, false].map((hub) => ({ connected, direct, hub })),
		),
	);
	const walks = steps.flatMap((a) =>
		steps.flatMap((b) => steps.map((c) => [a, b, c])),
	);

	it.each(["audio", "camera", "screen"] as const)(
		"%s ends on the source that is left",
		(kind) => {
			for (const walk of walks) {
				const drive = () => {
					const s = sim(kind);
					for (const w of walk) {
						s.input.connected = w.connected;
						s.run(500, w);
					}
					return s;
				};
				// Direct dead, hub alive.
				const dead = drive();
				dead.run(3100, HUB);
				expect(dead.src, JSON.stringify(walk)).toBe("hub");
				// Both alive and connected.
				const alive = drive();
				alive.input.connected = true;
				alive.run(4000, BOTH);
				expect(alive.src, JSON.stringify(walk)).toBe("direct");
			}
		},
	);

	it("never leaves the state it was given changed", () => {
		const s0 = newPathState();
		const copy = structuredClone(s0);
		pathStep(s0, "audio", { connected: true, directN: 3, hubN: 1 }, 20);
		expect(s0).toEqual(copy);
	});
});

describe("hubNeeded", () => {
	const direct = new Set(["user2", "user3"]);
	const covered = (p: string) => direct.has(p);
	it("with nobody there: the hub's cache serves the next one to join", () => {
		expect(hubNeeded([], covered)).toBe(true);
	});
	it("not while every peer is covered", () => {
		expect(hubNeeded(["user2", "user3"], covered)).toBe(false);
	});
	it("once an uncovered peer joins, and no longer when it leaves", () => {
		expect(hubNeeded(["user2", "user3", "user4"], covered)).toBe(true);
		expect(hubNeeded(["user2", "user3"], covered)).toBe(false);
	});
});
