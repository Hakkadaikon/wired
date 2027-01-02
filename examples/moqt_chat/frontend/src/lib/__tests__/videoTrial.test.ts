import { describe, expect, it } from "vitest";
import { RETRY_MAX_MS, RETRY_MS } from "../directLink";
import {
	newTrial,
	type Reading,
	resumeTrial,
	TRIAL_MS,
	type Trial,
	tryOn,
} from "../videoTrial";

const STEP = 2000;

/** A reading every 2 s of a stream that sends `fresh` and `resent` kbit/s,
 * until it is paused or `ms` are over. */
function send(
	ms: number,
	{ fresh = 1000, resent = 0, shown = true },
	t: Trial = newTrial(),
	link = 1,
) {
	let state = t;
	let now = 0;
	const at = (kbps: number) => (kbps * now) / 8;
	for (; now <= ms; now += STEP) {
		const r: Reading = {
			link,
			bytes: at(fresh + resent),
			resentBytes: at(resent),
			shown,
		};
		state = tryOn(state, r, now);
		if (state.pausedUntil !== undefined) break;
	}
	return { state, now };
}

describe("videoTrial", () => {
	it("goes on with a video the peer shows", () => {
		expect(send(600_000, {}).state.pausedUntil).toBeUndefined();
	});

	it("goes on through the repair of heavy loss", () => {
		const { state } = send(600_000, { fresh: 1000, resent: 700 });
		expect(state.pausedUntil).toBeUndefined();
	});

	it("goes on with a little resending of hardly anything", () => {
		const { state } = send(600_000, { fresh: 10, resent: 150 });
		expect(state.pausedUntil).toBeUndefined();
	});

	it("pauses a video the peer never shows", () => {
		const { state, now } = send(600_000, { shown: false });
		expect(now).toBe(TRIAL_MS);
		expect(state.pausedUntil).toBe(now + RETRY_MS);
	});

	it("pauses sooner when most of it is sent again", () => {
		const { state, now } = send(60_000, {
			fresh: 30,
			resent: 600,
			shown: false,
		});
		expect(now).toBe(2 * STEP);
		expect(state.pausedUntil).toBe(now + RETRY_MS);
	});

	it("pauses at once when it floods the link", () => {
		const flood = { fresh: 30, resent: 1100, shown: false };
		expect(send(60_000, flood).now).toBe(STEP);
	});

	it("lets a video that is shown catch up on old repairs", () => {
		const { state } = send(600_000, { fresh: 30, resent: 3000 });
		expect(state.pausedUntil).toBeUndefined();
	});

	it("one reading of resending is no reason", () => {
		const r = { link: 1, shown: false };
		let t = tryOn(newTrial(), { ...r, bytes: 0, resentBytes: 0 }, 0);
		t = tryOn(t, { ...r, bytes: 3e5, resentBytes: 2e5 }, STEP);
		t = tryOn(t, { ...r, bytes: 6e5, resentBytes: 2e5 }, 2 * STEP);
		t = tryOn(t, { ...r, bytes: 9e5, resentBytes: 4e5 }, 3 * STEP);
		expect(t.pausedUntil).toBeUndefined();
	});

	it("waits twice as long after each failure, up to the maximum", () => {
		const waits: number[] = [];
		let t = newTrial();
		for (let i = 0; i < 6; i++) {
			const { state, now } = send(60_000, { shown: false }, resumeTrial(t));
			waits.push((state.pausedUntil as number) - now);
			t = state;
		}
		expect(waits).toEqual([
			RETRY_MS,
			2 * RETRY_MS,
			4 * RETRY_MS,
			8 * RETRY_MS,
			RETRY_MAX_MS,
			RETRY_MAX_MS,
		]);
	});

	it("a video shown for 30 s clears the record, a short one does not", () => {
		const failed = send(60_000, { shown: false }).state;
		const pauseMs = (ms: number) =>
			send(ms, {}, resumeTrial(failed)).state.pauseMs;
		expect(pauseMs(28_000)).toBe(2 * RETRY_MS);
		expect(pauseMs(30_000)).toBe(RETRY_MS);
	});

	it("a new connection starts its counts and its time anew", () => {
		const old = send(6000, { shown: false }).state;
		const { state, now } = send(60_000, { shown: false }, old, 2);
		expect(state.pausedUntil).toBeDefined();
		expect(now).toBe(TRIAL_MS);
	});
});
