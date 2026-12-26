// Sender bitrate adaptation for a video encoder (screenSharePipeline.ts):
// classic AIMD, pure and driven by injected time. A rejected send (a write
// that failed or ran past its timeout, moqtScreenClient.ts; under a capped
// uplink all measured ones were failures, not timeouts) means the uplink carries
// less than the encoder makes and the surplus waits in the browser's send
// buffer (tasks/moqt-video-latency-plan.md, Task 2), so the target is cut
// at once and raised back slowly once the rejections stop.

// Multiplicative decrease: a link at half the rate is reached in two steps
// (2 s); CUBIC's 0.7, gentler than TCP Reno's 0.5 since a cut also lowers
// the picture quality.
export const BITRATE_CUT_FACTOR = 0.7;
// One cut per burst: one stalled uplink rejects several chunks/streams at
// once; a second keeps the steps apart so each cut's effect can show.
export const BITRATE_HOLD_MS = 1000;
// No raise until this long after the last congestion: two keyframe
// intervals (2 s each), so a raise is not tried against the same backlog.
// 8 s was measured no better (s32 cap-q500): resets are too sparse a signal
// for the wait to matter.
export const BITRATE_QUIET_MS = 4000;
// Additive increase: +5 % of the max per 2 s, from one cut (0.7) back to
// the max in ~12 s; slow, so a raise past the link costs one reset, not a
// burst.
export const BITRATE_RAISE_EVERY_MS = 2000;
export const BITRATE_RAISE_FRACTION = 0.05;

export type Bitrate = {
	target: number;
	min: number;
	max: number;
	/** The last cut (the hold window). */
	cutAt: number;
	/** The last congestion, cut or not (the quiet period). */
	congestedAt: number;
	/** The last raise (the raise pace). */
	raisedAt: number;
};

export const bitrateInit = (max: number, min: number): Bitrate => ({
	target: max,
	min,
	max,
	cutAt: -Infinity,
	congestedAt: -Infinity,
	raisedAt: -Infinity,
});

/** A send reset at `now`: cut, at most once per BITRATE_HOLD_MS. */
export function bitrateCongested(b: Bitrate, now: number): Bitrate {
	if (now - b.cutAt < BITRATE_HOLD_MS) return { ...b, congestedAt: now };
	const target = Math.max(b.min, Math.round(b.target * BITRATE_CUT_FACTOR));
	return { ...b, target, cutAt: now, congestedAt: now };
}

/** Time passing (each frame): raise once quiet long enough. */
export function bitrateTick(b: Bitrate, now: number): Bitrate {
	const quiet = now - b.congestedAt >= BITRATE_QUIET_MS;
	if (!quiet || now - b.raisedAt < BITRATE_RAISE_EVERY_MS) return b;
	const step = Math.round(b.max * BITRATE_RAISE_FRACTION);
	return { ...b, target: Math.min(b.max, b.target + step), raisedAt: now };
}

/** A new max (the frame size changed): an unadapted target follows it, an
 * adapted one stays, clamped to it. */
export const bitrateWithMax = (b: Bitrate, max: number): Bitrate => ({
	...b,
	max,
	target: b.target === b.max ? max : Math.min(b.target, max),
});
