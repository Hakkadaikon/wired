// Whether a direct link's video is worth sending. On a link much too slow
// for it the browser goes on for good: a key frame is lost in part, asked
// for again and sent again, at many times what the link carries, and no
// picture ever arrives. The peer has long been playing the hub's copy by
// then. So a video that gets nowhere stops and is tried again later, ever
// later. Pure: readings of the outgoing stream and time come in.

import { RETRY_MAX_MS, RETRY_MS } from "./directLink";

/** The peer shows a direct video with its first picture; 3 s of that time it
 * may still hold on to the hub (mediaPath.ts). */
export const TRIAL_MS = 8000;
/** While the peer does not show the video, more than half of all bytes sent
 * again, and above this rate, says the same sooner: loss alone needs far
 * fewer. Two readings in a row, as one can be a key frame's repair, or one
 * far above that. Every second counts: what was lost until the pause is still
 * asked for, and sent, long after it. A video that is shown may resend as it
 * likes: a link that got faster first carries the old repairs. */
const RESENT_BPS = 200_000;
const FLOOD_BPS = 1_000_000;
const WASTED = 2;
/** A video shown this long makes the next pause a short one again. */
const PROVEN_MS = 30_000;

export type Reading = {
	/** Which connection this is from. */
	link: number;
	/** Sent in all, and sent again, both since the connection's start. */
	bytes: number;
	resentBytes: number;
	/** The peer says it plays this video from us. */
	shown: boolean;
};

export type Trial = {
	/** Set: nothing is sent until then. */
	pausedUntil?: number;
	/** How long the next pause is. */
	pauseMs: number;
	/** Since when the video is shown, or is not. */
	since?: number;
	last?: Reading & { at: number };
	wasted: number;
};

export const newTrial = (): Trial => ({ pauseMs: RETRY_MS, wasted: 0 });

const pause = (t: Trial, now: number): Trial => ({
	pausedUntil: now + t.pauseMs,
	pauseMs: Math.min(t.pauseMs * 2, RETRY_MAX_MS),
	wasted: 0,
});

/** How much this reading adds to the wasted ones in a row; 0: none. */
function wasteOf(from: NonNullable<Trial["last"]>, r: Reading, now: number) {
	const resent = r.resentBytes - from.resentBytes;
	const bps = (8000 * resent) / Math.max(1, now - from.at);
	if (bps <= RESENT_BPS || resent <= (r.bytes - from.bytes) / 2) return 0;
	return bps > FLOOD_BPS ? WASTED : 1;
}

// Since when the video is shown, or is not, on this connection.
const sinceOf = (t: Trial, last: Trial["last"], r: Reading, now: number) =>
	last?.shown === r.shown ? (t.since ?? now) : now;

/** The next state after a reading of a video that is being sent. */
export function tryOn(t: Trial, r: Reading, now: number): Trial {
	const last = t.last?.link === r.link ? t.last : undefined;
	const waste = last && !r.shown ? wasteOf(last, r, now) : 0;
	const wasted = waste && t.wasted + waste;
	const since = sinceOf(t, last, r, now);
	const held = now - since;
	if (wasted >= WASTED || (!r.shown && held >= TRIAL_MS)) return pause(t, now);
	const pauseMs = r.shown && held >= PROVEN_MS ? RETRY_MS : t.pauseMs;
	return { pauseMs, since, last: { ...r, at: now }, wasted };
}

/** The pause is over: try again. */
export const resumeTrial = (t: Trial): Trial => ({
	pauseMs: t.pauseMs,
	wasted: 0,
});
