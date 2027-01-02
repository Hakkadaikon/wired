// Which of a peer's two sources is played, per kind of media: the direct
// WebRTC link or the hub's relay. Pure: time and evidence come in, the
// decision goes out, one call per tick of the drain loop.
//
// The old source plays until the new one has proven itself, and after a
// fallback the direct link must wait PATH_HOLD_MS, so a flapping link does
// not take the media along.

import type { Kind, Path } from "./rtcSignal";

export type PathInput = {
	/** The peer connection's state is "connected". */
	connected: boolean;
	/** When the latest direct packet (audio) or decoded frame (video) was
	 * seen, and how many there were in all. */
	directAt?: number;
	directN: number;
	/** How many voice frames the hub delivered in all. */
	hubN: number;
};

type Mark = { at: number; directN: number; hubN: number };

export type PathState = {
	src: Path;
	/** No return to the direct link before that. */
	heldUntil: number;
	/** The counts of the latest ticks, oldest first. */
	marks: Mark[];
};

/** A 20 ms frame missed this often is an outage, not jitter. */
const AUDIO_GAP_MS = 150;
const AUDIO_HUB_FRAMES = 5;
/** Two thirds of the packets of AUDIO_PROOF_MS. */
const AUDIO_PROOF_MS = 300;
const AUDIO_PROOF_PACKETS = 10;
/** Several frames at the slowest rates the senders use. A still screen is
 * sent twice a second (directSession.ts), once from a hidden page whose
 * timers the browser slows; with the hub's next Group on top, the picture
 * is back within 3 s. */
const VIDEO_GAP_MS = { camera: 1500, screen: 2000 };

export const PATH_HOLD_MS = 3000;

export const newPathState = (): PathState => ({
	src: "hub",
	heldUntil: 0,
	marks: [],
});

/** The state for a new connection, which has proven nothing yet: on the hub,
 * and leaving the direct link for it counts as a fallback. */
export const startOverPath = (s: PathState, now: number): PathState => ({
	...newPathState(),
	heldUntil: s.src === "direct" ? now + PATH_HOLD_MS : s.heldUntil,
});

/** The newest mark at least `ms` old, else the oldest one. */
function markBefore(marks: Mark[], now: number, ms: number): Mark {
	return marks.findLast((m) => m.at <= now - ms) ?? marks[0];
}

const quietFor = (i: PathInput, now: number) =>
	now - (i.directAt ?? Number.NEGATIVE_INFINITY);

type Rule = {
	/** The direct link delivers. */
	up(i: PathInput, marks: Mark[], now: number): boolean;
	/** It no longer does. */
	down(i: PathInput, marks: Mark[], now: number): boolean;
};

const audio: Rule = {
	up: (i, marks, now) =>
		quietFor(i, now) < AUDIO_GAP_MS &&
		i.directN - markBefore(marks, now, AUDIO_PROOF_MS).directN >=
			AUDIO_PROOF_PACKETS,
	// A muted peer sends on neither way: only what the hub still brings
	// proves a loss.
	down: (i, marks, now) =>
		quietFor(i, now) >= AUDIO_GAP_MS &&
		i.hubN - markBefore(marks, now, AUDIO_GAP_MS).hubN >= AUDIO_HUB_FRAMES,
};

const video = (gapMs: number): Rule => ({
	up: (i, marks) => i.directN > marks[marks.length - 1].directN,
	// No such proof here: the sender stops the hub's copy.
	down: (i, _, now) => quietFor(i, now) >= gapMs,
});

const RULES: Record<Kind, Rule> = {
	audio,
	camera: video(VIDEO_GAP_MS.camera),
	screen: video(VIDEO_GAP_MS.screen),
};

function nextPath(s: PathState, rule: Rule, i: PathInput, now: number): Path {
	if (!i.connected) return "hub";
	if (s.src === "direct") return rule.down(i, s.marks, now) ? "hub" : "direct";
	const ready = now >= s.heldUntil && rule.up(i, s.marks, now);
	return ready ? "direct" : "hub";
}

export function pathStep(
	s: PathState,
	kind: Kind,
	i: PathInput,
	now: number,
): PathState {
	const mark: Mark = { at: now, directN: i.directN, hubN: i.hubN };
	// What came before the first look proves nothing.
	if (s.marks.length === 0) return { ...s, marks: [mark] };
	const src = nextPath(s, RULES[kind], i, now);
	const from = markBefore(s.marks, now, AUDIO_PROOF_MS);
	return {
		src,
		heldUntil:
			s.src === "direct" && src === "hub" ? now + PATH_HOLD_MS : s.heldUntil,
		marks: [...s.marks.slice(s.marks.indexOf(from)), mark],
	};
}

/** Whether the hub still needs a copy of our video: for a peer that does not
 * play it from the direct link, or, with nobody there, for the cache that
 * the next one to join starts from. */
export function hubNeeded(
	peers: string[],
	covered: (peer: string) => boolean,
): boolean {
	return peers.length === 0 || !peers.every(covered);
}
