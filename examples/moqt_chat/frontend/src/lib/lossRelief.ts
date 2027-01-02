// How much of its bitrate share a direct link's camera may use, by the loss
// the peer reports. The browser lowers its rate when a link is full, but
// takes loss below 10 % as the link's nature and goes on at the full rate.
// On a long path each lost packet then holds the picture until its second
// sending arrives: fewer packets per picture stand still less often. Near
// by, a resent packet is back in time and a lower rate only costs quality.

import {
	type Bitrate,
	bitrateCongested,
	bitrateInit,
	bitrateTick,
} from "./bitrateControl";
import type { LinkRow } from "./linkStats";

const LOSS = 0.05;
/** Above this a resend takes longer than the jitter buffer waits. */
const FAR_MS = 150;
/** Half the rate; below that the browser starts to shrink the picture. */
const LEAST = 0.5;

/** The share is counted in thousandths. */
export type Relief = Bitrate;
export const newRelief = (): Relief => bitrateInit(1000, 1000 * LEAST);

/** The next state, after a reading of the outgoing stream. */
export function relieve(r: Relief, row: LinkRow, now: number): Relief {
	const { lossNow = 0, rttMs = 0 } = row;
	const suffers = lossNow >= LOSS && rttMs >= FAR_MS;
	return suffers ? bitrateCongested(r, now) : bitrateTick(r, now);
}

export const relievedBps = (r: Relief, bps: number): number =>
	Math.floor((bps * r.target) / r.max);
