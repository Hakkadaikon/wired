// How well a peer's voice comes over its direct link, for the same square in
// the participant list that the hub's voice fills (voiceQuality.ts). Pure.

import type { LinkRow } from "./linkStats";
import { type QualityLevel, qualityLevel } from "./voiceQuality";

const madeUpIn = (r?: LinkRow) => (r?.concealed ?? 0) * (r?.samples ?? 0);

/** The voice between two readings of a link's incoming voice; `from` absent:
 * since the link's start. What was lost but repaired (RED, FEC) was heard, so
 * only the made-up samples count. */
export function linkVoice(from: LinkRow | undefined, to: LinkRow) {
	// Without packets the peer is muted: the samples are only silence.
	if (to.packets === (from?.packets ?? 0)) return "none" as QualityLevel;
	const lost = madeUpIn(to) - madeUpIn(from);
	const samples = (to.samples ?? 0) - (from?.samples ?? 0);
	return qualityLevel({ received: samples - lost, lost, lagMs: undefined });
}
