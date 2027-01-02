// The room's fixed Track Aliases (wire.md): one number per track a member
// publishes, from the member's place in the id pool and the track's kind.
//
// A Track Alias is the publisher's choice (draft-ietf-moq-transport-23
// 3.1.3): the hub hands it on, and another client may pick any. So the
// number alone says nothing about who sent an Object; moqtClient.ts lets
// one through only for a track it subscribed to, under that track's own
// number here (trackGate.ts).

import { NOSTR_TRACKS, type NostrTrack } from "./moqNostr";

// Fixed id pool: membership itself comes from namespace discovery, but each
// id's index is its Track Alias (ownTrackAlias below), so ids stay a small
// fixed list.
// ponytail: raise/replace with alias negotiation if the room needs more.
export const CANDIDATE_PARTICIPANT_IDS = ["user1", "user2", "user3", "user4"];

export function candidateParticipantIds(localId: string): string[] {
	return CANDIDATE_PARTICIPANT_IDS.filter((id) => id !== localId);
}

/** The chat track's alias; every other kind's is an offset above it. */
export function ownTrackAlias(localId: string): bigint {
	const idx = CANDIDATE_PARTICIPANT_IDS.indexOf(localId);
	return BigInt(Math.max(idx, 0));
}

export function participantForTrackAlias(
	trackAlias: bigint,
): string | undefined {
	return CANDIDATE_PARTICIPANT_IDS[Number(trackAlias)];
}

// One POOL of aliases per kind (two numbers above the audio ones are unused).
const POOL = BigInt(CANDIDATE_PARTICIPANT_IDS.length);
export const AUDIO_ALIAS_OFFSET = POOL;
export const SCREEN_ALIAS_OFFSET = POOL * 2n + 2n;
export const SCREEN_LO_ALIAS_OFFSET = SCREEN_ALIAS_OFFSET + POOL;
export const CAMERA_ALIAS_OFFSET = SCREEN_LO_ALIAS_OFFSET + POOL;
/** NOSTR_TRACKS, in table order. */
const NOSTR_ALIAS_OFFSET = CAMERA_ALIAS_OFFSET + POOL;
/** POOL * POOL: one per ordered pair. */
const SIGNAL_ALIAS_OFFSET =
	NOSTR_ALIAS_OFFSET + POOL * BigInt(NOSTR_TRACKS.length);

export function nostrTrackAlias(localId: string, track: NostrTrack): bigint {
	const i = NOSTR_TRACKS.findIndex((t) => t.track === track);
	return NOSTR_ALIAS_OFFSET + BigInt(i) * POOL + ownTrackAlias(localId);
}

/** The participant and Nostr track a Track Alias names, if it is one. */
export function nostrTrackOfAlias(
	alias: bigint,
): { participant: string; track: NostrTrack } | undefined {
	const n = alias - NOSTR_ALIAS_OFFSET;
	const t = n >= 0n ? NOSTR_TRACKS[Number(n / POOL)] : undefined;
	const participant = participantForTrackAlias(n % POOL);
	return t && participant ? { participant, track: t.track } : undefined;
}

/** A chat or Nostr Track Alias's sender and track; undefined otherwise. */
export function chatRouteOf(
	alias: bigint,
): { participant: string; track: NostrTrack } | undefined {
	const participant =
		alias < POOL ? participantForTrackAlias(alias) : undefined;
	return participant
		? { participant, track: "chat" }
		: nostrTrackOfAlias(alias);
}

export function signalAlias(from: string, to: string): bigint {
	return SIGNAL_ALIAS_OFFSET + POOL * ownTrackAlias(from) + ownTrackAlias(to);
}

/** The pair a Track Alias names, if it is a signal track's. */
export function signalOfAlias(
	alias: bigint,
): { from: string; to: string } | undefined {
	const n = alias - SIGNAL_ALIAS_OFFSET;
	if (n < 0n) return undefined;
	const from = participantForTrackAlias(n / POOL);
	const to = participantForTrackAlias(n % POOL);
	return from && to && from !== to ? { from, to } : undefined;
}

type AliasOf = (from: string) => bigint;
const above =
	(offset: bigint): AliasOf =>
	(from) =>
		offset + ownTrackAlias(from);

// What follows "<id>" in a track's name -> that track's alias.
const BY_SUFFIX = new Map<string, AliasOf>([
	["", ownTrackAlias],
	["/audio", above(AUDIO_ALIAS_OFFSET)],
	["/screen", above(SCREEN_ALIAS_OFFSET)],
	["/screen-lo", above(SCREEN_LO_ALIAS_OFFSET)],
	["/camera", above(CAMERA_ALIAS_OFFSET)],
	...NOSTR_TRACKS.map(({ track }): [string, AliasOf] => [
		`/${track}`,
		(from) => nostrTrackAlias(from, track),
	]),
	...CANDIDATE_PARTICIPANT_IDS.map((to): [string, AliasOf] => [
		`/signal/${to}`,
		(from) => signalAlias(from, to),
	]),
]);

/** The alias of a room's track by its name ("<id>", "<id>/audio", ...);
 * undefined for a name no member publishes. */
export function trackAliasOf(name: string): bigint | undefined {
	const id = name.split("/", 1)[0];
	if (!CANDIDATE_PARTICIPANT_IDS.includes(id)) return undefined;
	return BY_SUFFIX.get(name.slice(id.length))?.(id);
}
