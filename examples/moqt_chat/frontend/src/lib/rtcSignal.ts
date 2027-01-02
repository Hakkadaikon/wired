// The messages two browsers exchange over the hub to set up and steer a
// direct WebRTC link (directLink.ts): UTF-8 JSON, one Object each, on the
// track "<from>/signal/<to>" (moqtSignalClient.ts). The sender is another
// person's browser, so decodeSignal checks every field and rebuilds the
// message from the checked ones.

import { NOSTR_TRACKS } from "./moqNostr";
import {
	CANDIDATE_PARTICIPANT_IDS,
	nostrTrackAlias,
	ownTrackAlias,
	participantForTrackAlias,
} from "./moqtClient";
import { utf8ToBytes } from "./moqtWire";

/** Which way one kind of media takes between two participants. */
export type Path = "direct" | "hub";

/** The media of a direct link, in the order of its m-lines. */
export type Kind = "audio" | "camera" | "screen";
export const KINDS: readonly Kind[] = ["audio", "camera", "screen"];

export type SignalBody =
	| { t: "hello" }
	| { t: "offer" | "answer"; gen: number; sdp: string }
	/** What the sender of this message now plays from the addressee. */
	| ({ t: "path" } & Record<Kind, Path>)
	| { t: "bye" }
	/** Carries nothing but the header's `ack`; is not acknowledged itself. */
	| { t: "ack" };

export type Signal = {
	/** The sender's page session, 16 hex digits. */
	sid: string;
	/** The addressee's, as far as the sender knows it; else empty. */
	to: string;
	/** Counts the sender's messages on this track; 0 on an "ack". */
	n: number;
	/** The highest `n` the sender has received from the addressee. */
	ack: number;
	body: SignalBody;
};

/** A browser's offer for our three m-lines is 4 to 9 KB. */
export const MAX_SIGNAL_BYTES = 16 * 1024;

const VERSION = 1;
const SID = /^[0-9a-f]{16}$/;

const isCount = (v: unknown): v is number =>
	Number.isSafeInteger(v) && (v as number) >= 0;
const isSid = (v: unknown): v is string => typeof v === "string" && SID.test(v);
const isPath = (v: unknown): v is Path => v === "direct" || v === "hub";
const isSdp = (v: unknown): v is string =>
	typeof v === "string" && v.startsWith("v=0\r\n");

type Fields = Record<string, unknown>;

const description =
	(t: "offer" | "answer") =>
	({ gen, sdp }: Fields): SignalBody | undefined =>
		isCount(gen) && gen > 0 && isSdp(sdp) ? { t, gen, sdp } : undefined;

function pathBody({ audio, camera, screen }: Fields): SignalBody | undefined {
	if (!isPath(audio) || !isPath(camera) || !isPath(screen)) return undefined;
	return { t: "path", audio, camera, screen };
}

const BODY = new Map<unknown, (f: Fields) => SignalBody | undefined>([
	["hello", () => ({ t: "hello" })],
	["offer", description("offer")],
	["answer", description("answer")],
	["path", pathBody],
	["bye", () => ({ t: "bye" })],
	["ack", () => ({ t: "ack" })],
]);

export function encodeSignal({ body, ...head }: Signal): Uint8Array {
	return utf8ToBytes(JSON.stringify({ v: VERSION, ...head, ...body }));
}

function parseFields(bytes: Uint8Array): Fields | undefined {
	if (bytes.length > MAX_SIGNAL_BYTES) return undefined;
	try {
		const v: unknown = JSON.parse(
			new TextDecoder("utf-8", { fatal: true }).decode(bytes),
		);
		return typeof v === "object" && v !== null ? (v as Fields) : undefined;
	} catch {
		return undefined;
	}
}

/** Undefined for anything but a whole, valid message. */
export function decodeSignal(bytes: Uint8Array): Signal | undefined {
	const f = parseFields(bytes);
	if (f?.v !== VERSION) return undefined;
	const { sid, to, n, ack } = f;
	if (!isSid(sid) || !(to === "" || isSid(to))) return undefined;
	if (!isCount(n) || !isCount(ack)) return undefined;
	const body = BODY.get(f.t)?.(f);
	return body && { sid, to, n, ack, body };
}

// Track Aliases: one per ordered pair, above the Nostr tracks' range.
const POOL = BigInt(CANDIDATE_PARTICIPANT_IDS.length);
const SIGNAL_ALIAS_OFFSET =
	nostrTrackAlias(CANDIDATE_PARTICIPANT_IDS[0], NOSTR_TRACKS[0].track) +
	POOL * BigInt(NOSTR_TRACKS.length);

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
