// The lobby viewer: one short WebTransport session to the hub's lobby port
// (examples/moqt_chat/server/gate/chatgate.h) that SUBSCRIBEs the status track
// and reads its single kind-20312 event.

import { certHashesToWebTransportOptions } from "./moqtClient";
import { MOQT_WT_PROTOCOL } from "./moqtTransport";
import { relayHttps } from "./moqtUri";
import {
	bytesToUtf8,
	classifyStreamType,
	decodeSubgroupHeader,
	decodeSubgroupObject,
	decodeVarint,
	encodeControlFrame,
	encodeSetup,
	encodeSubscribe,
	readToEof,
	utf8ToBytes,
} from "./moqtWire";

export const LOBBY_KIND = 20312;
// CHATLOBBY_ALIAS: above every participant alias (moqtClient.ts).
export const LOBBY_TRACK_ALIAS = 1000n;
export const LOBBY_NAMESPACE = ["wired", "moqt_chat", "lobby"];
export const LOBBY_TRACK = "status";
export const LOBBY_TIMEOUT_MS = 5_000;

const MSG_SETUP = 0x2f00n;
const MSG_SUBSCRIBE = 0x3n;

export interface LobbyStats {
	rooms: number;
	roomsMax: number;
	people: number;
	peopleMax: number;
}

/** A decimal digit string within Number's safe integers; NaN otherwise. */
function safeCount(v: unknown): number {
	const n = typeof v === "string" && /^\d+$/.test(v) ? Number(v) : Number.NaN;
	return Number.isSafeInteger(n) ? n : Number.NaN;
}

/** The first ["name", "<n>", "<max>"] tag as numbers (a duplicate is
 * ignored); null unless 0 <= n <= max, max > 0. */
function countTag(tags: unknown, name: string): [number, number] | null {
	const tag = Array.isArray(tags)
		? tags.find((t) => Array.isArray(t) && t[0] === name)
		: undefined;
	const n = safeCount(tag?.[1]);
	const max = safeCount(tag?.[2]);
	return n <= max && max > 0 ? [n, max] : null;
}

export function parseLobbyEvent(json: string): LobbyStats | null {
	let ev: { kind?: unknown; tags?: unknown } | null;
	try {
		ev = JSON.parse(json);
	} catch {
		return null;
	}
	if (ev?.kind !== LOBBY_KIND) return null;
	const rooms = countTag(ev.tags, "rooms");
	const people = countTag(ev.tags, "people");
	if (!rooms || !people) return null;
	return {
		rooms: rooms[0],
		roomsMax: rooms[1],
		people: people[0],
		peopleMax: people[1],
	};
}

/** The form's cert hash pins the lobby only when both name the same host. */
export function lobbyPins(
	lobbyUrl: string,
	formUrl: string,
	certHash: string,
): string[] {
	try {
		const form = new URL(relayHttps(formUrl) ?? formUrl);
		const same = new URL(lobbyUrl).hostname === form.hostname;
		return certHash && same ? [certHash] : [];
	} catch {
		return [];
	}
}

async function subscribeStatus(wt: WebTransport): Promise<void> {
	const stream = await wt.createBidirectionalStream();
	await stream.writable.getWriter().write(
		encodeControlFrame(
			MSG_SUBSCRIBE,
			encodeSubscribe({
				requestId: 0n,
				trackNamespace: LOBBY_NAMESPACE.map(utf8ToBytes),
				trackName: utf8ToBytes(LOBBY_TRACK),
				parameters: [],
			}),
		),
	);
}

function parseStatusStream(wire: Uint8Array): LobbyStats | null {
	const { header, len } = decodeSubgroupHeader(wire);
	if (header.trackAlias !== LOBBY_TRACK_ALIAS) return null;
	const { object } = decodeSubgroupObject(
		wire,
		len,
		header.flags.properties,
		0n,
		true,
	);
	return parseLobbyEvent(bytesToUtf8(object.payload));
}

/** SETUP, then SUBSCRIBE once the hub's SETUP arrived (no request before
 * it: moqtClient.ts connect), then the first subgroup stream's Object. */
async function readStats(wt: WebTransport): Promise<LobbyStats | null> {
	await wt.ready;
	const control = await wt.createUnidirectionalStream();
	await control
		.getWriter()
		.write(encodeControlFrame(MSG_SETUP, encodeSetup({ setupOptions: [] })));
	const incoming = wt.incomingUnidirectionalStreams.getReader();
	for (;;) {
		// Incoming streams end only with the session: the undefined stream then
		// throws, and fetchLobbyStats answers null.
		const reader = (await incoming.read()).value.getReader();
		const { value: first } = await reader.read();
		if (!first) continue; // a stream FINed empty
		const kind = classifyStreamType(decodeVarint(first).value);
		if (kind === "control") await subscribeStatus(wt);
		if (kind === "subgroup")
			return parseStatusStream(await readToEof(first, reader));
	}
}

/** The hub's lobby stats; null on any failure, close or timeout. Never
 * throws; always closes the session. */
export async function fetchLobbyStats(
	url: string,
	pins: string[],
	timeoutMs = LOBBY_TIMEOUT_MS,
): Promise<LobbyStats | null> {
	let wt: WebTransport | undefined;
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		// `protocols` (WebTransportOptions, not yet in lib.dom), as moqtClient.ts.
		const opts = {
			...certHashesToWebTransportOptions(pins),
			protocols: [MOQT_WT_PROTOCOL],
		};
		const session = new WebTransport(
			new URL("?lobby=1", url),
			opts as WebTransportOptions,
		);
		wt = session;
		return await Promise.race([
			readStats(session).catch(() => null),
			session.closed.then(
				() => null,
				() => null,
			),
			new Promise<null>((resolve) => {
				timer = setTimeout(() => resolve(null), timeoutMs);
			}),
		]);
	} catch {
		return null;
	} finally {
		clearTimeout(timer);
		wt?.close();
	}
}
