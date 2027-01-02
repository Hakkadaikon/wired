// Persists the join form (server URL, certificate hash, participant id)
// across visits. localStorage only ever holds this one key; corrupted or
// missing data reads back as null so the form falls back to its defaults.
//
// There is no room field (moqt_chat is a single fixed room, moqt-plan.md
// decision 3) and no mic-off field until voice ships (M5).

import type { TransportMode } from "./moqtTransport";
import { isShortNpubShape } from "./nickname";

const KEY = "moqt-chat.join";

export type JoinPrefs = {
	url: string;
	certHash: string;
	name: string;
	// Free-text display name (moqt-plan.md's participant id stays the wire
	// identity/track-alias key; this is presentation-only, see moqtClient.ts's
	// nickname self-announce). Older saved prefs lack it -- isJoinPrefs below
	// accepts a missing field and loadJoinPrefs backfills "".
	nickname?: string;
	// Relays for Nostr kind 0 profile lookups (nostr.ts parseRelayList
	// re-validates them on load). Absent = the defaults.
	relays?: string[];
	// Older saved prefs lack it; loadJoinPrefs backfills "auto".
	transport?: TransportMode;
	// Direct connections to the peers. Absent = on.
	direct?: boolean;
};

const TRANSPORTS: unknown[] = [undefined, "auto", "quic", "qmux"];
const isTransport = (v: unknown) => TRANSPORTS.includes(v);

const isOptional = (v: unknown, type: "string" | "boolean") =>
	v === undefined || typeof v === type;

function isStringArray(v: unknown): v is string[] {
	return Array.isArray(v) && v.every((x) => typeof x === "string");
}

function isJoinPrefs(v: unknown): v is JoinPrefs {
	if (typeof v !== "object" || v === null) return false;
	const p = v as Record<string, unknown>;
	return (
		typeof p.url === "string" &&
		typeof p.certHash === "string" &&
		typeof p.name === "string" &&
		isOptional(p.nickname, "string") &&
		(p.relays === undefined || isStringArray(p.relays)) &&
		isOptional(p.direct, "boolean") &&
		isTransport(p.transport)
	);
}

export function saveJoinPrefs(prefs: JoinPrefs): void {
	try {
		localStorage.setItem(KEY, JSON.stringify(prefs));
	} catch {
		/* storage unavailable (private mode, quota): joining still works */
	}
}

export function loadJoinPrefs(): JoinPrefs | null {
	try {
		const raw = localStorage.getItem(KEY);
		if (raw === null) return null;
		const parsed: unknown = JSON.parse(raw);
		if (!isJoinPrefs(parsed)) return null;
		const prefs = { ...parsed, transport: parsed.transport ?? "auto" };
		// A short npub is stale data from the era when a NIP-07 login wrote it
		// into the field (the name is derived now, lib/nickname.ts): drop it.
		return prefs.nickname && isShortNpubShape(prefs.nickname)
			? { ...prefs, nickname: "" }
			: prefs;
	} catch {
		return null;
	}
}

export function clearJoinPrefs(): void {
	try {
		localStorage.removeItem(KEY);
	} catch {
		/* nothing to clear if storage is unavailable */
	}
}

// RNNoise defaults on in production; the e2e harness appends `?ns=0` to
// isolate transport gates (loss/jitter/plc) from the worklet's own CPU cost
// (see noiseSuppressor.ts) rather than measuring the network path.
export function noiseSuppressionDefault(search: string): boolean {
	return new URLSearchParams(search).get("ns") !== "0";
}

// Direct connections default on; `?direct=0` keeps the media on the hub
// whatever was saved, for the e2e scenarios that measure the hub's path.
export function directDefault(search: string): boolean {
	return new URLSearchParams(search).get("direct") !== "0";
}

/** What to save of the setting: with the parameter in the page's URL it is
 * not the user's choice, and what was saved stays. */
export function directToSave(search: string, on: boolean): boolean | undefined {
	const isForced = new URLSearchParams(search).has("direct");
	return isForced ? loadJoinPrefs()?.direct : on;
}

/** The user switched direct connections: kept at once, so that a reload in
 * the middle of a call does not bring them back. */
export function saveDirect(search: string, on: boolean): void {
	const saved = loadJoinPrefs();
	if (saved) saveJoinPrefs({ ...saved, direct: directToSave(search, on) });
}
