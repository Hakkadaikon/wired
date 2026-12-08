// The join form's pure checks: what the card shows and why Join or Create
// room stays disabled.
import { parseCertHash } from "./certHash";
import { relayHttps } from "./moqtUri";

/** A fingerprint as its first 8 … last 8 hex digits (colons dropped). */
export function shortHash(hash: string): string {
	const hex = hash.replace(/[:\s]/g, "");
	return hex.length <= 16 ? hex : `${hex.slice(0, 8)}…${hex.slice(-8)}`;
}

/** Why the server URL (https:// or moqt://) cannot be joined, or null when
 * it can. */
export function urlError(url: string): string | null {
	if (!url.trim()) return "Enter the server URL";
	if (!URL.canParse(url)) return "Enter a full URL, e.g. https://host:4433/";
	// new URL().hash is "" for a bare "#", which WebTransport still refuses.
	if (url.includes("#")) return "Remove the #fragment from the URL";
	const u = new URL(url);
	if (u.username || u.password) return "Remove the user@ part from the URL";
	if (!relayHttps(url)) return "WebTransport needs an https:// or moqt:// URL";
	return null;
}

/** The join form's first URL: a room link's relay, else the saved one,
 * else the default. */
export const initialUrl = (
	linkRelay: string | undefined,
	saved: string | undefined,
	fallback: string,
) => linkRelay || saved || fallback;

/** The relay the URL field names, as host:port (443 when omitted), or null
 * while it does not map to https. */
export function relayLabel(url: string): string | null {
	const https = relayHttps(url);
	if (!https) return null;
	const u = new URL(https);
	return `${u.hostname}:${u.port || 443}`;
}

/** Why the certificate hash is unusable, or null (empty = CA-signed). */
export function certHashError(hash: string): string | null {
	if (!hash.trim()) return null;
	if (!/^[0-9a-fA-F:\s]+$/.test(hash)) return "Use hex digits 0-9 and a-f only";
	if (parseCertHash(hash)?.length !== 32)
		return "A SHA-256 hash is 64 hex digits (32 bytes)";
	return null;
}

/** What Create room still needs (a NIP-07 login whose kind 0 has nip05),
 * or null when it may create. */
export function createRoomBlocker(
	pubkey: string | null,
	nip05: string | undefined,
): string | null {
	if (!pubkey)
		return "Log in with Nostr to create a room: you become its host.";
	if (!nip05) return "A NIP-05 address is required to create a room";
	return null;
}

/** Why Join is disabled (no room, or fields to fix), or null. */
export function joinBlocker(hasRoom: boolean, errors: number): string | null {
	if (!hasRoom) return "Create a room or open a room link first";
	if (errors === 0) return null;
	return `Fix ${errors} ${errors === 1 ? "field" : "fields"} in Advanced`;
}
