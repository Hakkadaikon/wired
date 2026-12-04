// Keeps the announced nickname in step with the NIP-07 login while a session
// is up: a kind 0 profile that resolves only AFTER the join re-sends the
// nickname (receivers overwrite), and the own `nicknames` entry follows, so
// nobody is left seeing the short npub. Always derived from the CURRENT
// pubkey -- a late result for a logged-out or previous key changes nothing.
// Lives outside useMoqtChat.ts, which is at its Halstead cap.

import { effectiveNickname } from "./nickname";
import type { NostrProfile } from "./nostr";

export type NicknameState = {
	nostrPubkey: string | null;
	nostrProfiles: Record<string, NostrProfile>;
};

/** The name to announce right now, from the typed name and the current
 * login's resolved profile (else its short npub). */
export function currentNickname(typed: string, s: NicknameState): string {
	return effectiveNickname(
		typed,
		s.nostrPubkey,
		s.nostrPubkey ? s.nostrProfiles[s.nostrPubkey] : undefined,
	);
}

export type NicknameSyncDeps = {
	typed: string; // what the user typed in the join form (wins when set)
	localId: string; // own participant id, the `nicknames` key
	state: () => NicknameState;
	subscribe: (listener: () => void) => () => void;
	send: (nickname: string) => Promise<void>; // best-effort self-announce
	setNickname: (id: string, nickname: string) => void; // own entry mirror
};

/** Announces the current effective nickname once, then re-announces whenever
 * a store change alters it. Returns the unsubscribe; call it at session
 * teardown. A failed send never breaks anything (chat works nameless), and
 * an empty name only clears the local entry -- nothing is sent. */
export function startNicknameSync(deps: NicknameSyncDeps): () => void {
	let last = currentNickname(deps.typed, deps.state());
	const announce = (name: string) => {
		deps.setNickname(deps.localId, name);
		if (name) void deps.send(name).catch(() => {});
	};
	// Always write the own entry at start: clearPeers keeps `nicknames`, so
	// a nameless rejoin must overwrite a previous session's stale name.
	announce(last);
	return deps.subscribe(() => {
		const next = currentNickname(deps.typed, deps.state());
		if (next === last) return;
		last = next;
		announce(next);
	});
}
