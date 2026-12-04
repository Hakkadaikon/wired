// The nickname is DERIVED, never stored: the form state holds only what the
// user typed, and the announced value falls back to the NIP-07 login's kind 0
// profile name (NIP-24 `display_name`, else NIP-01 `name`), else the short
// npub. See tasks/moqt-chat-ux-plan.md "3. NIP-07 name".

import { type NostrProfile, shortNpub } from "./nostr";

/** The profile's name to show: NIP-24 `display_name` wins over `name`. */
export function profileDisplayName(profile: NostrProfile | undefined): string {
	return profile?.displayName || profile?.name || "";
}

/** The name announced to peers right now. */
export function effectiveNickname(
	typed: string,
	pubkey: string | null,
	profile: NostrProfile | undefined,
): string {
	return (
		typed.trim() ||
		profileDisplayName(profile) ||
		(pubkey ? shortNpub(pubkey) : "")
	);
}

// shortNpub (nostr.ts) is npub.slice(0, 11) + "…" + npub.slice(-4):
// "npub1", 6 data characters, the ellipsis, 4 characters.
const SHORT_NPUB = /^npub1[a-z0-9]{6}…[a-z0-9]{4}$/;

/** True for the shape shortNpub produces -- a saved one is stale data from
 * the era when login wrote it into the field, and is dropped on load. */
export function isShortNpubShape(s: string): boolean {
	return SHORT_NPUB.test(s);
}

/** The nickname field's placeholder mirrors what an empty field would send
 * (the field being empty is what makes a placeholder visible at all): the
 * profile name, else the logged-in key's short npub, else today's text. */
export function nicknamePlaceholder(
	profileName: string,
	pubkey: string | null,
): string {
	if (profileName) return `${profileName} (from your Nostr profile)`;
	if (pubkey) return `${shortNpub(pubkey)} (your Nostr key)`;
	return "Shown instead of your participant id";
}

/** One-line hint while a typed name is overriding a resolved profile name. */
export function nicknameHint(typed: string, profileName: string): string {
	return typed.trim() && profileName
		? `Your typed name is used; clear it to use ${profileName}.`
		: "";
}
