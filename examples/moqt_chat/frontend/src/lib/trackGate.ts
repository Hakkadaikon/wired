// Which track an Object of the session belongs to. A Track Alias is only the
// session's label for a track (draft-ietf-moq-transport-23 3.1.3): the
// SUBSCRIBE_OK says which number the hub gave to the track that request
// asked for. From then on an Object under the number is that track's, and
// its sender the track's owner, whatever the number is in the room's table
// (trackAlias.ts). The gate translates the session's number to the table's,
// which the receivers route by.
//
// Objects may overtake the SUBSCRIBE_OK (3.1.3.1): while an answer is out, a
// few under each number no track has yet wait.

import { trackAliasOf } from "./trackAlias";

/** Streams and datagrams that wait under one number: 0.6 s of voice, one
 * 20 ms frame each. The rest are dropped. */
export const HELD_MAX = 32;
/** Numbers that Objects wait under: more than a room has tracks (54). */
export const HELD_ALIASES_MAX = 64;

type Subscription = {
	label: string;
	/** The track's number in the room's table. */
	track: bigint;
	/** live until unsubscribed; retired while the hub winds it down. */
	state: "asked" | "live" | "retired" | "over";
};
type Release = (track: bigint | undefined) => void;

export class TrackGate {
	/** By label: the subscriptions asked for and not given up. */
	#subs = new Map<string, Subscription>();
	/** By the session's number: who has it, or had it last. */
	#holders = new Map<bigint, Subscription>();
	#held = new Map<bigint, Release[]>();

	/** A SUBSCRIBE for `name` goes out under `label`. */
	ask(label: string, name: string): void {
		const track = trackAliasOf(name);
		if (track !== undefined)
			this.#subs.set(label, { label, track, state: "asked" });
	}

	/** SUBSCRIBE_OK gave `alias` to the track under `label`. False: another
	 * live subscription has it, or the room has no such track; the caller
	 * must close(label). */
	confirm(label: string, alias: bigint): boolean {
		const sub = this.#subs.get(label);
		const holder = this.#holders.get(alias);
		if (!sub || (holder?.state === "live" && holder !== sub)) return false;
		sub.state = "live";
		this.#holders.set(alias, sub);
		// What waits may be the tail of another track that had the number.
		const same = !holder || holder.track === sub.track;
		this.#release(alias, same ? sub.track : undefined);
		this.#settle();
		return true;
	}

	/** The subscription is over, or was refused. */
	close(label: string): void {
		const sub = this.#subs.get(label);
		if (!sub) return;
		sub.state = "over";
		this.#subs.delete(label);
		this.#settle();
	}

	/** The hub ends the subscription itself: its Objects count until `ended`
	 * resolves, or the number goes to another one. */
	retire(label: string, ended: Promise<unknown>): void {
		const sub = this.#subs.get(label);
		if (!sub) return;
		// One not answered yet never gets a number: the client gave it up.
		sub.state = sub.state === "live" ? "retired" : "over";
		this.#subs.delete(label);
		this.#settle();
		void ended.then(() => {
			sub.state = "over";
		});
	}

	/** Every track of a member who left, retired ones included. */
	closeMember(id: string): void {
		const theirs = (s: Subscription) =>
			s.label === id || s.label.startsWith(`${id}/`);
		for (const s of this.#holders.values()) if (theirs(s)) s.state = "over";
		for (const s of this.#subs.values()) if (theirs(s)) this.close(s.label);
	}

	/** The track, by its number in the room's table, that an Object under the
	 * session's number `alias` belongs to; undefined when it is nobody's, a
	 * promise while a SUBSCRIBE_OK that may tell is out. */
	trackOf(alias: bigint): bigint | undefined | Promise<bigint | undefined> {
		const holder = this.#holders.get(alias);
		if (holder && holder.state !== "over") return holder.track;
		if (!this.#asking()) return undefined;
		const held = this.#held.get(alias) ?? [];
		if (held.length >= HELD_MAX) return undefined;
		if (!held.length && this.#held.size >= HELD_ALIASES_MAX) return undefined;
		this.#held.set(alias, held);
		return new Promise((resolve) => held.push(resolve));
	}

	#asking(): boolean {
		return [...this.#subs.values()].some((s) => s.state === "asked");
	}

	// With no answer left to come, nothing that waits finds its track.
	#settle(): void {
		if (this.#asking()) return;
		for (const alias of [...this.#held.keys()]) this.#release(alias, undefined);
	}

	#release(alias: bigint, track: bigint | undefined): void {
		const held = this.#held.get(alias) ?? [];
		this.#held.delete(alias);
		for (const release of held) release(track);
	}
}
