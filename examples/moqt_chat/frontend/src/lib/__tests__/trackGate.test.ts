import { describe, expect, it } from "vitest";
import { LOBBY_TRACK_ALIAS } from "../lobbyClient";
import { NOSTR_TRACKS } from "../moqNostr";
import {
	CANDIDATE_PARTICIPANT_IDS,
	candidateParticipantIds,
	trackAliasOf,
} from "../trackAlias";
import { HELD_ALIASES_MAX, HELD_MAX, TrackGate } from "../trackGate";

describe("trackAliasOf", () => {
	const names = CANDIDATE_PARTICIPANT_IDS.flatMap((id) => [
		id,
		`${id}/audio`,
		`${id}/screen`,
		`${id}/screen-lo`,
		`${id}/camera`,
		...NOSTR_TRACKS.map(({ track }) => `${id}/${track}`),
		...candidateParticipantIds(id).map((to) => `${id}/signal/${to}`),
	]);

	it("gives every track of the room a number of its own, as wire.md lists them", () => {
		const aliases = names.map(trackAliasOf);
		expect(aliases).not.toContain(undefined);
		expect(new Set(aliases).size).toBe(names.length);
		expect(aliases).not.toContain(LOBBY_TRACK_ALIAS);
		// user2's
		expect(aliases.slice(names.length / 4, names.length / 2)).toEqual(
			[1, 5, 11, 15, 19, 23, 27, 31, 35, 42, 44, 45].map(BigInt),
		);
	});

	it.each(["", "user5", "user2/", "user2/x", "user2/signal", "user2/audio/x"])(
		"knows no track %j",
		(name) => expect(trackAliasOf(name)).toBeUndefined(),
	);
});

describe("TrackGate", () => {
	const AUDIO2 = 5n; // user2/audio in the room's table
	const AUDIO3 = 6n;
	const asked = (...names: string[]) => {
		const gate = new TrackGate();
		for (const name of names) gate.ask(name, name);
		return gate;
	};
	/** user2/audio, under the session's number 99. */
	const open = () => {
		const gate = asked("user2/audio");
		expect(gate.confirm("user2/audio", 99n)).toBe(true);
		return gate;
	};

	it.each([AUDIO2, AUDIO3, 0n, 99n])(
		"takes number %s for the track that SUBSCRIBE_OK gave it to, until it is closed",
		(alias) => {
			const gate = asked("user2/audio");
			expect(gate.confirm("user2/audio", alias)).toBe(true);
			expect(gate.trackOf(alias)).toBe(AUDIO2);
			expect(gate.trackOf(alias + 1n)).toBeUndefined();
			gate.close("user2/audio");
			expect(gate.trackOf(alias)).toBeUndefined();
		},
	);

	it("refuses a number that another live subscription has, which keeps it", () => {
		const gate = open();
		gate.ask("user3/audio", "user3/audio");
		expect(gate.confirm("user3/audio", 99n)).toBe(false);
		gate.close("user3/audio");
		expect(gate.trackOf(99n)).toBe(AUDIO2);
	});

	it("gives a number that is free again to the next track", () => {
		const gate = open();
		gate.close("user2/audio");
		gate.ask("user3/audio", "user3/audio");
		expect(gate.confirm("user3/audio", 99n)).toBe(true);
		expect(gate.trackOf(99n)).toBe(AUDIO3);
	});

	it("keeps what came before the answer waiting for it, up to HELD_MAX", async () => {
		const gate = asked("user2/audio");
		const held = Array.from({ length: HELD_MAX }, () => gate.trackOf(99n));
		expect(gate.trackOf(99n)).toBeUndefined();
		gate.confirm("user2/audio", 99n);
		expect(new Set(await Promise.all(held))).toEqual(new Set([AUDIO2]));
	});

	it("keeps Objects waiting under HELD_ALIASES_MAX numbers and no more", () => {
		const gate = asked("user2/audio");
		for (let a = 0; a < HELD_ALIASES_MAX; a++)
			expect(gate.trackOf(BigInt(a))).toBeInstanceOf(Promise);
		expect(gate.trackOf(BigInt(HELD_ALIASES_MAX))).toBeUndefined();
		expect(gate.trackOf(0n)).toBeInstanceOf(Promise);
	});

	it("lets what waits go to the track whose answer names its number", async () => {
		const gate = asked("user2/audio", "user3/audio");
		const held = [gate.trackOf(98n), gate.trackOf(99n), gate.trackOf(7n)];
		gate.confirm("user3/audio", 98n);
		gate.confirm("user2/audio", 99n);
		expect(await Promise.all(held)).toEqual([AUDIO3, AUDIO2, undefined]);
	});

	it("gives no track what waits under a number that another track had", async () => {
		const gate = open();
		gate.close("user2/audio");
		gate.ask("user3/audio", "user3/audio");
		const late = gate.trackOf(99n);
		gate.confirm("user3/audio", 99n);
		expect(await late).toBeUndefined();
		expect(gate.trackOf(99n)).toBe(AUDIO3);
	});

	it("lets nothing that waited through when the subscription ends unanswered", async () => {
		for (const end of ["close", "retire"] as const) {
			const gate = asked("user2/audio");
			const held = gate.trackOf(99n);
			gate[end]("user2/audio", Promise.resolve());
			expect(await held).toBeUndefined();
		}
	});

	it("confirms nothing for a track the room does not have, or an unknown label", () => {
		const gate = asked("user2/x");
		expect(gate.confirm("user2/x", 9n)).toBe(false);
		expect(gate.confirm("y", 9n)).toBe(false);
		gate.close("user2/x");
	});

	it("a retired track's Objects count until the hub has ended it", async () => {
		const gate = open();
		let end = () => {};
		gate.retire("user2/audio", new Promise<void>((resolve) => (end = resolve)));
		gate.retire("user3/audio", Promise.resolve());
		expect(gate.trackOf(99n)).toBe(AUDIO2);
		end();
		await Promise.resolve();
		expect(gate.trackOf(99n)).toBeUndefined();
	});

	it("a track asked for again while it is winding down stays open throughout", async () => {
		const gate = open();
		let end = () => {};
		gate.retire("user2/audio", new Promise<void>((resolve) => (end = resolve)));
		gate.ask("user2/audio", "user2/audio");
		expect(gate.trackOf(99n)).toBe(AUDIO2);
		expect(gate.confirm("user2/audio", 99n)).toBe(true);
		end();
		await Promise.resolve();
		expect(gate.trackOf(99n)).toBe(AUDIO2);
	});

	it("closes every track of a member who left, and nobody else's", () => {
		const names = ["user2", "user2/audio", "user2/camera", "user3/audio"];
		const gate = asked(...names);
		for (const [i, name] of names.entries()) gate.confirm(name, BigInt(90 + i));
		gate.retire("user2/audio", new Promise(() => {}));
		gate.closeMember("user2");
		expect([90n, 91n, 92n, 93n].map((a) => gate.trackOf(a))).toEqual([
			undefined,
			undefined,
			undefined,
			AUDIO3,
		]);
	});
});
