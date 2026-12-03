import { afterEach, describe, expect, it, vi } from "vitest";
import {
	fetchLobbyStats,
	LOBBY_TRACK_ALIAS,
	lobbyPins,
	parseLobbyEvent,
} from "../lobbyClient";
import { NOSTR_TRACKS } from "../moqNostr";
import { CANDIDATE_PARTICIPANT_IDS, nostrTrackAlias } from "../moqtClient";
import { CAMERA_ALIAS_OFFSET } from "../moqtScreenClient";
import {
	bytesToUtf8,
	concatBytes,
	decodeControlFrame,
	decodeSubscribe,
	encodeVarint,
	utf8ToBytes,
} from "../moqtWire";
import {
	FakeControlReplies,
	FakeWebTransport,
	MSG_SUBSCRIBE,
	stubWebTransport,
} from "./fakeWebTransport";

// The hub's event for 1 of 3 rooms open, 2 of 12 people
// (chatroom_lobby_event, tests/app/chatroom_test.c).
const event = (rooms: string[], people: string[], kind = 20312) =>
	JSON.stringify({
		kind,
		created_at: 1700000000,
		pubkey: "",
		content: "",
		tags: [
			["rooms", ...rooms],
			["people", ...people],
		],
	});
const VALID =
	'{"kind":20312,"created_at":1700000000,"pubkey":"","content":"",' +
	'"tags":[["rooms","1","3"],["people","2","12"]]}';

describe("parseLobbyEvent", () => {
	it("parseLobbyEvent valid", () => {
		expect(parseLobbyEvent(VALID)).toEqual({
			rooms: 1,
			roomsMax: 3,
			people: 2,
			peopleMax: 12,
		});
	});

	it.each([
		["kind 1", event(["1", "3"], ["2", "12"], 1)],
		[
			"no people tag",
			JSON.stringify({ kind: 20312, tags: [["rooms", "1", "3"]] }),
		],
		["non-numeric count", event(["x", "3"], ["2", "12"])],
		["count above max", event(["4", "3"], ["2", "12"])],
		["max 0", event(["0", "0"], ["2", "12"])],
		["tags not a list", JSON.stringify({ kind: 20312, tags: {} })],
		["non-JSON", "{nope"],
		["JSON null", "null"],
	])("parseLobbyEvent rejects %s", (_, json) => {
		expect(parseLobbyEvent(json)).toBeNull();
	});
});

describe("lobbyPins", () => {
	const hash = "ab".repeat(32);
	it("pins only for the same hostname", () => {
		const lobby = "https://localhost:4434/";
		expect(lobbyPins(lobby, "https://localhost:4433/", hash)).toEqual([hash]);
		expect(lobbyPins(lobby, "https://other.example:4433/", hash)).toEqual([]);
		expect(lobbyPins(lobby, "https://localhost:4433/", "")).toEqual([]);
		expect(lobbyPins(lobby, "not a url", hash)).toEqual([]);
	});
});

describe("LOBBY_TRACK_ALIAS", () => {
	it("is above every participant alias", () => {
		for (const id of CANDIDATE_PARTICIPANT_IDS)
			for (const t of NOSTR_TRACKS)
				expect(nostrTrackAlias(id, t.track)).toBeLessThan(LOBBY_TRACK_ALIAS);
		expect(CAMERA_ALIAS_OFFSET + 4n).toBeLessThan(LOBBY_TRACK_ALIAS);
	});
});

// SUBGROUP_HEADER 0x70 (default priority, first object), Track Alias, Group
// 0, then one Object (delta 0) carrying payload.
const objectStream = (alias: bigint, payload: string) => {
	const p = utf8ToBytes(payload);
	return concatBytes([
		encodeVarint(0x70n),
		encodeVarint(alias),
		encodeVarint(0n),
		encodeVarint(0n),
		encodeVarint(BigInt(p.length)),
		p,
	]);
};

function setup() {
	const wt = new FakeWebTransport();
	let url = "";
	stubWebTransport((u) => {
		url = String(u);
		return wt;
	});
	return { wt, url: () => url };
}

const flush = () => new Promise((r) => setTimeout(r, 0));

describe("fetchLobbyStats", () => {
	afterEach(() => {
		vi.useRealTimers();
		vi.unstubAllGlobals();
	});

	it("reads one object and closes", async () => {
		const { wt, url } = setup();
		wt.autoControl = false;
		const p = fetchLobbyStats("https://localhost:4434/", []);
		wt.resolveReady();
		await flush();
		expect(url()).toBe("https://localhost:4434/?lobby=1");
		const setupFrame = decodeControlFrame(
			concatBytes(wt.uniStreams[0].written),
		);
		expect(setupFrame.frame.type).toBe(0x2f00n);
		expect(wt.requests).toHaveLength(0); // no SUBSCRIBE before the hub's SETUP
		wt.startControl();
		await flush();
		const sub = decodeSubscribe(wt.requestsOf(MSG_SUBSCRIBE)[0].request.body);
		expect(sub.trackNamespace.map(bytesToUtf8)).toEqual([
			"wired",
			"moqt_chat",
			"lobby",
		]);
		expect(bytesToUtf8(sub.trackName)).toBe("status");
		wt.incomingUnidirectionalStreams.push(
			objectStream(LOBBY_TRACK_ALIAS, VALID),
		);
		await expect(p).resolves.toEqual({
			rooms: 1,
			roomsMax: 3,
			people: 2,
			peopleMax: 12,
		});
		expect(wt.closeCalls).toBe(1);
	});

	it("skips a stream FINed empty", async () => {
		const { wt } = setup();
		const p = fetchLobbyStats("https://localhost:4434/", []);
		wt.resolveReady();
		await flush();
		const empty = new FakeControlReplies();
		empty.end();
		wt.incomingUnidirectionalStreams.pushStream(empty);
		wt.incomingUnidirectionalStreams.push(
			objectStream(LOBBY_TRACK_ALIAS, VALID),
		);
		await expect(p).resolves.toMatchObject({ rooms: 1 });
	});

	it("rejects an Object on another Track Alias", async () => {
		const { wt } = setup();
		const p = fetchLobbyStats("https://localhost:4434/", []);
		wt.resolveReady();
		await flush();
		wt.incomingUnidirectionalStreams.push(objectStream(1n, VALID));
		await expect(p).resolves.toBeNull();
		expect(wt.closeCalls).toBe(1);
	});

	it("returns null when closed before the Object", async () => {
		const { wt } = setup();
		const p = fetchLobbyStats("https://localhost:4434/", []);
		wt.resolveReady();
		wt.resolveClosed();
		await expect(p).resolves.toBeNull();
		expect(wt.closeCalls).toBe(1);
	});

	it("returns null when the session fails", async () => {
		const { wt } = setup();
		const p = fetchLobbyStats("https://localhost:4434/", []);
		wt.rejectReady(new Error("refused"));
		wt.rejectClosed(new Error("refused"));
		await expect(p).resolves.toBeNull();
		expect(wt.closeCalls).toBe(1);
	});

	it("returns null on timeout", async () => {
		vi.useFakeTimers();
		const { wt } = setup();
		const p = fetchLobbyStats("https://localhost:4434/", []);
		await vi.advanceTimersByTimeAsync(5000);
		await expect(p).resolves.toBeNull();
		expect(wt.closeCalls).toBe(1);
	});

	it("returns null on a bad pin without throwing", async () => {
		setup();
		await expect(
			fetchLobbyStats("https://localhost:4434/", ["abcd"]),
		).resolves.toBeNull();
	});
});
