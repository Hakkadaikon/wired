import { describe, expect, it, vi } from "vitest";
import { relayHttps } from "@/lib/moqtUri";
import { presenceTemplate } from "@/lib/nostrRoom";
import { parseRoomLink } from "@/lib/roomLink";
import {
	inviteLink,
	isNostrPost,
	newlyRaised,
	nextParticipantId,
	retryMessage,
	timerLevel,
} from "@/lib/roomUi";

describe("timerLevel", () => {
	it.each([
		[30 * 60 + 1, "normal"],
		[30 * 60, "normal"],
		[30 * 60 - 1, "warn"],
		[5 * 60, "warn"],
		[5 * 60 - 1, "danger"],
		[0, "danger"],
	])("%i s left is %s", (left, level) => {
		expect(timerLevel(left)).toBe(level);
	});
});

describe("inviteLink", () => {
	const room = { id: `${"r".repeat(21)}A`, host: "a".repeat(64) };
	const loc = { origin: "https://h.example", pathname: "/chat/" };
	it("origin + path with room, host and the relay (the page's own query is dropped)", () => {
		expect(inviteLink(loc, room, "https://h:4433/")).toBe(
			`https://h.example/chat/?room=${room.id}&host=${room.host}&relay=moqt%3A%2F%2Fh%3A4433`,
		);
	});
	it("writes the canonical moqt:// form of a moqt:// field", () => {
		expect(inviteLink(loc, room, "moqt://H.:0443/p")).toContain(
			"&relay=moqt%3A%2F%2Fh%3A443%2Fp",
		);
	});
	it("falls back to the mapped https URL when it has no moqt:// form", () => {
		expect(inviteLink(loc, room, "https://h/a%ZZ")).toContain(
			"&relay=https%3A%2F%2Fh%2Fa%25ZZ",
		);
	});
	it.each(["https://u@h/", "", "moqt://", "https://h/#x"])(
		"writes no relay for a field the join form refuses (%j)",
		(url) => expect(inviteLink(loc, room, url)).not.toContain("relay="),
	);
	it.each([
		"https://h:4433/",
		"moqt://H.:0443/p",
		"https://u@h/",
		"",
		"moqt://",
		"https://h/#x",
		"https://h/a|b",
		"https://h/a%ZZ",
	])("round-trips through parseRoomLink (%j)", (url) => {
		const r = parseRoomLink(new URL(inviteLink(loc, room, url)).search);
		expect(r.error).toBeUndefined();
		expect(r.link).toMatchObject(room);
		const relay = r.link?.relay;
		if (relay !== undefined) expect(relayHttps(relay)).toBe(relayHttps(url));
	});
});

describe("newlyRaised", () => {
	const SPACE = `30312:${"a".repeat(64)}:room`;
	const NOW = 1_700_000_000;
	const ev = (pubkey: string, hand: boolean, at = NOW, space = SPACE) => ({
		...presenceTemplate(space, hand, at),
		pubkey,
		id: pubkey,
		sig: "",
	});
	const raised = (prev: object, next: object) =>
		newlyRaised(prev as never, next as never, SPACE, NOW);

	it("a hand that went up is listed", () => {
		expect(raised({ p: ev("p", false) }, { p: ev("p", true) })).toEqual(["p"]);
	});
	it("a first presence with the hand up is not (history replay, join)", () => {
		expect(raised({}, { p: ev("p", true) })).toEqual([]);
	});
	it("a seen-down presence counts even when stale (a reconnect)", () => {
		expect(
			raised({ p: ev("p", false, NOW - 3600) }, { p: ev("p", true) }),
		).toEqual(["p"]);
	});
	it("a hand already up, or lowered, is not", () => {
		expect(raised({ p: ev("p", true) }, { p: ev("p", true, NOW + 1) })).toEqual(
			[],
		);
		expect(raised({ p: ev("p", true) }, { p: ev("p", false) })).toEqual([]);
	});
	it("a stale or other-space raise is not", () => {
		const down = { p: ev("p", false) };
		expect(raised(down, { p: ev("p", true, NOW - 3600) })).toEqual([]);
		expect(raised(down, { p: ev("p", true, NOW, "30312:x:y") })).toEqual([]);
	});
});

describe("retryMessage", () => {
	const bytes = new Uint8Array([1]);
	const failed = {
		id: 7,
		senderId: "user1",
		text: "hi",
		at: 1,
		own: true,
		failed: true,
		attachments: [{ bytes, mimeType: "image/png", url: "blob:x" }],
	};

	it("drops the failed bubble before the re-send adds its pending one, then re-sends text and attachments", async () => {
		const order: string[] = [];
		const send = vi.fn(async () => {
			order.push("send");
		});
		const store = {
			removeMessage: vi.fn((id: number) => order.push(`rm:${id}`)),
		};
		await retryMessage(failed, send, store);
		expect(send).toHaveBeenCalledWith("hi", [{ bytes, mimeType: "image/png" }]);
		expect(order).toEqual(["rm:7", "send"]);
	});

	it.each([
		["a sent post", {}, true],
		["a pending one", { pending: true }, false],
		["a failed one", { failed: true }, false],
		["no key", { key: undefined }, false],
	])("isNostrPost: %s", (_, patch, want) => {
		const m = { author: "a", key: "nostr:x", ...patch };
		expect(isNostrPost(m)).toBe(want);
	});

	it("a text-only message re-sends with no attachments", async () => {
		const send = vi.fn(async () => {});
		const store = { removeMessage: vi.fn() };
		await retryMessage({ id: 8, text: "t" }, send, store);
		expect(send).toHaveBeenCalledWith("t", []);
		expect(store.removeMessage).toHaveBeenCalledWith(8);
	});
});

describe("nextParticipantId (id-taken retry)", () => {
	it("takes the next id after the current one, wrapping around", () => {
		expect(nextParticipantId("user2", [], ["user2"])).toBe("user3");
		expect(nextParticipantId("user4", [], ["user4"])).toBe("user1");
	});
	it("skips ids seen as peers and ids already tried", () => {
		expect(nextParticipantId("user1", ["user2"], ["user1"])).toBe("user3");
		expect(nextParticipantId("user1", [], ["user1", "user2"])).toBe("user3");
	});
	it("gives up once every id was tried", () => {
		const all = ["user1", "user2", "user3", "user4"];
		expect(nextParticipantId("user4", [], all)).toBeUndefined();
		expect(
			nextParticipantId("user1", ["user2", "user3", "user4"], ["user1"]),
		).toBeUndefined();
	});
});
