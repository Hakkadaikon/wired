// The data channel's messages and the join token (rtcOnlyClient.mjs).

import assert from "node:assert/strict";
import test from "node:test";
import { verifyEvent } from "nostr-tools/pure";
import { keyOf } from "../lib/nostrE2e.mjs";
import { decodeDown, joinToken } from "../lib/rtcOnlyClient.mjs";

const bytes = (...parts) =>
	Uint8Array.from(
		parts.flatMap((p) =>
			typeof p === "string" ? [...new TextEncoder().encode(p)] : p,
		),
	);

test("decodeDown: presence, a text part, a signed post", () => {
	assert.deepEqual(decodeDown(bytes([1, 3])), {
		kind: "joined",
		from: "user3",
	});
	assert.deepEqual(decodeDown(bytes([2, 1])), { kind: "left", from: "user1" });
	assert.deepEqual(decodeDown(bytes([0, 2, 0xfe, 0, 0, 0, 7, 0, 0, 2], "hi")), {
		kind: "chat",
		from: "user2",
		text: "hi",
	});
	assert.deepEqual(decodeDown(bytes([0, 4], '{"kind":42,"content":"yo"}')), {
		kind: "chat",
		from: "user4",
		text: "yo",
	});
});

test("joinToken: one line, signed, for the room's URL", () => {
	const token = joinToken("https://h:1", { room: "r", host: "k" }, keyOf(2));
	assert.ok(!token.includes("\n"));
	const e = JSON.parse(token);
	assert.ok(verifyEvent(e));
	assert.equal(e.kind, 27235);
	assert.deepEqual(e.tags, [
		["u", "https://h:1/?room=r&host=k"],
		["method", "CONNECT"],
	]);
});
