// The candidate rewrite, the gap measure and the voice gates of the direct
// scenarios (directMedia.mjs).

import assert from "node:assert/strict";
import test from "node:test";
import {
	directVoiceFailures,
	longestGap,
	relayCandidates,
	rtcVoiceBetween,
} from "../lib/directMedia.mjs";

test("relayCandidates: host UDP IPv4 goes to the relay, the rest is dropped", async () => {
	const host = "a=candidate:1 1 udp 2122 10.0.0.5 5000 typ host generation 0";
	const sdp = [
		"v=0",
		host,
		"a=candidate:2 1 udp 2122 fe80::1 5001 typ host",
		"a=candidate:3 1 tcp 1518 10.0.0.5 9 typ host tcptype active",
		"a=candidate:4 1 udp 1686 203.0.113.7 5002 typ srflx raddr 10.0.0.5 rport 5000",
		"a=end-of-candidates",
		"",
	].join("\r\n");
	const asked = [];
	const out = await relayCandidates(
		sdp,
		async (...a) => {
			asked.push(a);
			return 7000;
		},
		"10.0.0.9",
	);
	assert.deepEqual(asked, [["10.0.0.5", 5000]]);
	assert.equal(
		out,
		[
			"v=0",
			"a=candidate:1 1 udp 2122 10.0.0.9 7000 typ host generation 0",
			"a=end-of-candidates",
			"",
		].join("\r\n"),
	);
});

test("longestGap: counts the window's edges, ignores times outside", () => {
	assert.equal(longestGap([], 100, 400), 300);
	assert.equal(longestGap([50, 120, 300, 390, 900], 100, 400), 180);
	assert.equal(longestGap([150, 160], 100, 400), 240);
});

const row = (pc, received, extra = {}) => ({
	...{ pc, received, lost: 0, samples: received * 960, concealed: 0 },
	...{ silent: 0, jitterDelay: 0, emitted: received * 960, ...extra },
});

test("directVoiceFailures: clean links pass, each fault is named", () => {
	const clean = rtcVoiceBetween(
		[row(0, 10), row(1, 10)],
		[row(0, 510), row(1, 510)],
	);
	assert.deepEqual(directVoiceFailures("user1", clean, 2, 10), []);
	assert.deepEqual(directVoiceFailures("user1", clean, 3, 10), [
		"user1: 2 direct voice links, not 3",
	]);
	const bad = rtcVoiceBetween(
		[row(0, 10)],
		[row(0, 110, { lost: 10, concealed: 9600, jitterDelay: 96000 })],
	);
	assert.equal(directVoiceFailures("user1", bad, 1, 10).length, 4);
});

test("rtcVoiceBetween: a link that came or went in between is not judged; DTX silence is no concealment", () => {
	const rows = rtcVoiceBetween(
		[row(0, 10), row(2, 10)],
		[row(1, 20), row(2, 510, { concealed: 48000, silent: 48000 })],
	);
	assert.deepEqual(
		rows.map((r) => [r.pc, r.concealedRate]),
		[[2, 0]],
	);
});
