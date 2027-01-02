// The parts of run-rtc-peer.mjs that need no browser: what the endpoint
// answers (rtcEndpoint.mjs) and the relay in front of it (rtcRelay.mjs).

import assert from "node:assert/strict";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import test from "node:test";
import {
	candidatesOf,
	credentialsOf,
	parseCounters,
	parseProbe,
	restartsIce,
	withCandidates,
} from "../lib/rtcEndpoint.mjs";
import {
	idleFailures,
	mediaFailures,
	pairFailures,
} from "../lib/rtcPeerVerdicts.mjs";
import { kindOf, startRtcRelay } from "../lib/rtcRelay.mjs";

const HOST = "127.0.0.1";

test("parseCounters: name=value pairs", () => {
	assert.deepEqual(parseCounters("up=1 gone=0 rtp=250\n"), {
		up: 1,
		gone: 0,
		rtp: 250,
	});
});

test("parseProbe: the status and the body without its last newline", () => {
	const r = parseProbe("status 200\ncontent-type: text/plain\n\n0\nv=0\r\n\n");
	assert.deepEqual(r, { status: 200, body: "0\nv=0\r\n" });
	assert.equal(parseProbe("no answer").status, Number.NaN);
});

const line = (n, address, port) =>
	`a=candidate:${n} 1 udp 2130706431 ${address} ${port} typ host\r\n`;
const ANSWER = `v=0\r\nm=audio 9 X 0\r\n${line(1, "192.0.2.1", 5)}${line(2, "2001:db8::1", 5)}a=mid:0\r\nm=video 9 X 96\r\n${line(1, "192.0.2.1", 5)}`;

test("candidatesOf: both families, each once", () => {
	assert.deepEqual(candidatesOf(ANSWER), [
		{ address: "192.0.2.1", port: 5 },
		{ address: "2001:db8::1", port: 5 },
	]);
});

test("withCandidates: every section's are replaced, in order", () => {
	const to = [
		{ address: HOST, port: 7 },
		{ address: HOST, port: 8 },
	];
	const sdp = withCandidates(ANSWER, to);
	assert.deepEqual(candidatesOf(sdp), to);
	assert.equal(sdp.match(/a=candidate/g).length, 4);
	assert.ok(sdp.includes("a=mid:0"));
	// an answer that names none gets them at its end
	assert.deepEqual(candidatesOf(withCandidates("v=0\r\n", to)), to);
});

test("kindOf: by the first octets (RFC 7983 7)", () => {
	const stun = Buffer.alloc(20);
	stun.writeUInt16BE(0x0101);
	stun.writeUInt32BE(0x2112a442, 4);
	assert.equal(kindOf(stun), "stun 0101");
	assert.equal(kindOf(stun.subarray(0, 19)), "other");
	assert.equal(kindOf(Buffer.from([19])), "other");
	assert.equal(kindOf(Buffer.from([20])), "dtls");
	assert.equal(kindOf(Buffer.from([63])), "dtls");
	assert.equal(kindOf(Buffer.from([128])), "rtp");
	assert.equal(kindOf(Buffer.from([192])), "other");
});

// A server that answers with what it got, and a browser's socket.
async function setUp(options) {
	const socks = [createSocket("udp4"), createSocket("udp4")];
	const [server, browser] = socks;
	for (const s of socks) {
		s.bind(0, HOST);
		await once(s, "listening");
	}
	const ports = [];
	server.on("message", (dg, from) => {
		ports.push(from.port);
		server.send(dg, from.port, from.address);
	});
	const relay = await startRtcRelay({
		address: HOST,
		server: { address: HOST, port: server.address().port },
		...options,
	});
	return {
		relay,
		ports,
		browser,
		say: (text) => browser.send(text, relay.port, HOST),
		heard: async () => (await once(browser, "message"))[0].toString(),
		done() {
			relay.close();
			for (const s of socks) s.close();
		},
	};
}

test("the relay carries both ways and moves the browser", async () => {
	const t = await setUp();
	t.say("one");
	assert.equal(await t.heard(), "one");
	const port = await t.relay.move();
	t.say("two");
	assert.equal(await t.heard(), "two");
	assert.notEqual(t.ports[0], port);
	assert.equal(t.ports[1], port);
	assert.deepEqual(t.relay.sent, { up: 2, down: 2, lost: 0 });
	assert.deepEqual(t.relay.browser, {
		sent: { other: 2 },
		got: { other: 2 },
	});
	t.done();
});

test("the relay loses what it is told to, and what onDown refuses", async () => {
	let roll = 0;
	const t = await setUp({ random: () => roll });
	t.relay.loss = 5;
	t.say("lost");
	t.say("lost");
	while (t.relay.sent.lost < 2) await new Promise((r) => setTimeout(r, 5));
	assert.deepEqual(t.ports, []);
	t.relay.loss = 0;
	t.relay.maxLen = 4;
	t.say("small");
	t.say("tiny");
	assert.equal(await t.heard(), "tiny");
	assert.equal(t.relay.sent.lost, 3);
	assert.deepEqual(t.relay.browser, {
		sent: { other: 4 },
		got: { other: 1 },
	});
	t.relay.maxLen = 65535;
	t.relay.loss = 5;
	roll = 0.05; // the first value that is not below 5%
	t.relay.onDown = (dg) => dg.toString() !== "refused";
	t.say("refused");
	t.say("kept");
	assert.equal(await t.heard(), "kept");
	t.done();
});

const withIce = (ufrag, pwd) =>
	`v=0\r\na=ice-ufrag:${ufrag}\r\na=ice-pwd:${pwd}\r\n`;

test("restartsIce: both credentials have to be new (RFC 8445 9)", () => {
	const old = withIce("aaaa", "p1");
	assert.deepEqual(credentialsOf(old), { ufrag: "aaaa", pwd: "p1" });
	assert.equal(restartsIce(old, withIce("bbbb", "p2")), true);
	assert.equal(restartsIce(old, old), false);
	assert.equal(restartsIce(old, withIce("bbbb", "p1")), false);
	assert.equal(restartsIce(old, withIce("aaaa", "p2")), false);
	assert.equal(restartsIce(old, "v=0\r\n"), false);
});

test("mediaFailures: what came back is held against what arrived", () => {
	const got = {
		ms: 15000,
		voicePackets: 674,
		picturesDecoded: 200,
		serverVoicePackets: 722,
		serverPictures: 292,
	};
	assert.deepEqual(mediaFailures(got, 0.25), []);
	assert.deepEqual(mediaFailures({ ...got, picturesDecoded: 16 }, 0.25), [
		"too few pictures came back",
	]);
	const few = { ...got, picturesDecoded: 16, serverPictures: 16 };
	assert.deepEqual(mediaFailures(few, 0.25), ["too few pictures arrived"]);
	assert.deepEqual(mediaFailures({ ...got, voicePackets: 500 }, 0.25), [
		"too little voice came back",
	]);
	assert.equal(mediaFailures({ ...got, serverVoicePackets: 0 }, 0).length, 1);
});

test("idleFailures: answers to checks, some of them, and nothing else", () => {
	assert.deepEqual(idleFailures({ "stun 0101, 64 octets": 7 }), []);
	assert.deepEqual(idleFailures({}), ["an idle endpoint answered no check"]);
	assert.equal(
		idleFailures({ "stun 0101, 64 octets": 7, "rtp, 60 octets": 1 }).length,
		1,
	);
});

test("pairFailures: the pairs checked are answered, one is used", () => {
	const ok = { sent: { "stun 0001": 3 }, got: { "stun 0101": 3 } };
	const cut = { sent: { "stun 0001": 3 }, got: {} };
	const unchecked = { sent: {}, got: {} };
	const on = { up: 9, down: 9 };
	const off = { up: 0, down: 0 };
	assert.deepEqual(pairFailures([ok, ok, ok], [off, on, off]), []);
	assert.deepEqual(pairFailures([ok, ok, unchecked], [on, off, off]), []);
	assert.deepEqual(pairFailures([ok, cut, cut], [on, off, off]), [
		"no answer on pair 2",
		"no answer on pair 3",
	]);
	assert.deepEqual(pairFailures([ok, unchecked], [on, off]), [
		"fewer than two pairs were checked",
	]);
	assert.equal(pairFailures([ok, ok, ok], [on, on, off]).length, 1);
	assert.equal(pairFailures([ok, ok, ok], [off, off, off]).length, 2);
	const split = [
		{ up: 9, down: 0 },
		{ up: 0, down: 9 },
	];
	assert.equal(pairFailures([ok, ok], split).length, 1);
});
