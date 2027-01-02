// startPeerRelay (udpProxy.mjs): the stand-in addresses of the direct
// scenarios' browsers.

import assert from "node:assert/strict";
import dgram from "node:dgram";
import test from "node:test";
import { startPeerRelay } from "../lib/udpProxy.mjs";

const PORT_A = 39160; // udpProxy.test.mjs uses 39100 up
const PORT_B = 39161;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function bindSink(port) {
	return new Promise((resolve) => {
		const sock = dgram.createSocket("udp4");
		const got = [];
		sock.on("message", (msg, from) =>
			got.push({ msg: msg.toString(), port: from.port }),
		);
		sock.bind(port, "127.0.0.1", () => resolve({ sock, got }));
	});
}

const sendVia = (sock, port, text) =>
	new Promise((r) => sock.send(text, port, "127.0.0.1", r));

test("peer relay: each end sees the other's stand-in, and can answer it", async () => {
	const relay = await startPeerRelay("127.0.0.1");
	const a = await bindSink(PORT_A);
	const b = await bindSink(PORT_B);
	try {
		const standInA = await relay.portOf("127.0.0.1", PORT_A);
		const standInB = await relay.portOf("127.0.0.1", PORT_B);
		assert.equal(await relay.portOf("127.0.0.1", PORT_A), standInA);
		assert.notEqual(standInA, standInB);
		await sendVia(a.sock, standInB, "ping");
		await sleep(50);
		assert.deepEqual(b.got, [{ msg: "ping", port: standInA }]);
		await sendVia(b.sock, b.got[0].port, "pong");
		await sleep(50);
		assert.deepEqual(a.got, [{ msg: "pong", port: standInB }]);
		relay.outage(60);
		await sendVia(a.sock, standInB, "lost");
		await sleep(80);
		await sendVia(a.sock, standInB, "back");
		await sleep(50);
		assert.deepEqual(
			b.got.map((m) => m.msg),
			["ping", "back"],
		);
		assert.deepEqual(relay.stats, { forwarded: 3, dropped: 1 });
	} finally {
		await relay.close();
		a.sock.close();
		b.sock.close();
	}
});
