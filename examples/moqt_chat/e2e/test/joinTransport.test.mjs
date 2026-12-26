// Unit tests for s41's pure parts: the per-transport summary and its table,
// and the TCP delay line the QMux half of the race runs through.

import assert from "node:assert/strict";
import { once } from "node:events";
import net from "node:net";
import test from "node:test";
import { joinTable, summarizeJoins } from "../lib/joinTransport.mjs";
import { startTcpDelayProxy } from "../lib/tcpDelayProxy.mjs";

const JOINS = [
	{ transport: "WebTransport", joinMs: 400, wtAttempts: 2 },
	{ transport: "QMux over WebSocket", joinMs: 1300, wtAttempts: 1 },
	{ transport: "WebTransport", joinMs: 200, wtAttempts: 1 },
	{ transport: "failed", joinMs: null },
];

test("summarizeJoins: joins, share, retried joins and times per transport", () => {
	assert.deepEqual(summarizeJoins(JOINS), {
		all: { joins: 4, share: 1, retried: 1, p50: 400, p95: 1300, max: 1300 },
		WebTransport: {
			...{ joins: 2, share: 0.5, retried: 1 },
			...{ p50: 200, p95: 400, max: 400 },
		},
		"QMux over WebSocket": {
			...{ joins: 1, share: 0.25, retried: 0 },
			...{ p50: 1300, p95: 1300, max: 1300 },
		},
		failed: {
			...{ joins: 1, share: 0.25, retried: 0 },
			...{ p50: null, p95: null, max: null },
		},
	});
});

test("joinTable: one row per transport, a dash where nothing was measured", () => {
	assert.equal(
		joinTable(summarizeJoins([JOINS[0], JOINS[3]])),
		[
			"| transport | joins | share | over 1 attempt | join ms p50/p95/max |",
			"| --- | --- | --- | --- | --- |",
			"| all | 2 | 100% | 1 | 400/400/400 |",
			"| WebTransport | 1 | 50% | 1 | 400/400/400 |",
			"| failed | 1 | 50% | 0 | -/-/- |",
		].join("\n"),
	);
});

const BASE = 39300; // apart from udpProxy.test.mjs's range

const listen = (port, onConn) =>
	new Promise((resolve) => {
		const s = net.createServer(onConn);
		s.listen(port, "127.0.0.1", () => resolve(s));
	});

test("tcp delay: setup costs one round trip, then data another, in order", async () => {
	const server = await listen(BASE, (s) => s.pipe(s));
	const proxy = await startTcpDelayProxy({
		listenPort: BASE + 1,
		upstreamPort: BASE,
		delayMs: 50,
	});
	const c = net.connect(BASE + 1, "127.0.0.1");
	let got = "";
	c.on("data", (d) => {
		got += d;
	});
	const echoed = async (n) => {
		while (got.length < n) await once(c, "data");
	};
	const t0 = performance.now();
	c.write("ab");
	await echoed(2);
	const first = performance.now() - t0;
	const t1 = performance.now();
	for (const x of "cdef") c.write(x);
	await echoed(6);
	const second = performance.now() - t1;
	assert.equal(got, "abcdef");
	assert.ok(first >= 195 && first < 400, `first ${first}`);
	assert.ok(second >= 95 && second < 300, `second ${second}`);
	c.destroy();
	proxy.close();
	server.close();
});

test("tcp delay: the client's close reaches the server", async () => {
	let ended;
	const end = new Promise((r) => {
		ended = r;
	});
	const server = await listen(BASE + 10, (s) => {
		s.on("error", () => {});
		s.on("close", ended);
		s.resume();
	});
	const proxy = await startTcpDelayProxy({
		listenPort: BASE + 11,
		upstreamPort: BASE + 10,
		delayMs: 5,
	});
	const c = net.connect(BASE + 11, "127.0.0.1");
	c.write("x");
	setTimeout(() => c.destroy(), 50);
	await end;
	proxy.close();
	server.close();
});
