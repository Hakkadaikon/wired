// Unit tests for the UDP impairment proxy: transparency, seeded-loss
// determinism, outage window edges, and per-flow upstream socket isolation.

import assert from "node:assert/strict";
import dgram from "node:dgram";
import test from "node:test";
import {
	createBottleneck,
	seededRandom,
	startUdpProxy,
} from "../lib/udpProxy.mjs";

const BASE = 39100; // test-local port range; each test uses its own offset

function bindSink(port) {
	return new Promise((resolve) => {
		const sock = dgram.createSocket("udp4");
		const got = [];
		sock.on("message", (msg, rinfo) =>
			got.push({ msg: msg.toString(), port: rinfo.port }),
		);
		sock.bind(port, "127.0.0.1", () => resolve({ sock, got }));
	});
}

function sendVia(sock, port, text) {
	return new Promise((r) => sock.send(text, port, "127.0.0.1", r));
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test("transparent: clean profile forwards every packet both ways", async () => {
	const { sock: server, got } = await bindSink(BASE);
	server.on("message", (msg, rinfo) =>
		server.send(`echo:${msg}`, rinfo.port, "127.0.0.1"),
	);
	const proxy = await startUdpProxy({
		listenBase: BASE + 10,
		upstreamPort: BASE,
		flowCount: 1,
	});
	const client = dgram.createSocket("udp4");
	const replies = [];
	client.on("message", (m) => replies.push(m.toString()));
	for (let i = 0; i < 20; i++) await sendVia(client, proxy.port(0), `p${i}`);
	await sleep(200);
	assert.equal(got.length, 20);
	assert.equal(replies.length, 20);
	assert.ok(replies.includes("echo:p0") && replies.includes("echo:p19"));
	assert.equal(proxy.stats()[0].upPackets, 20);
	assert.equal(proxy.stats()[0].downPackets, 20);
	client.close();
	proxy.close();
	server.close();
});

test("seededRandom: consecutive seeds lose their first and fourth packet independently", () => {
	const draws = Array.from({ length: 1000 }, (_, seed) => {
		const rand = seededRandom(seed);
		return Array.from({ length: 4 }, rand);
	});
	const below = (nth, p) => draws.filter((d) => d[nth] < p).length;
	for (const nth of [0, 3]) {
		// 1000 seeds: within about 3 standard deviations of 50 and 100
		assert.ok(Math.abs(below(nth, 0.05) - 50) <= 21, `${below(nth, 0.05)}`);
		assert.ok(Math.abs(below(nth, 0.1) - 100) <= 29, `${below(nth, 0.1)}`);
	}
	const again = seededRandom(7);
	assert.deepEqual(Array.from({ length: 4 }, again), draws[7]);
});

test("seeded loss is deterministic across runs", async () => {
	async function run(offset) {
		const { sock: server, got } = await bindSink(BASE + offset);
		const proxy = await startUdpProxy({
			listenBase: BASE + offset + 10,
			upstreamPort: BASE + offset,
			flowCount: 1,
			profile: { lossRate: 0.3, seed: 42 },
		});
		const client = dgram.createSocket("udp4");
		for (let i = 0; i < 100; i++) await sendVia(client, proxy.port(0), `i${i}`);
		await sleep(200);
		client.close();
		proxy.close();
		server.close();
		return got.map((g) => g.msg).sort();
	}
	const a = await run(20);
	const b = await run(40);
	assert.ok(a.length > 40 && a.length < 90); // ~30% loss actually applied
	assert.deepEqual(a, b);
});

test("outage window drops during, passes before and after", async () => {
	const { got, sock: server } = await bindSink(BASE + 60);
	const proxy = await startUdpProxy({
		listenBase: BASE + 70,
		upstreamPort: BASE + 60,
		flowCount: 1,
	});
	const client = dgram.createSocket("udp4");
	await sendVia(client, proxy.port(0), "before");
	await sleep(50);
	proxy.outage(0, 200);
	await sendVia(client, proxy.port(0), "during");
	await sleep(300); // outage expired
	await sendVia(client, proxy.port(0), "after");
	await sleep(100);
	const msgs = got.map((g) => g.msg);
	assert.ok(msgs.includes("before"));
	assert.ok(!msgs.includes("during"));
	assert.ok(msgs.includes("after"));
	client.close();
	proxy.close();
	server.close();
});

test("flows use separate upstream sockets; rebind changes the source port", async () => {
	const { got, sock: server } = await bindSink(BASE + 80);
	const proxy = await startUdpProxy({
		listenBase: BASE + 90,
		upstreamPort: BASE + 80,
		flowCount: 2,
	});
	const c0 = dgram.createSocket("udp4");
	const c1 = dgram.createSocket("udp4");
	await sendVia(c0, proxy.port(0), "f0");
	await sendVia(c1, proxy.port(1), "f1");
	await sleep(100);
	const port0 = got.find((g) => g.msg === "f0").port;
	const port1 = got.find((g) => g.msg === "f1").port;
	assert.notEqual(port0, port1); // per-flow 5-tuple isolation
	proxy.rebind(0);
	await sendVia(c0, proxy.port(0), "f0b");
	await sleep(100);
	const port0b = got.find((g) => g.msg === "f0b").port;
	assert.notEqual(port0b, port0); // NAT rebind = new source port
	c0.close();
	c1.close();
	proxy.close();
	server.close();
});

// A fake clock for the bottleneck: timers fire in due order on advance().
function fakeClock() {
	let now = 0;
	let timers = [];
	return {
		now: () => now,
		setTimeout: (fn, ms) => timers.push({ at: now + ms, fn }),
		advance(ms) {
			const end = now + ms;
			for (;;) {
				timers.sort((a, b) => a.at - b.at);
				const next = timers[0];
				if (!next || next.at > end) break;
				timers = timers.slice(1);
				now = next.at;
				next.fn();
			}
			now = end;
		},
	};
}

test("bottleneck: drains at the configured rate (within 5 %) under overload", () => {
	const clock = fakeClock();
	const b = createBottleneck({ rateBps: 1_000_000, queueMs: 100 }, clock);
	let delivered = 0;
	// 1200 B every 5 ms = 1.92 Mbps offered into a 1 Mbps link, for 3 s.
	for (let t = 0; t < 3000; t += 5) {
		b.push(1200, () => {
			delivered += 1200;
		});
		clock.advance(5);
	}
	const bps = (delivered * 8) / 3;
	assert.ok(Math.abs(bps - 1_000_000) / 1_000_000 < 0.05, `got ${bps} bps`);
	assert.ok(b.stats.drops > 0);
	assert.ok(b.stats.maxQueueMs <= 100);
});

test("bottleneck: tail-drops only a packet that would wait past the limit", () => {
	const clock = fakeClock();
	// 8000 bps = 1 byte per ms: a 50-byte packet takes 50 ms.
	const b = createBottleneck({ rateBps: 8000, queueMs: 100 }, clock);
	const sent = [];
	for (const id of ["a", "b", "c"]) b.push(50, () => sent.push(id));
	assert.equal(b.stats.drops, 1); // a waits 50, b exactly 100, c 150
	assert.equal(b.stats.maxQueueMs, 100);
	clock.advance(49);
	assert.deepEqual(sent, []);
	clock.advance(1);
	assert.deepEqual(sent, ["a"]);
	clock.advance(50);
	assert.deepEqual(sent, ["a", "b"]);
	// The queue has drained: a new packet waits only its own serialization.
	b.push(50, () => sent.push("d"));
	assert.equal(b.stats.drops, 1);
	clock.advance(50);
	assert.deepEqual(sent, ["a", "b", "d"]);
});

test("bottleneck: never reorders a flow's packets", () => {
	const clock = fakeClock();
	const b = createBottleneck({ rateBps: 100_000, queueMs: 500 }, clock);
	const pushed = [];
	const sent = [];
	for (let i = 0; i < 200; i++) {
		const id = i;
		// sizes 40..1240 B, pushed 0..3 ms apart
		if (b.push(40 + ((i * 397) % 1200), () => sent.push(id))) pushed.push(id);
		clock.advance(i % 4);
	}
	clock.advance(1000);
	assert.deepEqual(sent, pushed);
	assert.equal(pushed.length + b.stats.drops, 200);
});

test("shape: an uplink bottleneck on a flow delays then tail-drops, and is reported", async () => {
	const { got, sock: server } = await bindSink(BASE + 100);
	const proxy = await startUdpProxy({
		listenBase: BASE + 110,
		upstreamPort: BASE + 100,
		flowCount: 1,
		// 80 kbps: a 1000-byte packet takes 100 ms; at most 250 ms queued.
		profile: { shape: [{ up: { rateBps: 80_000, queueMs: 250 } }] },
	});
	const client = dgram.createSocket("udp4");
	const payload = "x".repeat(1000);
	for (let i = 0; i < 10; i++) await sendVia(client, proxy.port(0), payload);
	await sleep(50);
	assert.equal(got.length, 0); // the first one is still serializing
	await sleep(400);
	const [st] = proxy.stats();
	assert.equal(got.length, 2);
	assert.equal(st.up.drops, 8);
	assert.equal(st.upBytes, 2000);
	assert.ok(st.up.maxQueueMs > 150 && st.up.maxQueueMs <= 250);
	assert.equal(st.down, null);
	client.close();
	proxy.close();
	server.close();
});

test("loss: a flow's rate can be changed mid-run", async () => {
	const { got, sock: server } = await bindSink(BASE + 120);
	const proxy = await startUdpProxy({
		listenBase: BASE + 130,
		upstreamPort: BASE + 120,
		flowCount: 1,
		profile: { lossRate: 1 },
	});
	const client = dgram.createSocket("udp4");
	for (let i = 0; i < 20; i++) await sendVia(client, proxy.port(0), "dead");
	await sleep(50);
	assert.equal(got.length, 0);
	proxy.flows[0].lossRate = 0;
	await sendVia(client, proxy.port(0), "alive");
	await sleep(50);
	assert.deepEqual(
		got.map((g) => g.msg),
		["alive"],
	);
	client.close();
	proxy.close();
	server.close();
});
