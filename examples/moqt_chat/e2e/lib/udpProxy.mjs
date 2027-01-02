// In-process UDP impairment proxy (no root, no tc): each client flow gets
// its own downstream listen port (listenBase+i) AND its own upstream socket.
// One shared upstream socket would merge every client into a single 5-tuple
// at the server and silently change connection routing -- per-flow sockets
// are a correctness requirement, not a style choice.
//
// Impairments per profile: seeded random loss (reproducible via seed),
// jitter (base+spread ms; independent timers reorder naturally), burst
// outage (outage(i, ms), callable mid-run), a changed loss rate
// (flows[i].lossRate), NAT rebind (rebind(i),
// report-only), and a per-direction bottleneck (profile.shape[i].up /
// .down: a drain rate and a bounded queue, createBottleneck), so a slow
// link shows as delay first and loss once its queue is full.
//
// startPeerRelay is the other shape: datagrams between peers that address
// each other, for WebRTC pairs (directMedia.mjs).

import dgram from "node:dgram";
import os from "node:os";

/** Deterministic numbers in [0, 1) (mulberry32), so a loss pattern can be
 * reproduced exactly from --impair-seed. One stream per flow. The state is
 * hashed into each number: neighbouring seeds must not share a first number,
 * or no seed of a small range ever loses a flow's first packet. */
export function seededRandom(seed) {
	let s = seed >>> 0;
	return () => {
		s = (s + 0x6d2b79f5) >>> 0;
		let t = Math.imul(s ^ (s >>> 15), s | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
	};
}

/**
 * A link of rateBps with a FIFO queue of at most queueMs: a packet leaves
 * at next_free = max(now, next_free) + bytes*8/rate, or is tail-dropped
 * when that is more than queueMs away. One timer drains the queue in
 * order, so a flow's packets are never reordered.
 * @param {{rateBps: number, queueMs: number}} link
 * @param {{now: () => number, setTimeout: Function}} [clock]
 */
export function createBottleneck(
	{ rateBps, queueMs },
	clock = { now: () => performance.now(), setTimeout },
) {
	let nextFree = 0;
	let armed = false;
	const queue = [];
	const stats = { drops: 0, maxQueueMs: 0 };
	const arm = () => {
		if (armed || queue.length === 0) return;
		armed = true;
		clock.setTimeout(drain, Math.max(0, queue[0].at - clock.now()));
	};
	const drain = () => {
		armed = false;
		while (queue.length > 0 && queue[0].at <= clock.now()) queue.shift().send();
		arm();
	};
	return {
		stats,
		/** Queues send() for its slot; false: tail-dropped. */
		push(bytes, send) {
			const now = clock.now();
			const at = Math.max(now, nextFree) + (bytes * 8000) / rateBps;
			if (at - now > queueMs) {
				stats.drops++;
				return false;
			}
			nextFree = at;
			stats.maxQueueMs = Math.max(stats.maxQueueMs, at - now);
			queue.push({ at, send });
			arm();
			return true;
		},
	};
}

function bindSocket(port) {
	return new Promise((resolve, reject) => {
		const sock = dgram.createSocket("udp4");
		sock.once("error", reject);
		sock.bind(port, "127.0.0.1", () => resolve(sock));
	});
}

// Through the flow's bottleneck for that direction, if it has one; the
// packet counts once actually sent.
function shaped(flow, dir, bytes, send) {
	const out = () => {
		if (flow.proxy.closed) return;
		flow.stats[`${dir}Bytes`] += bytes;
		flow.stats[`${dir}Packets`]++;
		send();
	};
	if (flow.links[dir]) flow.links[dir].push(bytes, out);
	else out();
}

const linkStats = (link) => (link ? { ...link.stats } : null);

function newFlow(down, rand, shape = {}, proxy, lossRate = 0) {
	return {
		lossRate,
		down,
		up: null,
		clientPort: null,
		outageUntil: 0,
		rand,
		proxy,
		stats: {
			seen: 0,
			forwarded: 0,
			dropped: 0,
			rebinds: 0,
			upBytes: 0,
			downBytes: 0,
			upPackets: 0,
			downPackets: 0,
		},
		links: {
			up: shape.up && createBottleneck(shape.up),
			down: shape.down && createBottleneck(shape.down),
		},
	};
}

/**
 * @param {object} opts
 * @param {number} opts.listenBase    flow i listens on listenBase+i
 * @param {number} opts.upstreamPort  the real server's UDP port
 * @param {number} opts.flowCount
 * @param {object} [opts.profile]     {lossRate=0, seed=1, jitterBaseMs=0, jitterSpreadMs=0,
 *   shape=[]: per flow i, {up?, down?} links for createBottleneck}
 */
export async function startUdpProxy({
	listenBase,
	upstreamPort,
	flowCount,
	profile = {},
}) {
	const {
		lossRate = 0,
		seed = 1,
		jitterBaseMs = 0,
		jitterSpreadMs = 0,
		shape = [],
	} = profile;
	const upstreamHost = "127.0.0.1";
	const flows = [];
	// A jitter-delayed (or queued) packet can outlive close(): its timer
	// fires after the sockets are gone and dgram throws
	// ERR_SOCKET_DGRAM_NOT_RUNNING, crashing the whole runner. Drop
	// deliveries scheduled past close.
	const state = { closed: false };

	const impair = (flow, deliver) => {
		flow.stats.seen++;
		if (Date.now() < flow.outageUntil) {
			flow.stats.dropped++;
			return;
		}
		if (flow.lossRate > 0 && flow.rand() < flow.lossRate) {
			flow.stats.dropped++;
			return;
		}
		flow.stats.forwarded++;
		if (jitterBaseMs > 0 || jitterSpreadMs > 0) {
			setTimeout(
				() => {
					if (!state.closed) deliver();
				},
				jitterBaseMs + flow.rand() * jitterSpreadMs,
			);
			return;
		}
		deliver();
	};

	for (let i = 0; i < flowCount; i++) {
		const down = await bindSocket(listenBase + i);
		const flow = newFlow(
			down,
			seededRandom(seed + i),
			shape[i],
			state,
			lossRate,
		);
		const attachUpstream = (sock) => {
			sock.on("message", (msg) => {
				if (flow.clientPort === null) return;
				impair(flow, () =>
					shaped(flow, "down", msg.length, () =>
						flow.down.send(msg, flow.clientPort, "127.0.0.1"),
					),
				);
			});
		};
		flow.up = dgram.createSocket("udp4");
		attachUpstream(flow.up);
		flow.attachUpstream = attachUpstream;
		down.on("message", (msg, rinfo) => {
			flow.clientPort = rinfo.port;
			impair(flow, () =>
				shaped(flow, "up", msg.length, () =>
					flow.up.send(msg, upstreamPort, upstreamHost),
				),
			);
		});
		flows.push(flow);
	}

	return {
		flows, // flows[i].lossRate may be set mid-run
		port(i) {
			return listenBase + i;
		},
		outage(i, ms) {
			flows[i].outageUntil = Date.now() + ms;
		},
		rebind(i) {
			const old = flows[i].up;
			flows[i].up = dgram.createSocket("udp4");
			flows[i].attachUpstream(flows[i].up);
			flows[i].stats.rebinds++;
			old.close();
		},
		stats() {
			return flows.map((f) => ({
				...f.stats,
				up: linkStats(f.links.up),
				down: linkStats(f.links.down),
			}));
		},
		close() {
			state.closed = true;
			for (const f of flows) {
				f.down.close();
				f.up.close();
			}
		},
	};
}

/** This host's address outside loopback: a browser's host candidates name
 * it, and reach nothing on 127.0.0.1. */
export const ownIpv4 = () =>
	Object.values(os.networkInterfaces())
		.flat()
		.find((a) => a.family === "IPv4" && !a.internal)?.address ?? "127.0.0.1";

/** An IPv6 address of this host for the same use: {address, internal}, one
 * outside loopback if there is any, null without IPv6. */
export function ownIpv6() {
	const all = Object.values(os.networkInterfaces())
		.flat()
		.filter((a) => a.family === "IPv6" && a.scopeid === 0);
	return all.find((a) => !a.internal) ?? all[0] ?? null;
}

/**
 * A stand-in port on `ip` for each peer address: a datagram sent to B's
 * stand-in reaches B from the stand-in of whoever sent it, so each end sees
 * only the addresses it was given. outage(ms) drops everything for a while
 * (Infinity: for good).
 */
export async function startPeerRelay(ip = ownIpv4()) {
	const standIns = new Map();
	const stats = { forwarded: 0, dropped: 0 };
	let outageUntil = 0;
	let closed = false;
	const forward = async (msg, from, to) => {
		if (Date.now() < outageUntil) {
			stats.dropped++;
			return;
		}
		const via = await standIn(from.address, from.port);
		if (closed) return;
		stats.forwarded++;
		via.send(msg, to.port, to.address);
	};
	const bindFor = (to) =>
		new Promise((resolve, reject) => {
			const sock = dgram.createSocket("udp4");
			sock.once("error", reject);
			sock.on("message", (msg, from) => forward(msg, from, to));
			sock.bind(0, "0.0.0.0", () => resolve(sock));
		});
	const standIn = (address, port) => {
		const key = `${address}:${port}`;
		if (!standIns.has(key)) standIns.set(key, bindFor({ address, port }));
		return standIns.get(key);
	};
	return {
		ip,
		stats,
		portOf: async (address, port) =>
			(await standIn(address, port)).address().port,
		outage(ms) {
			outageUntil = Date.now() + ms;
		},
		async close() {
			closed = true;
			for (const sock of standIns.values()) (await sock).close();
		},
	};
}
