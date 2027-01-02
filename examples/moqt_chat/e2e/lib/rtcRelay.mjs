// A UDP relay between one browser and the WebRTC endpoint under test
// (examples/webrtc_interop). It loses datagrams, cuts the path, or changes
// the port the server sees the browser at, which is what a NAT rebinding or
// another network looks like to the server.

import { createSocket } from "node:dgram";
import { isIPv6 } from "node:net";

const bind = (address, port = 0) =>
	new Promise((resolve, reject) => {
		const s = createSocket(isIPv6(address) ? "udp6" : "udp4");
		s.once("error", reject);
		s.bind(port, address, () => resolve(s));
	});

const STUN_COOKIE = 0x2112a442;

/** "stun 0001", "dtls", "rtp" or "other": what a datagram is, by its first
 * octets (RFC 7983 7). */
export function kindOf(dg) {
	const b = dg[0];
	if (b < 4 && dg.length >= 20 && dg.readUInt32BE(4) === STUN_COOKIE)
		return `stun ${dg.toString("hex", 0, 2)}`;
	if (b >= 20 && b < 64) return "dtls";
	return b >= 128 && b < 192 ? "rtp" : "other";
}

/** The relay between the browser, who is told `address`, and `server`
 * {address, port}. `host` is where the side toward the server binds. */
export async function startRtcRelay({
	address,
	server,
	host,
	random = Math.random,
}) {
	const front = await bind(address);
	let browser = null;
	let up;
	const relay = {
		address,
		port: front.address().port,
		/** Percent lost, each way. */
		loss: 0,
		/** Milliseconds added to what the server sends. */
		delayMs: 0,
		/** The longest datagram that passes, as on a path whose MTU is smaller
		 * and that fragments nothing. */
		maxLen: 65535,
		/** Directions that carry nothing. */
		cutUp: false,
		cutDown: false,
		/** Called with each datagram of the server, its kind, and whether it
		 * went to the port the browser is at now; false drops it. */
		onDown: () => true,
		sent: { up: 0, down: 0, lost: 0 },
		/** The browser's view, by kind (kindOf): what it sent, lost later or
		 * not, and what reached it. */
		browser: { sent: {}, got: {} },
		/** Moves the browser to a new port. The server's view of it changes,
		 * the browser's view of the server does not. */
		async move() {
			up = await openUp();
			return up.address().port;
		},
		close() {
			front.close();
			for (const s of ups) s.close();
		},
	};
	const ups = [];
	const lost = (dg) => {
		const hit = dg.length > relay.maxLen || random() * 100 < relay.loss;
		if (hit) relay.sent.lost++;
		return hit;
	};
	const count = (n, dg) => {
		n[kindOf(dg)] = (n[kindOf(dg)] ?? 0) + 1;
	};
	const down = (dg) => {
		if (!browser) return;
		count(relay.browser.got, dg);
		front.send(dg, browser.port, browser.address);
	};
	async function openUp() {
		const s = await bind(host ?? address);
		ups.push(s);
		s.on("message", (dg) => {
			relay.sent.down++;
			const current = s === up;
			if (!relay.onDown(dg, kindOf(dg), current)) return;
			// An old port no longer leads to the browser.
			if (!current || relay.cutDown || lost(dg)) return;
			setTimeout(down, relay.delayMs, dg);
		});
		return s;
	}
	up = await openUp();
	front.on("message", (dg, from) => {
		browser = from;
		relay.sent.up++;
		count(relay.browser.sent, dg);
		if (relay.cutUp || lost(dg)) return;
		up.send(dg, server.port, server.address);
	});
	return relay;
}
