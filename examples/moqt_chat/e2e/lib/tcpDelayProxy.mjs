// In-process TCP delay line: udpProxy.mjs's jitterBaseMs for the QMux
// (WebSocket) half of a transport race, so both transports see one RTT.
// Delay only: TCP repairs loss below this proxy.

import net from "node:net";

/** One direction: from's bytes and its end reach to delayMs later (equal
 * timers fire in order, so the bytes keep theirs). */
function pump(from, to, delayMs) {
	const later = (fn) => setTimeout(fn, delayMs);
	from.on("data", (chunk) => later(() => to.write(chunk)));
	from.on("end", () => later(() => to.end()));
	from.on("close", () => later(() => to.destroy()));
	from.on("error", () => {}); // "close" follows
}

/**
 * @param {object} opts
 * @param {number} opts.listenPort    on 127.0.0.1
 * @param {number} opts.upstreamPort  the real server's TCP port
 * @param {number} opts.delayMs       one way
 */
export async function startTcpDelayProxy({
	listenPort,
	upstreamPort,
	delayMs,
}) {
	const open = new Set();
	const server = net.createServer({ pauseOnConnect: true }, (client) => {
		const upstream = net.connect(upstreamPort, "127.0.0.1");
		for (const s of [client, upstream]) {
			open.add(s);
			s.on("close", () => open.delete(s));
		}
		pump(client, upstream, delayMs);
		pump(upstream, client, delayMs);
		// The kernel accepted at once: the SYN's round trip is waited here.
		client.pause();
		setTimeout(() => client.resume(), 2 * delayMs);
	});
	await new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(listenPort, "127.0.0.1", resolve);
	});
	return {
		close() {
			server.close();
			for (const s of open) s.destroy();
		},
	};
}
