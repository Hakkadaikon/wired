// S39 transport-fallback: a browser on the default "Auto" transport whose
// QUIC path is dead falls back to QMux over WebSocket (moqtTransport.ts
// race: QMux dials at once when WebTransport fails, else after
// QMUX_FALLBACK_DELAY_MS) and joins the room. QUIC is killed at the
// network, not by a flag: the guest's server URL names a port whose UDP
// side nothing serves (the WebTransport dial is refused) while its TCP
// side is the hub's own --qmux-port listener. Chrome's --disable-quic is
// ALSO passed but does not fail WebTransport by itself: measured live
// (2026-12-14, Chrome 146), a WebTransport to the hub reached ready in
// 24 ms with the flag on — it governs HTTP/3, not WebTransport. Gates:
//   A -- the no-QUIC guest reaches connected with
//        "In use: QMux over WebSocket";
//   B -- chat flows both ways with the WebTransport host.
// Cert trust as s38: the wss:// dial cannot pin by hash, so the guest's
// Chrome trusts the run's leaf SPKI.
//
//   bash examples/moqt_chat/e2e/run-stability.sh s39-transport-fallback

import { E2E_PORT } from "../lib/args.mjs";
import { sawChat, sendChat } from "../lib/nostrE2e.mjs";
import { makeQmuxLeaf } from "../lib/qmuxLeaf.mjs";
import {
	closeClient,
	joinStabilityClient,
	transportInUse,
} from "../lib/stabilityClient.mjs";

const leaf = makeQmuxLeaf("s39");
// UDP-dead: the hub's QMux TCP listener, with no UDP service on the port
// (E2E_PORT+1 is the lobby's, server.md; +2 is free).
const FALLBACK_PORT = E2E_PORT + 2;
export const serverArgs = [
	...["--qmux-port", String(FALLBACK_PORT)],
	...leaf.serverArgs,
];

export async function run({ pageUrl, serverUrl, server, log }) {
	const failures = [];
	const report = {};
	const clients = [];
	const opts = (tag) => ({
		pageUrl,
		serverUrl,
		certHash: server.certHash,
		participantId: tag,
	});
	try {
		log("user1 (host) joins over WebTransport");
		clients.push(
			await joinStabilityClient({ ...opts("user1"), transport: "quic" }),
		);
		log("user2 joins on Auto with its QUIC path dead");
		clients.push(
			await joinStabilityClient({
				...opts("user2"),
				serverUrl: `https://localhost:${FALLBACK_PORT}/`,
				transport: "auto",
				chromeArgs: ["--disable-quic", leaf.spkiFlag],
			}),
		);
		const [host, guest] = clients;
		report.guestConnectMs = guest.joinedAt - guest.connectStart;

		report.guestTransport = await transportInUse(guest);
		// Evidence of the losing WebTransport attempt(s), when the page got
		// as far as constructing one (--disable-quic may fail it earlier).
		report.guestWtEvents = await guest.page.evaluate(
			() => window.__wtEvents ?? [],
		);
		if (!report.guestTransport.includes("QMux over WebSocket"))
			failures.push(`gate A: guest transport "${report.guestTransport}"`);

		log("chat round-trip");
		const a = `s39:user1:${Date.now()}`;
		const b = `s39:user2:${Date.now()}`;
		await sendChat(host, a);
		await sendChat(guest, b);
		if (!(await sawChat(guest, a, 10000)))
			failures.push("gate B: the fallback guest never got the host's chat");
		if (!(await sawChat(host, b, 10000)))
			failures.push("gate B: the host never got the fallback guest's chat");

		for (const c of clients)
			for (const e of c.errors) failures.push(`${c.tag} page error: ${e}`);
	} finally {
		for (const c of clients) await closeClient(c);
	}
	return { report, failures };
}
