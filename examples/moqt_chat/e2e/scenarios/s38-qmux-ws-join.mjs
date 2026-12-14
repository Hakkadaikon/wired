// S38 qmux-ws-join: a browser whose transport selector says "QMux over
// WebSocket" (joinPrefs transport=qmux) joins the room through the hub's
// --qmux-port TCP listener (draft-ietf-quic-qmux-02 over
// draft-lcurley-qmux-websocket-01, @moq/qmux in the frontend) and
// round-trips chat with a plain WebTransport peer. First live run of the
// browser QMux path (Tasks 19/20/20b were fake-tested). Gates:
//   A -- the guest reaches connected with "In use: QMux over WebSocket"
//        and never constructed a WebTransport; the host stays on
//        WebTransport;
//   B -- chat flows both ways across the two transports.
// The hub runs with a known leaf (lib/qmuxLeaf.mjs): a WebSocket cannot pin
// a certificate by hash, so the guest's Chrome trusts the leaf's SPKI via
// --ignore-certificate-errors-spki-list.
//
//   bash examples/moqt_chat/e2e/run-stability.sh s38-qmux-ws-join

import { E2E_PORT } from "../lib/args.mjs";
import { sawChat, sendChat } from "../lib/nostrE2e.mjs";
import { makeQmuxLeaf } from "../lib/qmuxLeaf.mjs";
import {
	closeClient,
	joinStabilityClient,
	transportInUse,
} from "../lib/stabilityClient.mjs";

const leaf = makeQmuxLeaf("s38");
// The frontend derives the wss URL from the https URL (same host:port), so
// the QMux TCP port must equal the UDP port.
export const serverArgs = [
	...["--qmux-port", String(E2E_PORT)],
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
		log("user2 joins over QMux over WebSocket only");
		clients.push(
			await joinStabilityClient({
				...opts("user2"),
				transport: "qmux",
				chromeArgs: [leaf.spkiFlag],
			}),
		);
		const [host, guest] = clients;

		report.hostTransport = await transportInUse(host);
		report.guestTransport = await transportInUse(guest);
		report.guestWtEvents = await guest.page.evaluate(
			() => window.__wtEvents ?? [],
		);
		if (!report.guestTransport.includes("QMux over WebSocket"))
			failures.push(`gate A: guest transport "${report.guestTransport}"`);
		if (!report.hostTransport.includes("WebTransport"))
			failures.push(`gate A: host transport "${report.hostTransport}"`);
		if (report.guestWtEvents.length !== 0)
			failures.push(
				`gate A: the QMux-only guest opened ${report.guestWtEvents.length} WebTransport(s)`,
			);

		log("chat round-trip across the two transports");
		const a = `s38:user1:${Date.now()}`;
		const b = `s38:user2:${Date.now()}`;
		await sendChat(host, a);
		await sendChat(guest, b);
		if (!(await sawChat(guest, a, 10000)))
			failures.push("gate B: the QMux guest never got the host's chat");
		if (!(await sawChat(host, b, 10000)))
			failures.push("gate B: the host never got the QMux guest's chat");

		for (const c of clients)
			for (const e of c.errors) failures.push(`${c.tag} page error: ${e}`);
	} finally {
		for (const c of clients) await closeClient(c);
	}
	return { report, failures };
}
