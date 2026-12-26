// S41 join transport: how long a join on "Auto" takes and which transport
// it ends on, over a UDP path that is dead, slow or lossy. A measurement:
// it fails only when a join never connects. user1 hosts over a clean
// direct path; user2 joins --joins times, each in a fresh Chrome, through
// the UDP proxy (WebTransport) and a TCP delay line (QMux over WebSocket)
// on the same port number, so both transports see the same delay. Loss
// applies to UDP only: TCP's would be repaired by the kernel, so under loss
// QMux looks better here than on a real path.
//
//   --loss-rate=1       UDP is dropped silently from the start. s39's dead
//                       port is refused instead, so WebTransport fails at
//                       once there and Auto's timers never run.
//   --delay-ms=75       one way (RTT 150); --loss-rate=0.05: 5 % each way
//   --joins=20          default 5; --impair-seed=N: join i uses N + i
//
//   bash examples/moqt_chat/e2e/run-stability.sh s41-join-transport \
//     --loss-rate=1 --joins=5

import { writeFileSync } from "node:fs";
import path from "node:path";
import { E2E_PORT } from "../lib/args.mjs";
import { joinTable, summarizeJoins } from "../lib/joinTransport.mjs";
import { makeQmuxLeaf } from "../lib/qmuxLeaf.mjs";
import { leave } from "../lib/roomsE2e.mjs";
import {
	clientMetrics,
	closeClient,
	joinStabilityClient,
	transportInUse,
} from "../lib/stabilityClient.mjs";
import { startTcpDelayProxy } from "../lib/tcpDelayProxy.mjs";
import { startUdpProxy } from "../lib/udpProxy.mjs";

const leaf = makeQmuxLeaf("s41");
// E2E_PORT+1 is the lobby's (server.md).
const QMUX_PORT = E2E_PORT + 2;
const PROXY_PORT = E2E_PORT + 3;
export const serverArgs = [
	...["--qmux-port", String(QMUX_PORT)],
	...leaf.serverArgs,
];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function measured(guest) {
	const { wtEvents } = await clientMetrics(guest);
	const wt = wtEvents.at(-1); // the attempt that connected
	return {
		transport: (await transportInUse(guest)).replace("In use: ", ""),
		joinMs: guest.joinedAt - guest.connectStart,
		wtReadyMs: wt?.readyAt ? wt.readyAt - wt.openedAt : null,
		wtAttempts: wtEvents.length,
	};
}

/** One join on fresh proxies; the guest leaves over a clean path, so the
 * hub has freed its id before the next one. */
async function joinOnce(guestOpts, upstreamPort, { delayMs, lossRate, seed }) {
	const udp = await startUdpProxy({
		listenBase: PROXY_PORT,
		upstreamPort,
		flowCount: 1,
		profile: { lossRate, seed, jitterBaseMs: delayMs },
	});
	const tcp = await startTcpDelayProxy({
		listenPort: PROXY_PORT,
		upstreamPort: QMUX_PORT,
		delayMs,
	}).catch((err) => {
		udp.close();
		throw err;
	});
	let guest;
	try {
		guest = await joinStabilityClient(guestOpts);
		return await measured(guest);
	} catch (err) {
		return { transport: "failed", joinMs: null, error: String(err) };
	} finally {
		udp.flows[0].lossRate = 0;
		if (guest) await leave(guest).catch(() => {});
		await sleep(500 + 4 * delayMs);
		if (guest) await closeClient(guest);
		udp.close();
		tcp.close();
	}
}

export async function run({
	pageUrl,
	serverUrl,
	serverPort,
	server,
	arg,
	log,
}) {
	const joins = Number(arg("joins", "5"));
	const delayMs = Number(arg("delay-ms", "0"));
	const lossRate = Number(arg("loss-rate", "0"));
	const seed = Number(arg("impair-seed", "1"));
	const opts = (tag) => ({
		pageUrl,
		serverUrl,
		certHash: server.certHash,
		participantId: tag,
	});
	const results = [];
	const host = await joinStabilityClient({
		...opts("user1"),
		transport: "quic",
	});
	try {
		for (let i = 0; i < joins; i++) {
			const r = await joinOnce(
				{
					...opts("user2"),
					serverUrl: `https://127.0.0.1:${PROXY_PORT}/`,
					transport: "auto",
					chromeArgs: [leaf.spkiFlag],
				},
				serverPort,
				{ delayMs, lossRate, seed: seed + i },
			);
			log(`join ${i + 1}/${joins}: ${JSON.stringify(r)}`);
			results.push(r);
		}
	} finally {
		await closeClient(host);
	}
	const summary = summarizeJoins(results);
	const md = `UDP loss ${lossRate}, one-way delay ${delayMs} ms\n\n${joinTable(summary)}`;
	const evidenceDir = arg("evidence-dir", "");
	if (evidenceDir) writeFileSync(path.join(evidenceDir, "table.md"), `${md}\n`);
	return {
		report: { delayMs, lossRate, seed, summary, joins: results },
		failures: results.flatMap((r, i) =>
			r.error ? [`join ${i + 1} never connected: ${r.error}`] : [],
		),
	};
}
