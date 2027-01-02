// S44 direct-blocked: no pair of addresses works between the browsers
// (every candidate points at a relay that forwards nothing), so the call
// runs over the hub: user1 over WebTransport, user2 with a dead QUIC path
// too, so its "Auto" falls back to QMux over WebSocket (as s39).
//   P -- for --hold-ms (default 25 s, past the first link attempts) no
//        badge ever says "direct"; each names its own transport;
//   V -- the voice gates of a clean network hold on both (voiceGates.mjs);
//   M -- user2 draws user1's camera and screen, and goes on doing so: no
//        gap over 3 s while the links are tried;
//   C -- chat round-trips, no page error.
// --video=0 leaves camera and screen out (and gate M): on a machine without
// idle cores, gate V otherwise measures the video encoders' load.
//
//   just e2e-stability s44-direct-blocked [--video=0]

import { E2E_PORT } from "../lib/args.mjs";
import {
	directOptions,
	drawnAt,
	longestGap,
	peerPath,
	startCamera,
	startScreen,
	waitDrawn,
} from "../lib/directMedia.mjs";
import { sawChat, sendChat } from "../lib/nostrE2e.mjs";
import { makeQmuxLeaf } from "../lib/qmuxLeaf.mjs";
import {
	clientMetrics,
	closeClient,
	joinStabilityClient,
	transportInUse,
	waitFirstDecode,
} from "../lib/stabilityClient.mjs";
import { startPeerRelay } from "../lib/udpProxy.mjs";
import { evaluateVoiceGates } from "../lib/voiceGates.mjs";
import { summarizeVoiceTrace } from "../lib/voiceMetrics.mjs";

const leaf = makeQmuxLeaf("s44");
// UDP-dead, as s39: only the hub's QMux TCP listener is there.
const FALLBACK_PORT = E2E_PORT + 2;
export const serverArgs = [
	...["--qmux-port", String(FALLBACK_PORT)],
	...leaf.serverArgs,
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Gate P: both badges, every 250 ms for holdMs.
async function watchPaths(user1, user2, holdMs, failures) {
	const seen = { user1: new Set(), user2: new Set() };
	const end = Date.now() + holdMs;
	while (Date.now() < end) {
		for (const [c, peer] of [
			[user1, "user2"],
			[user2, "user1"],
		]) {
			const p = await peerPath(c, peer);
			seen[c.tag].add(p ? `${p.path}: ${p.label}` : "no badge");
		}
		await sleep(250);
	}
	const want = {
		user1: "hub: Through the server (WebTransport)",
		user2: "hub: Through the server (QMux over WebSocket)",
	};
	for (const [tag, set] of Object.entries(seen))
		if (set.size !== 1 || !set.has(want[tag]))
			failures.push(`gate P: ${tag}'s badge: ${[...set].join("; ")}`);
	return { user1: [...seen.user1], user2: [...seen.user2] };
}

async function voiceGates(clients, failures) {
	const taps = {};
	for (const c of clients)
		taps[c.tag] = (await clientMetrics(c))?.voiceTapEvents ?? [];
	const trace = summarizeVoiceTrace(taps);
	for (const c of clients)
		if (Object.keys(trace[c.tag].perSender).length !== 1)
			failures.push(`gate V: ${c.tag} received no voice`);
	for (const f of evaluateVoiceGates(trace)) failures.push(`gate V: ${f}`);
	return trace;
}

export async function run({ pageUrl, serverUrl, server, arg, log }) {
	const holdMs = Number(arg("hold-ms", "25000"));
	const video = arg("video", "1") === "0" ? [] : ["camera", "screen"];
	const failures = [];
	const report = {};
	const clients = [];
	const relay = await startPeerRelay();
	relay.outage(Number.POSITIVE_INFINITY);
	const opts = (tag, extra) =>
		directOptions(
			{
				pageUrl,
				serverUrl,
				certHash: server.certHash,
				participantId: tag,
				...extra,
			},
			relay,
		);
	try {
		log("user1 joins over WebTransport");
		const user1 = await joinStabilityClient(
			opts("user1", { transport: "quic" }),
		);
		clients.push(user1);
		log("user2 joins on Auto with its QUIC path dead");
		const user2 = await joinStabilityClient(
			opts("user2", {
				serverUrl: `https://localhost:${FALLBACK_PORT}/`,
				transport: "auto",
				chromeArgs: [leaf.spkiFlag],
			}),
		);
		clients.push(user2);
		report.transports = {
			user1: await transportInUse(user1),
			user2: await transportInUse(user2),
		};
		if (video.length > 0) {
			await startCamera(user1);
			await startScreen(user1);
		}
		for (const c of clients) await waitFirstDecode(c);
		for (const kind of video)
			if ((await waitDrawn(user2, "user1", kind, 0, 15000)) === null)
				failures.push(`gate M: user2 never drew user1's ${kind}`);

		log(`holding for ${holdMs} ms`);
		const t0 = Date.now();
		report.paths = await watchPaths(user1, user2, holdMs, failures);
		const t1 = Date.now();
		report.videoGapMs = {};
		for (const kind of video) {
			const gap = longestGap(await drawnAt(user2, "user1", kind, t0), t0, t1);
			report.videoGapMs[kind] = gap;
			if (gap > 3000)
				failures.push(`gate M: user1's ${kind} stood still for ${gap} ms`);
		}
		report.voice = await voiceGates(clients, failures);
		report.relay = relay.stats;
		if (relay.stats.dropped === 0)
			failures.push("no link was ever tried: the scenario proves nothing");

		for (const [from, to] of [
			[user1, user2],
			[user2, user1],
		]) {
			await sendChat(from, `s44:${from.tag}`);
			if (!(await sawChat(to, `s44:${from.tag}`, 10000)))
				failures.push(`gate C: ${to.tag} never got ${from.tag}'s message`);
		}
		for (const c of clients)
			for (const e of c.errors) failures.push(`${c.tag} page error: ${e}`);
	} finally {
		for (const c of clients) await closeClient(c);
		await relay.close();
	}
	return { report, failures };
}
