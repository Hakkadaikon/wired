// S43 direct-loss: the direct link dies mid-call while the hub stays up.
// Both browsers' candidates are rewritten to lib/udpProxy.mjs's
// startPeerRelay, which then drops everything for --outage-ms (default
// 12 s). user1 sends voice, camera and screen, user2 voice. Nobody
// touches the page:
//   G -- each page hears the other again within --audio-gap-ms (default
//        300 ms): the longest stretch without audible voice around the
//        outage, over both paths (voiceHeardAt, longestGap);
//   V -- user2 draws user1's camera and screen again within
//        --video-back-ms (default 3 s) of the outage, and the badges say
//        "hub";
//   R -- after the outage every path returns to direct within
//        --return-ms (default 60 s), and the return makes no audio gap
//        over the same limit either;
//   E -- no page error.
// The gates are in milliseconds: on a machine without idle cores they
// measure its scheduler (report.hubOnlyAudioGapMs is the hub's voice alone).
// --video=0 leaves camera and screen out, which takes most of the load.
//
//   just e2e-stability s43-direct-loss [--video=0]

import {
	directOptions,
	drawnAt,
	linkReport,
	longestGap,
	peerPath,
	startCamera,
	startScreen,
	voiceHeardAt,
	waitPath,
} from "../lib/directMedia.mjs";
import { closeClient, joinStabilityClient } from "../lib/stabilityClient.mjs";
import { startPeerRelay } from "../lib/udpProxy.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const pairsOf = (video) => [
	["user1", "user2", ["voice"]],
	["user2", "user1", ["voice", ...video]],
];

// ms per direction until the viewer's badge says so, or a failure.
async function pathsTurn({ byTag, video, failures }, path, maxMs, gate) {
	const out = {};
	for (const [viewer, peer, kinds] of pairsOf(video)) {
		const key = `${viewer}<-${peer}`;
		out[key] = await waitPath(
			byTag[viewer],
			peer,
			path,
			path === "direct" ? kinds : [],
			maxMs,
		);
		if (out[key] === null)
			failures.push(
				`gate ${gate}: ${key} not on the ${path} path within ${maxMs} ms: ${JSON.stringify(await peerPath(byTag[viewer], peer))}`,
			);
	}
	return out;
}

// Gate G over [from, to] on every page.
async function audioGaps(clients, from, to, maxMs, when, failures) {
	const out = {};
	for (const c of clients) {
		out[c.tag] = longestGap(await voiceHeardAt(c), from, to);
		if (out[c.tag] > maxMs)
			failures.push(
				`gate G: ${c.tag} heard nothing for ${out[c.tag]} ms ${when}, limit ${maxMs}`,
			);
	}
	return out;
}

export async function run({ pageUrl, serverUrl, server, arg, log }) {
	const outageMs = Number(arg("outage-ms", "12000"));
	const audioGapMs = Number(arg("audio-gap-ms", "300"));
	const videoBackMs = Number(arg("video-back-ms", "3000"));
	const video = arg("video", "1") === "0" ? [] : ["camera", "screen"];
	const returnMs = Number(arg("return-ms", "60000"));
	const failures = [];
	const report = {};
	const clients = [];
	const relay = await startPeerRelay();
	try {
		for (const tag of ["user1", "user2"]) {
			log(`joining ${tag}`);
			clients.push(
				await joinStabilityClient(
					directOptions(
						{
							pageUrl,
							serverUrl,
							certHash: server.certHash,
							participantId: tag,
						},
						relay,
					),
				),
			);
		}
		const [user1, user2] = clients;
		const call = { byTag: { user1, user2 }, video, failures };
		if (video.length > 0) {
			await startCamera(user1);
			await startScreen(user1);
		}
		report.directMs = await pathsTurn(call, "direct", 20000, "R");
		await sleep(5000);

		log(`the direct path drops everything for ${outageMs} ms`);
		const t0 = Date.now();
		relay.outage(outageMs);
		report.hubMs = await pathsTurn(call, "hub", 5000, "V");
		await sleep(6000 - (Date.now() - t0));
		report.audioGapMs = await audioGaps(
			clients,
			t0 - 500,
			t0 + 6000,
			audioGapMs,
			"at the outage",
			failures,
		);
		report.videoGapMs = {};
		for (const kind of video) {
			const gap = longestGap(
				await drawnAt(user2, "user1", kind, t0 - 500),
				t0 - 500,
				t0 + 6000,
			);
			report.videoGapMs[kind] = gap;
			if (gap > videoBackMs)
				failures.push(
					`gate V: user2 drew nothing of user1's ${kind} for ${gap} ms, limit ${videoBackMs}`,
				);
		}

		log("waiting for the links to come back");
		await sleep(Math.max(0, t0 + outageMs - Date.now()));
		const back = Date.now();
		// What the hub's voice alone does on this machine: to read the gated
		// gaps against, not a gate.
		report.hubOnlyAudioGapMs = {};
		for (const c of clients)
			report.hubOnlyAudioGapMs[c.tag] = longestGap(
				await voiceHeardAt(c),
				t0 + Math.min(4000, outageMs / 2),
				back - 500,
			);
		report.returnMs = await pathsTurn(call, "direct", returnMs, "R");
		await sleep(3000);
		report.returnAudioGapMs = await audioGaps(
			clients,
			back,
			Date.now() - 500,
			audioGapMs,
			"on the way back",
			failures,
		);
		report.relay = relay.stats;
		report.links = await linkReport(clients);
		for (const c of clients)
			for (const e of c.errors) failures.push(`${c.tag} page error: ${e}`);
	} finally {
		for (const c of clients) await closeClient(c);
		await relay.close();
	}
	return { report, failures };
}
