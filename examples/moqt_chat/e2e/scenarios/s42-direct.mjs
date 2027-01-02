// S42 direct: three browsers in one room talk over direct (WebRTC) links,
// the hub carries chat, signalling and the voice kept as the fallback.
// Everyone has the (fake) microphone on, user1 also camera and screen.
//   A -- every pair's path badge turns to "direct" within --direct-max-ms:
//        voice between all, camera and screen from user1;
//   V -- over --soak-ms (default 20 s) the direct voice gates hold on all
//        six directions (directMedia.mjs's DIRECT_VOICE_GATES);
//   H -- once both viewers see user1 directly, user1 encodes no video frame
//        for the hub (5 s window);
//   J -- user4 joins: user1's camera and screen are drawn on its page
//        within --first-video-ms (default 2 s) of its session being
//        connected (first from the hub, which user1 feeds again), and its
//        links then turn direct too, which stops the hub's video again;
//   C -- chat round-trips, no page error.
//
//   just e2e-stability s42-direct

import {
	directOptions,
	directVoiceFailures,
	hubEncodes,
	linkReport,
	peerPath,
	rtcStats,
	rtcVoiceBetween,
	startCamera,
	startScreen,
	waitDrawn,
	waitPath,
} from "../lib/directMedia.mjs";
import { sawChat, sendChat } from "../lib/nostrE2e.mjs";
import { closeClient, joinStabilityClient } from "../lib/stabilityClient.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// What `viewer` should get directly from `peer`.
const kindsFrom = (peer) =>
	peer === "user1" ? ["voice", "camera", "screen"] : ["voice"];

// Gate A: how long each page took to name every peer's path direct.
async function allDirect(clients, maxMs, failures) {
	const ms = {};
	for (const c of clients)
		for (const p of clients) {
			if (p === c) continue;
			const key = `${c.tag}<-${p.tag}`;
			ms[key] = await waitPath(c, p.tag, "direct", kindsFrom(p.tag), maxMs);
			if (ms[key] === null)
				failures.push(
					`gate A: ${key} not direct within ${maxMs} ms: ${JSON.stringify(await peerPath(c, p.tag))}`,
				);
		}
	return ms;
}

// Gate V: the direct links' voice over the next soakMs.
async function voiceSoak(clients, soakMs, failures) {
	const before = await Promise.all(clients.map(rtcStats));
	await sleep(soakMs);
	const after = await Promise.all(clients.map(rtcStats));
	return Object.fromEntries(
		clients.map((c, i) => {
			const rows = rtcVoiceBetween(before[i], after[i]);
			for (const f of directVoiceFailures(
				c.tag,
				rows,
				clients.length - 1,
				soakMs / 1000,
			))
				failures.push(`gate V: ${f}`);
			return [c.tag, rows];
		}),
	);
}

// Gate H: nothing encoded for the hub while every viewer watches directly.
async function hubIdle(sharer, failures, when) {
	const frames = await hubEncodes(sharer, 5000);
	if (frames > 0)
		failures.push(`gate H: ${frames} frames encoded for the hub ${when}`);
	return frames;
}

// Gate J: the newcomer's first pictures.
async function firstVideo(c, maxMs, failures) {
	const ms = {};
	for (const kind of ["camera", "screen"]) {
		const at = await waitDrawn(c, "user1", kind, 0, 15000);
		ms[kind] = at && at - c.joinedAt;
		if (ms[kind] === null || ms[kind] > maxMs)
			failures.push(
				`gate J: user1's ${kind} on ${c.tag} after ${ms[kind]} ms, limit ${maxMs}`,
			);
	}
	return ms;
}

export async function run({ pageUrl, serverUrl, server, arg, log }) {
	const directMaxMs = Number(arg("direct-max-ms", "20000"));
	const soakMs = Number(arg("soak-ms", "20000"));
	const firstVideoMs = Number(arg("first-video-ms", "2000"));
	const failures = [];
	const report = {};
	const clients = [];
	const join = async (tag) => {
		log(`joining ${tag}`);
		const c = await joinStabilityClient(
			directOptions({
				pageUrl,
				serverUrl,
				certHash: server.certHash,
				participantId: tag,
			}),
		);
		clients.push(c);
		return c;
	};
	try {
		const user1 = await join("user1");
		await join("user2");
		await join("user3");
		log("user1 turns its camera on and shares its screen");
		await startCamera(user1);
		await startScreen(user1);
		report.directMs = await allDirect(clients, directMaxMs, failures);
		await sleep(1000); // the hub's encoder winds down
		report.hubFrames = await hubIdle(user1, failures, "with 3 in the room");
		log(`voice soak: ${soakMs} ms`);
		report.voice = await voiceSoak(clients, soakMs, failures);

		const user4 = await join("user4");
		report.firstVideoMs = await firstVideo(user4, firstVideoMs, failures);
		report.directMs4 = await allDirect(clients, directMaxMs, failures);
		await sleep(1000);
		report.hubFrames4 = await hubIdle(user1, failures, "with 4 in the room");

		await sendChat(user4, "s42:user4");
		report.links = await linkReport(clients);
		for (const c of clients) {
			if (!(await sawChat(c, "s42:user4", 10000)))
				failures.push(`gate C: ${c.tag} never got user4's message`);
			for (const e of c.errors) failures.push(`${c.tag} page error: ${e}`);
		}
	} finally {
		for (const c of clients) await closeClient(c);
	}
	return { report, failures };
}
