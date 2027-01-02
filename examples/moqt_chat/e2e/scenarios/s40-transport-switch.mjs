// S40 transport-switch: the in-call transport selector on a LIVE hub (the
// user feature; a draining hub's GOAWAY naming itself is not a valid
// scenario — a going-away hub accepts no new sessions on any transport).
// user1 is signed in (Nostr key 9, the room's creator), so the hub hands
// its participant id to the same-key session (server.md 5.1) and the
// make-before-break switch (transportSwitch.ts, useMoqtChat switchSession)
// is seamless; user2 is a keyless guest. Phases and gates:
//   K (keyed): user1 switches WebTransport -> QMux over WebSocket, then
//      back, with voice and a two-way chat pump running.
//      A -- "In use" changes to QMux and back, each within 15 s;
//      B -- zero lost and zero duplicated pumped messages, both directions;
//      V -- the full voice gates (voiceGates.mjs defaults: frame loss
//           <= 0.5%, inter-arrival p99 <= 100 ms, plc == 0) hold over the
//           join..switch-back window; the measured decode-silent gap and
//           inter-arrival stats are reported only, not gated;
//      L -- user2 never sees user1 leave: user1's tile is polled every
//           50 ms and never disappears, and the hub logs no
//           "moqt room: leave" in the window.
//   G (guest): user2 switches WebTransport -> QMux. A guest cannot hand its
//      id over, so a brief leave/rejoin is allowed; gates: the switch
//      completes, chat round-trips afterwards, and user2 keeps its
//      participant id (its tile is back on user1's page).
//   D (--direct=1): the same with the browsers' direct (WebRTC) links up,
//      which a transport switch must not touch: voice is then theirs, so
//      gate V is directMedia.mjs's over the keyed window on the one
//      connection each page has, both badges say "direct" after the
//      switches, and the guest's rejoin gets direct links again.
// Cert trust as s38 (lib/qmuxLeaf.mjs): the wss:// dial cannot pin by
// hash, so both Chromes trust the leaf's SPKI. Camera/screen tiles are not
// exercised (no fake video pipeline here): tile continuity is covered by
// the participant tile only.
//
//   bash examples/moqt_chat/e2e/run-stability.sh s40-transport-switch [--direct=1]

import { readFileSync } from "node:fs";
import { E2E_PORT } from "../lib/args.mjs";
import {
	directOptions,
	directVoiceFailures,
	peerPath,
	rtcStats,
	rtcVoiceBetween,
	waitPath,
} from "../lib/directMedia.mjs";
import { sawChat, sendChat } from "../lib/nostrE2e.mjs";
import { makeQmuxLeaf } from "../lib/qmuxLeaf.mjs";
import { hubLog, hubLogMark } from "../lib/roomsE2e.mjs";
import {
	clientMetrics,
	closeClient,
	joinStabilityClient,
	transportInUse,
	waitFirstDecode,
} from "../lib/stabilityClient.mjs";
import { evaluateVoiceGates } from "../lib/voiceGates.mjs";
import { summarizeVoiceTrace } from "../lib/voiceMetrics.mjs";

const leaf = makeQmuxLeaf("s40");
export const serverArgs = [
	...["--qmux-port", String(E2E_PORT)],
	...leaf.serverArgs,
];

const SWITCH_MAX_MS = 15000;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Numbered chat from both sides, sender-tagged ids: "s40:<tag>:<n>". A send
// the page could not take (input gone mid-switch) is recorded, not sent.
function startChatPump(clients) {
	const sent = Object.fromEntries(clients.map((c) => [c.tag, []]));
	const sendErrors = [];
	let stop = false;
	let n = 0;
	const loop = (async () => {
		while (!stop) {
			n++;
			for (const c of clients) {
				const id = `s40:${c.tag}:${n}`;
				try {
					await sendChat(c, id);
					sent[c.tag].push(id);
				} catch (err) {
					sendErrors.push(`${id}: ${err?.message ?? err}`);
				}
			}
			await sleep(350);
		}
	})();
	return {
		sent,
		sendErrors,
		stop: async () => {
			stop = true;
			await loop;
		},
	};
}

// Occurrences of id in text, id-boundary-safe: "s40:user1:1" must not count
// inside "s40:user1:10" (same boundary rule as chatLossVerdict.mjs).
function countId(text, id) {
	let n = 0;
	for (let at = text.indexOf(id); at >= 0; at = text.indexOf(id, at + 1)) {
		const after = text[at + id.length];
		if (after === undefined || !/[0-9]/.test(after)) n++;
	}
	return n;
}

const messagesText = (c) =>
	c.page.evaluate(
		() => document.querySelector('[data-testid="messages"]')?.textContent ?? "",
	);

// Gate B over the pumped ids: dup = an id twice in one page's messages;
// loss = an id the sender's own page shows but the receiver's never does.
function chatVerdict(ids, texts, failures) {
	for (const [sender, list] of Object.entries(ids)) {
		const receiver = sender === "user1" ? "user2" : "user1";
		for (const id of list) {
			for (const tag of [sender, receiver])
				if (countId(texts[tag], id) > 1)
					failures.push(`gate B: ${id} duplicated on ${tag}'s page`);
			if (countId(texts[sender], id) >= 1 && countId(texts[receiver], id) === 0)
				failures.push(`gate B: ${id} lost (never shown on ${receiver})`);
		}
	}
}

// Drives the in-call selector (room Settings): open the details, pick the
// mode (React's onChange fires on the dispatched change event), then wait
// for the "In use" line to name the transport. True on arrival.
async function selectTransport(c, mode) {
	await c.page.$eval('details[data-testid="settings"]', (d) => {
		d.open = true;
	});
	await c.page.select(
		'details[data-testid="settings"] select[data-testid="transport"]',
		mode,
	);
}

function waitTransport(c, name, timeoutMs = SWITCH_MAX_MS) {
	return c.page
		.waitForFunction(
			(n) =>
				document
					.querySelector('[data-testid="transport-in-use"]')
					?.textContent?.includes(`In use: ${n}`),
			{ timeout: timeoutMs },
			name,
		)
		.then(() => true)
		.catch(() => false);
}

// Gate L's tile side: poll watched's tile on page every 50 ms; any miss is
// a visible leave. Started before the switches, read after.
async function watchTile(c, watched) {
	await c.page.evaluate((sel) => {
		window.__tileMisses = 0;
		window.__tileChecks = 0;
		window.__tileWatch = setInterval(() => {
			window.__tileChecks++;
			if (!document.querySelector(sel)) window.__tileMisses++;
		}, 50);
	}, `[data-testid="quality-${watched}"]`);
}

const readTileWatch = (c) =>
	c.page.evaluate(() => {
		clearInterval(window.__tileWatch);
		return { checks: window.__tileChecks, misses: window.__tileMisses };
	});

const leaveLines = (since) =>
	(
		readFileSync(hubLog.path, "utf8")
			.slice(since)
			.match(/moqt room: leave/g) ?? []
	).length;

// The longest run of seconds with no decoded audio frame, measured over the
// 1 s decode timeline between the first active second and the last.
function maxSilentSeconds(timeline) {
	let run = 0;
	let max = 0;
	let active = false;
	for (let i = 1; i < timeline.length; i++) {
		const d = timeline[i] - timeline[i - 1];
		if (d > 0) {
			active = true;
			run = 0;
		} else if (active) {
			run++;
			if (run > max) max = run;
		}
	}
	return max;
}

// Phase K: user1's keyed round trip WT -> QMux -> WT under the pump.
async function keyedSwitches(user1, report, failures) {
	for (const [leg, mode, name] of [
		["toQmux", "qmux", "QMux over WebSocket"],
		["backToQuic", "quic", "WebTransport"],
	]) {
		const t0 = Date.now();
		await selectTransport(user1, mode);
		const ok = await waitTransport(user1, name);
		report.keyed[leg] = {
			ms: Date.now() - t0,
			inUse: await transportInUse(user1),
		};
		if (!ok)
			failures.push(
				`gate A: user1 not on ${name} within ${SWITCH_MAX_MS}ms (${report.keyed[leg].inUse})`,
			);
		await sleep(2000); // the pump and voice run on the new session a while
	}
}

// Phase K's verdicts: voice gates over the keyed window, tile watch, hub
// leave counter.
async function keyedVerdicts(clients, mark, report, failures) {
	const [user1, user2] = clients;
	const taps = {};
	const timelines = {};
	for (const c of clients) {
		const m = await clientMetrics(c);
		taps[c.tag] = m?.voiceTapEvents ?? [];
		timelines[c.tag] = m?.decodeTimeline ?? [];
	}
	const trace = summarizeVoiceTrace(taps);
	// With the direct links up the hub's voice is only the fallback.
	report.keyed.voiceGateFailures = report.direct
		? []
		: evaluateVoiceGates(trace);
	for (const f of report.keyed.voiceGateFailures) failures.push(`gate V: ${f}`);
	report.keyed.maxSilentSeconds = Object.fromEntries(
		Object.entries(timelines).map(([t, tl]) => [t, maxSilentSeconds(tl)]),
	);
	report.keyed.interArrival = Object.fromEntries(
		Object.entries(trace ?? {}).map(([page, d]) => [
			page,
			Object.fromEntries(
				Object.entries(d.perSender ?? {}).map(([src, s]) => [
					src,
					{ interArrivalMs: s.interArrivalMs, loss: s.loss, plc: s.plcCount },
				]),
			),
		]),
	);
	report.keyed.tileWatch = await readTileWatch(user2);
	if (report.keyed.tileWatch.misses > 0)
		failures.push(
			`gate L: user1's tile vanished from user2's page ` +
				`(${report.keyed.tileWatch.misses}/${report.keyed.tileWatch.checks} polls)`,
		);
	report.keyed.hubLeaves = leaveLines(mark);
	if (report.keyed.hubLeaves > 0)
		failures.push(
			`gate L: the hub logged ${report.keyed.hubLeaves} leave(s) during the keyed switches`,
		);
	if (await user1.page.$('[data-testid="quality-user2"]')) return;
	failures.push("gate L: user2's tile is gone from user1's page");
}

// Phase D: both pages on the direct path with all of their voice.
async function bothDirect(clients, when, failures) {
	const ms = {};
	for (const [c, peer] of [
		[clients[0], "user2"],
		[clients[1], "user1"],
	]) {
		ms[c.tag] = await waitPath(c, peer, "direct", ["voice"], 20000);
		if (ms[c.tag] === null)
			failures.push(
				`gate D: ${c.tag} not direct ${when}: ${JSON.stringify(await peerPath(c, peer))}`,
			);
	}
	return ms;
}

// Starts phase D; the returned function judges it after the keyed switches.
async function directWindow(clients, report, failures) {
	report.direct = { before: await bothDirect(clients, "at first", failures) };
	const t0 = Date.now();
	const before = await Promise.all(clients.map(rtcStats));
	return async () => {
		const after = await Promise.all(clients.map(rtcStats));
		const seconds = (Date.now() - t0) / 1000;
		for (const [i, c] of clients.entries()) {
			const rows = rtcVoiceBetween(before[i], after[i]);
			report.direct[c.tag] = rows;
			for (const f of directVoiceFailures(c.tag, rows, 1, seconds))
				failures.push(`gate V: ${f}`);
			const p = await peerPath(c, i === 0 ? "user2" : "user1");
			if (p?.path !== "direct")
				failures.push(`gate D: ${c.tag} after the switches: ${p?.label}`);
		}
	};
}

// Phase G: the guest's switch (leave/rejoin allowed; the id must survive).
async function guestSwitch(clients, report, failures) {
	const [user1, user2] = clients;
	const mark = hubLogMark();
	const t0 = Date.now();
	await selectTransport(user2, "qmux");
	const ok = await waitTransport(user2, "QMux over WebSocket", 20000);
	report.guest = {
		ms: Date.now() - t0,
		inUse: await transportInUse(user2),
		hubLeaves: leaveLines(mark),
	};
	if (!ok) failures.push(`gate G: user2 not on QMux (${report.guest.inUse})`);
	const back = await user1.page
		.waitForSelector('[data-testid="quality-user2"]', { timeout: 10000 })
		.catch(() => null);
	if (!back)
		failures.push(
			"gate G: user2's tile (same participant id) never came back on user1's page",
		);
	await safePair(clients, "afterguest", failures);
}

// One round trip both ways with fresh ids; failures instead of crashes.
async function safePair(clients, tag, failures) {
	const [user1, user2] = clients;
	const a = `s40:user1:${tag}`;
	const b = `s40:user2:${tag}`;
	for (const [c, id] of [
		[user1, a],
		[user2, b],
	]) {
		try {
			await sendChat(c, id);
		} catch (err) {
			failures.push(`${c.tag} could not send "${id}": ${err?.message ?? err}`);
		}
	}
	if (!(await sawChat(user2, a, 10000)))
		failures.push(`gate ${tag}: user2 never got user1's "${a}"`);
	if (!(await sawChat(user1, b, 10000)))
		failures.push(`gate ${tag}: user1 never got user2's "${b}"`);
}

export async function run({ pageUrl, serverUrl, server, arg, log }) {
	const withDirect = arg("direct", "0") === "1";
	const failures = [];
	// keyed: user1 = creator key 9 (NIP-98 token on every connect) — the
	// same-key handover path; user2 = keyless guest — the leave/rejoin path.
	const report = { keyed: {}, guest: {} };
	const clients = [];
	const opts = (tag) => {
		const o = {
			pageUrl,
			serverUrl,
			certHash: server.certHash,
			participantId: tag,
			transport: "quic",
			chromeArgs: [leaf.spkiFlag],
		};
		return withDirect ? directOptions(o) : o;
	};
	let pump;
	try {
		log("user1 (keyed creator) and user2 (guest) join over WebTransport");
		clients.push(await joinStabilityClient(opts("user1")));
		clients.push(await joinStabilityClient(opts("user2")));
		const [user1, user2] = clients;
		for (const c of clients) await waitFirstDecode(c);
		report.before = {
			user1: await transportInUse(user1),
			user2: await transportInUse(user2),
		};
		const judgeDirect =
			withDirect && (await directWindow(clients, report, failures));
		await watchTile(user2, "user1");
		const mark = hubLogMark();

		log("keyed: WT -> QMux -> WT under a two-way chat pump");
		pump = startChatPump(clients);
		await sleep(1500);
		await keyedSwitches(user1, report, failures);
		if (judgeDirect) await judgeDirect();
		await sleep(1000);
		await pump.stop();
		// The pump's last sends can still be in flight: a bounded wait for the
		// other side's last id before the snapshot (gate B stays the judge).
		for (const c of clients) {
			const other = clients.find((o) => o !== c);
			const last = pump.sent[other.tag].at(-1);
			if (last) await sawChat(c, last, 5000);
		}
		const texts = {};
		for (const c of clients) texts[c.tag] = await messagesText(c);
		report.pump = {
			sentCounts: Object.fromEntries(
				Object.entries(pump.sent).map(([t, l]) => [t, l.length]),
			),
			sendErrors: pump.sendErrors,
		};
		chatVerdict(pump.sent, texts, failures);
		await keyedVerdicts(clients, mark, report, failures);

		log("guest: user2 switches WT -> QMux (leave/rejoin allowed)");
		await guestSwitch(clients, report, failures);
		if (withDirect)
			report.direct.afterGuest = await bothDirect(
				clients,
				"after the guest's rejoin",
				failures,
			);

		for (const c of clients)
			for (const e of c.errors) failures.push(`${c.tag} page error: ${e}`);
	} finally {
		await pump?.stop().catch(() => {});
		for (const c of clients) await closeClient(c);
	}
	return { report, failures };
}
