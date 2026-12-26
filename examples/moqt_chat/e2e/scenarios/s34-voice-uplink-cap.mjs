// S34 voice on a capped uplink: does user1's voice reach user2 while
// user1's camera fills an uplink narrower than its bitrate? user1 sends
// camera + mic through a bottleneck on its uplink (flow 0, client->hub);
// after a settle, a window counts user2's received voice frames per
// second against user1's sends, and samples user1's WebTransport
// getStats(), camera bitrate target and stream resets once a second. user1
// also sends chat messages, each 2 s after the one before it showed or was
// given up; chatMs is how long each took to show on user2's page, null for
// one not shown within 5 s. chat's percentiles count those as 5000 ms, and
// chatLost is their number (not part of the verdict).
//
// Verdict: PASS when user2 gets >= 90 % of user1's voice frames sent in
// the window AND user1's camera target ends <= cap - 60 kbps (room left
// for voice).
//
//   just e2e-stability s34-voice-uplink-cap
//   just e2e-stability s34-voice-uplink-cap --cap-bps=300000 --queue-ms=100
// The default cap is 300 kbps: the fake camera encodes only ~450 kbps, so
// 800 kbps never congests.

import { E2E_PORT } from "../lib/args.mjs";
import { sawChat, sendChat } from "../lib/nostrE2e.mjs";
import {
	clientMetrics,
	closeClient,
	joinStabilityClient,
} from "../lib/stabilityClient.mjs";
import { startUdpProxy } from "../lib/udpProxy.mjs";
import { percentileStats, windowDelivery } from "../lib/voiceMetrics.mjs";

const PROXY_BASE = 25533;
// The default room's creator joins through flow 0: the hub's --public-url.
export const publicUrl = `https://127.0.0.1:${PROXY_BASE}`;
const TAGS = ["user1", "user2"];
const VOICE_KBPS = 60;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Every non-lobby WebTransport, then one sample a second of the newest:
// getStats() raw plus a copy of the video counters at that moment.
const STATS_SCRIPT = `window.__wiredCameraTap = [];
window.__wiredVideoSendTap = [];
window.__wiredVideoCounters = {};
window.__wtAll = [];
window.__wtStats = [];
const InstrumentedWT = window.WebTransport;
window.WebTransport = class extends InstrumentedWT {
  constructor(...args) {
    super(...args);
    if (!String(args[0] ?? "").includes("?lobby=1")) window.__wtAll.push(this);
  }
};
setInterval(async () => {
  const wt = window.__wtAll.at(-1);
  const x = { t: Date.now(), counters: { ...window.__wiredVideoCounters } };
  window.__wtStats.push(x);
  try {
    // Chrome 155 has no WebTransport.prototype.getStats: the error says so.
    x.stats = JSON.parse(JSON.stringify(await wt.getStats()));
  } catch (e) {
    x.error = String(e);
  }
}, 1000);`;

async function join(pageUrl, server, proxy, i) {
	const c = await joinStabilityClient({
		pageUrl,
		serverUrl: `https://127.0.0.1:${proxy.port(i)}/`,
		certHash: server.certHash,
		participantId: TAGS[i],
		initScripts: [STATS_SCRIPT],
	});
	// The camera toggle sits in the rail's Settings drawer (s22-camera).
	await c.page.setViewport({ width: 1280, height: 800 });
	await c.page.evaluate(() => {
		const d = document.querySelector('[data-testid="settings"]');
		if (d) d.open = true;
	});
	return c;
}

const pick = (s, keys) =>
	Object.fromEntries(
		keys.filter((k) => s?.[k] !== undefined).map((k) => [k, s[k]]),
	);
const STAT_KEYS = [
	"smoothedRtt",
	"minRtt",
	"rttVariation",
	"estimatedSendRate",
];

// Per-sample rows: the RTT/rate fields, every datagrams.* field, and the
// camera target / reset counters at that second.
const statRows = (samples, t0) =>
	samples.map((x) => ({
		s: Math.round((x.t - t0) / 1000),
		...pick(x.stats, STAT_KEYS),
		datagrams: x.stats?.datagrams,
		cameraTarget: x.counters?.["camera.bitrate.hi"],
		cameraSendResets: countOf(x.counters, "camera.sendReset."),
		error: x.error,
	}));

const countOf = (c, prefix) =>
	Object.entries(c ?? {})
		.filter(([k]) => k.startsWith(prefix))
		.reduce((n, [, v]) => n + v, 0);

function proxyPerSec(snaps) {
	return snaps.slice(1).map((b, i) => {
		const a = snaps[i];
		return {
			upKbps: Math.round(((b[0].upBytes - a[0].upBytes) * 8) / 1000),
			upQueueDrops: b[0].up.drops - a[0].up.drops,
			maxQueueMs: Math.round(b[0].up.maxQueueMs),
		};
	});
}

const CHAT_LOST_MS = 5000;

/** user1's chat messages until `end`, each 2 s after the one before it was
 * settled: ms from the send to the text on user2's page, null for one not
 * shown within CHAT_LOST_MS. */
async function chatDelays(clients, end) {
	const out = [];
	while (Date.now() < end) {
		const text = `s34 chat ${out.length}.`;
		const t = Date.now();
		await sendChat(clients[0], text);
		const seen = await sawChat(clients[1], text, CHAT_LOST_MS);
		out.push(seen ? Date.now() - t : null);
		await sleep(2000);
	}
	return out;
}

async function window_(clients, proxy, ms) {
	const snaps = [proxy.stats()];
	const t0 = Date.now();
	const chat = chatDelays(clients, t0 + ms);
	while (Date.now() - t0 < ms) {
		await sleep(1000);
		snaps.push(proxy.stats());
	}
	const t1 = Date.now();
	await sleep(1000); // late voice arrivals still count in the ratio
	const [m1, m2] = [
		await clientMetrics(clients[0]),
		await clientMetrics(clients[1]),
	];
	const [u1, u2] = await Promise.all(
		clients.map((c) =>
			c.page.evaluate(() => ({
				stats: window.__wtStats,
				counters: window.__wiredVideoCounters,
			})),
		),
	);
	const chatMs = await chat;
	return { t0, t1, m1, m2, u1, u2, chatMs, proxy: proxyPerSec(snaps) };
}

function summarize(w, capBps, settleMs) {
	const voice = windowDelivery(
		w.m1.voiceTapEvents.filter((e) => e.dir === "send"),
		w.m2.voiceTapEvents.filter((e) => e.dir === "recv"),
		w.t0,
		w.t1,
	);
	const inWin = w.u1.stats.filter((x) => x.t >= w.t0 - settleMs);
	// shortcut: no videoSet means the target never moved off its initial
	// screenBitrate(), which is >= 1 Mbps (screenSharePipeline MIN_BITRATE).
	const target = w.u1.counters["camera.bitrate.hi"] ?? 1_000_000;
	const pass =
		voice.ratio !== null &&
		voice.ratio >= 0.9 &&
		target <= capBps - VOICE_KBPS * 1000;
	return {
		verdict: pass ? "PASS" : "FAIL",
		voice,
		chatMs: w.chatMs,
		chat: percentileStats(w.chatMs.map((v) => v ?? CHAT_LOST_MS)),
		chatLost: w.chatMs.filter((v) => v === null).length,
		cameraTargetEnd: target,
		cameraTargetSet: "camera.bitrate.hi" in w.u1.counters,
		senderCounters: w.u1.counters,
		viewerCounters: w.u2.counters,
		statsRawFirst: w.u1.stats[0] ?? null,
		stats: statRows(inWin, w.t0),
		proxy: w.proxy,
	};
}

export async function run({ pageUrl, server, arg, log }) {
	const capBps = Number(arg("cap-bps", "300000"));
	// 100 ms of queue: s32's cap-q100 profile.
	const queueMs = Number(arg("queue-ms", "100"));
	const settleMs = Number(arg("settle-ms", "10000"));
	const ms = Number(arg("window-ms", "30000"));
	const proxy = await startUdpProxy({
		listenBase: PROXY_BASE,
		upstreamPort: E2E_PORT,
		flowCount: TAGS.length,
		profile: { shape: [{ up: { rateBps: capBps, queueMs } }] },
	});
	const clients = [];
	try {
		for (let i = 0; i < TAGS.length; i++)
			clients.push(await join(pageUrl, server, proxy, i));
		await clients[0].page.click('[data-testid="camera-toggle"]');
		await clients[1].page.waitForFunction(
			() => (window.__wiredCameraTap ?? []).length > 0,
			{ timeout: 30000 },
		);
		log(`camera live; settling ${settleMs} ms, measuring ${ms} ms`);
		await sleep(settleMs);
		const r = summarize(await window_(clients, proxy, ms), capBps, settleMs);
		const failures = [];
		if (r.voice.sent === 0)
			failures.push("user1 sent no voice frame in the window");
		if (r.verdict === "FAIL")
			failures.push(
				`verdict FAIL: voice ${r.voice.received}/${r.voice.sent}, camera target ${r.cameraTargetEnd} bps vs cap ${capBps}`,
			);
		log(
			`voice ${r.voice.received}/${r.voice.sent} (${((r.voice.ratio ?? 0) * 100).toFixed(1)} %), camera target ${r.cameraTargetEnd}, verdict ${r.verdict}`,
		);
		return {
			report: { capBps, queueMs, settleMs, windowMs: ms, ...r },
			failures,
		};
	} finally {
		for (const c of clients) await closeClient(c);
		proxy.close();
	}
}
