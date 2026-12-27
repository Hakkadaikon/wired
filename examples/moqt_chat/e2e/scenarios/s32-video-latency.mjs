// S32 video latency: where does video delay come from? user1 shares a fake
// screen AND its (Chrome fake) camera; user2 watches both, through per-flow
// UDP proxies. For each network profile, fresh clients join, the share
// runs for --profile-ms, and the evidence gets one table row per track:
// send-to-render latency (screenTap.ts's send tap joined with the render
// tap on the wire seq), frames sent/rendered, freezes (render gaps over
// 500 / 1000 ms), sender/viewer stream resets, the hub's relay-counter
// deltas, and the proxy's throughput, bottleneck drops and queue delay.
// frames-<profile>.json beside the report has one row per sent frame,
// [track, variant, seq, sentAt, drawnAt] (Date.now(), null: not drawn by the
// end of the window).
//
// --attach-bytes=N: user1 also sends one N-byte attachment in the middle of
// the window; attachmentMs is how long it took to show on user2's page, null
// if it did not within the half window left. Name one profile with it: the
// next profile's joiners would load the attachment from the chat history.
//
// A measurement, not a gate: it passes when every profile produced its
// rows; it fails when the taps are broken (no frame sent, or frames
// rendered that join no send) so a broken tap cannot read as "no delay".
//
//   just e2e-stability s32-video-latency
//   just e2e-stability s32-video-latency --profile-ms=60000 --profiles=clean,loss1
//   just e2e-stability s32-video-latency --cap-bps=1500000   # skip the clean measure

import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { E2E_PORT } from "../lib/args.mjs";
import { pickPatternFile, sawChat, sendChat } from "../lib/nostrE2e.mjs";
import { hubLog } from "../lib/roomsE2e.mjs";
import {
	frameTimes,
	freezeStats,
	videoLatencyStats,
} from "../lib/screenMetrics.mjs";
import { FAKE_DISPLAY_MEDIA_SCRIPT } from "../lib/screenShareFake.mjs";
import {
	cameraOn,
	clientMetrics,
	closeClient,
	joinStabilityClient,
} from "../lib/stabilityClient.mjs";
import { startUdpProxy } from "../lib/udpProxy.mjs";
import { HUB_FIELDS, table } from "../lib/videoLatencyTable.mjs";
import { summarizeVoiceTrace } from "../lib/voiceMetrics.mjs";

const PROXY_BASE = 24533;
// The default room's creator joins through flow 0: the hub's --public-url.
export const publicUrl = `https://127.0.0.1:${PROXY_BASE}`;
// Fresh clients per profile, all in the run's default room, which must
// outlive the empty moment between two profiles.
export const serverArgs = [
	"--room-lifetime",
	"86400",
	"--room-empty-grace",
	"600",
];
const TAGS = ["user1", "user2"];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const TAP_SCRIPT = `window.__wiredCameraTap = [];
window.__wiredVideoSendTap = [];
window.__wiredVideoCounters = {};`;

// user1's uplink (flow 0, client->hub) capped at capRatio of what the clean
// profile measured; 100 / 500 ms of queue.
const PROFILES = [
	{ name: "clean", net: {} },
	{ name: "delay80", net: { jitterBaseMs: 80 } },
	{ name: "loss1", net: { lossRate: 0.01 } },
	{ name: "loss2-jitter40", net: { lossRate: 0.02, jitterSpreadMs: 40 } },
	{ name: "cap-q100", queueMs: 100 },
	{ name: "cap-q500", queueMs: 500 },
	// user2's downlink (flow 1, hub->client) capped: the hub's own queues.
	...[400, 600].map((kbps) => ({
		name: `down${kbps}`,
		extra: true,
		net: { shape: [{}, { down: { rateBps: kbps * 1000, queueMs: 300 } }] },
	})),
	// A short link queue: what waits, waits in the hub.
	{
		name: "down400-q50",
		extra: true,
		net: { shape: [{}, { down: { rateBps: 400000, queueMs: 50 } }] },
	},
	// RTT per leg x random loss per leg.
	...[50, 150].flatMap((rtt) =>
		[0, 2, 5, 10].map((pct) => ({
			name: `rtt${rtt}-loss${pct}`,
			extra: true,
			net: { jitterBaseMs: rtt / 2, lossRate: pct / 100 },
		})),
	),
];
// The extra profiles run only when --profiles names them.
const DEFAULT_PROFILES = PROFILES.filter((p) => !p.extra).map((p) => p.name);
const CAP_RATIO = 0.7;

const hubLog_ = () => (hubLog.path ? readFileSync(hubLog.path, "utf8") : "");

/** Every "moqt relay(10s): " line in the hub log, parsed to numbers. */
function hubLines() {
	return hubLog_()
		.split("\n")
		.filter((l) => l.includes("moqt relay(10s): "))
		.map((l) =>
			Object.fromEntries(
				[...l.matchAll(/(\w+)=(\d+)/g)].map((m) => [m[1], Number(m[2])]),
			),
		);
}

/** The n-th periodic hub stats line, waiting up to 15 s for it. */
async function hubLineAt(n) {
	for (let i = 0; i < 150; i++) {
		const lines = hubLines();
		if (lines.length > n) return lines[n];
		await sleep(100);
	}
	return null;
}

// The next profile must not meet this one's sessions: a rejoin while the
// hub still holds "user1" joins under another participant ID. Leave would
// end the room (user1 is its host), so the browsers just close and the
// hub's idle timeout ends their sessions: wait (up to 180 s) for a stats
// line with none left.
async function closeAll(clients, log) {
	const n = hubLines().length;
	for (const c of clients) await closeClient(c);
	for (let i = 0; clients.length > 0 && i < 1800; i++) {
		if (
			hubLines()
				.slice(n)
				.some((l) => l.sessions === 0)
		)
			return;
		await sleep(100);
	}
	if (clients.length > 0) log("the hub still held sessions after 180 s");
}

const hubDelta = (a, b) =>
	Object.fromEntries(HUB_FIELDS.map((f) => [f, a && b ? b[f] - a[f] : null]));

async function joinBoth({ pageUrl, server, proxy }) {
	const clients = [];
	for (let i = 0; i < TAGS.length; i++) {
		const c = await joinStabilityClient({
			pageUrl,
			serverUrl: `https://127.0.0.1:${proxy.port(i)}/`,
			certHash: server.certHash,
			participantId: TAGS[i],
			initScripts: [FAKE_DISPLAY_MEDIA_SCRIPT, TAP_SCRIPT],
		});
		// The camera toggle sits in the rail's Settings drawer (s22-camera).
		await c.page.setViewport({ width: 1280, height: 800 });
		await c.page.evaluate(() => {
			const d = document.querySelector('[data-testid="settings"]');
			if (d) d.open = true;
		});
		clients.push(c);
	}
	return clients;
}

async function startVideo(sender, viewer) {
	await sender.page.click('[data-testid="screen-toggle"]');
	await cameraOn(sender.page);
	await viewer.page.waitForFunction(
		() =>
			(window.__wiredScreenTap ?? []).length > 0 &&
			(window.__wiredCameraTap ?? []).length > 0,
		{ timeout: 30000 },
	);
}

// Taps and counters start over at the measured window.
const resetTaps = (c) =>
	c.page.evaluate(() => {
		window.__wiredScreenTap.length = 0;
		window.__wiredCameraTap.length = 0;
		window.__wiredVideoSendTap.length = 0;
		window.__wiredVideoCounters = {};
		window.__wiredVoiceTapBuf = [];
	});

const tapsOf = (c) =>
	c.page.evaluate(() => ({
		screen: window.__wiredScreenTap,
		camera: window.__wiredCameraTap,
		sent: window.__wiredVideoSendTap,
		counters: window.__wiredVideoCounters,
	}));

function proxyDelta(a, b, ms) {
	return b.map((f, i) => ({
		upKbps: Math.round(((f.upBytes - a[i].upBytes) * 8) / ms),
		downKbps: Math.round(((f.downBytes - a[i].downBytes) * 8) / ms),
		upPackets: f.upPackets - a[i].upPackets,
		downPackets: f.downPackets - a[i].downPackets,
		lossDrops: f.dropped - a[i].dropped,
		upQueueDrops: f.up ? f.up.drops - a[i].up.drops : null,
		upMaxQueueMs: f.up ? Math.round(f.up.maxQueueMs) : null,
		downQueueDrops: f.down ? f.down.drops - a[i].down.drops : null,
		downMaxQueueMs: f.down ? Math.round(f.down.maxQueueMs) : null,
	}));
}

/** What user2 heard of user1 in the window, beside the video. */
async function voiceOf(clients) {
	const events = {};
	for (const c of clients)
		events[c.tag] = (await clientMetrics(c))?.voiceTapEvents ?? [];
	const user2 = summarizeVoiceTrace(events).user2;
	return { ...user2.perSender.user1, playheadLag: user2.playheadLag };
}

const rendersOf = (view) => [
	...view.screen.map((e) => ({ ...e, track: "screen" })),
	...view.camera.map((e) => ({ ...e, track: "camera" })),
];

/** Per-track numbers of one profile's window. */
function summarize(send, view, t0, t1) {
	const recv = rendersOf(view);
	return {
		windowMs: t1 - t0,
		latency: videoLatencyStats({ user1: send.sent }, { user2: recv }),
		foreignRenders: recv.filter((e) => e.senderId !== "user1").length,
		freezes: {
			screen: freezeStats(view.screen, t0, t1),
			camera: freezeStats(view.camera, t0, t1),
		},
		senderCounters: send.counters,
		viewerCounters: view.counters,
	};
}

/** The --attach-bytes transfer. The page shows a message, text included, only
 * once all its attachments are in, so its text marks the end. */
async function attachmentMs([sender, viewer], bytes, windowMs) {
	if (!(bytes > 0)) return undefined;
	await sleep(windowMs / 2);
	await pickPatternFile(sender, bytes);
	const text = "s32 attachment.";
	const t = Date.now();
	await sendChat(sender, text);
	return (await sawChat(viewer, text, windowMs / 2)) ? Date.now() - t : null;
}

async function measure(ctx, p, net, last) {
	const proxy = await startUdpProxy({
		listenBase: PROXY_BASE,
		upstreamPort: E2E_PORT,
		flowCount: TAGS.length,
		profile: { seed: ctx.seed, ...net },
	});
	let clients = [];
	try {
		clients = await joinBoth({ ...ctx, proxy });
		await startVideo(clients[0], clients[1]);
		await sleep(3000); // past the first keyframe's join burst
		for (const c of clients) await resetTaps(c);
		const n0 = hubLines().length;
		const p0 = proxy.stats();
		const t0 = Date.now();
		ctx.log(`${p.name}: measuring ${ctx.ms} ms (${JSON.stringify(net)})`);
		const [attachment] = await Promise.all([
			attachmentMs(clients, ctx.attachBytes, ctx.ms),
			sleep(ctx.ms),
		]);
		const [send, view] = [await tapsOf(clients[0]), await tapsOf(clients[1])];
		const t1 = Date.now();
		const proxyStats = proxyDelta(p0, proxy.stats(), t1 - t0);
		writeFileSync(
			path.join(ctx.evidenceDir, `frames-${p.name}.json`),
			JSON.stringify(frameTimes(send.sent, rendersOf(view))),
		);
		const voice = await voiceOf(clients);
		const n1 = hubLines().length;
		const hub = hubDelta(await hubLineAt(n0), await hubLineAt(n1));
		return {
			net,
			...summarize(send, view, t0, t1),
			voice,
			attachmentMs: attachment,
			hub,
			proxy: proxyStats,
		};
	} finally {
		// Nobody joins after the last profile: no need for an empty hub.
		if (last) for (const c of clients) await closeClient(c);
		else await closeAll(clients, ctx.log);
		proxy.close();
		await sleep(1000);
	}
}

// The tap is broken, not the network, when nothing was sent or a tenth of
// the rendered frames join no send (every render follows a send).
function tapFailures(name, r) {
	const out = [];
	if (r.foreignRenders > 0)
		out.push(
			`${name}: ${r.foreignRenders} frames rendered from a sender other than user1`,
		);
	for (const k of ["user1->user2 screen/hi", "user1->user2 camera/hi"]) {
		const l = r.latency[k];
		if (!l || l.sent === 0) out.push(`${name}: no send taps for ${k}`);
		else if (l.matched < l.rendered * 0.9)
			out.push(
				`${name}: ${k} rendered ${l.rendered} frames, only ${l.matched} joined`,
			);
	}
	return out;
}

function netOf(p, capBps) {
	if (p.queueMs === undefined) return p.net;
	if (!(capBps > 0))
		throw new Error(`${p.name} needs the clean profile first or --cap-bps`);
	return { shape: [{ up: { rateBps: capBps, queueMs: p.queueMs } }] };
}

export async function run({ pageUrl, server, arg, log }) {
	const ctx = {
		pageUrl,
		server,
		log,
		ms: Number(arg("profile-ms", "75000")),
		attachBytes: Number(arg("attach-bytes", "0")),
		seed: Number(arg("impair-seed", "1")),
		evidenceDir: arg(
			"evidence-dir",
			path.join(
				path.dirname(new URL(import.meta.url).pathname),
				"../../../../tasks/voice-stability/s32-video-latency",
			),
		),
	};
	const names = arg("profiles", DEFAULT_PROFILES.join(","));
	let capBps = Number(arg("cap-bps", "0"));
	const results = {};
	const failures = [];
	const chosen = PROFILES.filter((x) => names.split(",").includes(x.name));
	if (chosen.length !== names.split(",").length) {
		throw new Error(`unknown profile in ${names}`);
	}
	for (const p of chosen) {
		const r = await measure(ctx, p, netOf(p, capBps), p === chosen.at(-1));
		results[p.name] = r;
		failures.push(...tapFailures(p.name, r));
		if (p.name === "clean" && !capBps)
			capBps = Math.round(r.proxy[0].upKbps * 1000 * CAP_RATIO);
	}
	const md = table(results);
	writeFileSync(path.join(ctx.evidenceDir, "table.md"), `${md}\n`);
	log(`\n${md}`);
	const report = { profileMs: ctx.ms, seed: ctx.seed, capBps, results };
	return { report, failures };
}
