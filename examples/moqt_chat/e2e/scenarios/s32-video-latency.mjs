// S32 video latency: where does video delay come from? user1 shares a fake
// screen AND its (Chrome fake) camera; user2 watches both, through per-flow
// UDP proxies. For each network profile, fresh clients join, the share
// runs for --profile-ms, and the evidence gets one table row per track:
// send-to-render latency (screenTap.ts's send tap joined with the render
// tap on the wire seq), frames sent/rendered, freezes (render gaps over
// 500 / 1000 ms), sender/viewer stream resets, the hub's relay-counter
// deltas, and the proxy's throughput, bottleneck drops and queue delay.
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
import { hubLog } from "../lib/roomsE2e.mjs";
import { freezeStats, videoLatencyStats } from "../lib/screenMetrics.mjs";
import { FAKE_DISPLAY_MEDIA_SCRIPT } from "../lib/screenShareFake.mjs";
import { closeClient, joinStabilityClient } from "../lib/stabilityClient.mjs";
import { startUdpProxy } from "../lib/udpProxy.mjs";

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
];
const CAP_RATIO = 0.7;
const HUB_FIELDS = [
	"relay_full",
	"rel_capped",
	"dropped",
	"reset",
	"rel_stall",
	"rel_overflow",
];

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
	await sender.page.click('[data-testid="camera-toggle"]');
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
		lossDrops: f.dropped - a[i].dropped,
		upQueueDrops: f.up ? f.up.drops - a[i].up.drops : null,
		upMaxQueueMs: f.up ? Math.round(f.up.maxQueueMs) : null,
	}));
}

/** Per-track numbers of one profile's window. */
function summarize(send, view, t0, t1) {
	const recv = [
		...view.screen.map((e) => ({ ...e, track: "screen" })),
		...view.camera.map((e) => ({ ...e, track: "camera" })),
	];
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

async function measure(ctx, p, net) {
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
		await sleep(ctx.ms);
		const [send, view] = [await tapsOf(clients[0]), await tapsOf(clients[1])];
		const t1 = Date.now();
		const proxyStats = proxyDelta(p0, proxy.stats(), t1 - t0);
		const n1 = hubLines().length;
		const hub = hubDelta(await hubLineAt(n0), await hubLineAt(n1));
		return { net, ...summarize(send, view, t0, t1), hub, proxy: proxyStats };
	} finally {
		await closeAll(clients, ctx.log);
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

const fmt = (v) => (v === null || v === undefined ? "-" : String(v));
// "<last key part>:<count> ..." of the counters under prefix (a reset's
// cause or code), "0" for none.
const countsBy = (c, prefix) =>
	Object.entries(c ?? {})
		.filter(([k]) => k.startsWith(prefix))
		.map(([k, v]) => `${k.split(".").pop()}:${v}`)
		.join(" ") || "0";

// The sender's bitrate target after its last change in the window ("-":
// it did not change, so it is still the max).
const bitrateKbps = (bps) => (bps === undefined ? "-" : Math.round(bps / 1000));

function rowsOf(name, r) {
	return Object.entries(r.latency).map(([key, l]) => {
		const [track, variant] = key.split(" ")[1].split("/");
		const f = r.freezes[track];
		const px = r.proxy[0];
		return [
			name,
			key.split(" ")[1],
			`${fmt(l.p50)}/${fmt(l.p95)}/${fmt(l.p99)}/${fmt(l.max)}`,
			`${l.sent}/${l.rendered}`,
			`${f.over500}/${f.over1000}/${f.longestMs}`,
			countsBy(r.senderCounters, `${track}.sendReset.${variant}.`),
			countsBy(r.viewerCounters, `${track}.recvReset.`),
			HUB_FIELDS.map((h) => fmt(r.hub[h])).join("/"),
			`${px.upKbps}/${r.proxy[1].downKbps}`,
			`${fmt(px.upQueueDrops)}/${fmt(px.upMaxQueueMs)}`,
			bitrateKbps(r.senderCounters?.[`${track}.bitrate.${variant}`]),
		].join(" | ");
	});
}

function table(results) {
	const head = [
		"profile",
		"track",
		"latency ms p50/p95/p99/max",
		"frames sent/rendered",
		"freezes >500/>1000 ms / longest ms",
		"sender resets by cause",
		"viewer resets by code",
		`hub ${HUB_FIELDS.join("/")}`,
		"user1 up / user2 down kbps",
		"uplink queue drops / max queue ms",
		"sender last bitrate kbps",
	];
	const rows = Object.entries(results).flatMap(([n, r]) => rowsOf(n, r));
	return [head, head.map(() => "---")]
		.map((h) => h.join(" | "))
		.concat(rows)
		.map((l) => `| ${l} |`)
		.join("\n");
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
		seed: Number(arg("impair-seed", "1")),
	};
	const names = arg("profiles", PROFILES.map((p) => p.name).join(","));
	const evidenceDir = arg(
		"evidence-dir",
		path.join(
			path.dirname(new URL(import.meta.url).pathname),
			"../../../../tasks/voice-stability/s32-video-latency",
		),
	);
	let capBps = Number(arg("cap-bps", "0"));
	const results = {};
	const failures = [];
	for (const p of PROFILES.filter((x) => names.split(",").includes(x.name))) {
		const r = await measure(ctx, p, netOf(p, capBps));
		results[p.name] = r;
		failures.push(...tapFailures(p.name, r));
		if (p.name === "clean" && !capBps)
			capBps = Math.round(r.proxy[0].upKbps * 1000 * CAP_RATIO);
	}
	const md = table(results);
	writeFileSync(path.join(evidenceDir, "table.md"), `${md}\n`);
	log(`\n${md}`);
	const report = { profileMs: ctx.ms, seed: ctx.seed, capBps, results };
	return { report, failures };
}
