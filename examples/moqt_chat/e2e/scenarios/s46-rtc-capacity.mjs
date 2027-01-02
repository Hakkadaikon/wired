// What one to four bridged WebRTC participants cost the hub, on a machine
// like Fly's shared-cpu-1x with 512 MB: 5 ms of CPU in every 80 ms (6.25%)
// for good, and all of one CPU while a balance of unused time lasts
// (fly.io/docs/machines/cpu-performance). A measurement, not a pass/fail
// test of the quality: it fails only when nothing can be measured.
//
// The product creates the room and leaves; then four users join one after
// another over WebRTC alone, each with voice and a camera (the browser's
// fake devices). With each number of them:
//   free     the hub may use one CPU, as while the balance lasts;
//   limited  the hub gets 5 ms of every 80 ms, as once it is spent.
//
//   --seconds=N    each measurement (default 20)
//   --memory=MiB   limit of the hub's memory (default 512)
//   --quota-ms=N   CPU time in every 80 ms of "limited" (default 5): lowered
//                  until streams suffer, it shows what the hub can forward
//   --full         every page of the hub's tables is in use from the start

import { E2E_PORT } from "../lib/args.mjs";
import { directOptions } from "../lib/directMedia.mjs";
import { hubCpuMs, hubMemory, limitHub, touchAll } from "../lib/hubLimits.mjs";
import { makeQmuxLeaf } from "../lib/qmuxLeaf.mjs";
import {
	joinRtcOnly,
	launchRtcOnly,
	rtcOnlyReceived,
	rtcOnlyTraffic,
} from "../lib/rtcOnlyClient.mjs";
import { closeClient, joinStabilityClient } from "../lib/stabilityClient.mjs";
import { ownIpv4 } from "../lib/udpProxy.mjs";

// The creator was user1: its seat may still be taken for some seconds.
const IDS = ["user2", "user3", "user4", "user1"];
const PERIOD_MS = 80;

const leaf = makeQmuxLeaf("s46");
export const serverArgs = [
	...["--qmux-port", String(E2E_PORT)],
	...["--webrtc", "--webrtc-ip", ownIpv4()],
	...leaf.serverArgs,
];
export const serverEnv = {
	WIRED_ALLOWED_ORIGINS: "http://localhost:8093", // run-stability.sh's frontend
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const roomOf = (client) => {
	const q = new URL(client.link).searchParams;
	return { room: q.get("room"), host: q.get("host") };
};

const sumOf = (rows, key) => rows.reduce((n, r) => n + r[key], 0);

// Everything the browsers got and sent so far.
async function totals(clients) {
	const got = (await Promise.all(clients.map(rtcOnlyReceived))).flatMap((r) =>
		Object.values(r),
	);
	const sides = await Promise.all(clients.map(rtcOnlyTraffic));
	return {
		voice: sumOf(got, "audio"),
		pictures: sumOf(got, "camera"),
		encoded: sumOf(sides, "encoded"),
		up: sumOf(sides, "sentBytes"),
		down: sumOf(sides, "receivedBytes"),
		limitedBy: sides.map((s) => s.limitedBy),
	};
}

// CPU of the hub and what passed it while it ran for `seconds`.
async function measure(pid, clients, seconds) {
	const [cpu, from, t0] = [hubCpuMs(pid), await totals(clients), Date.now()];
	await sleep(seconds * 1000);
	const cpuMs = hubCpuMs(pid) - cpu;
	const to = await totals(clients);
	const s = (Date.now() - t0) / 1000;
	const n = clients.length;
	const rate = (key, by) =>
		by ? Math.round(((to[key] - from[key]) * 10) / s / by) / 10 : 0;
	return {
		cpuPercent: Math.round((cpuMs * 10) / s) / 100,
		// 50 voice packets a second belong to each stream between two of them.
		voicePerStream: rate("voice", n * (n - 1)),
		picturesPerStream: rate("pictures", n * (n - 1)),
		encodedPerCamera: rate("encoded", n),
		encoderLimitedBy: to.limitedBy,
		upKbps: Math.round(rate("up", 125)),
		downKbps: Math.round(rate("down", 125)),
	};
}

async function step(ctx, clients) {
	const { pid, limits, quotaMs, seconds, log } = ctx;
	await sleep(8000); // the browsers' bandwidth estimates settle
	const row = { participants: clients.length };
	row.free = await measure(pid, clients, seconds);
	limits.setCpu(quotaMs, PERIOD_MS);
	await sleep(2000);
	row.limited = await measure(pid, clients, seconds);
	limits.setCpu(null, PERIOD_MS);
	row.memory = hubMemory(pid);
	log(JSON.stringify(row));
	return row;
}

export async function run({ pageUrl, serverUrl, server, arg, log }) {
	const t = { report: { rows: [] }, failures: [] };
	const seconds = Number(arg("seconds", "20"));
	const quotaMs = Number(arg("quota-ms", "5"));
	const pid = server.pid;
	t.report.idleMemory = hubMemory(pid);
	const limits = limitHub(pid, Number(arg("memory", "512")));
	limits.setCpu(null, PERIOD_MS);
	if (process.argv.includes("--full")) {
		touchAll(pid);
		t.report.fullMemory = hubMemory(pid);
	}
	const ctx = { pid, limits, quotaMs, seconds, log };
	const creator = await joinStabilityClient(
		directOptions({
			pageUrl,
			serverUrl,
			certHash: server.certHash,
			participantId: "user1",
		}),
	);
	const browser = await launchRtcOnly(leaf.spkiFlag);
	const clients = [];
	try {
		const room = roomOf(creator);
		await closeClient(creator);
		await sleep(1000);
		for (const id of IDS) {
			const c = await joinRtcOnly(browser, {
				origin: pageUrl,
				hub: `https://localhost:${E2E_PORT}`,
				room,
				id,
			});
			if (c.status !== 200) throw new Error(`${id}: ${c.status} ${c.reason}`);
			clients.push(c);
			t.report.rows.push(await step(ctx, clients));
		}
		const all = t.report.rows.at(-1).free;
		if (all.voicePerStream < 45)
			t.failures.push("four participants lose voice even without the limit");
	} finally {
		limits.setCpu(null, PERIOD_MS);
		await browser.close().catch(() => {});
	}
	return t;
}
