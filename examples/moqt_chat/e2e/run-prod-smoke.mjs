#!/usr/bin/env node
// Whether the deployed chat works, seen from outside: the published page and
// the hub it has built in. moqt-chat-smoke.yml runs it after a deploy. It
// changes nothing there but for rooms of its own, which end with the run.
//
//   node run-prod-smoke.mjs --stun=<host>:<port> [--page-url=] [--server-url=]
//     [--nip05=name@domain] [--report=file.json]
//
// A hub opens a room only for a creator whose NIP-05 address names its key
// (server.md 5.4). MOQT_CHAT_SMOKE_KEY (hex or nsec) is the key that --nip05
// names. Without it the room steps do not run; in their place a key made up
// on the spot asks for a room over each transport, and the hub has to refuse
// it for its NIP-05 address. That shows the page, the certificate, both
// transports and the token work, and nothing about media.
//
// The lobby's URL is built into the page; there is no way to set it here.
// Both people are in one browser on one machine: the direct step shows the
// signalling and the page's STUN setting, not a path through a NAT.

import { writeFileSync } from "node:fs";
import { networkInterfaces } from "node:os";
import { arg } from "./lib/args.mjs";
import { resolveChromeLaunch } from "./lib/chromeLaunch.mjs";
import {
	rtcStats,
	rtcVoiceBetween,
	startCamera,
	startScreen,
	waitPath,
} from "./lib/directMedia.mjs";
import {
	chatFailures,
	closeClients,
	firstPictures,
	hubVoice,
	identity,
	lobbyShown,
	meet,
	refusal,
	stunUse,
} from "./lib/prodSmoke.mjs";
import { launchChrome, transportInUse } from "./lib/stabilityClient.mjs";
import { askStun, bindingRequest } from "./lib/stunAsk.mjs";

const VOICE_MS = 5000;
const VOICE_MIN = 20 * (VOICE_MS / 1000); // as directMedia.mjs's minPerSec
const STEP_MS = 75000;
const pageUrl = arg(
	"page-url",
	"https://hakkadaikon.github.io/wired/moqt_chat/",
);
const secret = process.env.MOQT_CHAT_SMOKE_KEY ?? "";
const creator = identity(
	secret,
	arg("nip05", "") || `smoke@${new URL(pageUrl).hostname}`,
);
const common = { pageUrl, serverUrl: arg("server-url", ""), creator };
const report = { pageUrl, date: new Date().toISOString(), steps: [] };
const pageErrors = [];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// One try of a browser step: fn(browser, clients) returns {failures, facts}.
async function inBrowser(fn) {
	const { executablePath, env } = resolveChromeLaunch();
	const browser = await launchChrome({
		executablePath,
		headless: "new",
		env,
		args: [
			"--no-sandbox",
			"--use-fake-device-for-media-stream",
			"--use-fake-ui-for-media-stream",
		],
	});
	const clients = [];
	try {
		const late = sleep(STEP_MS).then(() => {
			throw new Error(`not done after ${STEP_MS} ms`);
		});
		return await Promise.race([fn(browser, clients), late]);
	} finally {
		await closeClients(clients);
		for (const c of clients)
			pageErrors.push(...c.errors.map((e) => `${c.tag}: ${e}`));
		await browser.close().catch(() => {});
	}
}

const attempt = (run) =>
	run().catch((err) => ({ failures: [err.message], facts: {} }));

function record(step) {
	report.steps.push(step);
	const why = step.failures?.length ? `: ${step.failures.join("; ")}` : "";
	const again = step.retried ? " (second try)" : "";
	const time = step.ms === undefined ? "" : ` ${(step.ms / 1000).toFixed(1)} s`;
	console.log(`${step.verdict} ${step.name}${time}${again}${why}`);
	if (step.note) console.log(`     ${step.note}`);
}

// One step with its line; a failed one is tried once more.
async function step(name, run, note) {
	const t0 = Date.now();
	let r = await attempt(run);
	const retried = r.failures.length > 0;
	if (retried) {
		console.log(`RETRY ${name}: ${r.failures.join("; ")}`);
		r = { firstTry: r.failures, ...(await attempt(run)) };
	}
	const verdict = r.failures.length > 0 ? "FAIL" : "PASS";
	record({ name, verdict, ms: Date.now() - t0, retried, note, ...r });
}

const notRun = (name, note) => record({ name, verdict: "SKIP", note });

// The address the hub sees this machine at, for the direct step.
let behindNat = false;

async function stun() {
	const [host, port] = arg("stun", "").split(":");
	const { lookup } = await import("node:dns/promises");
	const { address } = await lookup(host, { family: 4 });
	const r = await askStun({
		...{ address, port: Number(port) },
		...{ perSecond: 5, ms: 2000, make: bindingRequest },
	});
	const mapped = r.mapped.filter(Boolean);
	const own = Object.values(networkInterfaces())
		.flat()
		.map((i) => i.address);
	behindNat = mapped.some((m) => !own.includes(m.split(":")[0]));
	return {
		// The mapped address is this machine's: not for a public log.
		facts: { asked: r.sent, answers: r.answers, behindNat },
		failures: mapped.length ? [] : [`no mapped address from ${host}:${port}`],
	};
}

const lobby = () =>
	inBrowser(async (browser, clients) => {
		const rooms = await lobbyShown(browser, { ...common, clients });
		return {
			facts: { rooms },
			failures: rooms === null ? ["the join screen has no room count"] : [],
		};
	});

async function onTransport(clients, name) {
	const inUse = await Promise.all(clients.map(transportInUse));
	return inUse.flatMap((t, i) =>
		t.includes(name) ? [] : [`${clients[i].tag} is on "${t}", not ${name}`],
	);
}

// Steps b and c: everything through the hub.
const throughHub = (transport, name) => () =>
	inBrowser(async (browser, clients) => {
		const both = await meet(browser, { ...common, transport, clients });
		const failures = await onTransport(both, name);
		failures.push(...(await chatFailures(both)));
		const voice = await hubVoice(both, VOICE_MS);
		for (const [tag, n] of Object.entries(voice))
			if (n < VOICE_MIN) failures.push(`${tag} played ${n} voice packets`);
		const since = Date.now();
		await startCamera(both[0]);
		await startScreen(both[0]);
		const firstPictureMs = await firstPictures(both[1], both[0], since);
		for (const [kind, ms] of Object.entries(firstPictureMs))
			if (ms === null) failures.push(`user2 never saw user1's ${kind}`);
		return { failures, facts: { voice, firstPictureMs } };
	});

const asStranger = (transport) => () =>
	inBrowser(async (browser, clients) => {
		const why = await refusal(browser, { ...common, transport, clients });
		return {
			facts: { why },
			failures:
				why === "nip05-unverified" ? [] : [`expected a refusal, got: ${why}`],
		};
	});

// Step d: voice and user1's camera leave the hub.
const direct = () =>
	inBrowser(async (browser, clients) => {
		const opts = { ...common, transport: "auto", direct: true, clients };
		const both = await meet(browser, opts);
		await startCamera(both[0]);
		const failures = [];
		const directMs = {
			user1: await waitPath(both[0], "user2", "direct", ["voice"]),
			user2: await waitPath(both[1], "user1", "direct", ["voice", "camera"]),
		};
		for (const [tag, ms] of Object.entries(directMs))
			if (ms === null) failures.push(`${tag}'s badge never turned direct`);
		const before = await Promise.all(both.map(rtcStats));
		await sleep(VOICE_MS);
		const after = await Promise.all(both.map(rtcStats));
		const packets = both.map((_, i) =>
			rtcVoiceBetween(before[i], after[i]).reduce((n, r) => n + r.received, 0),
		);
		for (const [i, n] of packets.entries())
			if (n < VOICE_MIN)
				failures.push(`${both[i].tag} got ${n} direct voice packets`);
		const use = await stunUse(both[0]);
		if (use.urls.length === 0) failures.push("the page names no STUN server");
		else if (behindNat && !use.reflexive)
			failures.push(`the page learned no address from ${use.urls[0]}`);
		return { failures, facts: { directMs, packets, stun: use } };
	});

console.log(`page ${pageUrl}`);
if (arg("stun", "")) await step("stun", stun);
else notRun("stun", "no --stun=host:port");
await step("lobby", lobby);
if (secret) {
	await step("webtransport", throughHub("quic", "WebTransport"));
	await step("qmux", throughHub("qmux", "QMux over WebSocket"));
	await step(
		"direct",
		direct,
		"both browsers are on this machine: signalling and STUN setting only, no NAT traversal",
	);
} else {
	await step("webtransport-refusal", asStranger("quic"));
	await step("qmux-refusal", asStranger("qmux"));
	for (const name of ["webtransport", "qmux", "direct"])
		notRun(name, "needs MOQT_CHAT_SMOKE_KEY and the NIP-05 address naming it");
}
record({
	name: "page-errors",
	verdict: pageErrors.length > 0 ? "FAIL" : "PASS",
	failures: pageErrors,
});

const count = (v) => report.steps.filter((s) => s.verdict === v).length;
report.failed = count("FAIL");
report.notRun = count("SKIP");
console.log(JSON.stringify(report, null, 2));
if (arg("report", ""))
	writeFileSync(arg("report", ""), `${JSON.stringify(report, null, 2)}\n`);
console.log(
	`${report.failed > 0 ? "FAIL" : "PASS"}: ${count("PASS")} passed, ${report.failed} failed, ${report.notRun} not run`,
);
process.exit(report.failed > 0 ? 1 : 0);
