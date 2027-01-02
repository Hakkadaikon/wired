#!/usr/bin/env node
// One browser against the WebRTC peer layer, without moqt_chat: the
// endpoint is examples/webrtc_interop/wired_server, which sends back voice,
// pictures and messages. Writes one small JSON record per run, the format of
// docs/verification/webrtc-runs/, and exits with 1 when a gate fails.
//
//   node run-rtc-peer.mjs --browser=chrome --scene=plain,loss
//     --address=A          of this host, where the browser reaches the
//                          endpoint and the relay (default: its first
//                          non-loopback one; an IPv6 one works the same)
//     --endpoint=URL       an endpoint that runs already, e.g. in another
//                          network namespace; else --server-bin is started
//     --h3-probe=PATH      ask that endpoint over HTTP/3 (guide/probe's binary):
//                          one on AF_XDP has no TCP port
//     --server-bin=PATH    default: examples/webrtc_interop/wired_server
//     --out=DIR            where the records go; without it, standard output
//     --loopback           the address is one of the loopback interface
//     --dtls12             the browser offers DTLS 1.2 only
//     --label=NAME         part of the record's name, for a special path
//     --list               print the scenes; --scene=all runs each of them
//
// CHROME_PATH and FIREFOX_PATH name the browsers.

import { spawn } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { isIPv6 } from "node:net";
import { networkInterfaces } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { arg } from "./lib/args.mjs";
import { resolveChromeLaunch } from "./lib/chromeLaunch.mjs";
import {
	candidatesOf,
	rtcEndpoint,
	withCandidates,
} from "./lib/rtcEndpoint.mjs";
import { openRtcPage } from "./lib/rtcPeerPage.mjs";
import { echoes, scenes, until } from "./lib/rtcPeerScenes.mjs";
import { startRtcRelay } from "./lib/rtcRelay.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const kind = arg("browser", "chrome");
const dtls12 = process.argv.includes("--dtls12");
const loopback = process.argv.includes("--loopback");

const ownAddress = () => {
	const a = Object.values(networkInterfaces())
		.flat()
		.find((i) => !i.internal && i.family === "IPv4");
	if (!a) throw new Error("no address of this host: pass --address");
	return a.address;
};

const executablePath = () => {
	if (kind === "chrome") return resolveChromeLaunch().executablePath;
	if (!process.env.FIREFOX_PATH) throw new Error("set FIREFOX_PATH");
	return process.env.FIREFOX_PATH;
};

const urlHost = (a) => (isIPv6(a) ? `[${a}]` : a);

async function startEndpoint(address) {
	const port = 20000 + Math.floor(Math.random() * 20000);
	const bin = arg(
		"server-bin",
		path.join(here, "../../webrtc_interop/wired_server"),
	);
	const flag = isIPv6(address) ? "--webrtc-ip6" : "--webrtc-ip";
	const args = ["--port", String(port), flag, address];
	if (loopback) args.push("--webrtc-loopback");
	const proc = spawn(bin, args, {
		stdio: ["ignore", "ignore", "inherit"],
	});
	const url = `https://${urlHost(address)}:${port}`;
	const up = await until(
		() =>
			rtcEndpoint(url)
				.counters()
				.catch(() => null),
		(c) => c !== null,
		5000,
	);
	if (up === null) throw new Error(`${bin} does not answer`);
	return { url, stop: () => proc.kill() };
}

// The path of a scene: the endpoint itself, or relays in front of it.
async function pathOf(scene, address, server) {
	if (scene.direct) return [];
	const delays = [scene.delayMs ?? 0, ...(scene.extraRelays ?? [])];
	return Promise.all(
		delays.map(async (delayMs) => {
			const r = await startRtcRelay({ address, server });
			r.delayMs = delayMs;
			return r;
		}),
	);
}

async function open(t, scene) {
	const first = await t.endpoint.offer(await t.page.offer());
	t.peer = first.peer;
	const [server] = candidatesOf(first.sdp);
	const relays = await pathOf(scene, t.address, server);
	t.relay = relays[0];
	t.relays = relays;
	t.answer = first.sdp;
	t.localAnswer = (sdp, to = relays) =>
		to.length > 0 ? withCandidates(sdp, to) : sdp;
	t.addRelay = async () => {
		const r = await startRtcRelay({ address: t.address, server });
		relays.push(r);
		return r;
	};
	scene.before?.(t);
	await t.page.answer(t.localAnswer(first.sdp));
	t.facts.firstEchoMs = await echoes(t, "first");
	const s = await t.page.stats();
	t.gate(s.openMs !== null, "the data channel never opened");
	t.facts.openMs = s.openMs;
}

// The browser hangs up: the endpoint has to notice within goneMs.
async function hangUp(t, goneMs = 3000) {
	const before = (await t.endpoint.counters()).gone;
	await t.page.hangUp();
	const ms = await until(
		() => t.endpoint.counters(),
		(c) => c.gone > before,
		goneMs,
	);
	t.gate(ms !== null, "the endpoint kept the peer after the browser hung up");
}

const subtract = (after, before) =>
	Object.fromEntries(Object.entries(after).map(([k, v]) => [k, v - before[k]]));

async function runScene(name, endpointUrl, address) {
	const scene = scenes[name];
	const failures = [];
	const t = {
		facts: {},
		address,
		endpoint: rtcEndpoint(endpointUrl, arg("h3-probe", "")),
		gate: (ok, text) => ok || failures.push(text),
	};
	const before = await t.endpoint.counters();
	t.page = await openRtcPage({
		kind,
		executablePath: executablePath(),
		media: scene.media ?? true,
		dtls12,
		loopback,
	});
	let page;
	try {
		await open(t, scene);
		await scene.run(t);
		page = await t.page.stats();
		if (!t.ended) await hangUp(t, scene.goneMs);
	} catch (err) {
		failures.push(String(err));
	} finally {
		await t.page.close().catch(() => {});
		for (const r of t.relays ?? []) r.close();
	}
	return {
		scene: name,
		date: new Date().toISOString().slice(0, 10),
		browser: t.page.version,
		...(arg("label", "") ? { path: arg("label", "") } : {}),
		verdict: failures.length === 0 ? "pass" : "fail",
		failures,
		facts: t.facts,
		page,
		endpoint: subtract(await t.endpoint.counters(), before),
		relay: t.relay?.sent,
	};
}

const nameOf = (r) =>
	[
		kind,
		r.scene,
		...(dtls12 ? ["dtls12"] : []),
		...(arg("label", "") ? [arg("label", "")] : []),
	].join("-");

function keep(record) {
	const text = `${JSON.stringify(record, null, "\t")}\n`;
	const dir = arg("out", "");
	if (!dir) return process.stdout.write(text);
	mkdirSync(dir, { recursive: true });
	writeFileSync(path.join(dir, `${nameOf(record)}.json`), text);
	console.error(
		`${nameOf(record)}: ${record.verdict} ${record.failures.join("; ")}`,
	);
}

async function main() {
	if (process.argv.includes("--list")) {
		console.log(Object.keys(scenes).join("\n"));
		return;
	}
	const address = arg("address", "") || ownAddress();
	const running = arg("endpoint", "");
	const own = running ? null : await startEndpoint(address);
	try {
		const wanted = arg("scene", "plain");
		const names = wanted === "all" ? Object.keys(scenes) : wanted.split(",");
		for (const name of names) {
			const record = await runScene(name, running || own.url, address);
			keep(record);
			if (record.verdict !== "pass") process.exitCode = 1;
		}
	} finally {
		own?.stop();
	}
}

await main();
