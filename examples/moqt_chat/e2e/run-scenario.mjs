#!/usr/bin/env node

// Stability-scenario runner: loads e2e/scenarios/<id>.mjs, hands it a live
// browser + a controllable server (kill/restart hooks -- serverControl.mjs),
// grades the scenario's own failure list, and drops evidence
// (report.json / gate.txt / server.log) under tasks/voice-stability/<id>/.
// Run through run-stability.sh (or `just e2e-stability <id>`), which owns the
// static frontend and the Chrome pin.

import { mkdirSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { arg, defaultRoom, E2E_PORT } from "./lib/args.mjs";
import { resolveChromeLaunch } from "./lib/chromeLaunch.mjs";
import { hubLog, startRoomServices } from "./lib/roomsE2e.mjs";
import { startServer } from "./lib/serverControl.mjs";
import { launchChrome } from "./lib/stabilityClient.mjs";

const e2eDir = path.dirname(new URL(import.meta.url).pathname);
const scenariosDir = path.join(e2eDir, "scenarios");

const scenarioId = arg("scenario", "");
if (!scenarioId) {
	const available = readdirSync(scenariosDir)
		.filter((f) => f.endsWith(".mjs"))
		.map((f) => f.replace(/\.mjs$/, ""));
	console.error("missing --scenario=<id>; available: " + available.join(", "));
	process.exit(2);
}

const mod = await import(path.join(scenariosDir, `${scenarioId}.mjs`));
const evidenceDir = arg(
	"evidence-dir",
	path.join(e2eDir, "../../../tasks/voice-stability", scenarioId),
);
mkdirSync(evidenceDir, { recursive: true });

// --server-qlog=1 turns on the SDK's qlog stream (per-second
// recovery:metrics_updated records with cwnd/srtt/inflight and the WT
// send-path stall counters -- srvrun_qlog_metrics), landing next to the
// other evidence. Off by default: the extra write per packet costs a
// little and most scenarios only need the shutdown stats line.
const serverCc = arg("server-cc", "");
// --server-port=N (default WIRED_E2E_PORT, else 4433) is the hub's port;
// scenarios read `serverUrl` / `serverPort`.
const serverPort = arg("server-port", String(E2E_PORT));
const serverArgs = (rooms) => [
	"--port",
	serverPort,
	// The NIP-98 "u" is the URL the room's creator connects to: a scenario
	// behind a UDP proxy names the proxy's flow-0 URL (publicUrl).
	...rooms.args(mod.publicUrl ?? `https://localhost:${serverPort}`),
	...(mod.serverArgs ?? []),
	...(arg("server-qlog", "") !== ""
		? ["--qlog", path.join(evidenceDir, "server.qlog")]
		: []),
	// --server-cc=cubic|bbr|newreno forwards to the server's own --cc
	// (chatcfg_cc_algo in cli/chatcfg.c); absent leaves the server on its
	// default (cubic).
	...(serverCc !== "" ? ["--cc", serverCc] : []),
];
// --server-cpu-quota=N starves the SERVER alone to N% of one core (systemd
// user scope) -- the resource-exhaustion reproduction knob: the relay's
// drop counters (stat_relay_drop / stat_open_drop) never fire on an
// unconstrained host, where whole-host contention starves the CLIENTS
// first and the server's send path stays clean (see the s10 qlog runs).
const cpuQuota = arg("server-cpu-quota", "");
const serverWrap = cpuQuota
	? ["systemd-run", "--user", "--scope", "-q", "-p", `CPUQuota=${cpuQuota}%`]
	: undefined;
const startHub = (rooms) =>
	startServer({
		// --server-bin=<path> compares two builds of the hub.
		binPath: arg(
			"server-bin",
			path.join(e2eDir, "..", "server", "wired_server"),
		),
		logPath: hubLog.path,
		args: serverArgs(rooms),
		wrap: serverWrap,
		// A scenario may need the hub configured through its environment (e.g.
		// WIRED_ALLOWED_ORIGINS); it exports serverEnv for that.
		env: mod.serverEnv,
	});

const { executablePath, env } = resolveChromeLaunch();
const launchRunner = () =>
	launchChrome({
		executablePath,
		headless: "new",
		env,
		args: [
			"--no-sandbox",
			"--use-fake-device-for-media-stream",
			"--use-fake-ui-for-media-stream",
		],
	});

// Rooms: the NIP-05 fixture, then the hub's room flags plus the
// scenario's own (serverArgs, e.g. short --room-* durations). Started in
// the try, so a failed start still stops what did start.
hubLog.path = path.join(evidenceDir, "server.log");
writeFileSync(hubLog.path, "");
// open, or auth for scenarios that crash a guest and rejoin it.
defaultRoom.mode = mod.defaultRoomMode ?? "open";
let rooms;
let server;
let browser;
let outcome;
try {
	rooms = await startRoomServices();
	server = await startHub(rooms);
	browser = await launchRunner();
	outcome = await mod.run({
		browser,
		pageUrl: arg("url", "http://localhost:8093/"),
		serverUrl: `https://localhost:${serverPort}/`,
		serverPort: Number(serverPort),
		server,
		rooms,
		arg,
		log: (msg) => console.error(`[${scenarioId}] ${msg}`),
	});
} catch (err) {
	// A scenario crash is still a red run: record it as a gate failure so the
	// evidence directory always ends up with a verdict.
	outcome = {
		report: { crashed: String(err?.stack ?? err) },
		failures: [`scenario crashed: ${err}`],
	};
} finally {
	await browser?.close().catch(() => {});
	await server?.stop().catch(() => {});
	await rooms?.stop().catch(() => {});
}

const { report, failures } = outcome;
writeFileSync(
	path.join(evidenceDir, "report.json"),
	JSON.stringify(report, null, 2),
);
const verdict =
	failures.length === 0
		? "PASS"
		: "FAIL:\n" + failures.map((f) => `  - ${f}`).join("\n");
writeFileSync(path.join(evidenceDir, "gate.txt"), verdict + "\n");

console.log(JSON.stringify(report, null, 2));
if (failures.length > 0) {
	console.error(verdict);
	process.exit(1);
}
console.log("PASS");
