// S37 raw-QUIC join: an independent MoQT client (moq-go's interop-client,
// Go, quic-go) dials the hub as moqt:// with no WebTransport and joins a
// room as a guest. The hub runs with a CA-issued leaf (the client verifies
// it; nothing here switches verification off) and --public-url
// moqt://localhost:<port>, the authority a raw client must name.
//
//   auth-room        an AUTH room's link: closed 0x8 invalid-path
//   join, upper      an OPEN room's link (and LOCALHOST): server SETUP
//   subscribe-chat   SUBSCRIBE user1: the host's chat event arrives
//   subscribe-audio  SUBSCRIBE user1/audio: a voice Object arrives
//   no-authority     SETUP without AUTHORITY: closed 0x19
//   unknown-room, no-path, empty-path: closed 0x8
//   other-authority  moqt://127.0.0.1: closed 0x19, the gate never asked
//   full-room        the open room with 4 members: closed 0x8
//   wrong-name       a second hub whose leaf names other.test: the
//                    handshake fails, no SETUP
//
// Needs both client binaries (the patched one and upstream's, for the SETUP
// without PATH):
//   WIRED_E2E_MOQGO=<interop-client> WIRED_E2E_MOQGO_UPSTREAM=<upstream> \
//     just e2e-stability s37-raw-quic-join
// The browsers and the client dial WIRED_E2E_PORT; a run that records the
// packets puts a UDP relay there and the hub on --server-port. Port
// WIRED_E2E_PORT + 1 is the wrong-name hub's.

import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { arg, E2E_PORT, E2E_SERVER_URL } from "../lib/args.mjs";
import { sendChat } from "../lib/nostrE2e.mjs";
import { hubLog, hubLogMark } from "../lib/roomsE2e.mjs";
import { startServer } from "../lib/serverControl.mjs";
import {
	closeClient,
	createRoomClient,
	joinStabilityClient,
} from "../lib/stabilityClient.mjs";

const MOQGO = process.env.WIRED_E2E_MOQGO;
const UPSTREAM = process.env.WIRED_E2E_MOQGO_UPSTREAM;
if (!MOQGO || !UPSTREAM) {
	// Before the runner starts a hub or a browser.
	console.log("s37: skipped, WIRED_E2E_MOQGO[_UPSTREAM] not set");
	process.exit(0);
}

const here = path.dirname(fileURLToPath(import.meta.url));
const evidence = arg(
	"evidence-dir",
	path.join(here, "../../../../tasks/voice-stability/s37-raw-quic-join"),
);
const WRONG_PORT = E2E_PORT + 1;

// The run's CA and its two leaves; the directory holds their private keys
// and goes with the run, also one ended by a signal (no "exit" event
// without a handler).
const pkiDir = mkdtempSync(path.join(os.tmpdir(), "s37-pki-"));
process.on("exit", () => rmSync(pkiDir, { recursive: true, force: true }));
process.on("SIGINT", () => process.exit(130));
process.on("SIGTERM", () => process.exit(143));
const f = (name) => path.join(pkiDir, name);
const openssl = (...a) => execFileSync("openssl", a, { stdio: "ignore" });
const EC = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"];

// ECDSA P-256, 10 days: short enough for the browser to pin it by hash.
function leaf(name, san) {
	writeFileSync(
		f(`${name}.ext`),
		"basicConstraints=critical,CA:FALSE\n" +
			"keyUsage=critical,digitalSignature\n" +
			`extendedKeyUsage=serverAuth\nsubjectAltName=${san}\n`,
	);
	openssl(
		...["req", "-new", ...EC, "-nodes", "-subj", `/CN=${name}`],
		...["-keyout", f(`${name}.key`), "-out", f(`${name}.csr`)],
	);
	openssl(
		...["x509", "-req", "-in", f(`${name}.csr`), "-CA", f("ca.pem")],
		...["-CAkey", f("ca.key"), "-CAcreateserial", "-days", "10", "-sha256"],
		...["-extfile", f(`${name}.ext`), "-out", f(`${name}.pem`)],
	);
	return ["--cert", f(`${name}.pem`), "--key", f(`${name}.key`)];
}

openssl(
	...["req", "-x509", ...EC, "-nodes", "-days", "10"],
	...["-subj", "/CN=wired e2e s37 ca", "-keyout", f("ca.key")],
	...["-addext", "basicConstraints=critical,CA:TRUE"],
	...["-addext", "keyUsage=critical,keyCertSign,cRLSign"],
	...["-out", f("ca.pem")],
);
const otherLeaf = leaf("other", "DNS:other.test");

export const publicUrl = `moqt://localhost:${E2E_PORT}`;
export const serverArgs = [
	...leaf("leaf", "DNS:localhost,IP:127.0.0.1"),
	...["--keylog", path.join(evidence, "keylog.txt")],
	...["--qlog", path.join(evidence, "hub.qlog")],
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// As s23-voice-stream: with no usable datagram size the host's page sends
// its voice on a uni stream, which the hub relays to a subscriber on a uni
// stream too. The client reads Objects from streams only; voice sent as
// datagrams reaches it as datagrams, which it does not read.
const VOICE_ON_STREAM_SCRIPT = `{
	const D = window.WebTransportDatagramDuplexStream;
	if (D) Object.defineProperty(D.prototype, "maxDatagramSize", { get: () => undefined });
}`;

// One client run: { code, out } (stdout and stderr together; code null
// and the reason when the binary could not be started). The patched client
// gets the CA by -tls-ca, upstream's by SSL_CERT_FILE.
function moqgo(c) {
	const { TLS_DISABLE_VERIFY, RELAY_URL, TESTCASE, ...env } = process.env;
	const upstream = c.bin === "upstream";
	const proc = spawn(
		upstream ? UPSTREAM : MOQGO,
		[
			...["-r", c.url, "-v", ...(upstream ? [] : ["-tls-ca", f("ca.pem")])],
			...(c.args ?? ["-t", "setup-only"]),
		],
		{ env: upstream ? { ...env, SSL_CERT_FILE: f("ca.pem") } : env },
	);
	let out = "";
	proc.stdout.on("data", (d) => (out += d));
	proc.stderr.on("data", (d) => (out += d));
	const timer = setTimeout(() => proc.kill("SIGKILL"), 60000);
	return new Promise((resolve) => {
		const end = (code, note = "") => {
			clearTimeout(timer);
			resolve({ code, out: out + note });
		};
		proc.on("error", (e) => end(null, `spawn: ${e.message}`));
		proc.on("exit", (code) => end(code));
	});
}

// The hub's counters from its next 10 s stats pair (relay line, rooms
// line): printed after this call, so everything before it is counted.
async function hubStats() {
	const since = hubLogMark();
	const pair = /moqt relay\(10s\): (.*)\nmoqt rooms: (.*)\n/;
	for (let i = 0; i < 150; i++) {
		const m = pair.exec(readFileSync(hubLog.path, "utf8").slice(since));
		if (m)
			return Object.fromEntries(
				[...`${m[1]} ${m[2]}`.matchAll(/([a-z_-]+)=(\d+)/g)].map((x) => [
					x[1],
					Number(x[2]),
				]),
			);
		await sleep(100);
	}
	throw new Error("no hub stats line in 15 s");
}

// What a case may move at the hub: a count, or "some" (a refused client
// dials again, up to 20 times in its 5 s). Anything not named must stay.
const WATCHED = [
	"admitted",
	"invalid-path",
	"invalid-authority",
	"reset",
	"live_dropped",
];

const PASS = { code: 0, out: /^ok 1 - setup-only$/m, hub: { admitted: 1 } };
const OBJECT = {
	code: 0,
	out: /^object group=\d+ id=\d+ bytes=[1-9]\d*$/m,
	hub: { admitted: 1 },
};
const closed = (hex, reason, hub = { [reason]: "some" }) => ({
	code: 1,
	out: new RegExp(`peer closed with code ${hex}: ${reason}"`),
	hub,
	refusal: true,
});
const BAD_PATH = closed("0x8", "invalid-path");
const hubMoved = (want = 0, by = 0) => (want === "some" ? by > 0 : by === want);

function casesOf(open, auth) {
	const at = (host, room) =>
		`moqt://${host}:${E2E_PORT}/?room=${room.id}&host=${room.host}`;
	const join = at("localhost", open);
	const ns = `wired/moqt_chat/${open.id}`;
	const sub = (track) => ["-t", "subscribe-one", "-ns", ns, "-track", track];
	// Well formed, and no room's id: the open room's with its first
	// character changed.
	const nobody = {
		...open,
		id: (open.id[0] === "A" ? "B" : "A") + open.id.slice(1),
	};
	return [
		{ name: "auth-room", url: at("localhost", auth), ...BAD_PATH },
		{ name: "join", url: join, ...PASS },
		{ name: "upper", url: at("LOCALHOST", open), ...PASS },
		{ name: "subscribe-chat", url: join, args: sub("user1"), ...OBJECT },
		{
			name: "subscribe-audio",
			url: join,
			args: sub("user1/audio"),
			...OBJECT,
		},
		{
			name: "no-authority",
			url: join,
			args: ["-t", "setup-only", "-no-authority"],
			...closed("0x19", "invalid-authority"),
		},
		{ name: "unknown-room", url: at("localhost", nobody), ...BAD_PATH },
		{
			name: "no-path",
			bin: "upstream",
			url: `moqt://localhost:${E2E_PORT}`,
			...BAD_PATH,
		},
		{ name: "empty-path", url: `moqt://localhost:${E2E_PORT}`, ...BAD_PATH },
		// The SDK's policy answers, with no reason; the gate is not asked.
		{
			name: "other-authority",
			url: at("127.0.0.1", open),
			...closed("0x19", "", {}),
		},
	];
}

// One client run while the host keeps chatting: the chat Track only has an
// Object when somebody says something.
async function dial(t, c) {
	let done = false;
	const client = moqgo(c).finally(() => {
		done = true;
	});
	while (!done) {
		await sendChat(t.host, `s37 ${c.name}`);
		await sleep(500);
	}
	return client;
}

// The client reports its last attempt only, and its 5 s can end inside
// that one: such a refusal is dialed again.
async function dialRefusal(t, c) {
	let got = await dial(t, c);
	for (let i = 0; i < 2 && /context deadline exceeded/.test(got.out); i++)
		got = await dial(t, c);
	return got;
}

// Runs c against the hub and compares both ends: the client's exit and
// output, the hub's counters.
async function runCase(t, c) {
	const before = await hubStats();
	const startedAt = Date.now();
	const got = await (c.refusal ? dialRefusal : dial)(t, c);
	const endedAt = Date.now();
	const after = await hubStats();
	const hub = Object.fromEntries(
		WATCHED.map((k) => [k, (after[k] ?? 0) - (before[k] ?? 0)]),
	);
	t.report[c.name] = { url: c.url, startedAt, endedAt, ...got, hub };
	if (got.code !== c.code || !c.out.test(got.out))
		t.failures.push(`${c.name}: client exit ${got.code}: ${got.out}`);
	for (const k of WATCHED)
		if (!hubMoved(c.hub[k], hub[k]))
			t.failures.push(`${c.name}: hub ${k} moved by ${hub[k]}`);
}

// The open room with CHATROOM_PEOPLE (4) members refuses the join URI.
async function fullRoom(t, join) {
	for (const id of ["user2", "user3", "user4"]) {
		const g = await joinStabilityClient(t.opts(id, t.host.link));
		t.browsers.push(g);
	}
	await runCase(t, { ...join, name: "full-room", ...BAD_PATH });
	for (const g of t.browsers.splice(1)) await closeClient(g);
}

// A hub whose only SAN is other.test never opens a session. Named
// localhost (SNI localhost), it is the hub that ends the handshake, with
// unrecognized_name (112); dialed by address (no SNI), the hub shows its
// certificate and the client refuses it (bad_certificate, 42).
async function wrongName(t, rooms, open) {
	const logPath = path.join(evidence, "wrong-name.log");
	writeFileSync(logPath, "");
	const hub = await startServer({
		binPath: path.join(here, "../../server/wired_server"),
		logPath,
		args: [
			...["--port", String(WRONG_PORT)],
			...rooms.args(`moqt://localhost:${WRONG_PORT}`),
			...otherLeaf,
		],
	});
	const q = `/?room=${open.id}&host=${open.host}`;
	let named;
	let byIp;
	try {
		named = await moqgo({ url: `moqt://localhost:${WRONG_PORT}${q}` });
		byIp = await moqgo({ url: `moqt://127.0.0.1:${WRONG_PORT}${q}` });
	} finally {
		await hub.stop();
	}
	const log = readFileSync(logPath, "utf8");
	t.report["wrong-name"] = { named, byIp, hubLog: log };
	if (named.code !== 1 || /^ok 1/m.test(named.out))
		t.failures.push(`wrong-name: client exit ${named.code}: ${named.out}`);
	if (
		byIp.code !== 1 ||
		!/CRYPTO_ERROR 0x12a \(local\): uri: no subjectAltName/.test(byIp.out)
	)
		t.failures.push(`wrong-name by address: ${byIp.code}: ${byIp.out}`);
	for (const line of [
		/handshake failed \(TLS alert 112\)/,
		/closed by peer \(CONNECTION_CLOSE\) \(TLS alert 42\)/,
		/moqt relay: .* sessions=0 closed=0 /,
	])
		if (!line.test(log)) t.failures.push(`wrong-name: hub log lacks ${line}`);
}

const roomOf = (client) => {
	const q = new URL(client.link).searchParams;
	return { id: q.get("room"), host: q.get("host") };
};

export async function run({ pageUrl, server, rooms, log }) {
	const t = { report: {}, failures: [], browsers: [] };
	t.opts = (participantId, url) => ({
		pageUrl: url,
		serverUrl: E2E_SERVER_URL,
		certHash: server.certHash,
		participantId,
	});
	try {
		log("key 9 creates the open room, key 1 an auth room");
		t.host = await createRoomClient(
			{ ...t.opts("user1", pageUrl), initScripts: [VOICE_ON_STREAM_SCRIPT] },
			9,
			"open",
		);
		t.browsers.push(t.host);
		const authHost = await createRoomClient(
			t.opts("user1", pageUrl),
			1,
			"auth",
		);
		t.browsers.push(authHost);
		const open = roomOf(t.host);
		t.report.rooms = { open, auth: roomOf(authHost) };
		// The Tracks the client subscribes are user1's.
		const id = await t.host.page.evaluate(
			() => JSON.parse(localStorage.getItem("moqt-chat.join")).name,
		);
		if (id !== "user1") t.failures.push(`the open room's host is ${id}`);
		const cases = casesOf(open, t.report.rooms.auth);
		for (const c of cases) {
			log(c.name);
			await runCase(t, c);
			// Fewer Chromes for the rest (4 cores): only its case needs it.
			if (c.name === "auth-room") await closeClient(t.browsers.pop());
		}
		log("full-room");
		await fullRoom(t, cases[1]);
		log("wrong-name");
		await wrongName(t, rooms, open);
	} finally {
		for (const c of t.browsers) await closeClient(c);
	}
	for (const e of t.host?.errors ?? [])
		t.failures.push(`host page error: ${e}`);
	return { report: t.report, failures: t.failures };
}
