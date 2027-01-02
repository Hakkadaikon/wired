// Rooms in e2e. The hub always runs rooms (--public-url) and checks
// every creator's NIP-05 with its own HTTPS client, so every run also
// starts the NIP-05 fixture: a test CA, an HTTPS server with a *.e2e.test
// certificate it signed, serving nostr.json (Node/OpenSSL, the independent
// peer for the hub's TLS 1.3 client), and a UDP DNS responder answering
// 127.0.0.1 for every *.e2e.test name. The hub trusts only the test CA
// (--nip05-ca), asks the responder (--nip05-resolver) and connects to the
// HTTPS server's port (--nip05-e2e-pin). A creator page gets a fake
// profile relay (kind 0 with nip05) and creates the room through the
// Create room UI.
//
// Test key n has the NIP-05 user@k<n>.e2e.test: one domain per key, since
// the hub allows one room per creator domain.

import { execFileSync } from "node:child_process";
import { createSocket } from "node:dgram";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
import os from "node:os";
import path from "node:path";
import { createSecureContext } from "node:tls";
import { fileURLToPath } from "node:url";
import { finalizeEvent } from "nostr-tools/pure";
import { defaultRoom, withDefaultRoom } from "./args.mjs";
import { keyOf, nostrLogin, pubkeyOf, WAIT_MS } from "./nostrE2e.mjs";

const FAKE_RELAY = "wss://relay.e2e.test/";

export const nip05Of = (n) => `user@k${n}.e2e.test`;

/** What the run's hub logs to: run-scenario.mjs sets it, the bash
 * harnesses export WIRED_E2E_HUB_LOG. */
export const hubLog = { path: process.env.WIRED_E2E_HUB_LOG ?? "" };

/** The default room's host: a test key no scenario logs in with. */
export const DEFAULT_HOST_KEY = 9;

/** How the fixture answers key n's nostr.json (setNip05): "ok" (its own
 * key), "wrong" (another key's), "redirect" (302), "hang" (no reply);
 * "untrusted" (a leaf from a CA the hub does not trust) and "wrong-name"
 * (a trusted leaf for *.other.test) fail in TLS before any reply. */
const nip05Modes = new Map();

const fixtureReplies = {
	ok: (res, n) => res.end(JSON.stringify({ names: { user: pubkeyOf(n) } })),
	wrong: (res, n) =>
		res.end(JSON.stringify({ names: { user: pubkeyOf(n + 1) } })),
	redirect: (res) => {
		res.statusCode = 302;
		res.setHeader("location", "https://elsewhere.e2e.test/");
		res.end();
	},
	hang: () => {},
};

const keyOfHost = (host) => Number(/^k(\d+)\.e2e\.test$/.exec(host)?.[1]);

// nostr.json for user@k<n>.e2e.test: the hub sends Host k<n>.e2e.test.
function fixtureReply(req, res) {
	const n = keyOfHost(req.headers.host ?? "");
	res.setHeader("content-type", "application/json");
	if (!n || !req.url?.endsWith("/.well-known/nostr.json?name=user"))
		return res.end(JSON.stringify({ names: {} }));
	(fixtureReplies[nip05Modes.get(n)] ?? fixtureReplies.ok)(res, n);
}

const openssl = (...args) => execFileSync("openssl", args, { stdio: "ignore" });
const EC = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"];

// A self-signed CA <name>.pem / <name>.key in dir.
function makeCa(f, name) {
	openssl(
		...["req", "-x509", ...EC, "-nodes", "-days", "2"],
		...["-subj", `/CN=wired e2e ${name}`, "-keyout", f(`${name}.key`)],
		...["-addext", "basicConstraints=critical,CA:TRUE"],
		...["-addext", "keyUsage=critical,keyCertSign,cRLSign"],
		...["-out", f(`${name}.pem`)],
	);
}

// A serverAuth leaf <name>.pem / <name>.key for DNS:san, signed by ca.
function makeLeaf(f, name, ca, san, serial) {
	writeFileSync(
		f(`${name}.ext`),
		"basicConstraints=critical,CA:FALSE\n" +
			"keyUsage=critical,digitalSignature\n" +
			`extendedKeyUsage=serverAuth\nsubjectAltName=DNS:${san}\n`,
	);
	openssl(
		...["req", "-new", ...EC, "-nodes", "-subj", `/CN=${name}`],
		...["-keyout", f(`${name}.key`), "-out", f(`${name}.csr`)],
	);
	openssl(
		...["x509", "-req", "-in", f(`${name}.csr`), "-CA", f(`${ca}.pem`)],
		...["-CAkey", f(`${ca}.key`), "-set_serial", serial, "-days", "1"],
		...["-sha256", "-extfile", f(`${name}.ext`), "-out", f(`${name}.pem`)],
	);
	return {
		key: readFileSync(f(`${name}.key`)),
		cert: readFileSync(f(`${name}.pem`)),
	};
}

// The trusted test CA with a *.e2e.test leaf, a *.other.test leaf from
// the same CA, and a *.e2e.test leaf from a second, untrusted CA.
function makePki(dir) {
	const f = (name) => path.join(dir, name);
	makeCa(f, "ca");
	makeCa(f, "ca2");
	return {
		ca: f("ca.pem"),
		ok: makeLeaf(f, "leaf", "ca", "*.e2e.test", "2"),
		"wrong-name": makeLeaf(f, "other", "ca", "*.other.test", "3"),
		untrusted: makeLeaf(f, "stranger", "ca2", "*.e2e.test", "4"),
	};
}

// RFC 1035 4.1: the reply to one query. A *.e2e.test A question gets one
// answer, 127.0.0.1 (a pointer to the question name); anything else is
// answered with no records.
export function dnsReply(q) {
	let i = 12;
	while (i < q.length && q[i]) i += q[i] + 1;
	const qend = i + 5; // the root byte, QTYPE, QCLASS
	if (q.length < qend || q.readUInt16BE(4) !== 1) return null;
	const labels = [];
	for (let k = 12; q[k]; k += q[k] + 1)
		labels.push(q.subarray(k + 1, k + 1 + q[k]).toString("latin1"));
	const name = labels.join(".").toLowerCase();
	const hit = q.readUInt16BE(i + 1) === 1 && name.endsWith(".e2e.test");
	const head = Buffer.from(q.subarray(0, qend));
	head.writeUInt16BE(0x8180, 2); // QR, RD, RA, NOERROR
	head.writeUInt16BE(hit ? 1 : 0, 6);
	head.writeUInt32BE(0, 8); // NSCOUNT, ARCOUNT
	if (!hit) return head;
	const rr = Buffer.from([
		0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1,
	]);
	return Buffer.concat([head, rr]);
}

async function startDns() {
	const sock = createSocket("udp4");
	sock.on("message", (q, from) => {
		const r = dnsReply(q);
		if (r) sock.send(r, from.port, from.address);
	});
	await new Promise((r) => sock.bind(0, "127.0.0.1", r));
	return sock;
}

// The certificate is picked by SNI, so a key's mode can make TLS fail.
async function startFixture(dir) {
	const pki = makePki(dir);
	const ctx = (mode) => createSecureContext(pki[mode] ?? pki.ok);
	const srv = createServer(
		{
			...pki.ok,
			SNICallback: (name, cb) => cb(null, ctx(nip05Modes.get(keyOfHost(name)))),
		},
		fixtureReply,
	);
	await new Promise((r) => srv.listen(0, "127.0.0.1", r));
	return { srv, ca: pki.ca };
}

/** The NIP-05 fixture; `args(publicUrl)` are the hub's room flags
 * (publicUrl: the scheme://host:port the creating page connects to, the
 * NIP-98 "u"); setNip05(n, mode) changes how key n's lookup is answered. */
export async function startRoomServices() {
	// The directory holds the fixture's private keys: gone with the run.
	const dir = mkdtempSync(path.join(os.tmpdir(), "nip05-fixture-"));
	const removeDir = () => rmSync(dir, { recursive: true, force: true });
	process.on("exit", removeDir);
	const fixture = await startFixture(dir);
	const dns = await startDns();
	const addr = (port) => `127.0.0.1:${port}`;
	return {
		args: (publicUrl) => [
			...["--public-url", publicUrl],
			...["--nip05-ca", fixture.ca],
			...["--nip05-resolver", addr(dns.address().port)],
			...["--nip05-e2e-pin", addr(fixture.srv.address().port)],
		],
		setNip05: (n, mode) => nip05Modes.set(n, mode),
		async stop() {
			dns.close();
			fixture.srv.closeAllConnections();
			await new Promise((r) => fixture.srv.close(r));
			removeDir();
		},
	};
}

/** A page script: window.WebSocket answers every REQ from events, then
 * EOSE -- the creator's profile relay, so its kind 0 nip05 shows. */
export function fakeRelayScript(events) {
	return `(() => {
  const EVENTS = ${JSON.stringify(events)};
  const match = (f, e) =>
    (!f.kinds || f.kinds.includes(e.kind)) &&
    (!f.authors || f.authors.includes(e.pubkey));
  class FakeRelay {
    static CONNECTING = 0; static OPEN = 1; static CLOSING = 2; static CLOSED = 3;
    constructor(url) {
      this.url = url;
      this.readyState = 0;
      setTimeout(() => { this.readyState = 1; this.onopen?.(); });
    }
    emit(m) { setTimeout(() => this.onmessage?.({ data: JSON.stringify(m) })); }
    send(d) {
      const [op, sub, ...filters] = JSON.parse(d);
      if (op !== "REQ") return;
      for (const e of EVENTS)
        if (filters.some((f) => match(f, e))) this.emit(["EVENT", sub, e]);
      this.emit(["EOSE", sub]);
    }
    close() {
      this.readyState = 3;
      setTimeout(() => this.onclose?.({ code: 1000, reason: "" }));
    }
  }
  window.WebSocket = FakeRelay;
})();`;
}

/** Key n's kind 0 carrying its NIP-05. */
export const profileOf = (n) =>
	finalizeEvent(
		{
			kind: 0,
			created_at: Math.floor(Date.now() / 1000),
			tags: [],
			content: JSON.stringify({ nip05: nip05Of(n) }),
		},
		keyOf(n),
	);

/** joinStabilityClient options that make key n create a room (mode open
 * or auth) through the UI, then connect as its host. */
export function creator(pageUrl, n, mode = "open") {
	const u = new URL(pageUrl);
	u.searchParams.delete("room");
	u.searchParams.delete("host");
	u.searchParams.set("relays", FAKE_RELAY);
	const login = nostrLogin(keyOf(n));
	return {
		pageUrl: u.href,
		initScripts: [fakeRelayScript([profileOf(n)])],
		beforeConnect: async (page) => {
			await login(page);
			await page.waitForSelector(
				'[data-testid="create-room"][aria-disabled="false"]',
				{ timeout: WAIT_MS },
			);
			await page.click(`[data-testid="room-mode-${mode}"]`);
			await page.click('[data-testid="create-room"]');
			await page.waitForSelector('[data-testid="room-joining"]');
		},
	};
}

/** The link a guest joins by: pageUrl with the creator page's room and
 * host, off the profile relays. */
export async function linkOf(client, pageUrl) {
	const here = new URL(await client.page.evaluate(() => location.href));
	const u = new URL(pageUrl);
	u.searchParams.set("relays", "");
	u.searchParams.set("room", here.searchParams.get("room"));
	u.searchParams.set("host", here.searchParams.get("host"));
	return u.href;
}

/** The hub log's current length: a mark for waitRoomLog's since. */
export const hubLogMark = () => readFileSync(hubLog.path, "utf8").length;

/** Waits for the hub's "moqt room: <what> <id6> slot=<i> <tail>" line
 * (live, or end with its why: host, alone, empty, lifetime, nip05) after
 * the log offset since (a hub restart re-creates the same id). */
export async function waitRoomLog(
	link,
	what,
	tail = "",
	timeoutMs = WAIT_MS,
	since = 0,
) {
	const id6 = new URL(link).searchParams.get("room").slice(0, 6);
	const line = new RegExp(`moqt room: ${what} ${id6} slot=\\d+ ${tail}`);
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (line.test(readFileSync(hubLog.path, "utf8").slice(since))) return true;
		await new Promise((r) => setTimeout(r, 100));
	}
	return false;
}

/** In the page: "connected", or the final screen's reason token (a
 * refused join never reaches connected); falsy while neither. */
export const settled = () =>
	document.querySelector('[data-testid="room-closed"]')?.dataset.reason ??
	(document
		.querySelector('[data-testid="status"]')
		?.getAttribute("data-status") === "connected" &&
		"connected");

/** A guest after a hub restart (which ends every room): back on its own
 * ("auto"), or, having come before the host re-created the room, on the
 * no-such-room screen, from which it joins again by hand ("manual") once
 * the room is live. Anything else is returned as a failure text. */
export async function guestBack(client, link, since, timeoutMs) {
	const page = client.page;
	const h = await page
		.waitForFunction(settled, { timeout: timeoutMs })
		.catch(() => null);
	const got = h && (await h.jsonValue());
	if (got === "connected") return "auto";
	if (got !== "no-such-room") return `came back as ${got}`;
	if (!(await waitRoomLog(link, "live", "", timeoutMs, since)))
		return "the room was not re-created";
	await page.click('[data-testid="room-closed-back"]');
	await page.click('[data-testid="connect"]');
	const ok = await page
		.waitForFunction(settled, { timeout: timeoutMs })
		.then((x) => x.jsonValue())
		.catch(() => null);
	return ok === "connected" ? "manual" : `manual rejoin: ${ok}`;
}

/** A counter of the hub's newest stats lines, e.g. "replaced" or "id-taken"
 * of "moqt rooms:", "sessions" or "closed" of "moqt relay". 0 before the
 * first line (every 10 s). */
export const hubCounter = (name) =>
	Number(
		[
			...readFileSync(hubLog.path, "utf8").matchAll(
				new RegExp(` ${name}=(\\d+)`, "g"),
			),
		].at(-1)?.[1] ?? 0,
	);

/** hubCounter once it reaches n, or what it is at the deadline. */
export async function waitCounter(name, n, timeoutMs = 15000) {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline && hubCounter(name) < n)
		await new Promise((r) => setTimeout(r, 500));
	return hubCounter(name);
}

/** The final screen's reason token once it shows, or null. */
export async function waitClosed(client, timeoutMs = WAIT_MS) {
	try {
		const h = await client.page.waitForFunction(
			() =>
				document.querySelector('[data-testid="room-closed"]')?.dataset.reason,
			{ timeout: timeoutMs },
		);
		return await h.jsonValue();
	} catch {
		return null;
	}
}

/** Clicks Leave: the session closes at once (a closed browser's session
 * may linger at the hub until the idle timeout). */
export const leave = (client) =>
	client.page.evaluate(() =>
		[...document.querySelectorAll("button")]
			.find((b) => b.textContent.includes("Leave"))
			?.click(),
	);

/** For harnesses that drive their own pages (load tests, e2e-screen): the
 * URL to open and the step before Join for the run's default room. The
 * first page creates it as DEFAULT_HOST_KEY; call created() once that page
 * is connected. */
export async function defaultRoomJoin(page, pageUrl) {
	if (defaultRoom.id)
		return {
			url: withDefaultRoom(pageUrl),
			beforeConnect: async () => {},
			created: async () => {},
		};
	const c = creator(pageUrl, DEFAULT_HOST_KEY);
	for (const s of c.initScripts) await page.evaluateOnNewDocument(s);
	return {
		url: c.pageUrl,
		beforeConnect: c.beforeConnect,
		created: async () => {
			const link = new URL(await linkOf({ page }, pageUrl));
			if (!(await waitRoomLog(link.href, "live")))
				throw new Error("the default room did not go live");
			defaultRoom.id = link.searchParams.get("room");
			defaultRoom.host = link.searchParams.get("host");
		},
	};
}

// `node roomsE2e.mjs <dir> <hub port>` (run.sh, run-voice.sh): starts the
// NIP-05 fixture, prints the hub's room flags on one line, and stops it on
// SIGTERM.
if (process.argv[1] === fileURLToPath(import.meta.url)) {
	const rooms = await startRoomServices();
	console.log(rooms.args(`https://localhost:${process.argv[3]}`).join(" "));
	process.on("SIGTERM", () => rooms.stop().then(() => process.exit(0)));
}
