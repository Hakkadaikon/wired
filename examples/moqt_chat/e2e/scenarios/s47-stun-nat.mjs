// S47 stun-nat: the hub as deployed, answering STUN but without the WebRTC
// bridge (WIRED_WEBRTC_STUN=1, WIRED_BIND to one address, WIRED_NO_DF=1).
// user1 and user2 sit in two homes behind NATs of their own (natLab.mjs),
// user3 joins over QMux from the outside.
//   N -- the page asks this hub for its outside address, and both pages learn
//        their router's (a server-reflexive candidate);
//   A -- the links between user1 and user2 turn direct within --direct-max-ms
//        (default 20 s), and run between the two routers' addresses;
//   V -- the direct voice gates hold over --soak-ms (default 15 s);
//   Q -- user1 is on WebTransport and user3 on QMux, and chat reaches
//        everyone, also while the hub gets more questions than it answers;
//   R -- of 600 Binding requests a second the hub answers 200 a second and a
//        burst of 200 at most, with 32 octets, from the address asked; what
//        is no plain Binding request gets no answer.
// --stun=off is the counter-check: no STUN in the hub, and the links must
// stay on the hub. Needs root, and a frontend built with
// NEXT_PUBLIC_STUN_URL=stun:198.51.100.1:<WIRED_E2E_PORT> (--pages=<dir>,
// default frontend/out).
//
//   just e2e-stability s47-stun-nat

import path from "node:path";
import { arg, E2E_PORT } from "../lib/args.mjs";
import {
	directOptions,
	directVoiceFailures,
	peerPath,
	rtcStats,
	rtcVoiceBetween,
	waitPath,
} from "../lib/directMedia.mjs";
import { OUTSIDE_IP, startNatLab } from "../lib/natLab.mjs";
import { sawChat, sendChat } from "../lib/nostrE2e.mjs";
import { makeQmuxLeaf } from "../lib/qmuxLeaf.mjs";
import {
	closeClient,
	joinStabilityClient,
	transportInUse,
} from "../lib/stabilityClient.mjs";
import { askStun, bindingRequest } from "../lib/stunAsk.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const PAGES = arg(
	"pages",
	path.join(import.meta.dirname, "../../frontend/out"),
);
const PAGES_PORT = 8093;
const stun = arg("stun", "on") !== "off";

// The hub binds the outside address, so that has to exist before it starts.
const lab = startNatLab(2);
process.once("exit", lab.stop);
const leaf = makeQmuxLeaf("s47", OUTSIDE_IP);
export const serverArgs = [
	...["--qmux-port", String(E2E_PORT)],
	...leaf.serverArgs,
];
export const publicUrl = `https://${OUTSIDE_IP}:${E2E_PORT}`;
export const serverEnv = {
	WIRED_BIND: OUTSIDE_IP,
	WIRED_NO_DF: "1",
	...(stun ? { WIRED_WEBRTC_STUN: "1" } : {}),
};

// The connection's servers, its candidates and the pair in use.
const iceOf = (client) =>
	client.page.evaluate(async () => {
		const pc = window.__wiredPcs.findLast(
			(c) => c.connectionState !== "closed",
		);
		if (!pc) return { servers: [], own: [], pair: null };
		const all = await pc.getStats();
		const rows = [...all.values()];
		const show = (c) => c && { type: c.candidateType, address: c.address };
		const used = rows.find(
			(s) =>
				s.type === "candidate-pair" && s.nominated && s.state === "succeeded",
		);
		return {
			servers: pc.getConfiguration().iceServers.flatMap((s) => s.urls),
			own: rows.filter((s) => s.type === "local-candidate").map(show),
			pair: used && {
				local: show(all.get(used.localCandidateId)),
				remote: show(all.get(used.remoteCandidateId)),
			},
		};
	});

// Gate N and the addresses of gate A.
function checkIce(tag, ice, home, peer, failures) {
	const want = `stun:${OUTSIDE_IP}:${E2E_PORT}`;
	if (!ice.servers.includes(want))
		failures.push(`gate N: ${tag} asks ${ice.servers}, not ${want}`);
	if (!ice.own.some((c) => c.type === "srflx" && c.address === home.outside))
		failures.push(`gate N: ${tag} did not learn ${home.outside}`);
	if (ice.pair?.remote?.address !== peer.outside)
		failures.push(`gate A: ${tag} sends to ${JSON.stringify(ice.pair)}`);
}

async function voiceSoak(clients, ms, failures) {
	const before = await Promise.all(clients.map(rtcStats));
	await sleep(ms);
	const after = await Promise.all(clients.map(rtcStats));
	return clients.map((c, i) => {
		const rows = rtcVoiceBetween(before[i], after[i]);
		for (const f of directVoiceFailures(c.tag, rows, 1, ms / 1000))
			failures.push(`gate V: ${f}`);
		return rows;
	});
}

async function chatAll(clients, when, failures) {
	for (const from of clients) {
		const text = `s47:${when}:${from.tag}`;
		await sendChat(from, text);
		for (const to of clients)
			if (!(await sawChat(to, text, 10000)))
				failures.push(`gate Q: ${to.tag} never got ${text}`);
	}
}

// Gate R, with the chat of gate Q going on.
async function questions(clients, failures) {
	const ask = { address: OUTSIDE_IP, port: E2E_PORT };
	const seconds = 5;
	const flood = askStun({
		...ask,
		perSecond: 600,
		ms: seconds * 1000,
		make: bindingRequest,
	});
	await chatAll(clients, "busy", failures);
	const many = await flood;
	const limit = 200 * (seconds + 1) + 20; // the clock's granularity
	const bad = [
		[many.answers > limit, `${many.answers} answers, limit ${limit}`],
		[many.answers < 200 * seconds, `only ${many.answers} answers`],
		[many.longest !== 32, `an answer of ${many.longest} octets`],
		[
			many.from.join() !== `${OUTSIDE_IP}:${E2E_PORT}`,
			`answers from ${many.from}`,
		],
		[
			many.mapped.join() !== `${OUTSIDE_IP}:${many.own}`,
			`told ${many.mapped}, asked from port ${many.own}`,
		],
	];
	await sleep(1500); // the allowance is full again
	const indication = () => {
		const b = bindingRequest();
		b.writeUInt16BE(0x0011, 0);
		return b;
	};
	const withUser = () => {
		const b = Buffer.concat([
			bindingRequest(),
			Buffer.from("0006000461626364", "hex"),
		]);
		b.writeUInt16BE(8, 2);
		return b;
	};
	const other = {};
	for (const [name, make] of Object.entries({ indication, withUser })) {
		const r = await askStun({ ...ask, perSecond: 50, ms: 1000, make });
		other[name] = r.answers;
		bad.push([r.answers > 0, `${r.answers} answers to ${name}`]);
	}
	// Silence counts only while the responder is alive.
	const after = await askStun({
		...ask,
		perSecond: 10,
		ms: 1000,
		make: bindingRequest,
	});
	bad.push([after.answers === 0, "no answer to a plain request at the end"]);
	other.plainAfter = after.answers;
	for (const [hit, text] of bad) if (hit) failures.push(`gate R: ${text}`);
	return { many, other };
}

export async function run({ pageUrl, server, log }) {
	const directMaxMs = Number(arg("direct-max-ms", "20000"));
	const failures = [];
	const report = { stun };
	const clients = [];
	const join = async (tag, more) => {
		log(`joining ${tag}`);
		const c = await joinStabilityClient(
			directOptions({
				pageUrl,
				serverUrl: `${publicUrl}/`,
				certHash: server.certHash,
				participantId: tag,
				...more,
				// The hub's address is none of localhost: a proxy of the machine
				// must not get these connections.
				chromeArgs: ["--no-proxy-server", ...(more.chromeArgs ?? [])],
			}),
		);
		clients.push(c);
		return c;
	};
	try {
		for (const h of lab.homes) h.pages(PAGES, PAGES_PORT);
		await sleep(1000);
		const user1 = await join("user1", {
			launch: lab.homes[0].launch,
			transport: "quic",
		});
		const user2 = await join("user2", { launch: lab.homes[1].launch });
		const two = [user1, user2];
		report.directMs = await Promise.all([
			waitPath(user1, "user2", "direct", ["voice"], directMaxMs),
			waitPath(user2, "user1", "direct", ["voice"], directMaxMs),
		]);
		report.ice = await Promise.all(two.map(iceOf));
		if (!stun) {
			report.path = await peerPath(user1, "user2");
			if (report.directMs.some((ms) => ms !== null))
				failures.push("a link turned direct without STUN: the NATs leak");
			await chatAll(two, "no-stun", failures);
			return { report, failures };
		}
		if (report.directMs.includes(null))
			failures.push(`gate A: not direct within ${directMaxMs} ms`);
		const [h1, h2] = lab.homes;
		checkIce("user1", report.ice[0], h1, h2, failures);
		checkIce("user2", report.ice[1], h2, h1, failures);
		report.voice = await voiceSoak(
			two,
			Number(arg("soak-ms", "15000")),
			failures,
		);

		const user3 = await join("user3", {
			transport: "qmux",
			chromeArgs: [leaf.spkiFlag],
		});
		report.transports = await Promise.all(clients.map(transportInUse));
		if (!report.transports[0].includes("WebTransport"))
			failures.push(`gate Q: user1 is on "${report.transports[0]}"`);
		if (!report.transports[2].includes("QMux"))
			failures.push(`gate Q: user3 is on "${report.transports[2]}"`);
		await chatAll(clients, "quiet", failures);
		log("more questions than the hub answers");
		report.questions = await questions(clients, failures);
		report.pathAfter = await peerPath(user1, "user2");
		report.path3 = await peerPath(user3, "user1");
		if (report.pathAfter?.path !== "direct")
			failures.push("gate A: the link did not stay direct");
		for (const c of clients)
			for (const e of c.errors) failures.push(`${c.tag} page error: ${e}`);
	} finally {
		for (const c of clients) await closeClient(c);
		lab.stop();
	}
	return { report, failures };
}
