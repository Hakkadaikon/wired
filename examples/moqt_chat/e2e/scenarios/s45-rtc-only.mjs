// S45 rtc-only: a browser that speaks plain WebRTC and no MoQT
// (lib/rtcOnlyClient.mjs, no product UI) joins a room through the hub's
// bridge, POST /rtc on the --qmux-port listener. user1 is an ordinary
// client with voice, camera and screen.
//   A -- user2's POST is answered 200 and its link comes up; user1's
//        roster shows it;
//   M -- voice and pictures arrive both ways: user2 decodes user1's camera
//        and screen and receives its voice, user1 plays user2's voice and
//        draws its camera;
//   C -- a chat text arrives each way;
//   I -- user2 restarts ICE with a second offer: the answer has new
//        credentials and the connection moves to a pair of the new ones;
//        voice and chat go on, the session stays the same and nobody sees
//        user2 leave or join;
//   S -- user3 joins with voice and a data channel only, then adds a camera
//        and the receive sections, which stand behind the data channel; it
//        gets everyone's pictures and the others get its camera;
//   D -- user2 stops receiving user1's screen (inactive) and takes it again.
//        Counted in octets of the whole connection, with voice and cameras
//        off: the browser has no counts of a section that is inactive;
//   6 -- on a host with IPv6, user4 is connected over IPv6;
//   R -- a room that requires a login answers 403 "unauthorized" without a
//        token and 200 with one; the open room with four members answers a
//        fifth 403 "room-full".
//
//   just e2e-stability s45-rtc-only

import { E2E_PORT } from "../lib/args.mjs";
import {
	directOptions,
	startCamera,
	startScreen,
	waitDrawn,
} from "../lib/directMedia.mjs";
import { keyOf, sawChat, sendChat } from "../lib/nostrE2e.mjs";
import { makeQmuxLeaf } from "../lib/qmuxLeaf.mjs";
import {
	joinRtcOnly,
	joinToken,
	launchRtcOnly,
	rtcOnlyByteRate,
	rtcOnlyChange,
	rtcOnlyFamily,
	rtcOnlyMessages,
	rtcOnlyOnNewestPair,
	rtcOnlyReceived,
	rtcOnlySend,
	waitFor,
} from "../lib/rtcOnlyClient.mjs";
import {
	clientMetrics,
	closeClient,
	createRoomClient,
	joinStabilityClient,
} from "../lib/stabilityClient.mjs";
import { ownIpv4, ownIpv6 } from "../lib/udpProxy.mjs";

const leaf = makeQmuxLeaf("s45");
const ip6 = ownIpv6();
export const serverArgs = [
	...["--qmux-port", String(E2E_PORT)],
	...["--webrtc", "--webrtc-ip", ownIpv4()],
	...(ip6 ? ["--webrtc-ip6", ip6.address] : []),
	...(ip6?.internal ? ["--webrtc-loopback"] : []),
	...leaf.serverArgs,
];

// The page reads the answers of another origin, so the hub has to name the
// page's Origin in them: it does for those on its allow-list.
export const serverEnv = {
	WIRED_ALLOWED_ORIGINS: "http://localhost:8093", // run-stability.sh's frontend
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const HUB = `https://localhost:${E2E_PORT}`;

const roomOf = (client) => {
	const q = new URL(client.link).searchParams;
	return { room: q.get("room"), host: q.get("host") };
};

// Gate M, user2's side and then user1's.
async function mediaBothWays(user1, user2, t) {
	const from1 = () => rtcOnlyReceived(user2).then((r) => r.user1);
	const enough = (r) => r.audio > 100 && r.camera > 10 && r.screen > 5;
	if (!(await waitFor(from1, enough)))
		t.failures.push("gate M: user2 misses some of user1's media");
	t.report.user2Received = await rtcOnlyReceived(user2);
	const played = voiceOfUser2(user1);
	if (!(await waitFor(played, (n) => n > 100)))
		t.failures.push("gate M: user1 got no voice of user2");
	t.report.user1VoiceFrames = await played();
	if ((await waitDrawn(user1, "user2", "camera", 0, 15000)) === null)
		t.failures.push("gate M: user1 never drew user2's camera");
}

async function chatBothWays(user1, user2, t) {
	await sendChat(user1, "s45:user1");
	const got = (all) =>
		all.some((m) => m.from === "user1" && m.text === "s45:user1");
	if (!(await waitFor(() => rtcOnlyMessages(user2), got)))
		t.failures.push("gate C: user2 never got user1's message");
	await rtcOnlySend(user2, "s45:user2");
	if (!(await sawChat(user1, "s45:user2", 15000)))
		t.failures.push("gate C: user1 never got user2's message");
	t.report.user2Messages = await rtcOnlyMessages(user2);
}

// A later offer has to be taken, and to stay in the session.
async function changed(client, t, what, change, more) {
	const r = await rtcOnlyChange(client, change, more);
	t.report[what] = r;
	if (r.status !== 200)
		t.failures.push(`${what}: ${r.status} ${r.reason}, not 200`);
	else if (!r.sameSession) t.failures.push(`${what}: another session value`);
	return r.status === 200;
}

// Whether `read` still grows by `by` within 15 s.
async function grows(read, by = 50) {
	const from = await read();
	return waitFor(read, (n) => n >= from + by);
}

const voiceOfUser2 = (user1) => async () =>
	((await clientMetrics(user1))?.voiceTapEvents ?? []).filter(
		(e) => e.dir === "recv" && e.src === "user2",
	).length;

// Gate I; watcher is another RTC-only page, told of every join and leave.
async function restartIce(user1, user2, watcher, t) {
	const seen = async () =>
		(await rtcOnlyMessages(watcher)).filter(
			(m) => m.from === "user2" && m.kind !== "chat",
		).length;
	const before = await seen();
	if (await changed(user2, t, "gate I", "restart")) {
		if (!t.report["gate I"].restarted)
			t.failures.push("gate I: the answer has the old ICE credentials");
		if (!(await waitFor(() => rtcOnlyOnNewestPair(user2), Boolean)))
			t.failures.push("gate I: still on a pair from before the restart");
	}
	const heard = () => rtcOnlyReceived(user2).then((r) => r.user1.audio);
	if (!(await grows(heard)))
		t.failures.push("gate I: user2 lost user1's voice");
	if (!(await grows(voiceOfUser2(user1))))
		t.failures.push("gate I: user1 lost user2's voice");
	await rtcOnlySend(user2, "s45:restarted");
	if (!(await sawChat(user1, "s45:restarted", 15000)))
		t.failures.push("gate I: no chat after the restart");
	if ((await seen()) !== before)
		t.failures.push("gate I: user2 was seen leaving or joining");
}

// Gate S.
async function addSections(user1, user3, t) {
	if (!(await changed(user3, t, "gate S", "add"))) return;
	const all = () => rtcOnlyReceived(user3);
	const enough = (r) =>
		r.user1.audio > 50 &&
		r.user1.camera > 5 &&
		r.user1.screen > 5 &&
		r.user2.audio > 50 &&
		r.user2.camera > 5;
	if (!(await waitFor(all, enough)))
		t.failures.push("gate S: user3 misses media on the added sections");
	t.report.user3Received = await all();
	if ((await waitDrawn(user1, "user3", "camera", 0, 15000)) === null)
		t.failures.push("gate S: user1 never drew user3's camera");
}

// Gate D. user1 is user2's first mate and user3 the second: sections 0 and 1
// bring their voices, 3 and 4 their cameras, 6 is user1's screen.
async function stopAndTake(user2, t) {
	const screen = () => rtcOnlyReceived(user2).then((r) => r.user1.screen);
	const turn = (what, directions) =>
		changed(user2, t, `gate D, ${what}`, "direction", { directions });
	const rate = async () => {
		await sleep(2000); // what was on its way, and repairs of it
		return rtcOnlyByteRate(user2, 5000);
	};
	const alone = { 0: "sendonly", 1: "inactive", 3: "sendonly", 4: "inactive" };
	if (!(await turn("screen alone", alone))) return;
	const withScreen = await rate();
	if (!(await turn("screen off", { 6: "inactive" }))) return;
	const without = await rate();
	t.report.octetsPerSecond = { withScreen, without };
	if (without > withScreen / 2)
		t.failures.push(
			`gate D: the screen kept coming: ${without} octets/s, ${withScreen} with it`,
		);
	const from = await screen();
	const all = {
		...{ 0: "sendrecv", 1: "recvonly" },
		...{ 3: "sendrecv", 4: "recvonly", 6: "sendrecv" },
	};
	if (!(await turn("all on", all))) return;
	if (!(await waitFor(screen, (n) => n > 5 + from)))
		t.failures.push("gate D: the screen never came back");
}

const joiner = (pageUrl, browser) => (room, id, extra) =>
	joinRtcOnly(browser(), { origin: pageUrl, hub: HUB, room, id, ...extra });

// Reports a join and holds its POST's answer against what is due.
const expecter = (t) => (what, r, status, reason) => {
	t.report[what] = { status: r.status, reason: r.reason, ms: r.joinMs };
	if (r.status !== status || (reason && r.reason.trim() !== reason))
		t.failures.push(
			`${what}: ${r.status} ${r.reason ?? ""}, not ${status} ${reason ?? ""}`,
		);
	return r;
};

export async function run({ pageUrl, serverUrl, server, log }) {
	const t = { report: {}, failures: [] };
	const clients = [];
	let browser;
	const product = (tag) =>
		directOptions({
			pageUrl,
			serverUrl,
			certHash: server.certHash,
			participantId: tag,
		});
	const join = joiner(pageUrl, () => browser);
	const expect = expecter(t);
	try {
		log("user1 joins with the product, camera and screen on");
		const user1 = await joinStabilityClient(product("user1"));
		clients.push(user1);
		await startCamera(user1);
		await startScreen(user1);
		browser = await launchRtcOnly(leaf.spkiFlag, ip6?.internal);
		const open = roomOf(user1);

		log("user2 joins by POST");
		const user2 = expect("gate A", await join(open, "user2"), 200);
		await user1.page
			.waitForSelector('[data-testid="quality-user2"]', { timeout: 10000 })
			.catch(() => t.failures.push("gate A: user1's roster lacks user2"));
		await mediaBothWays(user1, user2, t);
		await chatBothWays(user1, user2, t);

		log("user3 joins with voice only; user2 restarts ICE");
		const user3 = expect(
			"join user3",
			await join(open, "user3", { sections: "audio" }),
			200,
		);
		await restartIce(user1, user2, user3, t);
		log("sections are added, stopped and taken again");
		await addSections(user1, user3, t);
		await stopAndTake(user2, t);

		log("the room fills up");
		const last = { camera: false, family: ip6 ? 6 : 0 };
		const user4 = expect("join user4", await join(open, "user4", last), 200);
		t.report.user4Family = await rtcOnlyFamily(user4);
		if (ip6 && t.report.user4Family !== 6)
			t.failures.push("gate 6: user4 is not connected over IPv6");
		expect("gate R, full", await join(open, "user4"), 403, "room-full");

		log("a room that requires a login");
		const host = await createRoomClient(product("user1"), 1, "auth");
		clients.push(host);
		const auth = roomOf(host);
		expect("gate R, no token", await join(auth, "user2"), 403, "unauthorized");
		const token = joinToken(HUB, auth, keyOf(2));
		expect("gate R, token", await join(auth, "user2", { token }), 200);

		for (const c of [user1, user2, user3, user4, host])
			for (const e of c.errors) t.failures.push(`${c.id ?? c.tag}: ${e}`);
	} finally {
		await browser?.close().catch(() => {});
		for (const c of clients) await closeClient(c);
	}
	return t;
}
