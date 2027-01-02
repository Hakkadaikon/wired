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
	rtcOnlyMessages,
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
import { ownIpv4 } from "../lib/udpProxy.mjs";

const leaf = makeQmuxLeaf("s45");
export const serverArgs = [
	...["--qmux-port", String(E2E_PORT)],
	...["--rtc", "--rtc-ip", ownIpv4()],
	...leaf.serverArgs,
];

// The page reads the answers of another origin, so the hub has to name the
// page's Origin in them: it does for those on its allow-list.
export const serverEnv = {
	WIRED_ALLOWED_ORIGINS: "http://localhost:8093", // run-stability.sh's frontend
};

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
	const played = async () =>
		((await clientMetrics(user1))?.voiceTapEvents ?? []).filter(
			(e) => e.dir === "recv" && e.src === "user2",
		).length;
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
		browser = await launchRtcOnly(leaf.spkiFlag);
		const open = roomOf(user1);

		log("user2 joins by POST");
		const user2 = expect("gate A", await join(open, "user2"), 200);
		await user1.page
			.waitForSelector('[data-testid="quality-user2"]', { timeout: 10000 })
			.catch(() => t.failures.push("gate A: user1's roster lacks user2"));
		await mediaBothWays(user1, user2, t);
		await chatBothWays(user1, user2, t);

		log("the room fills up");
		for (const id of ["user3", "user4"])
			expect(`join ${id}`, await join(open, id, { camera: false }), 200);
		expect("gate R, full", await join(open, "user4"), 403, "room-full");

		log("a room that requires a login");
		const host = await createRoomClient(product("user1"), 1, "auth");
		clients.push(host);
		const auth = roomOf(host);
		expect("gate R, no token", await join(auth, "user2"), 403, "unauthorized");
		const token = joinToken(HUB, auth, keyOf(2));
		expect("gate R, token", await join(auth, "user2", { token }), 200);

		for (const c of [user1, user2, host])
			for (const e of c.errors) t.failures.push(`${c.id ?? c.tag}: ${e}`);
	} finally {
		await browser?.close().catch(() => {});
		for (const c of clients) await closeClient(c);
	}
	return t;
}
