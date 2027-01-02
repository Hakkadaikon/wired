// A participant without MoQT or the product's page: an empty page that
// speaks plain WebRTC to the hub's bridge (POST /rtc, wire.md 2.4). The
// bridge counts the sections of each kind: audio a0 a1 a2, video c0 c1 c2
// s0 s1 s2. The first of each three carries the page's own media, number j
// brings the j-th of user1..user4 without itself.

import { finalizeEvent } from "nostr-tools/pure";
import { resolveChromeLaunch } from "./chromeLaunch.mjs";
import { restartsIce } from "./rtcEndpoint.mjs";
import { launchChrome } from "./stabilityClient.mjs";

const IDS = ["user1", "user2", "user3", "user4"];

/** One Chrome for the run's RTC-only pages. It has to trust the hub's leaf
 * (makeQmuxLeaf's spkiFlag): a fetch cannot pin a certificate by hash.
 * loopback lets its connections use the loopback interface. */
export function launchRtcOnly(spkiFlag, loopback = false) {
	const { executablePath, env } = resolveChromeLaunch();
	return launchChrome({
		executablePath,
		headless: "new",
		env,
		args: [
			"--no-sandbox",
			"--use-fake-device-for-media-stream",
			"--use-fake-ui-for-media-stream",
			"--autoplay-policy=no-user-gesture-required",
			spkiFlag,
			...(loopback ? ["--allow-loopback-in-peer-connection"] : []),
		],
	});
}

/** The NIP-98 token a join of the room (its ?room=&host= link) carries,
 * signed with sk: the event of the SETUP, as roomAuth.ts builds it. */
export function joinToken(publicUrl, { room, host }, sk) {
	const e = finalizeEvent(
		{
			kind: 27235,
			created_at: Math.floor(Date.now() / 1000),
			content: "",
			tags: [
				["u", `${publicUrl}/?room=${room}&host=${host}`],
				["method", "CONNECT"],
			],
		},
		sk,
	);
	const { id, pubkey, created_at, kind, tags, content, sig } = e;
	return JSON.stringify({ id, pubkey, created_at, kind, tags, content, sig });
}

/** One message of the data channel (binary): kind u8 | from u8 (1..4) |
 * payload, a chat payload being wire.md's text part (0xFE | id u32 |
 * attachments u8 | length u16 | text) or a signed Nostr event's JSON. */
export function decodeDown(bytes) {
	const kind = ["chat", "joined", "left"][bytes[0]] ?? `unknown ${bytes[0]}`;
	const from = `user${bytes[1]}`;
	if (kind !== "chat") return { kind, from };
	const body = bytes.subarray(2);
	const text = new TextDecoder().decode(
		body[0] === 0xfe ? body.subarray(8) : body,
	);
	return {
		kind,
		from,
		text: body[0] === 0x7b ? JSON.parse(text).content : text,
	};
}

// Runs in the page: what the other functions below share there. The
// session's value, which lets a later offer change the connection, stays in
// this page: it is neither logged nor returned.
function installInPage() {
	const post = async (url, first) => {
		const { pc } = window.__rtc;
		await pc.setLocalDescription();
		const res = await fetch(url, {
			method: "POST",
			headers: { "Content-Type": "text/plain" },
			body: `${first}\n${pc.localDescription.sdp}`,
		});
		return { status: res.status, body: await res.text() };
	};
	// "<session value>\n<answer>"; family 6 or 4 keeps that one's candidates.
	const take = async (body, family) => {
		const nl = body.indexOf("\n");
		const all = body.slice(nl + 1);
		const other =
			family === 6 ? /^a=candidate:\S+ \d udp \d+ [\d.]+ .*\r\n/gim : null;
		const sdp = other ? all.replace(other, "") : all;
		window.__rtc.session = body.slice(0, nl);
		await window.__rtc.pc.setRemoteDescription({ type: "answer", sdp });
	};
	const play = (track) => {
		// Packets of a track nothing plays are not counted.
		const el = document.createElement(track.kind);
		el.muted = true;
		el.autoplay = true;
		el.srcObject = new MediaStream([track]);
		document.body.append(el);
	};
	const own = async (kinds) =>
		(await navigator.mediaDevices.getUserMedia(kinds)).getTracks();
	const receive = (kind, n) => {
		for (let i = 0; i < n; i++)
			window.__rtc.pc.addTransceiver(kind, { direction: "recvonly" });
	};
	window.__rtc = { post, take, play, own, receive };
}

// Runs in the page. Resolves to {status, reason} of the POST; on 200 the
// connection stays in window.__rtc and is connected.
async function connectInPage({
	url,
	token,
	camera,
	sections,
	family,
	timeoutMs,
}) {
	const r = window.__rtc;
	const pc = new RTCPeerConnection();
	const tracks = await r.own({ audio: true, video: camera });
	Object.assign(r, { pc, down: [] });
	pc.ontrack = ({ track }) => r.play(track);
	pc.addTransceiver(tracks.find((t) => t.kind === "audio"));
	if (sections === "all") {
		r.receive("audio", 2);
		const own = tracks.find((t) => t.kind === "video") ?? "video";
		pc.addTransceiver(own, { direction: "sendrecv" });
		r.receive("video", 2);
		// The fourth video section would carry an own screen.
		pc.addTransceiver("video", { direction: "sendrecv" });
		r.receive("video", 2);
	}
	r.dc = pc.createDataChannel("chat");
	r.dc.binaryType = "arraybuffer";
	r.dc.onmessage = (e) => r.down.push([...new Uint8Array(e.data)]);
	const res = await r.post(url, token);
	if (res.status !== 200) {
		pc.close();
		for (const t of tracks) t.stop();
		return { status: res.status, reason: res.body };
	}
	await r.take(res.body, family);
	const end = performance.now() + timeoutMs;
	while (pc.connectionState !== "connected" || r.dc.readyState !== "open") {
		if (performance.now() > end)
			throw new Error(
				`answered, but ${pc.connectionState}, data channel ${r.dc.readyState}`,
			);
		await new Promise((res) => setTimeout(res, 20));
	}
	return { status: 200 };
}

// Runs in the page: what a later offer changes.
//   restart     new ICE credentials
//   add         the camera and every receive section an audio-only join left
//               out; they stand behind the data channel
//   direction   media sections take the direction `directions` gives them
//               by number: a0 a1 a2 c0 c1 c2 s0 s1 s2
async function changeInPage({ url, change, directions }) {
	const r = window.__rtc;
	const { pc } = r;
	if (change === "restart") pc.restartIce();
	if (change === "add") {
		r.receive("audio", 2);
		const [camera] = await r.own({ video: true });
		pc.addTransceiver(camera, { direction: "sendrecv" });
		r.receive("video", 5);
	}
	if (change === "direction") {
		const all = pc.getTransceivers();
		for (const [i, d] of Object.entries(directions)) all[i].direction = d;
	}
	const answer = pc.remoteDescription.sdp;
	const before = r.session;
	const res = await r.post(url, before);
	if (res.status !== 200) {
		await pc.setLocalDescription({ type: "rollback" });
		return { status: res.status, reason: res.body };
	}
	await r.take(res.body);
	return {
		status: 200,
		sameSession: r.session === before,
		answers: [answer, pc.remoteDescription.sdp],
	};
}

// Runs in the page: whether the pair in use belongs to the newest ICE
// credentials of this side. A local candidate names those it was made for.
async function onNewestPairInPage() {
	const { pc } = window.__rtc;
	const all = await pc.getStats();
	const transport = [...all.values()].find((s) => s.type === "transport");
	const pair = all.get(transport?.selectedCandidatePairId);
	const used = all.get(pair?.localCandidateId)?.usernameFragment;
	const now = /^a=ice-ufrag:(\S+)/m.exec(pc.localDescription.sdp)[1];
	return used === now;
}

/**
 * Joins the room as `id`. `origin` is the page's (the hub checks it), hub
 * the https:// URL of its QMux port, room {room, host}, token joinToken()'s
 * or "". sections "audio" offers the own voice and the data channel only,
 * family 6 uses the answer's IPv6 candidate only. status is the POST's; a
 * refused join has the hub's reason token and no page.
 */
export async function joinRtcOnly(
	browser,
	{
		origin,
		hub,
		room,
		id,
		token = "",
		camera = true,
		sections = "all",
		family = 0,
		timeoutMs = 15000,
	},
) {
	const page = await browser.newPage();
	const errors = [];
	page.on("pageerror", (e) => errors.push(e.message));
	// The frontend host's "not found" page: its origin, nothing of the product.
	// A document served by the test itself would have no address, and Chrome
	// then refuses it a fetch to this host (Local Network Access).
	await page.goto(new URL("/rtc-only", origin).href);
	await page.evaluate(installInPage);
	const q = new URLSearchParams({ room: room.room, host: room.host, id });
	const url = new URL(`/rtc?${q}`, hub).href;
	const t0 = Date.now();
	const r = await page.evaluate(connectInPage, {
		url,
		token,
		camera: camera && sections === "all",
		sections,
		family,
		timeoutMs,
	});
	if (r.status !== 200) await page.close();
	return { id, hub, errors, page, joinMs: Date.now() - t0, ...r };
}

/** Sends a later offer on the same connection (see changeInPage): {status,
 * sameSession, restarted: whether the answer has new ICE credentials} or the
 * hub's {status, reason}, after which the connection goes on as it was. */
export async function rtcOnlyChange(client, change, more = {}) {
	const { answers, ...r } = await client.page.evaluate(changeInPage, {
		url: new URL("/rtc?again=1", client.hub).href,
		change,
		...more,
	});
	return answers ? { ...r, restarted: restartsIce(...answers) } : r;
}

/** Whether the connection uses a pair of its newest ICE credentials. */
export const rtcOnlyOnNewestPair = (client) =>
	client.page.evaluate(onNewestPairInPage);

/** What came on the k-th section of a kind: {audio: [..3], video: [..6]},
 * voice packets and decoded pictures; 0 where there is no section. */
export function bySlot(sections) {
	const of = (kind, n) => {
		const c = sections.filter((s) => s.kind === kind).map((s) => s.count);
		return Array.from({ length: n }, (_, k) => c[k] ?? 0);
	};
	const audio = of("audio", 3);
	const video = of("video", 6);
	return [0, 1, 2].map((j) => ({
		audio: audio[j],
		camera: video[j],
		screen: video[3 + j],
	}));
}

/** What came from each other participant: voice packets and decoded camera
 * and screen pictures, by the section they came on. */
export async function rtcOnlyReceived(client) {
	const sections = await client.page.evaluate(async () => {
		const { pc } = window.__rtc;
		const byMid = {};
		for (const s of (await pc.getStats()).values())
			if (s.type === "inbound-rtp")
				byMid[s.mid] = s.kind === "audio" ? s.packetsReceived : s.framesDecoded;
		return pc.getTransceivers().map((t) => ({
			kind: t.receiver.track.kind,
			count: byMid[t.mid] ?? 0,
		}));
	});
	const mates = IDS.filter((p) => p !== client.id);
	return Object.fromEntries(bySlot(sections).map((r, j) => [mates[j], r]));
}

/** What the page's own side did so far: {encoded: camera pictures, sentBytes,
 * receivedBytes: all UDP payload, limitedBy: what holds the encoder back}. */
export const rtcOnlyTraffic = (client) =>
	client.page.evaluate(async () => {
		const all = [...(await window.__rtc.pc.getStats()).values()];
		const video = all.filter(
			(s) => s.type === "outbound-rtp" && s.kind === "video",
		);
		const path = all.find((s) => s.type === "transport") ?? {};
		return {
			encoded: video.reduce((n, s) => n + (s.framesEncoded ?? 0), 0),
			limitedBy: video.find((s) => s.framesEncoded)?.qualityLimitationReason,
			sentBytes: path.bytesSent ?? 0,
			receivedBytes: path.bytesReceived ?? 0,
		};
	});

/** Octets a second the connection gets, whatever they belong to: also those
 * of a section the browser no longer takes and has no counts of. */
export async function rtcOnlyByteRate(client, ms) {
	const t0 = Date.now();
	const from = (await rtcOnlyTraffic(client)).receivedBytes;
	await new Promise((r) => setTimeout(r, ms));
	const to = (await rtcOnlyTraffic(client)).receivedBytes;
	return Math.round(((to - from) * 1000) / (Date.now() - t0));
}

/** The address family the connection uses, 4 or 6. */
export const rtcOnlyFamily = (client) =>
	client.page.evaluate(async () => {
		const all = await window.__rtc.pc.getStats();
		const pair = [...all.values()].find(
			(s) => s.type === "candidate-pair" && s.nominated,
		);
		return all.get(pair?.remoteCandidateId)?.address?.includes(":") ? 6 : 4;
	});

export const rtcOnlySend = (client, text) =>
	client.page.evaluate((t) => window.__rtc.dc.send(t), text);

/** Every data channel message so far, decoded. */
export const rtcOnlyMessages = async (client) =>
	(await client.page.evaluate(() => window.__rtc.down)).map((m) =>
		decodeDown(Uint8Array.from(m)),
	);

/** Whether check(await read()) holds within timeoutMs. */
export async function waitFor(read, check, timeoutMs = 15000) {
	const end = Date.now() + timeoutMs;
	do {
		if (check(await read())) return true;
		await new Promise((r) => setTimeout(r, 100));
	} while (Date.now() < end);
	return false;
}
