// A participant without MoQT or the product's page: a blank page that
// speaks plain WebRTC to the hub's bridge (POST /rtc). It offers the fixed
// m-line order a0 a1 a2 | c0 c1 c2 | s0 s1 s2 | data: the first of each
// three carries its own media, slot j brings the j-th of user1..user4
// without itself.

import { finalizeEvent } from "nostr-tools/pure";
import { resolveChromeLaunch } from "./chromeLaunch.mjs";
import { launchChrome } from "./stabilityClient.mjs";

const IDS = ["user1", "user2", "user3", "user4"];
const KINDS = ["audio", "camera", "screen"];

/** One Chrome for the run's RTC-only pages. It has to trust the hub's leaf
 * (makeQmuxLeaf's spkiFlag): a fetch cannot pin a certificate by hash. */
export function launchRtcOnly(spkiFlag) {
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

// Runs in the page. Resolves to {status, reason} of the POST; on 200 the
// connection stays in window.__rtc and is connected.
async function connectInPage({ url, token, camera, timeoutMs }) {
	const media = await navigator.mediaDevices.getUserMedia({
		audio: true,
		video: camera,
	});
	const pc = new RTCPeerConnection();
	const own = [media.getAudioTracks()[0], media.getVideoTracks()[0], undefined];
	for (const [i, track] of own.entries()) {
		const kind = i === 0 ? "audio" : "video";
		pc.addTransceiver(track ?? kind, { direction: "sendrecv" });
		pc.addTransceiver(kind, { direction: "recvonly" });
		pc.addTransceiver(kind, { direction: "recvonly" });
	}
	const dc = pc.createDataChannel("chat");
	dc.binaryType = "arraybuffer";
	const down = [];
	dc.onmessage = (e) => down.push([...new Uint8Array(e.data)]);
	// Packets of a track nothing plays are not counted.
	pc.ontrack = ({ track }) => {
		const el = document.createElement(track.kind);
		el.muted = true;
		el.autoplay = true;
		el.srcObject = new MediaStream([track]);
		document.body.append(el);
	};
	await pc.setLocalDescription();
	const res = await fetch(url, {
		method: "POST",
		headers: { "Content-Type": "text/plain" },
		body: `${token}\n${pc.localDescription.sdp}`,
	});
	const body = await res.text();
	if (res.status !== 200) {
		pc.close();
		for (const t of media.getTracks()) t.stop();
		return { status: res.status, reason: body };
	}
	window.__rtc = { pc, dc, down };
	await pc.setRemoteDescription({ type: "answer", sdp: body });
	const end = performance.now() + timeoutMs;
	while (pc.connectionState !== "connected" || dc.readyState !== "open") {
		if (performance.now() > end)
			throw new Error(
				`answered, but ${pc.connectionState}, data channel ${dc.readyState}`,
			);
		await new Promise((r) => setTimeout(r, 20));
	}
	return { status: 200 };
}

/**
 * Joins the room as `id`. `origin` is the page's (the hub checks it), hub
 * the https:// URL of its QMux port, room {room, host}, token joinToken()'s
 * or "". status is the POST's; a refused join has the hub's reason token
 * and no page.
 */
export async function joinRtcOnly(
	browser,
	{ origin, hub, room, id, token = "", camera = true, timeoutMs = 15000 },
) {
	const page = await browser.newPage();
	const errors = [];
	page.on("pageerror", (e) => errors.push(e.message));
	// A blank document on the frontend's origin: nothing of the product runs.
	await page.setRequestInterception(true);
	page.on("request", (r) => {
		if (!r.isNavigationRequest()) return r.continue();
		return r.respond({ contentType: "text/html", body: "<body></body>" });
	});
	await page.goto(new URL("/rtc-only", origin).href);
	const q = new URLSearchParams({ room: room.room, host: room.host, id });
	const url = new URL(`/rtc?${q}`, hub).href;
	const t0 = Date.now();
	const r = await page.evaluate(connectInPage, {
		url,
		token,
		camera,
		timeoutMs,
	});
	if (r.status !== 200) await page.close();
	return { id, errors, page, joinMs: Date.now() - t0, ...r };
}

/** What came from each other participant: voice packets and decoded camera
 * and screen pictures, by the m-line they came on. */
export async function rtcOnlyReceived(client) {
	const counts = await client.page.evaluate(async () => {
		const { pc } = window.__rtc;
		const byMid = {};
		for (const s of (await pc.getStats()).values())
			if (s.type === "inbound-rtp")
				byMid[s.mid] = s.kind === "audio" ? s.packetsReceived : s.framesDecoded;
		return pc.getTransceivers().map((t) => byMid[t.mid] ?? 0);
	});
	const mates = IDS.filter((p) => p !== client.id);
	return Object.fromEntries(
		mates.map((p, j) => [
			p,
			Object.fromEntries(KINDS.map((k, i) => [k, counts[3 * i + j]])),
		]),
	);
}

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
