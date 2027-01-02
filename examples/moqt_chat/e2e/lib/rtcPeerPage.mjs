// The browser's side of the peer-layer runs: an empty page with one
// RTCPeerConnection that sends a fake microphone and camera and a data
// channel, and plays whatever comes back.

import { createServer } from "node:http";
import puppeteer from "puppeteer-core";

const CHROME_ARGS = [
	"--no-sandbox",
	"--use-fake-device-for-media-stream",
	"--use-fake-ui-for-media-stream",
	"--autoplay-policy=no-user-gesture-required",
];

const FIREFOX_PREFS = {
	"media.navigator.streams.fake": true,
	"media.navigator.permission.disabled": true,
	"media.peerconnection.ice.loopback": true,
	"media.autoplay.default": 0,
};

// The newest DTLS version each browser may offer, 1.2. Chrome has the trial
// up to some version after 146; a newer one ignores it.
const CHROME_DTLS12 = "--force-fieldtrials=WebRTC-ForceDtls13/Disabled/";
const FIREFOX_DTLS12 = { "media.peerconnection.dtls.version.max": 771 };

const launchOptions = {
	chrome: (dtls12, loopback) => ({
		headless: "new",
		args: [
			...CHROME_ARGS,
			...(dtls12 ? [CHROME_DTLS12] : []),
			...(loopback ? ["--allow-loopback-in-peer-connection"] : []),
		],
	}),
	firefox: (dtls12) => ({
		browser: "firefox",
		headless: true,
		extraPrefsFirefox: dtls12
			? { ...FIREFOX_PREFS, ...FIREFOX_DTLS12 }
			: FIREFOX_PREFS,
	}),
};

// --- in the page ---

async function connectInPage(media) {
	const pc = new RTCPeerConnection();
	const dc = pc.createDataChannel("echo");
	dc.binaryType = "arraybuffer";
	const t = { start: performance.now(), openMs: null, closeMs: null };
	window.__rtc = { pc, dc, t, got: [] };
	dc.onopen = () => {
		t.openMs = performance.now() - t.start;
	};
	dc.onclose = () => {
		t.closeMs = performance.now() - t.start;
	};
	dc.onmessage = (e) => window.__rtc.got.push(e.data);
	pc.ontrack = ({ track }) => {
		const el = document.createElement(track.kind);
		el.autoplay = true;
		el.muted = track.kind === "video";
		el.srcObject = new MediaStream([track]);
		document.body.append(el);
	};
	if (media) {
		const s = await navigator.mediaDevices.getUserMedia({
			audio: true,
			video: true,
		});
		for (const track of s.getTracks()) pc.addTrack(track, s);
	}
	await pc.setLocalDescription();
	return pc.localDescription.sdp;
}

async function answerInPage(sdp) {
	const { pc, t } = window.__rtc;
	t.start = performance.now();
	await pc.setRemoteDescription({ type: "answer", sdp });
}

async function restartInPage() {
	const { pc } = window.__rtc;
	pc.restartIce();
	await pc.setLocalDescription();
	return pc.localDescription.sdp;
}

// A second offer on the same connection (RFC 9429 4.1.10): "add" the camera
// and the microphone, "camera" a new camera, or what becomes of the video
// section there is: "hold", "resume", "stop".
async function changeInPage(what) {
	const { pc } = window.__rtc;
	const video = pc
		.getTransceivers()
		.find((t) => t.receiver.track.kind === "video" && !t.stopped);
	const add = async (audio) => {
		const s = await navigator.mediaDevices.getUserMedia({ audio, video: true });
		for (const track of s.getTracks()) pc.addTrack(track, s);
	};
	const run = {
		add: () => add(true),
		camera: () => add(false),
		hold: () => {
			video.direction = "inactive";
		},
		resume: () => {
			video.direction = "sendrecv";
		},
		stop: () => video.stop(),
	};
	await run[what]();
	await pc.setLocalDescription();
	return pc.localDescription.sdp;
}

// Two more channels, of different priority (RFC 8832 5.1), 60,000 octets on
// each at once. The endpoint answers on the first channel, so both have to
// come back whole there.
async function twoChannelsInPage() {
	const { pc, got } = window.__rtc;
	const until = async (ok) => {
		for (let i = 0; i < 400 && !ok(); i++)
			await new Promise((r) => setTimeout(r, 25));
	};
	const all = ["very-low", "high"].map((priority) =>
		pc.createDataChannel(priority, { priority }),
	);
	await until(() => all.every((dc) => dc.readyState === "open"));
	got.length = 0;
	const t0 = performance.now();
	for (const [i, dc] of all.entries())
		dc.send(new Uint8Array(60000).fill(i + 1));
	await until(() => got.length >= 2);
	const ms = Math.round(performance.now() - t0);
	const whole = got
		.map((m) => new Uint8Array(m))
		.filter((m) => m.length === 60000 && m.every((x) => x === m[0]));
	return { ok: new Set(whole.map((m) => m[0])).size === 2, ms };
}

// A text and 60,000 octets go to the server and have to come back equal.
async function echoInPage(tag) {
	const { dc, got } = window.__rtc;
	const until = async (ok, tries) => {
		for (let i = 0; i < tries && !ok(); i++)
			await new Promise((r) => setTimeout(r, 50));
	};
	await until(() => dc.readyState === "open", 200);
	if (dc.readyState !== "open") return { ok: false, ms: null };
	got.length = 0;
	const sent = new Uint8Array(60000).map((_, i) => (i * 31) >> 3);
	const t0 = performance.now();
	dc.send(tag);
	dc.send(sent);
	await until(() => got.length >= 2, 200);
	const back = new Uint8Array(got[1] ?? 0);
	const equal =
		back.length === sent.length && back.every((x, i) => x === sent[i]);
	return {
		ok: got[0] === tag && equal,
		ms: Math.round(performance.now() - t0),
	};
}

async function statsInPage() {
	const { pc, dc, t } = window.__rtc;
	const o = {
		connection: pc.connectionState,
		channel: dc.readyState,
		openMs: t.openMs && Math.round(t.openMs),
		closeMs: t.closeMs && Math.round(t.closeMs),
	};
	const all = await pc.getStats();
	for (const s of all.values()) {
		if (s.type === "inbound-rtp" && s.kind === "audio")
			o.audioIn = { packets: s.packetsReceived, lost: s.packetsLost };
		if (s.type === "inbound-rtp" && s.kind === "video")
			o.videoIn = {
				packets: s.packetsReceived,
				lost: s.packetsLost,
				decoded: s.framesDecoded,
				keys: s.keyFramesDecoded,
				nacks: s.nackCount,
				plis: s.pliCount,
			};
		if (s.type === "outbound-rtp" && s.kind === "audio")
			o.audioOut = { packets: s.packetsSent };
		if (s.type === "outbound-rtp" && s.kind === "video")
			o.videoOut = {
				packets: s.packetsSent,
				encoded: s.framesEncoded,
				nacks: s.nackCount,
				plis: s.pliCount,
			};
		if (s.type === "transport") {
			o.dtls = { fefc: "1.3", fefd: "1.2" }[s.tlsVersion?.toLowerCase()];
			o.srtp = s.srtpCipher;
		}
		if (s.type === "candidate-pair" && (s.nominated || s.selected))
			o.family = (all.get(s.remoteCandidateId)?.address ?? "").includes(":")
				? 6
				: 4;
	}
	return o;
}

// --- out of the page ---

/** A browser with the page open. kind is "chrome" or "firefox"; loopback
 * lets Chrome use the loopback interface, as FIREFOX_PREFS does. */
export async function openRtcPage({
	kind,
	executablePath,
	media = true,
	dtls12 = false,
	loopback = false,
}) {
	const browser = await puppeteer.launch({
		executablePath,
		...launchOptions[kind](dtls12, loopback),
	});
	const web = createServer((_, res) => res.end("<!doctype html><body>"));
	await new Promise((r) => web.listen(0, "127.0.0.1", r));
	const page = await browser.newPage();
	await page.goto(`http://localhost:${web.address().port}/`);
	return {
		version: (await browser.version()).replace("/", " "),
		offer: () => page.evaluate(connectInPage, media),
		answer: (sdp) => page.evaluate(answerInPage, sdp),
		restart: () => page.evaluate(restartInPage),
		change: (what) => page.evaluate(changeInPage, what),
		twoChannels: () => page.evaluate(twoChannelsInPage),
		echo: (tag) => page.evaluate(echoInPage, tag),
		stats: () => page.evaluate(statsInPage),
		hangUp: () => page.evaluate(() => window.__rtc.pc.close()),
		async close() {
			web.close();
			await browser.close();
		},
	};
}
