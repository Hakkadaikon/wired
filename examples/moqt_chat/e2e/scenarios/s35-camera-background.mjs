// S35 camera background vs the main thread: does user1's page keep real
// time while its camera runs the image background? user1 sends camera +
// image background + mic, user2 watches. A 20 ms setInterval in user1's
// page records every fire; after the tile turns the image's blue and a
// settle, a window counts per 10 s the probe fires, the probe's worst
// lateness, and the voice frames user1 hands to sendOpusFrame (voiceTap
// "send").
//
// Verdict: PASS when every 10 s bucket has >= 450 probe fires, a worst
// lateness < 50 ms and >= 475 voice sends, and user2 decoded >= 30 of
// user1's camera frames in the window (1 fps). Measured 2026-12-06 on a
// 4 GB box: background on the main thread 43-46 fires, 226-261 ms late,
// 21-23 sends, 126-131 frames; in the worker 500 fires, 4-10 ms late, 500
// sends, 103 frames; no background 500 / 8-13 ms / 500. Adaptive frame
// rate (2026-12-07): image 10@0 5@4 (slow worker round trip), 79 frames; none
// 10@0 15@6 30@11, 20 encoded/s (Chrome's fake camera delivers 20 fps).
//
//   just e2e-stability s35-camera-background
//   just e2e-stability s35-camera-background --background=none  (baseline)

import {
	clientMetrics,
	closeClient,
	joinStabilityClient,
} from "../lib/stabilityClient.mjs";

const BUCKET_MS = 10000;
const PROBE_MS = 20;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The probe records Date.now() per fire: the voice tap's epoch too. Once
// a second it also records the camera's adaptive frame rate (camera.fps,
// frameRateControl.ts); the send tap gives the frames actually encoded.
const PROBE_SCRIPT = `window.__wiredCameraTap = [];
window.__wiredVideoCounters = {};
window.__wiredVideoSendTap = [];
window.__probe = [];
window.__fps = [];
setInterval(() => window.__probe.push(Date.now()), ${PROBE_MS});
setInterval(() => window.__fps.push([Date.now(), window.__wiredVideoCounters["camera.fps"]]), 1000);`;

// camera.fps changes as "fps@seconds since t0" ("10@0 15@6 ...").
function fpsTimeline(samples, t0) {
	const out = [];
	for (const [t, fps] of samples)
		if (fps != null && fps !== out.at(-1)?.fps)
			out.push({ fps, s: Math.round((t - t0) / 1000) });
	return out.map((e) => `${e.fps}@${e.s}`).join(" ");
}

async function join(opts, tag) {
	const c = await joinStabilityClient({ ...opts, participantId: tag });
	// The camera / background controls sit in the rail's Settings drawer
	// (s22-camera).
	await c.page.setViewport({ width: 1280, height: 800 });
	await c.page.evaluate(() => {
		const d = document.querySelector('[data-testid="settings"]');
		if (d) d.open = true;
	});
	return c;
}

// Mean RGB of user1's tile on user2's page (s22-camera).
const tileColour = (client) =>
	client.page.evaluate(() => {
		const canvas = document.querySelector(
			'[data-testid="camera-tile-user1"] canvas',
		);
		if (!canvas?.width) return null;
		const { data } = canvas
			.getContext("2d")
			.getImageData(0, 0, canvas.width, canvas.height);
		const sum = [0, 0, 0];
		for (let i = 0; i < data.length; i += 4)
			for (let c = 0; c < 3; c++) sum[c] += data[i + c];
		return sum.map((s) => Math.round(s / (data.length / 4)));
	});
const isBlue = (rgb) => rgb && rgb[2] > rgb[1] + 30 && rgb[2] > rgb[0] + 30;

async function waitFor(check, timeoutMs) {
	const end = Date.now() + timeoutMs;
	for (;;) {
		const v = await check();
		if (v) return v;
		if (Date.now() > end) return null;
		await sleep(250);
	}
}

// Per 10 s bucket of [t0, t1): probe fires, worst lateness (gap - 20 ms)
// and voice sends.
function buckets(probe, sends, t0, t1) {
	const out = [];
	for (let a = t0; a + BUCKET_MS <= t1; a += BUCKET_MS) {
		const b = a + BUCKET_MS;
		const fires = probe.filter((t) => t >= a && t < b);
		let worstLateMs = 0;
		for (let i = 1; i < fires.length; i++)
			worstLateMs = Math.max(worstLateMs, fires[i] - fires[i - 1] - PROBE_MS);
		out.push({
			ticks: fires.length,
			worstLateMs,
			send: sends.filter((t) => t >= a && t < b).length,
		});
	}
	return out;
}

export async function run({ pageUrl, serverUrl, server, arg, log }) {
	const settleMs = Number(arg("settle-ms", "10000"));
	const ms = Number(arg("window-ms", "30000"));
	const background = arg("background", "image");
	const opts = {
		pageUrl,
		serverUrl,
		certHash: server.certHash,
		initScripts: [PROBE_SCRIPT],
	};
	const failures = [];
	const clients = [];
	try {
		const user1 = await join(opts, "user1");
		const user2 = await join(opts, "user2");
		clients.push(user1, user2);
		const cameraAt = Date.now();
		await user1.page.click('[data-testid="camera-toggle"]');
		await user1.page.select('[data-testid="background-select"]', background);
		const imageColour =
			background !== "image" ||
			(await waitFor(async () => {
				const rgb = await tileColour(user2);
				return isBlue(rgb) ? rgb : null;
			}, 30000));
		if (!imageColour) failures.push("image background never reached user2");
		log(
			`${background} background; settling ${settleMs} ms, measuring ${ms} ms`,
		);
		await sleep(settleMs);
		const t0 = Date.now();
		await sleep(ms);
		const t1 = Date.now();
		const probe = await user1.page.evaluate(() => window.__probe);
		const sends = ((await clientMetrics(user1))?.voiceTapEvents ?? [])
			.filter((e) => e.dir === "send")
			.map((e) => e.t);
		const cameraFrames = await user2.page.evaluate(
			(a, b) =>
				(window.__wiredCameraTap ?? []).filter(
					(e) =>
						e.senderId === "user1" &&
						e.t >= a - performance.timeOrigin &&
						e.t < b - performance.timeOrigin,
				).length,
			t0,
			t1,
		);
		const { fps, encoded } = await user1.page.evaluate(() => ({
			fps: window.__fps,
			encoded: window.__wiredVideoSendTap
				.filter((e) => e.track === "camera")
				.map((e) => e.t),
		}));
		const perBucket = buckets(probe, sends, t0, t1).map((b, i) => ({
			...b,
			encoded: encoded.filter(
				(t) => t >= t0 + i * BUCKET_MS && t < t0 + (i + 1) * BUCKET_MS,
			).length,
		}));
		for (const [i, b] of perBucket.entries())
			log(
				`10s#${i}: ticks ${b.ticks}, worst late ${b.worstLateMs} ms, send ${b.send}, camera encoded ${b.encoded}`,
			);
		const cameraFps = fpsTimeline(fps, cameraAt);
		log(`camera.fps (fps@s since camera on): ${cameraFps}`);
		log(`user2 decoded ${cameraFrames} user1 camera frames in the window`);
		const pass =
			cameraFrames >= 30 &&
			perBucket.every(
				(b) => b.ticks >= 450 && b.worstLateMs < 50 && b.send >= 475,
			);
		if (!pass)
			failures.push(
				`verdict FAIL: ${JSON.stringify(perBucket)}, camera ${cameraFrames}`,
			);
		for (const c of clients)
			if (c.errors.length)
				failures.push(`${c.tag} page errors: ${c.errors.join("; ")}`);
		return {
			report: {
				settleMs,
				windowMs: ms,
				background,
				imageColour,
				perBucket,
				cameraFps,
				cameraFrames,
				verdict: pass ? "PASS" : "FAIL",
			},
			failures,
		};
	} finally {
		for (const c of clients) await closeClient(c);
	}
}
