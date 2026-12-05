// S22 camera: user1 turns the camera on, picks the blur and then the image
// background, switches to the bundled mp4, and turns it off. user2 watches
// the whole time; user3 joins while the mp4 is streaming, then shows its
// own camera and crashes. user1 then streams an mp4 it picks, user2 leaves
// with its camera on, and last, user1's camera is live when the hub dies.
//
// Chrome's fake camera shows no person, so with the image background the
// segmenter keeps none of the frame and the tile turns the bundled
// image's blue; without a background, or blurred, the fake camera's green
// shows. The mp4 is 480x270, unlike the fake camera, so its frames are
// told apart by size.
//
//   just e2e-stability s22-camera

import { fileURLToPath } from "node:url";
import { pubkeyOf, shortNpub } from "../lib/nostrE2e.mjs";
import { leaveProd } from "../lib/prodClient.mjs";
import { DEFAULT_HOST_KEY } from "../lib/roomsE2e.mjs";
import {
	closeClient,
	crashClient,
	joinStabilityClient,
} from "../lib/stabilityClient.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The camera / file / background controls sit in the rail's Settings
// drawer: a desktop-width viewport keeps the rail on screen, and the drawer
// is opened so page.click can reach them.
async function join(opts) {
	const c = await joinStabilityClient(opts);
	await c.page.setViewport({ width: 1280, height: 800 });
	await c.page.evaluate(() => {
		const d = document.querySelector('[data-testid="settings"]');
		if (d) d.open = true;
	});
	return c;
}
// Records every camera track the page opens, so a test can see it ended.
const TAP_SCRIPT = `window.__wiredCameraTap = [];
window.__camTracks = [];
const gum = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
navigator.mediaDevices.getUserMedia = async (c) => {
	const s = await gum(c);
	window.__camTracks.push(...s.getVideoTracks());
	return s;
};`;
const MP4 = { width: 480, height: 270 };
const SAMPLE_MP4 = new URL(
	"../../frontend/public/videos/sample.mp4",
	import.meta.url,
);

const tileSelector = (sender) => `[data-testid="camera-tile-${sender}"] canvas`;

// Mean RGB of a canvas: a sender's camera tile, or the own preview.
const canvasColour = (client, selector) =>
	client.page.evaluate((sel) => {
		const canvas = document.querySelector(sel);
		if (!canvas?.width) return null;
		const ctx = canvas.getContext("2d");
		const { data } = ctx.getImageData(0, 0, canvas.width, canvas.height);
		const sum = [0, 0, 0];
		for (let i = 0; i < data.length; i += 4)
			for (let c = 0; c < 3; c++) sum[c] += data[i + c];
		const n = data.length / 4;
		return sum.map((s) => Math.round(s / n));
	}, selector);
const tileColour = (client, sender) =>
	canvasColour(client, tileSelector(sender));

const framesSince = (client, sender, t0) =>
	client.page.evaluate(
		(s, t) =>
			(window.__wiredCameraTap ?? []).filter(
				(e) => e.senderId === s && e.t >= t,
			),
		sender,
		t0,
	);

const now = (client) => client.page.evaluate(() => performance.now());

async function waitFor(check, timeoutMs) {
	const end = Date.now() + timeoutMs;
	for (;;) {
		const v = await check();
		if (v) return v;
		if (Date.now() > end) return null;
		await sleep(250);
	}
}

const isBlue = (rgb) => rgb && rgb[2] > rgb[1] + 30 && rgb[2] > rgb[0] + 30;
const isGreen = (rgb) => rgb && rgb[1] > rgb[2] + 30 && rgb[1] > rgb[0] + 30;
const isMp4 = (e) => e.width === MP4.width && e.height === MP4.height;

async function lastFrameSize(viewer, sender, t0) {
	const frames = await framesSince(viewer, sender, t0);
	return frames.at(-1);
}

const select = (c, value) =>
	c.page.select('[data-testid="background-select"]', value);

// Blur keeps frames flowing and, with no person, the camera's green. Raw
// frames stop the moment blur is picked, so a frame decoded well after it
// (past the in-flight ones) can only be a blurred one.
async function blurStep({ user1, user2, report, failures, log }) {
	log("user1 picks the blur background");
	const tBlur = await now(user2);
	await select(user1, "blur");
	const framesAfterBlur = await waitFor(
		async () => (await framesSince(user2, "user1", tBlur + 3000)).length > 0,
		30000,
	);
	if (!framesAfterBlur)
		failures.push("user2 got no blurred frames after the blur switch");
	// the fake camera blurred is still green; blue would be the image
	// The tile may have stalled out while the segmenter loaded; a fresh
	// tile's canvas is blank until its next frame is drawn.
	report.blurColour = await waitFor(async () => {
		const rgb = await tileColour(user2, "user1");
		return isGreen(rgb) ? rgb : null;
	}, 15000);
	if (!report.blurColour)
		failures.push(
			`blur tile is not green: ${await tileColour(user2, "user1")}`,
		);
}

// "Other mp4" streams a file the user picks, here the bundled one again
// handed in through the file input. Starting from off, the only way mp4-
// sized frames reach user2 is through the picker. Turning it off again must
// take the tile away, as it does for the bundled file.
async function pickStep({ user1, user2, failures, log }) {
	log("user1 picks an mp4 file");
	const t0 = await now(user2);
	const input = await user1.page.$('[data-testid="video-file-input"]');
	if (!input) return void failures.push("user1 has no mp4 file input");
	await input.uploadFile(fileURLToPath(SAMPLE_MP4));
	const picked = await waitFor(async () => {
		const f = await lastFrameSize(user2, "user1", t0);
		return f && isMp4(f) ? f : null;
	}, 15000);
	if (!picked) failures.push("user2 never got the picked file's frames");
	const shown = await user2.page.evaluate(
		() => !!document.querySelector('[data-testid="camera-tile-user1"]'),
	);
	if (!shown) failures.push("user2 shows no tile for the picked file");
	await turnFileOff({ user1, user2, failures }, "the picked file");
}

// Leaving the room with the camera live ends the camera track right away.
async function leaveStep({ user1, user2, report, failures, log }) {
	log("user2 turns the camera on and leaves");
	const t0 = await now(user1);
	await user2.page.click('[data-testid="camera-toggle"]');
	if (!(await waitFor(() => lastFrameSize(user1, "user2", t0), 15000)))
		failures.push("user1 never decoded user2's camera");
	if (!(await leaveProd(user2))) {
		failures.push("user2 found no Leave button");
		return;
	}
	report.cameraEndedOnLeave = await waitFor(
		() =>
			user2.page.evaluate(
				() =>
					window.__camTracks.length > 0 &&
					window.__camTracks.every((t) => t.readyState === "ended"),
			),
		2000,
	);
	if (!report.cameraEndedOnLeave)
		failures.push("user2's camera track still live after leaving");
}

// The camera toggle, and whether the give-up warning is on the page.
const cameraState = (c) =>
	c.page.evaluate(() => {
		const t = document.querySelector('[data-testid="camera-toggle"]');
		return {
			on: t?.getAttribute("aria-pressed") === "true",
			warned: document.body.textContent.includes(
				"Camera stopped: the connection was lost",
			),
		};
	});

// A dropped connection keeps the camera for the automatic rejoin
// (lib/videoHandover.ts). The hub stays down, so the rejoin gives up
// after its back-off (1+2+4+8+10 s): only then is the camera released.
async function dropStep({ user1, server, report, failures, log }) {
	log("user1 turns the camera on again; the hub dies");
	await user1.page.click('[data-testid="camera-toggle"]');
	const live = await waitFor(async () => {
		const rgb = await canvasColour(
			user1,
			'[data-testid="camera-tile-own"] canvas',
		);
		// The image background is still selected, so blue is expected; raw
		// green proves the camera is live just as well, and that is all this
		// step needs. user2 has already left, so user1's own preview is checked
		// instead of user2's decoded tile.
		return isGreen(rgb) || isBlue(rgb) ? rgb : null;
	}, 30000);
	if (!live) failures.push("user1's camera never came back before the drop");
	await server.stop("SIGKILL");
	try {
		await user1.page.waitForFunction(
			() =>
				document
					.querySelector('[data-testid="status"]')
					?.getAttribute("data-status") === "disconnected",
			{ timeout: 30000, polling: 50 },
		);
	} catch {
		failures.push("user1 never saw the connection drop");
		return;
	}
	const kept = (await cameraState(user1)).on;
	// Then, once the rejoin gave up: off and never silently (off while
	// disconnected also locks the toggle: videoSection.tsx's `disabled`).
	const off = await waitFor(
		() => cameraState(user1).then((c) => !c.on && c),
		60000,
	);
	report.cameraDrop = { kept, ...off };
	if (!kept || !off?.warned)
		failures.push("camera drop: want kept, then off + warned");
}

// The sender sees its own preview, and the viewer's tile names the sender.
async function previewStep({ user1, user2, report, failures }) {
	report.ownPreview = await waitFor(async () => {
		const rgb = await canvasColour(
			user1,
			'[data-testid="camera-tile-own"] canvas',
		);
		return isGreen(rgb) ? rgb : null;
	}, 5000);
	if (!report.ownPreview) failures.push("user1's own preview shows no camera");
	report.tileLabel = await user2.page.evaluate(
		() =>
			document.querySelector('[data-testid="camera-tile-user1"]')?.textContent,
	);
	// user1 created the run's room, so the viewer names it by its key.
	if (!report.tileLabel?.includes(shortNpub(pubkeyOf(DEFAULT_HOST_KEY))))
		failures.push(`user1's tile is not labelled: ${report.tileLabel}`);
	report.tileFill = await stageFill(user2);
	const f = report.tileFill;
	if (!(f.gridW > 0.98 && f.gridH > 0.98 && f.cellW > 0.95 && f.cellH > 0.95))
		failures.push(`user1's tile does not fill the stage: ${JSON.stringify(f)}`);
}

// The camera grid against the stage (width and height), and user1's canvas
// as drawn on screen against its grid cell (the stage height less gaps,
// split by the grid's own rows and columns).
const stageFill = (client) =>
	client.page.evaluate(() => {
		const stage = document.querySelector(".stage").getBoundingClientRect();
		const el = document.querySelector(".stage-grid");
		const grid = el.getBoundingClientRect();
		const css = getComputedStyle(el);
		const cols = css.gridTemplateColumns.split(" ").length;
		const rows = css.gridTemplateRows.split(" ").length;
		const gap = Number.parseFloat(css.gap) || 0;
		const canvas = document
			.querySelector('[data-testid="camera-tile-user1"] canvas')
			.getBoundingClientRect();
		return {
			gridW: grid.width / stage.width,
			gridH: grid.height / stage.height,
			cellW: canvas.width / ((grid.width - gap * (cols - 1)) / cols),
			cellH: canvas.height / ((grid.height - gap * (rows - 1)) / rows),
		};
	});

// A sender that vanishes without withdrawing its namespace (its browser is
// killed; the hub only notices at its idle timeout) loses its tile once its
// frames stall, a few seconds after the last one.
async function stallStep({ user2, user3, report, failures, log }) {
	log("user3 turns the camera on, then its browser dies");
	const t0 = await now(user2);
	await user3.page.click('[data-testid="camera-toggle"]');
	if (!(await waitFor(() => lastFrameSize(user2, "user3", t0), 15000))) {
		failures.push("user2 never decoded user3's camera");
		return;
	}
	await crashClient(user3);
	const crashAt = Date.now();
	const gone = await waitFor(
		() =>
			user2.page.evaluate(
				() => !document.querySelector('[data-testid="camera-tile-user3"]'),
			),
		15000,
	);
	report.stallRemovalMs = gone ? Date.now() - crashAt : null;
	// 3 s stall threshold + the drain tick + slack; the hub's 30 s idle
	// timeout (the withdrawal path) is far past it.
	if (!gone || report.stallRemovalMs > 8000)
		failures.push(
			`user3's stalled tile stayed ${report.stallRemovalMs ?? ">15000"}ms`,
		);
}

// Turning the file off removes user1's tile, no frame is decoded a second
// after it, and the tile does not come back. Returns those late frames.
async function turnFileOff({ user1, user2, failures }, what) {
	const tOff = await now(user2);
	await user1.page.click('[data-testid="video-file-toggle"]');
	const gone = await waitFor(
		() =>
			user2.page.evaluate(
				() => !document.querySelector('[data-testid="camera-tile-user1"]'),
			),
		10000,
	);
	if (!gone) failures.push(`user1's tile stayed after ${what} went off`);
	// Frames still decoded a second after off mean the sender kept sending;
	// give that second and more time to pass before counting.
	await waitFor(async () => (await now(user2)) > tOff + 2500, 10000);
	const late = (await framesSince(user2, "user1", tOff + 1000)).length;
	if (late) failures.push(`${late} frames arrived after ${what} went off`);
	const back = await user2.page.evaluate(
		() => !!document.querySelector('[data-testid="camera-tile-user1"]'),
	);
	if (back) failures.push(`user1's tile came back after ${what} went off`);
	return late;
}

async function offStep(ctx) {
	ctx.log("user1 turns the video file off");
	ctx.report.framesAfterOff = await turnFileOff(ctx, "the video file");
}

export async function run({ pageUrl, serverUrl, server, log }) {
	const opts = (tag) => ({
		pageUrl,
		serverUrl,
		certHash: server.certHash,
		participantId: tag,
		initScripts: [TAP_SCRIPT],
	});
	const failures = [];
	const report = {};
	const clients = [];
	try {
		const user1 = await join(opts("user1"));
		const user2 = await join(opts("user2"));
		clients.push(user1, user2);
		const ctx = { user1, user2, report, failures, log };
		await sleep(1000);

		log("user1 turns the camera on");
		let t0 = await now(user2);
		await user1.page.click('[data-testid="camera-toggle"]');
		const first = await waitFor(() => lastFrameSize(user2, "user1", t0), 15000);
		if (!first) failures.push("user2 never decoded user1's camera");
		else report.cameraSize = `${first.width}x${first.height}`;
		if (first && isMp4(first))
			failures.push("camera frames already have the mp4's size");
		report.rawColour = await waitFor(async () => {
			const rgb = await tileColour(user2, "user1");
			return isGreen(rgb) ? rgb : null;
		}, 5000);
		if (!report.rawColour)
			failures.push(
				`raw camera tile is not the fake camera's green: ${await tileColour(user2, "user1")}`,
			);
		await previewStep(ctx);

		await blurStep(ctx);

		log("user1 picks the image background");
		await select(user1, "image");
		report.imageColour = await waitFor(async () => {
			const rgb = await tileColour(user2, "user1");
			return isBlue(rgb) ? rgb : null;
		}, 30000);
		if (!report.imageColour)
			failures.push(
				`image background never reached user2: ${await tileColour(user2, "user1")}`,
			);

		log("user1 switches to the video file");
		t0 = await now(user2);
		await user1.page.click('[data-testid="video-file-toggle"]');
		const mp4 = await waitFor(async () => {
			const f = await lastFrameSize(user2, "user1", t0);
			return f && isMp4(f) ? f : null;
		}, 15000);
		if (!mp4)
			failures.push(
				`user2 never got mp4-sized frames: ${JSON.stringify(await lastFrameSize(user2, "user1", t0))}`,
			);
		report.cameraOffAfterSwitch = await user1.page.evaluate(
			() =>
				document
					.querySelector('[data-testid="camera-toggle"]')
					?.getAttribute("aria-pressed") !== "true",
		);
		if (!report.cameraOffAfterSwitch)
			failures.push("camera toggle still on after switching to the file");

		log("user3 joins while the file streams");
		const user3 = await join(opts("user3"));
		clients.push(user3);
		const late = await waitFor(async () => {
			const f = await lastFrameSize(user3, "user1", 0);
			return f && isMp4(f) ? f : null;
		}, 15000);
		if (!late) failures.push("late joiner never decoded the mp4 stream");
		await stallStep({ ...ctx, user3 });

		await offStep(ctx);
		await pickStep(ctx);
		await leaveStep(ctx);
		await dropStep({ ...ctx, server });

		for (const c of clients)
			if (c.errors.length)
				failures.push(`${c.tag} page errors: ${c.errors.join("; ")}`);
	} finally {
		for (const c of clients) await closeClient(c);
	}
	return { report, failures };
}
