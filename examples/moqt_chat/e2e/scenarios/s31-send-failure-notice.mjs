// S31 send-failure-notice: a send that dies mid-flight is REPORTED, and a
// dying sender does not hurt receivers.
//   1 -- user1 (the room's creator) sends a large attachment; while it is in
//        flight the hub gets SIGTERM (the s21 path). The sender must show an
//        error toast starting with "Not sent:", the same text in the Notices
//        history, the bubble's "Not sent" + Retry, and no <progress> left.
//   2 -- after the restarted hub is back (the creator's tab re-creates the
//        room, the guest rejoins -- s21), Retry delivers the attachment
//        byte-exact to the receiver, with a fresh bar.
//   3 -- user3 starts the same large send and its TAB is closed mid-send:
//        user2 (receiver) must stay connected and still get a later chat
//        message -- the real-browser answer to "does an aborted/reset
//        stream hurt receivers".
// While the failure toast shows, the failed bubble's whole "Not sent ·
// Retry" row must stay uncovered at 390, 820 and 1280 px (the toast lane).
// --shots=<dir> saves the bar mid-send and the failure state (SHOTS below;
// the failure also with the Notices column open, at 1920, and under a
// 3-toast burst) as task 5's design evidence.
//
//   just e2e-stability s31-send-failure-notice [--bytes=N] [--shots=<dir>]

import { withDefaultRoom } from "../lib/args.mjs";
import { guestBack, hubLogMark } from "../lib/roomsE2e.mjs";
import { closeClient, joinStabilityClient } from "../lib/stabilityClient.mjs";

const PROGRESS = '[data-testid="send-progress"]';

/** Generates the s20 byte pattern in the page and submits it as a file. */
async function sendAttachment(client, bytes) {
	await client.page.evaluate((n) => {
		const data = new Uint8Array(n);
		for (let i = 0; i < n; i++) data[i] = (i * 37 + 11) & 0xff;
		const dt = new DataTransfer();
		dt.items.add(new File([data], "big.png", { type: "image/png" }));
		const input = document.querySelector(
			'input[data-testid="attachment-file"]',
		);
		input.files = dt.files;
		input.dispatchEvent(new Event("change", { bubbles: true }));
	}, bytes);
	await client.page.waitForSelector('[data-testid="draft-remove"]', {
		timeout: 10000,
	});
	await client.page.evaluate(() =>
		document
			.querySelector('input[data-testid="text"]')
			.dispatchEvent(
				new KeyboardEvent("keydown", { key: "Enter", bubbles: true }),
			),
	);
}

/** The s20 byte-exact check on the receiver's newest message-image. */
async function receivedExact(client, bytes) {
	const got = await client.page.evaluate(async () => {
		const imgs = document.querySelectorAll('[data-testid="message-image"]');
		const buf = new Uint8Array(
			await (await fetch(imgs[imgs.length - 1].src)).arrayBuffer(),
		);
		let bad = -1;
		for (let i = 0; i < buf.length && bad < 0; i++)
			if (buf[i] !== ((i * 37 + 11) & 0xff)) bad = i;
		return { len: buf.length, bad };
	});
	return got.len === bytes && got.bad < 0 ? null : got;
}

const imageCount = (client) =>
	client.page.$$eval('[data-testid="message-image"]', (els) => els.length);

async function sendChat(client, text) {
	await client.page.evaluate((t) => {
		const input = document.querySelector('input[data-testid="text"]');
		const setter = Object.getOwnPropertyDescriptor(
			window.HTMLInputElement.prototype,
			"value",
		).set;
		setter.call(input, t);
		input.dispatchEvent(new Event("input", { bubbles: true }));
		input.dispatchEvent(
			new KeyboardEvent("keydown", { key: "Enter", bubbles: true }),
		);
	}, text);
}

async function sawChat(client, text, timeoutMs) {
	try {
		await client.page.waitForFunction(
			(t) =>
				document
					.querySelector('[data-testid="messages"]')
					?.textContent?.includes(t),
			{ timeout: timeoutMs },
			text,
		);
		return true;
	} catch {
		return false;
	}
}

/** The error toast's exact text (the .toast__text title attribute carries
 * it without the sr-only level word). */
async function errorToastText(client, timeoutMs) {
	await client.page.waitForSelector(
		'[data-testid="toast"][data-level="error"]',
		{
			timeout: timeoutMs,
		},
	);
	return client.page.evaluate(
		() =>
			document
				.querySelector('[data-testid="toast"][data-level="error"] .toast__text')
				?.getAttribute("title") ?? "",
	);
}

/** Opens the Notices history via the header bell and reads its text. */
async function noticesText(client) {
	await client.page.click('[data-testid="notices-bell"]');
	await client.page.waitForSelector('[data-testid="notices-list"]', {
		timeout: 5000,
	});
	const text = await client.page.evaluate(
		() =>
			document.querySelector('[data-testid="notices-list"]')?.textContent ?? "",
	);
	await client.page.keyboard.press("Escape");
	return text;
}

const SCHEMES = {
	light: [],
	dark: [{ name: "prefers-color-scheme", value: "dark" }],
};
const VIEWS = {
	320: { width: 320, height: 640 },
	390: { width: 390, height: 844 },
	820: { width: 820, height: 1180 },
	1280: { width: 1280, height: 800 },
	1920: { width: 1920, height: 1080 },
};
const SHOTS = {
	sending: [
		["390", "light"],
		["1280", "dark"],
		["320", "light"],
	],
	failed: [
		["390", "light"],
		["390", "dark"],
		["820", "light"],
		["1280", "light"],
		["1280", "dark"],
		["1920", "light"],
	],
};

/** The phone layout opens on the Video tab: below 40em the Chat tab is
 * clicked first -- the bar and the failed bubble live in the chat view. */
async function setView(page, width) {
	await page.setViewport(VIEWS[width]);
	if (Number(width) <= 640)
		await page.click('[data-testid="tab-chat"]').catch(() => {});
	// Two frames: the list's ResizeObserver re-pins it to its end.
	await page.evaluate(
		() =>
			new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))),
	);
}

/** <dir>/<name>-<width>-<scheme>.png per SHOTS[name], then the default. */
async function shoot(client, dir, name) {
	for (const [width, scheme] of SHOTS[name]) {
		await client.page.emulateMediaFeatures(SCHEMES[scheme]);
		await setView(client.page, width);
		await client.page.screenshot({
			path: `${dir}/${name}-${width}-${scheme}.png`,
		});
	}
	await client.page.emulateMediaFeatures([]);
	await client.page.setViewport({ width: 800, height: 600 });
}

/** null when the failed bubble's whole "Not sent · Retry" row is in the
 * list's view, overlaps no toast, and Retry's centre hits Retry -- checked
 * only while an error toast is showing, else it would pass vacuously. */
function retryUncovered() {
	const hits = (a, b) =>
		a.left < b.right &&
		b.left < a.right &&
		a.top < b.bottom &&
		b.top < a.bottom;
	const up = document.querySelector(
		'[data-testid="toast"][data-level="error"]',
	);
	const btn = document.querySelector('[data-testid="message-retry"]');
	const row = btn?.closest(".message__failed")?.getBoundingClientRect();
	if (!up || !row) return up ? "no Retry" : "no error toast showing";
	const list = document
		.querySelector('[data-testid="messages"]')
		.getBoundingClientRect();
	if (row.top < list.top || row.bottom > list.bottom)
		return "the row is outside the list's view";
	const toasts = [...document.querySelectorAll('[data-testid="toast"]')];
	if (toasts.some((t) => hits(t.getBoundingClientRect(), row)))
		return "a toast overlaps the row";
	const b = btn.getBoundingClientRect();
	const at = document.elementFromPoint(b.x + b.width / 2, b.y + b.height / 2);
	return btn.contains(at) ? null : `Retry's centre hits ${at?.className}`;
}

/** First in place, at the 390 px the send ran in (the bubble grew without
 * a resize: bar gone, "Not sent" row added), then per width. The sender's
 * tab is brought to the front: a background tab renders no frames, so its
 * ResizeObservers never run. */
async function checkRetryUncovered(sender, failures) {
	await sender.page.bringToFront();
	for (const width of ["390 in place", "820", "1280"]) {
		if (VIEWS[width]) await setView(sender.page, width);
		const why = await sender.page.evaluate(retryUncovered);
		if (why) failures.push(`at ${width} px with the toast up: ${why}`);
	}
	await sender.page.setViewport({ width: 800, height: 600 });
}

/** Shots only: the failure with the Notices column open at 1280, and under
 * a 3-toast burst (two rejected non-media files add two warnings). */
async function extraShots(sender, dir) {
	const page = sender.page;
	await page.setViewport(VIEWS[1280]);
	await page.click('[data-testid="notices-bell"]');
	await page.screenshot({ path: `${dir}/failed-1280-notices-light.png` });
	await page.keyboard.press("Escape");
	await page.evaluate(() => {
		const dt = new DataTransfer();
		for (const n of ["a.txt", "b.txt"])
			dt.items.add(new File(["x"], n, { type: "text/plain" }));
		const input = document.querySelector(
			'input[data-testid="attachment-file"]',
		);
		input.files = dt.files;
		input.dispatchEvent(new Event("change", { bubbles: true }));
	});
	await page
		.waitForFunction(
			() => document.querySelectorAll('[data-testid="toast"]').length >= 3,
			{ timeout: 5000 },
		)
		.catch(() => {});
	for (const width of ["1280", "820", "390"]) {
		await setView(page, width);
		await page.screenshot({ path: `${dir}/burst-${width}-light.png` });
	}
	await page.setViewport({ width: 800, height: 600 });
}

/** A separate, CPU-throttled send only for the bar screenshots: loopback
 * moves ~30 MB/s, so the SIGTERM send below is too short to screenshot in
 * four viewport/scheme variants mid-flight. This send completes normally
 * before the failure part starts. */
async function barShots(sender, bytes, dir, log) {
	log("shots: a throttled send for the bar screenshots");
	await sender.page.emulateCPUThrottling(10);
	await sendAttachment(sender, bytes);
	await sender.page
		.waitForFunction(
			(sel) => {
				const el = document.querySelector(sel);
				return el !== null && el.value / el.max >= 0.2;
			},
			{ timeout: 20000 },
			PROGRESS,
		)
		.catch(() => {});
	await shoot(sender, dir, "sending");
	await sender.page.emulateCPUThrottling(1);
	await sender.page.waitForSelector(PROGRESS, {
		hidden: true,
		timeout: 60000,
	});
}

async function checkFailureReport(sender, report, failures, shots) {
	const toast = await errorToastText(sender, 15000).catch(() => "");
	report.toast = toast;
	if (!/^Not sent: connection closed after [\d.]+ of [\d.]+ MB$/.test(toast))
		failures.push(`not the mid-send failure toast (got "${toast}")`);
	await sender.page
		.waitForSelector('[data-testid="message-retry"]', { timeout: 5000 })
		.catch(() => failures.push('no "Not sent" + Retry on the bubble'));
	await checkRetryUncovered(sender, failures);
	if (shots) await shoot(sender, shots, "failed");
	if (shots) await extraShots(sender, shots);
	if (await sender.page.$(PROGRESS))
		failures.push("a <progress> is still shown after the failure");
	if (toast && !(await noticesText(sender)).includes(toast))
		failures.push("the failure text is not in the Notices history");
}

export async function run({ pageUrl, serverUrl, server, arg, log }) {
	const bytes = Number(arg("bytes", "50000000"));
	const rejoinMaxMs = Number(arg("rejoin-max-ms", "20000"));
	const shots = arg("shots", "");
	const opts = (tag) => ({
		pageUrl,
		serverUrl,
		certHash: server.certHash,
		participantId: tag,
	});
	const failures = [];
	const report = { bytes };
	const clients = [];
	try {
		const sender = await joinStabilityClient(opts("user1"));
		clients.push(sender);
		const receiver = await joinStabilityClient(opts("user2"));
		clients.push(receiver);
		await receiver.page.waitForSelector('[data-testid="quality-user1"]', {
			timeout: 10000,
		});

		if (shots) await barShots(sender, bytes, shots, log);

		log(`user1 sends ${bytes} bytes; SIGTERM mid-flight`);
		await sender.page.bringToFront();
		await setView(sender.page, "390");
		await sendAttachment(sender, bytes);
		await sender.page.waitForSelector(PROGRESS, { timeout: 10000 });
		const sigtermAt = Date.now();
		const mark = hubLogMark();
		await server.restart("SIGTERM");
		report.hubDownMs = Date.now() - sigtermAt;

		await checkFailureReport(sender, report, failures, shots);

		log("hub is back: rejoin, then Retry");
		await sender.page
			.waitForFunction(
				() =>
					document
						.querySelector('[data-testid="status"]')
						?.getAttribute("data-status") === "connected",
				{ timeout: rejoinMaxMs },
			)
			.catch(() => failures.push("sender not reconnected to the new hub"));
		report.user2Back = await guestBack(
			receiver,
			withDefaultRoom(pageUrl),
			mark,
			rejoinMaxMs,
		);
		if (report.user2Back !== "auto" && report.user2Back !== "manual")
			failures.push(`receiver ${report.user2Back}`);

		// The shots send may already have delivered one image (and survive an
		// "auto" rejoin), so wait for the image COUNT to grow, and byte-check
		// the newest one.
		const prior = await imageCount(receiver);
		const retryAt = Date.now();
		await sender.page.click('[data-testid="message-retry"]');
		await sender.page
			.waitForSelector(PROGRESS, { timeout: 10000 })
			.catch(() => failures.push("Retry showed no fresh progress bar"));
		const waitMs = 60_000 + (bytes / (256 * 1024)) * 1000;
		try {
			await receiver.page.waitForFunction(
				(n) =>
					document.querySelectorAll('[data-testid="message-image"]').length > n,
				{ timeout: waitMs },
				prior,
			);
			report.retryDeliveredMs = Date.now() - retryAt;
			const bad = await receivedExact(receiver, bytes);
			if (bad)
				failures.push(
					`retry byte mismatch: sent ${bytes}, received ${bad.len}, first bad offset ${bad.bad}`,
				);
		} catch (err) {
			failures.push(`receiver never showed the retried image: ${err}`);
		}

		log("user3 sends, its tab dies mid-send; user2 must not care");
		const third = await joinStabilityClient(opts("user3"));
		clients.push(third);
		await sendAttachment(third, bytes);
		await third.page.waitForSelector(PROGRESS, { timeout: 10000 });
		const imagesBefore = await imageCount(receiver);
		await third.page.close();
		await new Promise((r) => setTimeout(r, 3000));
		// Not vacuous: the send really was cut, its attachment never arrived.
		report.abortedArrived = (await imageCount(receiver)) > imagesBefore;
		if (report.abortedArrived)
			failures.push("the aborted send arrived: it finished before the close");
		const status = await receiver.page.evaluate(() =>
			document
				.querySelector('[data-testid="status"]')
				?.getAttribute("data-status"),
		);
		report.receiverAfterCrash = status;
		if (status !== "connected")
			failures.push(`receiver is "${status}" after the sender tab died`);
		const probe = `after-crash-${Date.now()}`;
		await sendChat(sender, probe);
		if (!(await sawChat(receiver, probe, 10000)))
			failures.push("receiver got no chat after the sender tab died");

		for (const c of [sender, receiver])
			if (c.errors.length)
				failures.push(`${c.tag} page errors: ${c.errors.join("; ")}`);
	} finally {
		for (const c of clients) await closeClient(c);
	}
	return { report, failures };
}
