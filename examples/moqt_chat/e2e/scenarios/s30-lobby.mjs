// S30 lobby stats: the join card's "Rooms" / "Talking" numbers come from
// the hub's lobby port (CONNECT /?lobby=1, the frontend's default
// NEXT_PUBLIC_LOBBY_URL https://localhost:4434/).
//   empty     a viewer's join card shows Rooms 0/3, Talking 0/12
//   one room  key 1 creates a room; on visibilitychange (visible) the
//             viewer re-polls and shows Rooms 1/3, Talking 1/12
//   hub log   the stats line counts lobby= >= 2 (one session per poll)
//
//   just e2e-stability s30-lobby

import { waitCounter } from "../lib/roomsE2e.mjs";
import { closeClient, createRoomClient } from "../lib/stabilityClient.mjs";

export const serverArgs = ["--lobby-port", "4434"];

// The two stats texts on the page, e.g. "Rooms 0/3|Talking 0/12".
const statsText = () =>
	["lobby-rooms", "lobby-talking"]
		.map((id) =>
			document.querySelector(`[data-testid="${id}"]`)?.textContent.trim(),
		)
		.join("|");

async function waitStats(page, want, timeout, failures) {
	const ok = await page
		.waitForFunction(`(${statsText})() === ${JSON.stringify(want)}`, {
			timeout,
		})
		.then(() => true)
		.catch(() => false);
	if (!ok) failures.push(`want ${want}, got ${await page.evaluate(statsText)}`);
	return ok;
}

export async function run({ browser, pageUrl, serverUrl, server, log }) {
	const report = {};
	const failures = [];
	const errors = [];
	const page = await browser.newPage();
	page.on("pageerror", (e) => errors.push(e.message));
	// The lobby pin needs the saved join URL on the lobby URL's host.
	await page.evaluateOnNewDocument(
		(prefs) => localStorage.setItem("moqt-chat.join", JSON.stringify(prefs)),
		{ url: serverUrl, certHash: server.certHash, name: "viewer" },
	);
	await page.goto(pageUrl);
	log("viewer waits for the empty hub's stats");
	report.empty = await waitStats(
		page,
		"Rooms 0/3|Talking 0/12",
		15000,
		failures,
	);
	log("key 1 creates a room");
	const host = await createRoomClient(
		{ pageUrl, serverUrl, certHash: server.certHash, participantId: "user1" },
		1,
	);
	try {
		await page.evaluate(() =>
			document.dispatchEvent(new Event("visibilitychange")),
		);
		report.oneRoom = await waitStats(
			page,
			"Rooms 1/3|Talking 1/12",
			40000,
			failures,
		);
		report.lobbySessions = await waitCounter("lobby", 2);
		if (report.lobbySessions < 2)
			failures.push(`hub lobby= ${report.lobbySessions}, want >= 2`);
	} finally {
		await closeClient(host);
	}
	for (const e of [...errors, ...host.errors])
		failures.push(`page error: ${e}`);
	return { report, failures };
}
