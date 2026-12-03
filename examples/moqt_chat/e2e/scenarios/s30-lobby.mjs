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

const IDS = ["lobby-rooms", "lobby-talking"];

// The two stats texts on the page, e.g. "Rooms 0/3|Talking 0/12".
const statsText = (ids) =>
	ids
		.map((id) =>
			document.querySelector(`[data-testid="${id}"]`)?.textContent.trim(),
		)
		.join("|");

// Polls every stepMs, dispatching visibilitychange first when poke: one
// dispatch can land while a load is in flight (lobbyPoll's busy) and be
// dropped, so it is repeated until want shows or timeoutMs pass.
async function waitStats(page, want, timeoutMs, poke, failures) {
	const stepMs = poke ? 3000 : timeoutMs;
	const deadline = Date.now() + timeoutMs;
	do {
		if (poke)
			await page.evaluate(() =>
				document.dispatchEvent(new Event("visibilitychange")),
			);
		const shown = await page
			.waitForFunction(
				(ids, w) =>
					ids
						.map((id) =>
							document
								.querySelector(`[data-testid="${id}"]`)
								?.textContent.trim(),
						)
						.join("|") === w,
				{ timeout: stepMs },
				IDS,
				want,
			)
			.then(() => true)
			.catch(() => false);
		if (shown) return true;
	} while (Date.now() < deadline);
	failures.push(`want ${want}, got ${await page.evaluate(statsText, IDS)}`);
	return false;
}

async function check(t, page, { pageUrl, serverUrl, server, log }) {
	log("viewer waits for the empty hub's stats");
	t.report.empty = await waitStats(
		page,
		"Rooms 0/3|Talking 0/12",
		15000,
		false,
		t.failures,
	);
	log("key 1 creates a room");
	t.host = await createRoomClient(
		{ pageUrl, serverUrl, certHash: server.certHash, participantId: "user1" },
		1,
	);
	t.report.oneRoom = await waitStats(
		page,
		"Rooms 1/3|Talking 1/12",
		40000,
		true,
		t.failures,
	);
	t.report.lobbySessions = await waitCounter("lobby", 2, 15000);
	if (t.report.lobbySessions < 2)
		t.failures.push(`hub lobby= ${t.report.lobbySessions}, want >= 2`);
}

export async function run(ctx) {
	const t = { report: {}, failures: [], host: null };
	const errors = [];
	const page = await ctx.browser.newPage();
	page.on("pageerror", (e) => errors.push(e.message));
	try {
		// The lobby pin needs the saved join URL on the lobby URL's host.
		await page.evaluateOnNewDocument(
			(prefs) => localStorage.setItem("moqt-chat.join", JSON.stringify(prefs)),
			{ url: ctx.serverUrl, certHash: ctx.server.certHash, name: "viewer" },
		);
		await page.goto(ctx.pageUrl);
		await check(t, page, ctx);
	} finally {
		if (t.host) await closeClient(t.host);
		await page.close().catch(() => {});
	}
	for (const e of [...errors, ...(t.host?.errors ?? [])])
		t.failures.push(`page error: ${e}`);
	return { report: t.report, failures: t.failures };
}
