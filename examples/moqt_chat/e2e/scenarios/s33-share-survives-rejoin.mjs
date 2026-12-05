// S33 share-survives-rejoin: the sharer's own automatic rejoin keeps its
// screen share and camera (rejoin-video-debug-report.md, bug B). Two
// clients, direct to the hub:
//
//   1. user1 shares the (fake) screen and turns its (Chrome fake) camera on;
//      user2 renders both.
//   2. user1's WebTransport is closed from its own page (an init script
//      keeps the app's session as window.__wtLive): the page rejoins by
//      itself after the 1 s back-off.
//   3. gates: user2 renders NEW frames of user1's screen AND camera within
//      --resume-max-ms of the close; user1's button never reads "Start
//      sharing" and its camera stays pressed; no page errors.
//
// s14 rejoins only viewers; here the sharer itself rejoins.
//
//   just e2e-stability s33-share-survives-rejoin

import { FAKE_DISPLAY_MEDIA_SCRIPT } from "../lib/screenShareFake.mjs";
import { closeClient, joinStabilityClient } from "../lib/stabilityClient.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The app's room session (not the join card's lobby probe), so the test
// can drop it the way a network failure would end it.
const KEEP_WT_SCRIPT = `window.__wiredCameraTap = [];
{
  const Prev = window.WebTransport;
  window.WebTransport = class extends Prev {
    constructor(...args) {
      super(...args);
      if (!String(args[0] ?? "").includes("?lobby=1")) window.__wtLive = this;
    }
  };
}`;

const counts = (c) =>
	c.page.evaluate(() => ({
		screen: (window.__wiredScreenTap ?? []).filter(
			(e) => e.senderId === "user1",
		).length,
		camera: (window.__wiredCameraTap ?? []).filter(
			(e) => e.senderId === "user1",
		).length,
	}));

const shareState = (c) =>
	c.page.evaluate(() => ({
		button:
			document.querySelector('[data-testid="screen-toggle"]')?.textContent ??
			"",
		camera:
			document
				.querySelector('[data-testid="camera-toggle"]')
				?.getAttribute("aria-pressed") ?? "",
		sessions: (window.__wtEvents ?? []).length,
	}));

// Resolves once user2 has rendered `n` frames of each track at or after
// wall-clock `since` (the tap's `wall`, Date.now() on the same host), or
// null past timeoutMs.
async function waitBoth(viewer, since, n, timeoutMs) {
	try {
		await viewer.page.waitForFunction(
			(s, want) => {
				const of = (t) =>
					(t ?? []).filter((e) => e.senderId === "user1" && e.wall >= s).length;
				return (
					of(window.__wiredScreenTap) >= want &&
					of(window.__wiredCameraTap) >= want
				);
			},
			{ timeout: timeoutMs, polling: 100 },
			since,
			n,
		);
		return Date.now();
	} catch {
		return null;
	}
}

// When user1's first session opened after `t` was ready, or null.
async function rejoinReadyAt(user1, t, timeoutMs) {
	try {
		const h = await user1.page.waitForFunction(
			(after) =>
				(window.__wtEvents ?? []).find((e) => e.openedAt > after && e.readyAt)
					?.readyAt,
			{ timeout: timeoutMs, polling: 50 },
			t,
		);
		return await h.jsonValue();
	} catch {
		return null;
	}
}

export async function run({ pageUrl, server, arg, log }) {
	const resumeMaxMs = Number(arg("resume-max-ms", "8000"));
	const opts = (tag) => ({
		pageUrl,
		serverUrl: "",
		certHash: server.certHash,
		participantId: tag,
		initScripts: [FAKE_DISPLAY_MEDIA_SCRIPT, KEEP_WT_SCRIPT],
	});
	const failures = [];
	const report = { resumeMaxMs, states: [] };
	const clients = [];
	try {
		for (const tag of ["user1", "user2"]) {
			log(`joining ${tag}`);
			const c = await joinStabilityClient(opts(tag));
			// The camera toggle sits in the rail's Settings drawer (s22-camera).
			await c.page.setViewport({ width: 1280, height: 800 });
			await c.page.evaluate(() => {
				const d = document.querySelector('[data-testid="settings"]');
				if (d) d.open = true;
			});
			clients.push(c);
		}
		const [user1, user2] = clients;

		log("user1 shares its screen and camera");
		await user1.page.click('[data-testid="screen-toggle"]');
		await user1.page.click('[data-testid="camera-toggle"]');
		if ((await waitBoth(user2, 0, 3, 30000)) === null)
			failures.push("user2 never rendered user1's screen and camera");

		log("closing user1's WebTransport from its page");
		report.before = await counts(user2);
		await user1.page.evaluate(() => window.__wtLive.close());
		const closedAt = Date.now();
		// Sample user1's buttons through the drop and the rejoin.
		const sampling = (async () => {
			while (Date.now() - closedAt < resumeMaxMs + 2000) {
				report.states.push({
					ms: Date.now() - closedAt,
					...(await shareState(user1)),
				});
				await sleep(250);
			}
		})();
		// Only frames rendered once the new session was ready count: nothing
		// buffered before the drop can pass for a resumed share.
		const readyAt = await rejoinReadyAt(user1, closedAt, resumeMaxMs);
		report.rejoinReadyMs = readyAt && readyAt - closedAt;
		const left = resumeMaxMs - (Date.now() - closedAt);
		const resumedAt =
			readyAt && left > 0 ? await waitBoth(user2, readyAt, 5, left) : null;
		report.resumeMs = resumedAt && resumedAt - closedAt;
		await sampling;
		report.after = await counts(user2);
		report.final = await shareState(user1);
		// Each user1 session, relative to the drop: a rejoin that itself
		// dropped shows here with its close reason.
		report.user1Sessions = await user1.page.evaluate(
			(t) =>
				(window.__wtEvents ?? []).map((e) => ({
					openedMs: e.openedAt - t,
					readyMs: e.readyAt && e.readyAt - t,
					closedMs: e.closedAt && e.closedAt - t,
					closeInfo: e.closeInfo,
				})),
			closedAt,
		);

		if (report.final.sessions < 2)
			failures.push("user1 did not rejoin (no second WebTransport)");
		if (report.resumeMs === null)
			failures.push(
				`user2 did not render 5 frames each of user1's screen and camera after the rejoin was ready, within ${resumeMaxMs} ms of the drop (screen ${report.before.screen}->${report.after.screen}, camera ${report.before.camera}->${report.after.camera})`,
			);
		if (report.states.some((s) => s.button.includes("Start sharing")))
			failures.push("user1's share button read 'Start sharing' after the drop");
		if (report.states.some((s) => s.camera !== "true"))
			failures.push("user1's camera was turned off by the drop");
		for (const c of clients)
			for (const e of c.errors) failures.push(`${c.tag} page error: ${e}`);
	} finally {
		for (const c of clients) await closeClient(c);
	}
	return { report, failures };
}
