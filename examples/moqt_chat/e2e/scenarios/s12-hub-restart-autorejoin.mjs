// S12 hub-restart auto-rejoin: 2 voice clients mid-call, hub SIGKILLed and
// restarted, and -- unlike s5b, where the runner reconnects each page by
// hand -- the pages must recover on their OWN. Gates: (1) each page's status
// badge flips to data-status="disconnected" within 3 s of the kill
// (transport-close detection); (2) after the restart, both pages return to
// data-status="connected" within 15 s with no manual rejoin (back-off
// auto-rejoin), audio decode resumes, and each client's voice send tap
// records more "send" events than it had before the kill (proof the
// rejoined session is actually sending voice datagrams again -- voice rides
// OBJECT_DATAGRAMs, not a uni stream, so a uni-stream-open count would stay
// 0 -> 0 even on a successful rejoin).
//
// Caveat this scenario checks explicitly: the hub's cert fingerprint is
// anchored to its boot time, so a restart can change it -- and a page that
// pinned the OLD hash can then never complete the rejoin handshake. A
// changed hash is reported as its own named failure instead of a mystery
// timeout.
//
// Rooms: a restart ends every room. The host page (user1 created the
// default room in this tab) re-creates the same room on its auto-rejoin;
// the guest (user2) is back on its own when the room is already there,
// else it shows no-such-room and joins again by hand once the room is live
// (roomsE2e.mjs guestBack). Gate (2) is: host auto, guest auto or manual.

import { withDefaultRoom } from "../lib/args.mjs";
import { guestBack, hubLogMark } from "../lib/roomsE2e.mjs";
import {
	clientMetrics,
	closeClient,
	joinStabilityClient,
	waitFirstDecode,
} from "../lib/stabilityClient.mjs";

// Evidence, not a gate: the Notices history (oldest first) after recovery.
// Expected: one "Connection lost" and one "Reconnected" per recovery.
const noticesLog = (c) =>
	c.page
		.click('[data-testid="notices-bell"]')
		.then(() => c.page.waitForSelector("#notices-panel", { timeout: 5000 }))
		.then(() =>
			c.page.$$eval(".notice-log__row", (rows) =>
				rows
					.map(
						(r) =>
							`${r.dataset.level}: ${r.querySelector(".notice-log__text").textContent}`,
					)
					.reverse(),
			),
		)
		.catch((e) => [`unreadable: ${e.message}`]);

const statusIs = (c, status, timeout) =>
	c.page.waitForFunction(
		(s) =>
			document
				.querySelector('[data-testid="status"]')
				?.getAttribute("data-status") === s,
		{ timeout, polling: 100 },
		status,
	);

// Gate (2) after the restart: the host back on its own (re-creating the
// room), the guest back on its own or by hand after no-such-room.
async function rejoinAfterRestart(
	clients,
	pageUrl,
	mark,
	{ rejoinMaxMs, failures },
) {
	const restartAt = Date.now();
	const [host, guest] = clients;
	const rejoins = [];
	try {
		await statusIs(host, "connected", rejoinMaxMs);
		rejoins.push({
			tag: host.tag,
			how: "auto",
			rejoinMs: Date.now() - restartAt,
		});
	} catch {
		failures.push(
			`${host.tag}: not connected again within ${rejoinMaxMs}ms of the restart`,
		);
	}
	const how = await guestBack(
		guest,
		withDefaultRoom(pageUrl),
		mark,
		rejoinMaxMs,
	);
	rejoins.push({ tag: guest.tag, how, rejoinMs: Date.now() - restartAt });
	if (how !== "auto" && how !== "manual") failures.push(`${guest.tag}: ${how}`);

	return rejoins;
}

export async function run({ pageUrl, server, arg, log }) {
	const detectMaxMs = Number(arg("detect-max-ms", "3000"));
	const rejoinMaxMs = Number(arg("rejoin-max-ms", "15000"));
	const failures = [];
	const clients = [];
	for (const tag of ["user1", "user2"]) {
		log(`joining ${tag}`);
		clients.push(
			await joinStabilityClient({
				pageUrl,
				serverUrl: "",
				certHash: server.certHash,
				participantId: tag,
			}),
		);
	}
	for (const c of clients) await waitFirstDecode(c);
	const sendCount = (c) =>
		c.page.evaluate(
			() =>
				(window.__wiredVoiceTapBuf ?? []).filter((e) => e.dir === "send")
					.length,
		);

	const before = {};
	for (const c of clients) {
		before[c.tag] = await c.page.evaluate(() => ({
			decoded: window.__decodedFrameCount ?? 0,
		}));
		before[c.tag].sends = await sendCount(c);
	}
	const hashBeforeKill = server.certHash;

	log("both clients decoding; SIGKILL the hub");
	const killAt = Date.now();
	await server.stop("SIGKILL");
	const detection = await Promise.all(
		clients.map(async (c) => {
			try {
				await statusIs(c, "disconnected", detectMaxMs);
				return { tag: c.tag, detectMs: Date.now() - killAt };
			} catch {
				return { tag: c.tag, detectMs: null };
			}
		}),
	);
	for (const d of detection) {
		if (d.detectMs === null)
			failures.push(
				`${d.tag}: badge not disconnected within ${detectMaxMs}ms of the kill`,
			);
	}

	log("restarting the hub; waiting for the host to re-create the room");
	const mark = hubLogMark();
	await server.restart("SIGKILL");
	if (server.certHash !== hashBeforeKill) {
		failures.push(
			"hub cert fingerprint changed across the restart; the pages pinned the old " +
				"hash, so the auto-rejoin handshake cannot succeed",
		);
	}
	const rejoins = await rejoinAfterRestart(clients, pageUrl, mark, {
		rejoinMaxMs,
		failures,
	});

	const after = {};
	for (const c of clients) {
		try {
			await waitFirstDecode(c, {
				past: before[c.tag].decoded,
				timeoutMs: 10000,
			});
		} catch {
			failures.push(
				`${c.tag}: audio decode did not resume after the auto-rejoin`,
			);
		}
		after[c.tag] = await c.page.evaluate(() => ({
			decoded: window.__decodedFrameCount ?? 0,
		}));
		after[c.tag].sends = await sendCount(c);
		if (after[c.tag].sends <= before[c.tag].sends) {
			failures.push(
				`${c.tag}: no new voice send after the rejoin ` +
					`(${before[c.tag].sends} -> ${after[c.tag].sends})`,
			);
		}
	}

	const report = {
		detection,
		rejoins,
		before,
		after,
		metrics: {},
		notices: {},
	};
	for (const c of clients) {
		report.notices[c.tag] = await noticesLog(c);
		report.metrics[c.tag] = await clientMetrics(c);
		delete report.metrics[c.tag]?.voiceTapEvents; // bulky; not graded here
	}
	for (const c of clients) {
		// "Connection lost." is the app's own legitimate reaction to the hub
		// dying -- this scenario CAUSES that; only other page errors gate.
		for (const e of c.errors.filter((m) => !m.includes("Connection lost")))
			failures.push(`${c.tag} page error: ${e}`);
		await closeClient(c);
	}
	return { report, failures };
}
