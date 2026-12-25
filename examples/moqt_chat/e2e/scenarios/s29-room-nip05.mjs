// S29 room NIP-05: the hub's own HTTPS client checks each creator's
// nostr.json against the fixture (Node https, a test CA, *.e2e.test), and
// a failed check ends only the room being verified.
//   ok         key 1 creates a room, it goes live, user2 joins
//   wrong      key 2's nostr.json names another key: nip05-unverified
//   redirect   key 3's nostr.json is a 302: nip05-unverified
//   hang       key 4's server never answers: the hub's 2.5 s lookup
//              deadline ends it (before the room's own 3 s)
//   untrusted  key 5's certificate is from a CA the hub does not trust
//   wrong-name key 6's certificate (trusted CA) is for *.other.test
//   meanwhile  key 1's room keeps running: both stay connected and a
//              message still crosses
//
//   just e2e-stability s29-room-nip05

import { readFileSync } from "node:fs";
import { sendChat, WAIT_MS } from "../lib/nostrE2e.mjs";
import {
	hubLog,
	hubLogMark,
	waitClosed,
	waitRoomLog,
} from "../lib/roomsE2e.mjs";
import {
	closeClient,
	createRoomClient,
	joinStabilityClient,
} from "../lib/stabilityClient.mjs";

// The hub's lookup lines (nip05/chatnip05.c): verified, the reason word and
// the wired_https_err word, the HTTP status.
const LOOKUP = {
	ok: "ok=1 why=ok err=none status=200",
	wrong: "ok=0 why=mismatch err=none status=200",
	redirect: "ok=0 why=fetch err=status status=302",
	hang: "ok=0 why=fetch err=timeout status=0",
	untrusted: "ok=0 why=fetch err=cert status=0",
	"wrong-name": "ok=0 why=fetch err=cert status=0",
};

// When the hub logs a create and the nip05 end after since (20 ms polls).
function stamps(since) {
	const at = {};
	const timer = setInterval(() => {
		const log = readFileSync(hubLog.path, "utf8").slice(since);
		at.create ??= /moqt room: create /.test(log) ? Date.now() : undefined;
		at.end ??= / nip05\n/.test(log) ? Date.now() : undefined;
	}, 20);
	return { at, stop: () => clearInterval(timer) };
}

// Up to 3 s for the end line, so stop() does not race the hub's log write.
async function settled(at) {
	for (let i = 0; i < 150 && at.end === undefined; i++)
		await new Promise((r) => setTimeout(r, 20));
}

const status = (c) =>
	c.page.evaluate(() =>
		document
			.querySelector('[data-testid="status"]')
			?.getAttribute("data-status"),
	);

async function received(client, text) {
	try {
		await client.page.waitForFunction(
			(t) =>
				[...document.querySelectorAll('[data-testid="message"]')].some((m) =>
					m.textContent.includes(t),
				),
			{ timeout: WAIT_MS },
			text,
		);
		return true;
	} catch {
		return false;
	}
}

export async function run({ pageUrl, serverUrl, server, rooms, log }) {
	const failures = [];
	const report = {};
	const open = [];
	const opts = (participantId, url) => ({
		pageUrl: url,
		serverUrl,
		certHash: server.certHash,
		participantId,
	});
	// Key n's create, answered in mode: the creator's final screen and the
	// hub's lookup line.
	const refused = async (n, mode) => {
		rooms.setNip05(n, mode);
		const c = await createRoomClient(
			{ ...opts("user1", pageUrl), expectClosed: true },
			n,
		);
		open.push(c);
		const r = { screen: c.closedReason ?? (await waitClosed(c, 10000)) };
		r.lookup = await waitRoomLog(c.link, "nip05", LOOKUP[mode]);
		r.ended = await waitRoomLog(c.link, "end", "nip05");
		if (r.screen !== "nip05-unverified")
			failures.push(`${mode}: creator screen ${r.screen}`);
		if (!r.lookup) failures.push(`${mode}: no "${LOOKUP[mode]}" log`);
		if (!r.ended) failures.push(`${mode}: no "end nip05" log`);
		return r;
	};
	let hub;
	try {
		log("ok: key 1's room goes live, user2 joins");
		const host = await createRoomClient(opts("user1", pageUrl), 1);
		open.push(host);
		report.okLookup = await waitRoomLog(host.link, "nip05", LOOKUP.ok);
		if (!report.okLookup) failures.push(`ok: no "${LOOKUP.ok}" log`);
		const guest = await joinStabilityClient(opts("user2", host.link));
		open.push(guest);

		log("wrong pubkey, then a redirect: both unverified");
		report.wrong = await refused(2, "wrong");
		report.redirect = await refused(3, "redirect");

		log("hang: the hub's lookup deadline ends key 4's room");
		hub = stamps(hubLogMark());
		report.hang = await refused(4, "hang");
		// The client can show its screen before the hub writes the end line.
		await settled(hub.at);
		hub.stop();
		// The client's 2.5 s deadline, from the hub's create line to its end
		// line (each seen within a 20 ms poll). The "err=timeout" line above
		// already shows the client's deadline ended it, not the room's 3 s.
		report.hubEndAfterMs = hub.at.end - hub.at.create;
		if (!(report.hubEndAfterMs >= 2400 && report.hubEndAfterMs <= 3500))
			failures.push(
				`hub ended it ${report.hubEndAfterMs} ms after create, not 2.4-3.5 s`,
			);

		log("untrusted CA, then a certificate for another name: both fail in TLS");
		report.untrusted = await refused(5, "untrusted");
		report.wrongName = await refused(6, "wrong-name");

		const stamp = `still-here-${Date.now()}`;
		await sendChat(host, stamp);
		report.othersConnected = [await status(host), await status(guest)];
		report.messageCrossed = await received(guest, stamp);
		if (report.othersConnected.some((s) => s !== "connected"))
			failures.push(`room 1 status ${report.othersConnected}`);
		if (!report.messageCrossed) failures.push("room 1 message lost");
	} finally {
		hub?.stop();
		for (const c of open) await closeClient(c);
	}
	for (const c of open)
		for (const e of c.errors) failures.push(`${c.tag} page error: ${e}`);
	return { report, failures };
}
