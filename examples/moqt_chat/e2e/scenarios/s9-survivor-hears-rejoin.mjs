// S9 survivor-hears-rejoin: with exactly TWO participants, one crashes and
// rejoins. The gate is the direction every other reconnect scenario missed:
// the SURVIVOR (who never touched its browser) must decode the rejoined
// peer's audio again -- with two clients, the survivor's decode counter can
// only advance on frames from the rejoined peer, so the signal is clean.
// (The churn scenario gated the REJOINER's decode; survivors there heard
// each other, masking exactly this bug.)
// The second gate is the seat the crashed session keeps (server.md 5.1):
// the rejoin takes the id over and the old session stays, retired, until
// the 30 s idle timeout. The hub must then drop that one session, not as
// "replaced" (a third session of the key does that, s5), and the survivor
// must notice nothing: user2 stays on its roster and audible.

import { hubCounter, waitCounter } from "../lib/roomsE2e.mjs";
import {
	clientMetrics,
	closeClient,
	crashClient,
	joinStabilityClient,
	waitFirstDecode,
} from "../lib/stabilityClient.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// A crashed guest's session holds its id until the idle timeout; in a
// login-required room its rejoin (same key) takes the id over.
export const defaultRoomMode = "auth";

const rosterHas = (client, id) =>
	client.page.evaluate(
		(t) => document.querySelector(`[data-testid="quality-${t}"]`) !== null,
		id,
	);

// The crashed session is the only one that ends here, by the idle timeout:
// before it the hub counts three sessions, after it the two live ones.
async function retiredSeat(survivor, failures, log) {
	const live = await waitCounter("sessions", 3);
	const closedBefore = hubCounter("closed");
	if (live !== 3 || closedBefore !== 0)
		failures.push(
			`hub held ${live} sessions and closed ${closedBefore}, not 3 and 0: the crashed one left early`,
		);
	log("waiting for the crashed session's idle timeout");
	const closed = await waitCounter("closed", 1, 50000);
	const sessions = hubCounter("sessions");
	if (closed !== 1 || sessions !== 2)
		failures.push(
			`hub closed ${closed} sessions and holds ${sessions}, not 1 and 2`,
		);
	const past = (await clientMetrics(survivor)).decodedFrameCount;
	try {
		await waitFirstDecode(survivor, { past, timeoutMs: 5000 });
	} catch {
		failures.push("survivor lost user2's audio with the crashed session");
	}
	const onRoster = await rosterHas(survivor, "user2");
	if (!onRoster)
		failures.push("user2 left the survivor's roster with the crashed session");
	const replaced = hubCounter("replaced");
	if (replaced !== 0)
		failures.push(`hub counted ${replaced} "replaced", not the idle timeout`);
	return { live, closed, sessions, replaced, onRoster };
}

export async function run({ pageUrl, server, arg, log }) {
	const resumeMaxMs = Number(arg("resume-max-ms", "5000"));
	const failures = [];
	const opts = (tag) => ({
		pageUrl,
		serverUrl: "",
		certHash: server.certHash,
		participantId: tag,
	});

	log("joining survivor user1");
	const survivor = await joinStabilityClient(opts("user1"));
	log("joining user2 (will crash and rejoin)");
	let churner = await joinStabilityClient(opts("user2"));
	await waitFirstDecode(survivor); // survivor hears user2: room is live
	await waitFirstDecode(churner);
	log("room live; crashing user2");
	await crashClient(churner);
	await sleep(3000); // let the survivor's pipeline actually go silent

	const atRejoin = await clientMetrics(survivor);
	log("user2 rejoins");
	churner = await joinStabilityClient(opts("user2"));
	let rejoinerHears = null;
	try {
		await waitFirstDecode(churner, { timeoutMs: 15000 });
		rejoinerHears = true;
	} catch {
		rejoinerHears = false;
		failures.push("rejoined user2 never decoded audio (rejoiner side)");
	}
	let survivorResumeMs = null;
	try {
		const at = await waitFirstDecode(survivor, {
			past: atRejoin.decodedFrameCount,
			timeoutMs: resumeMaxMs + 15000,
		});
		survivorResumeMs = at - churner.joinedAt;
	} catch {
		failures.push(
			"survivor never decoded the rejoined peer's audio (the refresh-to-hear bug)",
		);
	}
	if (survivorResumeMs !== null && survivorResumeMs > resumeMaxMs) {
		failures.push(
			`survivor resumed only after ${survivorResumeMs}ms > ${resumeMaxMs}ms`,
		);
	}

	const seat = await retiredSeat(survivor, failures, log);
	const report = { rejoinerHears, survivorResumeMs, ...seat };
	for (const c of [survivor, churner]) {
		for (const e of c.errors.filter((m) => !m.includes("Connection lost")))
			failures.push(`${c.tag} page error: ${e}`);
		await closeClient(c);
	}
	return { report, failures };
}
