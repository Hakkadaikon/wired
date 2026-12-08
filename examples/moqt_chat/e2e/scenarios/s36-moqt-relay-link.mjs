// S36 moqt relay link: user1 creates the room with the harness's https
// URL; its invite link carries the relay as a moqt:// URI. user2 opens only
// that link (its saved https URL must lose to the link's relay), sees the
// moqt form in the URL field and the hub's host:port as the relay label,
// joins, and the two see each other in the roster.
//
//   just e2e-stability s36-moqt-relay-link

import { WAIT_MS } from "../lib/nostrE2e.mjs";
import { closeClient, joinStabilityClient } from "../lib/stabilityClient.mjs";

const inRoster = (client, id) =>
	client.page
		.waitForFunction(
			(p) => document.querySelector(`[data-testid="quality-${p}"]`) !== null,
			{ timeout: WAIT_MS },
			id,
		)
		.then(() => true)
		.catch(() => false);

// The join form before Join: the URL field and the relay label.
const joinForm = (page) =>
	page.evaluate(() => ({
		url: document.querySelector('input[data-testid="url"]')?.value,
		relay: document.querySelector('[data-testid="relay"]')?.textContent,
	}));

export async function run({ pageUrl, serverPort, server, log }) {
	const failures = [];
	const opts = (tag, extra) => ({
		pageUrl,
		serverUrl: "",
		certHash: server.certHash,
		participantId: tag,
		...extra,
	});
	let share = "";
	log("user1 creates the room");
	const user1 = await joinStabilityClient(
		opts("user1", {
			beforeConnect: async (page) => {
				share = await page.$eval('[data-testid="share-link"]', (e) => e.value);
			},
		}),
	);
	if (!share.includes("relay=moqt%3A%2F%2F"))
		failures.push(`invite link has no moqt relay: ${share}`);
	// Off the profile relays, as linkOf does for every guest link.
	const link = new URL(share);
	link.searchParams.set("relays", "");
	let form = {};
	log(`user2 opens ${link.href}`);
	const user2 = await joinStabilityClient(
		opts("user2", {
			pageUrl: link.href,
			beforeConnect: async (page) => {
				form = await joinForm(page);
			},
		}),
	);
	const hub = `localhost:${serverPort}`;
	if (form.url !== `moqt://${hub}`)
		failures.push(`user2 URL field: ${form.url}`);
	if (form.relay !== `Relay: ${hub}`)
		failures.push(`user2 relay label: ${form.relay}`);
	for (const [c, peer] of [
		[user1, "user2"],
		[user2, "user1"],
	]) {
		if (!(await inRoster(c, peer)))
			failures.push(`${c.tag}: roster lacks ${peer}`);
		for (const e of c.errors) failures.push(`${c.tag} page error: ${e}`);
	}
	await Promise.all([user1, user2].map(closeClient));
	return { report: { share, form }, failures };
}
