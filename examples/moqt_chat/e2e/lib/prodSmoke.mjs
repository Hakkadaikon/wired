// Two people in one room of a hub that is already running, seen through the
// page alone: unlike stabilityClient.mjs's, these helpers need neither the
// hub's log nor a certificate hash. Used by run-prod-smoke.mjs.

import { nip19 } from "nostr-tools";
import {
	finalizeEvent,
	generateSecretKey,
	getPublicKey,
} from "nostr-tools/pure";
import { directOptions, waitDrawn } from "./directMedia.mjs";
import { nostrLogin, sawChat, sendChat } from "./nostrE2e.mjs";
import { fakeRelayScript, leave, settled, waitClosed } from "./roomsE2e.mjs";
import { WT_INSTRUMENTATION_SCRIPT } from "./stabilityClient.mjs";

const PROFILE_RELAY = "wss://relay.e2e.test/";
const PAGE_MS = 20000;

/** A NIP-05 address takes the hub up to 3 s to refuse (server.md 5.2);
 * nobody but the creator gets in before. */
const NIP05_MS = 4000;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Who creates the rooms: `secret` is hex or an nsec, or empty for a key made
 * up now, which no NIP-05 address can name. */
export function identity(secret, nip05) {
	const key = !secret
		? generateSecretKey()
		: secret.startsWith("nsec")
			? nip19.decode(secret).data
			: Uint8Array.from(Buffer.from(secret, "hex"));
	if (key.length !== 32) throw new Error("the key is not 32 octets");
	return { key, pubkey: getPublicKey(key), nip05 };
}

/** The creator's page reads its profile (kind 0) from a relay of its own;
 * every other WebSocket, QMux's included, stays the browser's. Nothing goes
 * to a public relay. */
function profileRelayScript({ key, nip05 }) {
	const profile = finalizeEvent(
		{
			kind: 0,
			created_at: Math.floor(Date.now() / 1000),
			tags: [],
			content: JSON.stringify({ nip05 }),
		},
		key,
	);
	return `(() => {
  const Real = window.WebSocket;
  ${fakeRelayScript([profile])}
  const Fake = window.WebSocket;
  window.WebSocket = new Proxy(Real, {
    construct: (_, [url, ...more]) =>
      String(url).startsWith(${JSON.stringify(PROFILE_RELAY)})
        ? new Fake(url)
        : new Real(url, ...more),
  });
})();`;
}

/** The page's join screen in a context of its own, filled in but not joined.
 * who: {tag, transport, serverUrl, direct, scripts, relays}. */
async function openPage(browser, url, who) {
	const context = await browser.createBrowserContext();
	const page = await context.newPage();
	const client = { tag: who.tag, context, page, errors: [] };
	page.on("pageerror", (e) => client.errors.push(e.message));
	page.on("error", (e) => client.errors.push(`page crashed: ${e.message}`));
	const scripts = [
		WT_INSTRUMENTATION_SCRIPT,
		...directOptions({}).initScripts,
		...(who.scripts ?? []),
	];
	for (const s of scripts) await page.evaluateOnNewDocument(s);
	await page.evaluateOnNewDocument(
		(prefs) => localStorage.setItem("moqt-chat.join", JSON.stringify(prefs)),
		{
			url: who.serverUrl, // "": the page's own
			certHash: "",
			name: who.tag,
			nickname: who.tag,
			transport: who.transport,
		},
	);
	const u = new URL(url);
	u.searchParams.set("relays", who.relays ?? "");
	u.searchParams.set("ns", "0");
	if (!who.direct) u.searchParams.set("direct", "0");
	await page.goto(u.href, { timeout: PAGE_MS });
	// The saved form shows once the page's own code runs.
	await page.waitForFunction(
		(tag) =>
			document.querySelector('input[data-testid="nickname"]')?.value === tag,
		{ timeout: PAGE_MS },
		who.tag,
	);
	await page.click(`[data-testid="participant-${who.tag}"]`);
	return client;
}

/** "connected", or why not. */
async function join(client) {
	await client.page.click('[data-testid="connect"]');
	try {
		const h = await client.page.waitForFunction(settled, { timeout: PAGE_MS });
		return await h.jsonValue();
	} catch {
		const at = await client.page
			.$eval('[data-testid="status"]', (e) => e.dataset.status)
			.catch(() => "no session");
		return `not connected after ${PAGE_MS} ms (${at})`;
	}
}

/** user1's page with a new room, before Join; client.link is its invite. */
async function openCreator(browser, opts) {
	const client = await openPage(browser, opts.pageUrl, {
		...opts,
		tag: "user1",
		relays: PROFILE_RELAY,
		scripts: [profileRelayScript(opts.creator)],
	});
	opts.clients.push(client);
	const { page } = client;
	await nostrLogin(opts.creator.key)(page);
	await page.waitForSelector(
		'[data-testid="create-room"][aria-disabled="false"]',
		{ timeout: PAGE_MS },
	);
	await page.click('[data-testid="room-mode-open"]');
	await page.click('[data-testid="create-room"]');
	client.link = await page
		.waitForSelector('[data-testid="share-link"]', { timeout: PAGE_MS })
		.then((e) => e.evaluate((x) => x.value ?? x.textContent));
	return client;
}

/** user1 creates a room and user2 comes in by its invite link. opts:
 * {pageUrl, serverUrl, creator, transport, direct, clients}; every page
 * opened is added to clients at once, for closeClients(). */
export async function meet(browser, opts) {
	const user1 = await openCreator(browser, opts);
	const first = await join(user1);
	if (first !== "connected") throw new Error(`user1: ${first}`);
	const refused = await waitClosed(user1, NIP05_MS);
	if (refused) throw new Error(`user1: the room closed: ${refused}`);
	const user2 = await openPage(browser, user1.link, { ...opts, tag: "user2" });
	opts.clients.push(user2);
	const second = await join(user2);
	if (second !== "connected") throw new Error(`user2: ${second}`);
	return [user1, user2];
}

/** Why the hub refuses a creator whose NIP-05 address does not name its key.
 * "nip05-unverified" takes a session, a token and the hub's own HTTPS. */
export async function refusal(browser, opts) {
	const user1 = await openCreator(browser, opts);
	const first = await join(user1);
	if (first !== "connected") return first;
	return (await waitClosed(user1, NIP05_MS)) ?? "the room stayed open";
}

/** Leaves the room in order (the host's Leave ends it), then closes. */
export async function closeClients(clients) {
	for (const c of clients.toReversed()) {
		await leave(c).catch(() => {});
		await sleep(300);
	}
	for (const c of clients) await c.context.close().catch(() => {});
}

/** Chat both ways; what did not arrive. */
export async function chatFailures([user1, user2]) {
	const id = Date.now();
	const failures = [];
	for (const [from, to] of [
		[user1, user2],
		[user2, user1],
	]) {
		const text = `smoke:${from.tag}:${id}`;
		await sendChat(from, text);
		if (!(await sawChat(to, text, 10000)))
			failures.push(`${to.tag} never got ${from.tag}'s chat`);
	}
	return failures;
}

const hubVoicePlayed = (client) =>
	client.page.evaluate(
		() =>
			(window.__wiredVoiceTapBuf ?? []).filter(
				(e) => e.dir === "play" && !e.skipped,
			).length,
	);

/** Voice packets of the hub each page played in `ms`: 50 a second are sent,
 * fewer while the sender is silent. */
export async function hubVoice(clients, ms) {
	const from = await Promise.all(clients.map(hubVoicePlayed));
	await sleep(ms);
	const to = await Promise.all(clients.map(hubVoicePlayed));
	return Object.fromEntries(clients.map((c, i) => [c.tag, to[i] - from[i]]));
}

/** ms until viewer drew sender's first picture of each kind, or null. */
export async function firstPictures(viewer, sender, since) {
	const ms = {};
	for (const kind of ["camera", "screen"]) {
		const at = await waitDrawn(viewer, sender.tag, kind, since, PAGE_MS);
		ms[kind] = at && Math.round(at - since);
	}
	return ms;
}

/** What the page's direct connections were given and found: the STUN URLs,
 * and whether one answered with an address (RFC 8445 5.1.1.2). */
export const stunUse = (client) =>
	client.page.evaluate(() => ({
		urls: window.__wiredPcs.flatMap((pc) =>
			pc.getConfiguration().iceServers.flatMap((s) => s.urls),
		),
		reflexive: window.__wiredPcs.some((pc) =>
			pc.localDescription?.sdp.includes(" typ srflx"),
		),
	}));

/** Whether the join screen shows the lobby's numbers instead of dashes. */
export async function lobbyShown(browser, opts) {
	const client = await openPage(browser, opts.pageUrl, {
		...opts,
		tag: "user1",
	});
	opts.clients.push(client);
	return client.page
		.waitForFunction(
			() =>
				document.querySelector('[data-testid="lobby-rooms"] .lobby__n')
					?.textContent,
			{ timeout: PAGE_MS },
		)
		.then((h) => h.jsonValue())
		.catch(() => null);
}
