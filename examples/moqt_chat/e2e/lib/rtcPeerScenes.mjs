// What a browser and the WebRTC endpoint go through in a peer-layer run
// (run-rtc-peer.mjs). A scene gets the run `t`:
//   t.page, t.endpoint, t.relay   the two ends and the path between them
//   t.peer                        the endpoint's number for the browser
//   t.facts                       what goes into the record
//   t.gate(ok, text)              a requirement; text says what is wrong
// By then the connection is open and has echoed its first messages.

import { restartsIce } from "./rtcEndpoint.mjs";
import {
	idleFailures,
	mediaFailures,
	pairFailures,
} from "./rtcPeerVerdicts.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Polls read() until ok(value) or timeoutMs; the time it took, or null. */
async function until(read, ok, timeoutMs, everyMs = 50) {
	const t0 = Date.now();
	while (Date.now() - t0 < timeoutMs) {
		if (ok(await read())) return Date.now() - t0;
		await sleep(everyMs);
	}
	return null;
}

async function echoes(t, tag) {
	const r = await t.page.echo(tag);
	t.gate(r.ok, `${tag}: the messages did not come back`);
	return r.ms;
}

/** Voice and pictures have to arrive both ways for `ms`. */
async function mediaFlows(t, ms, what, share = 0.7) {
	const a = await t.page.stats();
	const from = await t.endpoint.counters();
	await sleep(ms);
	const b = await t.page.stats();
	const to = await t.endpoint.counters();
	const got = {
		ms,
		// Before the first packet a browser reports no stream.
		voicePackets: (b.audioIn?.packets ?? 0) - (a.audioIn?.packets ?? 0),
		picturesDecoded: (b.videoIn?.decoded ?? 0) - (a.videoIn?.decoded ?? 0),
		serverVoicePackets: to.rtp - from.rtp,
		serverPictures: to.frames - from.frames,
	};
	for (const f of mediaFailures(got, share)) t.gate(false, `${what}: ${f}`);
	return got;
}

const plain = async (t) => {
	t.facts.media = await mediaFlows(t, 5000, "plain");
};

const loss = async (t) => {
	t.relay.loss = 5;
	t.facts.lossPercent = 5;
	// A picture of several packets is lost with one of them until it is sent
	// again, and the next ones wait for it.
	t.facts.media = await mediaFlows(t, 15000, "loss", 0.25);
	t.facts.echoMs = await echoes(t, "lossy");
	t.relay.loss = 0;
	t.gate(t.relay.sent.lost > 0, "the relay lost nothing");
};

// RFC 7675 5.1: consent ends 30 s after the last check that was answered.
// The browsers check at least every 6 s (5 s, varied by a fifth), so that is
// 24 to 30 s after the cut.
const consent = async (t) => {
	const before = (await t.endpoint.counters()).gone;
	t.relay.cutUp = true;
	t.relay.cutDown = true;
	t.facts.goneMs = await until(
		() => t.endpoint.counters(),
		(c) => c.gone > before,
		40000,
	);
	const end = (await t.endpoint.counters()).dg_out;
	await sleep(3000);
	t.facts.sentAfter = (await t.endpoint.counters()).dg_out - end;
	t.gate(
		t.facts.goneMs !== null && t.facts.goneMs <= 31000,
		"the peer outlived its consent",
	);
	t.gate(
		t.facts.goneMs === null || t.facts.goneMs >= 24000,
		"the peer ended while it still had consent",
	);
	t.gate(t.facts.sentAfter === 0, "the endpoint sent after consent ended");
	t.ended = true;
};

const move = async (t) => {
	t.facts.moves = [];
	for (const n of [1, 2]) {
		let followed = null;
		const t0 = Date.now();
		t.relay.onDown = (_, kind, current) => {
			if (kind === "rtp" && current) followed ??= Date.now() - t0;
			return true;
		};
		await t.relay.move();
		await until(
			() => followed,
			(ms) => ms !== null,
			15000,
		);
		t.gate(followed !== null, `move ${n}: media did not follow`);
		const m = await mediaFlows(t, 4000, `move ${n}`);
		t.facts.moves.push({ followedMs: followed, media: m });
		await echoes(t, `moved ${n}`);
	}
};

// RFC 8445 9: the endpoint answers with new credentials, and the browser
// checks the pairs anew. The answer names another relay only, and the first
// one is cut: what still flows went through the restart.
const restart = async (t) => {
	const a = await t.endpoint.reoffer(t.peer, await t.page.restart());
	t.gate(restartsIce(t.answer, a.sdp), "the answer did not restart ICE");
	const next = await t.addRelay();
	await t.page.answer(t.localAnswer(a.sdp, [next]));
	t.relay.cutUp = true;
	t.relay.cutDown = true;
	t.facts.connectedMs = await until(
		() => next.browser.got.rtp ?? 0,
		(n) => n > 0,
		15000,
	);
	t.gate(t.facts.connectedMs !== null, "no media on the new path");
	t.facts.media = await mediaFlows(t, 6000, "restart");
	t.facts.echoMs = await echoes(t, "restarted");
};

const serverClose = async (t) => {
	await t.endpoint.close(t.peer);
	t.facts.closedMs = await until(
		() => t.page.stats(),
		(s) => s.channel === "closed",
		5000,
	);
	t.facts.connection = (await t.page.stats()).connection;
	t.gate(t.facts.closedMs !== null, "the data channel stayed open");
	t.ended = true;
};

function countDown(t) {
	const kinds = {};
	t.relay.onDown = (dg, kind) => {
		const key = `${kind}, ${dg.length} octets`;
		kinds[key] = (kinds[key] ?? 0) + 1;
		return true;
	};
	return kinds;
}

// Nothing but checks travels: the endpoint may only answer them, and only
// keep the path open when they stop (RFC 8445 11).
const idle = async (t) => {
	await sleep(3000);
	const quiet = countDown(t);
	await sleep(20000);
	t.facts.sentIn20s = { ...quiet };
	for (const f of idleFailures(t.facts.sentIn20s)) t.gate(false, f);
	const cut = countDown(t);
	t.relay.cutUp = true;
	await sleep(21000);
	t.facts.sentIn21sWithoutChecks = { ...cut };
	t.gate(
		Object.values(cut).reduce((a, b) => a + b, 0) <= 2,
		"an endpoint without checks sent more than keepalives",
	);
	t.facts.connectionWhileCut = (await t.page.stats()).connection;
	t.relay.cutUp = false;
};

// IPv6's least MTU (RFC 8200 5) leaves 1232 octets for a datagram. The same
// path with IPv4 leaves more.
const SMALL_PATH = 1280 - 40 - 8;

// Media has to fit the path. Of the data channel's datagrams, probes for a
// larger path may be longer and get lost (RFC 8899 4.1).
const smallPath = {
	before: (t) => {
		t.relay.maxLen = SMALL_PATH;
		t.facts.longest = {};
		t.relay.onDown = (dg, kind) => {
			t.facts.longest[kind] = Math.max(t.facts.longest[kind] ?? 0, dg.length);
			return true;
		};
	},
	run: async (t) => {
		t.facts.media = await mediaFlows(t, 8000, "small path");
		t.facts.echoMs = await echoes(t, "small");
		t.gate(
			t.facts.longest.rtp <= SMALL_PATH,
			"the endpoint sent media the path does not carry",
		);
	},
};

// A path that carries datagrams of up to `limit` octets and drops the rest.
// The endpoint starts small and finds out what fits (RFC 8899): a minute
// later the data channel fills datagrams of at least `least` octets, and
// none of them is too long.
const pathOfSize = (limit, least) => ({
	before: (t) => {
		t.relay.maxLen = limit;
	},
	run: async (t) => {
		// The endpoint sends back at once or not at all: its send buffer has to
		// be empty to take both messages.
		await sleep(2000);
		t.facts.twoChannels = await t.page.twoChannels();
		t.gate(t.facts.twoChannels.ok, "two channels: not all came back");
		await sleep(60000);
		t.facts.longest = 0;
		t.relay.onDown = (dg) => {
			t.facts.longest = Math.max(t.facts.longest, dg.length);
			return true;
		};
		t.facts.echoMs = await echoes(t, "sized");
		t.gate(
			t.facts.longest >= least && t.facts.longest <= limit,
			"the data channel does not fill what the path carries",
		);
		t.facts.media = await mediaFlows(t, 3000, "sized");
	},
});

// A later offer of the browser, and the endpoint's answer to it.
async function change(t, what) {
	const a = await t.endpoint.reoffer(t.peer, await t.page.change(what));
	await t.page.answer(t.localAnswer(a.sdp));
}

// A connection that began with the data channel alone gets a microphone and
// a camera; their sections stand behind it.
const reofferAdd = async (t) => {
	await change(t, "add");
	await sleep(1500);
	t.facts.added = await mediaFlows(t, 5000, "media added");
	t.facts.echoMs = await echoes(t, "added");
};

// What the endpoint got of the camera in `ms`: the browser's own counters
// leave out a receiver that was stopped.
async function pictures(t, ms) {
	await sleep(1500); // what was on its way
	const from = (await t.endpoint.counters()).frames;
	await sleep(ms);
	return (await t.endpoint.counters()).frames - from;
}

// The video section rests, goes on, ends for good (port 0), and a new camera
// comes; voice, messages and the connection stay.
const reofferChange = async (t) => {
	t.facts.media = await mediaFlows(t, 3000, "first");
	await change(t, "hold");
	t.facts.heldPictures = await pictures(t, 2000);
	t.gate(t.facts.heldPictures === 0, "pictures came while on hold");
	await change(t, "resume");
	await sleep(3000);
	t.facts.resumed = await mediaFlows(t, 4000, "resumed");
	await change(t, "stop");
	t.facts.stoppedPictures = await pictures(t, 2000);
	t.gate(t.facts.stoppedPictures === 0, "pictures came after the stop");
	await change(t, "camera");
	t.facts.newPictures = await pictures(t, 3000);
	t.gate(t.facts.newPictures > 3, "the new camera did not arrive");
	t.facts.echoMs = await echoes(t, "changed");
};

// Pairs get checked and answered (RFC 8445 6.1.4, 7.3), then one is used.
const threePairs = async (t) => {
	t.facts.media = await mediaFlows(t, 5000, "three pairs");
	const rtp = () =>
		t.relays.map(({ browser }) => ({
			up: browser.sent.rtp ?? 0,
			down: browser.got.rtp ?? 0,
		}));
	const from = rtp();
	await sleep(3000);
	const settled = rtp().map((n, i) => ({
		up: n.up - from[i].up,
		down: n.down - from[i].down,
	}));
	const views = t.relays.map((r) => r.browser);
	t.facts.pairs = views.map((v, i) => ({
		checks: v.sent["stun 0001"] ?? 0,
		answers: v.got["stun 0101"] ?? 0,
		rtpIn3s: settled[i],
	}));
	for (const f of pairFailures(views, settled)) t.gate(false, f);
};

/** Scenes by name. `before` runs on the relay ahead of the offer; `media`
 * false leaves out voice and pictures; direct uses no relay; goneMs is how
 * long the endpoint may keep the peer after the browser hung up. */
export const scenes = {
	plain: { direct: true, run: plain },
	loss: { run: loss },
	consent: { run: consent },
	move: { run: move },
	"move-in-handshake": {
		// The first DTLS datagram of the server makes the browser move.
		before: (t) => {
			t.relay.onDown = (_, kind) => {
				if (kind !== "dtls" || t.facts.moved) return true;
				t.facts.moved = true;
				t.relay.move();
				return false;
			};
		},
		run: async (t) => {
			t.gate(t.facts.moved, "no DTLS passed the relay");
			t.facts.media = await mediaFlows(t, 4000, "move in the handshake");
		},
	},
	restart: { run: restart },
	"three-pairs": { extraRelays: [10, 0], delayMs: 30, run: threePairs },
	"server-close": { direct: true, run: serverClose },
	"reoffer-add": { media: false, run: reofferAdd },
	"reoffer-change": { run: reofferChange },
	"small-path": smallPath,
	"path-1300": pathOfSize(1300, 1230),
	"path-1500": pathOfSize(1500 - 20 - 8, 1400),
	// Without checks the browser fails its connection and can send nothing when
	// it hangs up: the endpoint's own timer has to end the peer.
	idle: { media: false, run: idle, goneMs: 40000 },
};

export { echoes, until };
