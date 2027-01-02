// Direct (WebRTC) media under test: what the page's RTCPeerConnections
// receive, when a peer's voice was audible over either path, which path the
// UI names, and the candidate rewrite that sends every pair through
// udpProxy.mjs's startPeerRelay. A page joins with joinStabilityClient's
// `direct: true` and directOptions().

import { FAKE_DISPLAY_MEDIA_SCRIPT } from "./screenShareFake.mjs";
import { cameraOn } from "./stabilityClient.mjs";

/** sdp with every IPv4 UDP host candidate pointed at the relay (portOf(ip,
 * port) is its stand-in's port on relayIp) and every other one dropped, so
 * no pair can form past the relay. Self-contained: the page script embeds
 * its source. */
export async function relayCandidates(sdp, portOf, relayIp) {
	const out = [];
	for (const line of sdp.split("\r\n")) {
		const f = line.split(" ");
		if (!line.startsWith("a=candidate:")) out.push(line);
		else if (
			f[2].toLowerCase() === "udp" &&
			f[7] === "host" &&
			/^\d+\.\d+\.\d+\.\d+$/.test(f[4])
		) {
			f[5] = String(await portOf(f[4], Number(f[5])));
			f[4] = relayIp;
			out.push(f.join(" "));
		}
	}
	return out.join("\r\n");
}

// __wiredRtcStats: one row per open connection that receives voice.
// __wiredHeard: wall-clock times at which voice came out of a direct link
// while the UI's path for it was direct (sampled every 20 ms; Chrome
// refreshes its stats every 50 ms).
const script = (relayIp) => `(() => {
  const relayIp = ${JSON.stringify(relayIp ?? null)};
  const relayCandidates = ${relayCandidates.toString()};
  const Real = window.RTCPeerConnection;
  const pcs = (window.__wiredPcs = []);
  window.RTCPeerConnection = class extends Real {
    constructor(...args) { super(...args); pcs.push(this); }
    async setRemoteDescription(d) {
      if (!relayIp) return super.setRemoteDescription(d);
      const sdp = await relayCandidates(d.sdp, window.__wiredRelayPort, relayIp);
      return super.setRemoteDescription({ type: d.type, sdp });
    }
  };
  window.__wiredRtcStats = async () => {
    const rows = [];
    for (const [pc, c] of pcs.entries()) {
      if (c.connectionState === "closed") continue;
      for (const s of (await c.getStats()).values()) {
        if (s.type !== "inbound-rtp" || s.kind !== "audio") continue;
        rows.push({
          pc, received: s.packetsReceived, lost: s.packetsLost,
          samples: s.totalSamplesReceived ?? 0, concealed: s.concealedSamples ?? 0,
          silent: s.silentConcealedSamples ?? 0,
          jitterDelay: s.jitterBufferDelay ?? 0, emitted: s.jitterBufferEmittedCount ?? 0,
        });
      }
    }
    return rows;
  };
  window.__wiredHeard = [];
  const real = new Map();
  const voiceIsDirect = () =>
    document.querySelector('[data-path="direct"] [aria-label*="voice"]') !== null;
  const sample = async () => {
    for (const r of await window.__wiredRtcStats()) {
      const now = r.samples - r.concealed;
      if (now > (real.get(r.pc) ?? 0) && voiceIsDirect())
        window.__wiredHeard.push(Date.now());
      real.set(r.pc, now);
    }
  };
  (async () => {
    for (;;) {
      await sample().catch(() => {});
      await new Promise((r) => setTimeout(r, 20));
    }
  })();
  const Encoder = window.VideoEncoder;
  window.__wiredHubEncodes = 0;
  if (Encoder) window.VideoEncoder = class extends Encoder {
    encode(...args) { window.__wiredHubEncodes++; return super.encode(...args); }
  };
  window.__wiredCameraTap = [];
  window.__wiredLinkTap = [];
})();`;

/** joinStabilityClient options for a page with direct links on; `relay`
 * (startPeerRelay) carries them. */
export function directOptions(opts, relay) {
	return {
		...opts,
		direct: true,
		chromeArgs: [
			// Host candidates as addresses: containers resolve no mDNS names.
			"--disable-features=WebRtcHideLocalIpsWithMdns",
			...(opts.chromeArgs ?? []),
		],
		initScripts: [
			FAKE_DISPLAY_MEDIA_SCRIPT,
			script(relay?.ip),
			...(opts.initScripts ?? []),
		],
		beforeConnect: async (page) => {
			if (relay)
				await page.exposeFunction("__wiredRelayPort", (ip, port) =>
					relay.portOf(ip, port),
				);
			await opts.beforeConnect?.(page);
		},
	};
}

/** What the participant list says about how peer's media arrives:
 * {path: "direct"|"hub", label}, or null without a badge. */
export const peerPath = (client, peer) =>
	client.page.evaluate((p) => {
		const e = document.querySelector(`[data-testid="path-${p}"]`);
		return (
			e && {
				path: e.dataset.path,
				label: e.querySelector("[aria-label]")?.getAttribute("aria-label"),
			}
		);
	}, peer);

/** ms until client's badge for peer has `path` and names all `kinds`
 * ("voice", "camera", "screen"), or null past timeoutMs. */
export async function waitPath(client, peer, path, kinds = [], ms = 20000) {
	const t0 = Date.now();
	try {
		await client.page.waitForFunction(
			(p, want, names) => {
				const e = document.querySelector(`[data-testid="path-${p}"]`);
				const label = e?.querySelector("[aria-label]")?.ariaLabel ?? "";
				return (
					e?.dataset.path === want && names.every((k) => label.includes(k))
				);
			},
			{ timeout: ms, polling: 50 },
			peer,
			path,
			kinds,
		);
		return Date.now() - t0;
	} catch {
		return null;
	}
}

/** Shows the camera toggle (a drawer below 1280 px) and turns it on. */
export async function startCamera(client) {
	await client.page.setViewport({ width: 1280, height: 800 });
	await client.page.$eval('[data-testid="settings"]', (d) => {
		d.open = true;
	});
	await cameraOn(client.page);
}

export const startScreen = (client) =>
	client.page.$eval('[data-testid="screen-toggle"]', (b) => b.click());

/** Wall-clock times at which client drew sender's frames of kind, at or
 * after since. */
export const drawnAt = (client, sender, kind, since = 0) =>
	client.page.evaluate(
		(id, k, t) =>
			(
				(k === "camera" ? window.__wiredCameraTap : window.__wiredScreenTap) ??
				[]
			)
				.filter((e) => e.senderId === id && e.wall >= t)
				.map((e) => e.wall),
		sender,
		kind,
		since,
	);

/** When client first drew a frame of sender's kind at or after since, or
 * null past timeoutMs. */
export async function waitDrawn(client, sender, kind, since, timeoutMs) {
	const end = Date.now() + timeoutMs;
	while (Date.now() < end) {
		const [first] = await drawnAt(client, sender, kind, since);
		if (first) return first;
		await new Promise((r) => setTimeout(r, 50));
	}
	return null;
}

/** When peer's voice was audible on client: out of the direct link, or a
 * hub frame as it was scheduled to sound. */
export const voiceHeardAt = (client) =>
	client.page.evaluate(() =>
		[
			...(window.__wiredHeard ?? []),
			...(window.__wiredVoiceTapBuf ?? [])
				.filter((e) => e.dir === "play" && !e.skipped)
				.map((e) => e.t + (e.lag ?? 0)),
		].sort((a, b) => a - b),
	);

/** The longest stretch of [from, to] without one of the sorted times. */
export function longestGap(times, from, to) {
	const inside = times.filter((t) => t > from && t < to);
	let gap = 0;
	let last = from;
	for (const t of [...inside, to]) {
		gap = Math.max(gap, t - last);
		last = t;
	}
	return gap;
}

export const rtcStats = (client) =>
	client.page.evaluate(() => window.__wiredRtcStats());

/** Per connection, what arrived between two rtcStats() of one client. */
export function rtcVoiceBetween(before, after) {
	const at = new Map(before.map((r) => [r.pc, r]));
	return after
		.filter((r) => at.has(r.pc))
		.map((r) => {
			const d = (k) => r[k] - at.get(r.pc)[k];
			return {
				pc: r.pc,
				received: d("received"),
				lossRate: d("lost") / Math.max(1, d("received") + d("lost")),
				// What was made up where voice was due; silence filled in while
				// the sender paused (DTX) is not a fault.
				concealedRate:
					(d("concealed") - d("silent")) / Math.max(1, d("samples")),
				bufferMs: (1000 * d("jitterDelay")) / Math.max(1, d("emitted")),
			};
		});
}

export const DIRECT_VOICE_GATES = {
	maxLossRate: 0.005, // as voiceGates.mjs's maxFrameLossRate
	maxConcealedRate: 0.02,
	maxBufferMs: 220, // as voiceGates.mjs's maxPlayheadLagP95Ms
	minPerSec: 20, // packets; 50 without DTX
};

/** @returns {string[]} failures of rtcVoiceBetween()'s rows for one page */
export function directVoiceFailures(tag, rows, links, seconds) {
	const g = DIRECT_VOICE_GATES;
	const failures = [];
	if (rows.length !== links)
		failures.push(`${tag}: ${rows.length} direct voice links, not ${links}`);
	for (const r of rows) {
		const bad = [
			[r.lossRate > g.maxLossRate, `loss ${r.lossRate}`],
			[r.concealedRate > g.maxConcealedRate, `concealed ${r.concealedRate}`],
			[r.bufferMs > g.maxBufferMs, `buffer ${r.bufferMs} ms`],
			[r.received < g.minPerSec * seconds, `${r.received} packets`],
		];
		for (const [hit, text] of bad)
			if (hit) failures.push(`${tag}: direct voice, link ${r.pc}: ${text}`);
	}
	return failures;
}

/** Video frames client encoded for the hub during the next ms. */
export async function hubEncodes(client, ms) {
	const read = () => client.page.evaluate(() => window.__wiredHubEncodes);
	const before = await read();
	await new Promise((r) => setTimeout(r, ms));
	return (await read()) - before;
}

/** The page's readings of its direct links, one per link and 2 s
 * (screenTap.ts LinkTapEvent). */
export const linkReadings = (client) =>
	client.page.evaluate(() => window.__wiredLinkTap ?? []);

// What adds up over a peer's links, and the means, weighted by packets.
const LINK_SUMS = [
	...["packets", "lost", "nack", "pli", "resentBytes"],
	...["freezes", "freezeMs"],
];
const LINK_MEANS = ["bufferMs", "concealed"];

function addRow(sum, row) {
	for (const k of LINK_SUMS) if (k in row) sum[k] = (sum[k] ?? 0) + row[k];
	for (const k of LINK_MEANS)
		if (k in row)
			sum[k] =
				((sum[k] ?? 0) * (sum.packets - row.packets) + row[k] * row.packets) /
				sum.packets;
	for (const k of ["lossNow", "rttMs"]) if (k in row) sum[k] = row[k];
	sum.links = (sum.links ?? 0) + 1;
	return sum;
}

/** linkReadings() summed up as {"<peer> <kind> <dir>": counts}: the counts
 * of a link run from its start, so its last reading stands for it. lossNow
 * and rttMs are the newest link's, `links` is how many carried the kind. */
export function linkSummary(readings) {
	const last = new Map(readings.map((r) => [`${r.peer} ${r.link}`, r]));
	const out = {};
	for (const { peer, rows } of [...last.values()].sort((a, b) => a.t - b.t))
		for (const row of rows) {
			const key = `${peer} ${row.kind} ${row.dir}`;
			out[key] = addRow(out[key] ?? {}, row);
		}
	return out;
}

/** linkSummary() of every client by its tag. */
export async function linkReport(clients) {
	const readings = await Promise.all(clients.map(linkReadings));
	return Object.fromEntries(
		clients.map((c, i) => [c.tag, linkSummary(readings[i])]),
	);
}
