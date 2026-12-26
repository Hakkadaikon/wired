// S3 voice-loss: the 4-client room through per-flow UDP proxies with random
// packet loss, chat running concurrently. Gates: the voice quality gates
// (knobs loosened per loss profile), zero chat loss (chat rides reliable
// streams -- retransmission must absorb the drops), and zero connection
// deaths. --loss-rate / --impair-seed make a run reproducible.

import { E2E_PORT } from "../lib/args.mjs";
import { classifyMissingChat } from "../lib/chatLossVerdict.mjs";
import {
	clientMetrics,
	closeClient,
	joinStabilityClient,
	waitFirstDecode,
} from "../lib/stabilityClient.mjs";
import { startUdpProxy } from "../lib/udpProxy.mjs";
import { evaluateVoiceGates } from "../lib/voiceGates.mjs";
import { summarizeVoiceTrace } from "../lib/voiceMetrics.mjs";

const PROXY_BASE = 24433;
// The default room's creator joins through flow 0: the hub's --public-url.
export const publicUrl = `https://127.0.0.1:${PROXY_BASE}`;
const SERVER_PORT = E2E_PORT;
const TAGS = ["user1", "user2", "user3", "user4"];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function sendChat(client, id) {
	await client.page.evaluate((text) => {
		const input = document.querySelector('input[data-testid="text"]');
		const setter = Object.getOwnPropertyDescriptor(
			window.HTMLInputElement.prototype,
			"value",
		).set;
		setter.call(input, text);
		input.dispatchEvent(new Event("input", { bubbles: true }));
		input.dispatchEvent(
			new KeyboardEvent("keydown", { key: "Enter", bubbles: true }),
		);
	}, id);
}

async function deliveredChatIds(client) {
	return client.page.evaluate(() =>
		[...document.querySelectorAll('[data-testid="message"]')]
			.map((e) => e.textContent.match(/msg:[A-Za-z0-9]+:\d+/)?.[0])
			.filter(Boolean),
	);
}

// Deliveries per publisher->subscriber pair in one run (20 s of 20 ms frames,
// less the join stagger; 1100-1140 measured).
const PAIR_FRAMES = 1100;

/** Expected two-hop voice loss plus 4 sigma of its sampling error. */
function voiceLossBound(lossRate) {
	const expected = 1 - (1 - lossRate) ** 2;
	return expected + 4 * Math.sqrt((expected * (1 - expected)) / PAIR_FRAMES);
}

function lossGates(lossRate, maxInterArrivalP99Ms) {
	return {
		// Voice rides datagrams over two lossy hops (publisher->hub,
		// hub->subscriber), so the expected end-to-end loss is 1-(1-p)^2
		// (1% -> 1.99%, 5% -> 9.75%). The gate sits 4 sigma of the per-pair
		// binomial sampling error above that (PAIR_FRAMES deliveries per pair:
		// 0.42pt at 1% loss, so 3.67%). 12 pairs are judged per run, and the old
		// 2.65-sigma bound (3.09%) failed about one run in three on sampling
		// noise alone (3.09-3.30% seen with chat fully delivered). A frame
		// restored from the copy in the next datagram counts as received, so the
		// loss measured is far below this wire-loss bound, which holds even with
		// no copies sent; minRestoredCount is what fails then.
		maxFrameLossRate: Math.max(0.005, voiceLossBound(lossRate)),
		maxInterArrivalP99Ms,
		// Two datagrams in a row must be lost to conceal a frame: about 10 per
		// pair at 5%, under 1 at 1%.
		minPlcCount: lossRate >= 0.05 ? 1 : 0,
		minRestoredCount: lossRate >= 0.01 ? 1 : 0, // about 20 per pair at 1%
		maxPlcCount: Infinity, // concealment count is reported, not capped, under injected loss
	};
}

export async function run({ pageUrl, server, arg, log }) {
	const lossRate = Number(arg("loss-rate", "0.01"));
	const seed = Number(arg("impair-seed", "1"));
	// One-way delay per leg, so a leg's RTT is twice this.
	const jitterBaseMs = Number(arg("delay-ms", "0"));
	const messagesPerClient = Number(arg("messages", "15"));
	const gateOverrides = lossGates(
		lossRate,
		Number(arg("max-inter-arrival-p99", "150")),
	);
	const proxy = await startUdpProxy({
		listenBase: PROXY_BASE,
		upstreamPort: SERVER_PORT,
		flowCount: TAGS.length,
		profile: { lossRate, seed, jitterBaseMs },
	});
	const clients = [];
	try {
		for (let i = 0; i < TAGS.length; i++) {
			log(`joining ${TAGS[i]} via lossy flow ${i} (loss ${lossRate})`);
			clients.push(
				await joinStabilityClient({
					pageUrl,
					serverUrl: `https://127.0.0.1:${proxy.port(i)}/`,
					certHash: server.certHash,
					participantId: TAGS[i],
				}),
			);
		}
		for (const c of clients) await waitFirstDecode(c, { timeoutMs: 25000 });
		log("room live; chatting under loss");

		const sentIds = [];
		for (let seq = 0; seq < messagesPerClient; seq++) {
			for (const c of clients) {
				const id = `msg:${c.tag}:${seq}`;
				await sendChat(c, id);
				sentIds.push({ id, sender: c.tag });
				await sleep(200);
			}
		}
		await sleep(10000); // settle: retransmissions must finish the job

		const failures = [];
		const tapEvents = {};
		const uniStreams = {};
		const outUniStreams = {};
		// Distinguish "still in flight" from "gone for good": scrape once after
		// the settle, and -- only if something is missing -- again after an
		// extra grace. A pair missing from BOTH scrapes is a real loss; a pair
		// that shows up late is a latency finding (report-only).
		const missingPairs = async () => {
			const out = [];
			for (const c of clients) {
				const got = new Set(await deliveredChatIds(c));
				for (const s of sentIds) {
					if (s.sender !== c.tag && !got.has(s.id))
						out.push(`${s.id}->${c.tag}`);
				}
			}
			return out;
		};
		const missingAtSettle = await missingPairs();
		let missingFinal = missingAtSettle;
		if (missingAtSettle.length > 0) {
			log(
				`${missingAtSettle.length} chat deliveries still missing; extra 20s grace`,
			);
			await sleep(20000);
			missingFinal = await missingPairs();
		}
		for (const c of clients) {
			const m = await clientMetrics(c);
			tapEvents[c.tag] = m?.voiceTapEvents ?? [];
			uniStreams[c.tag] = m?.wtUniStreams ?? [];
			outUniStreams[c.tag] = m?.wtOutUniStreams ?? [];
			const dead = (m?.wtEvents ?? []).filter((e) => e.closedAt !== null);
			if (dead.length > 0) {
				failures.push(
					`${c.tag}: connection died mid-run (${dead[0].closeInfo})`,
				);
			}
			for (const e of c.errors) failures.push(`${c.tag} page error: ${e}`);
		}
		// Crossmatch each missing delivery against BOTH transport-level taps:
		// the SENDER's outgoing-uni-stream log (did the client's own bytes ever
		// leave, stabilityClient's wrapOutgoingUni) and the RECEIVER's incoming
		// log (did they ever arrive, wrapIncomingUni). classifyMissingChat's own
		// test list documents the three-way verdict and the id-matching edge
		// cases (chatLossVerdict.test.mjs).
		const missingTransport = {};
		for (const pair of missingFinal) {
			const [id, receiver] = pair.split("->");
			missingTransport[pair] = classifyMissingChat({
				id,
				receiver,
				outUniStreams,
				uniStreams,
			});
		}
		if (missingFinal.length > 0) {
			failures.push(
				`chat loss under packet loss: ${missingFinal.length} deliveries missing ` +
					`for good (${missingFinal.slice(0, 6).join(", ")})`,
			);
		}
		const chatMissing = missingFinal.length;
		const voiceTrace = summarizeVoiceTrace(tapEvents);
		failures.push(...evaluateVoiceGates(voiceTrace, gateOverrides));

		const report = {
			lossRate,
			seed,
			jitterBaseMs,
			gateOverrides,
			chatMissing,
			chatMissingAtSettle: missingAtSettle.length,
			chatLateDelivered: missingAtSettle.length - missingFinal.length,
			missingTransport,
			// Raw transport taps, persisted so offline qlog forensics can align
			// the server's relay streams against what each receiver actually saw
			// at the WebTransport layer (heads carry the message ids).
			uniStreamTaps: uniStreams,
			outUniStreamTaps: outUniStreams,
			voiceTrace,
			proxyStats: proxy.stats(),
		};
		for (const c of clients) await closeClient(c);
		return { report, failures };
	} finally {
		proxy.close();
	}
}
