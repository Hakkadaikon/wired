// Screen-share receive metrics from the frontend's window.__wiredScreenTap
// entries (screenTap.ts: one per decoded frame, t = performance.now()).

import { percentileStats } from "./voiceMetrics.mjs";

/** Per sender: frame count, p99 of the gap between consecutive decoded
 * frames, and how many gaps reached stallMs (the tile's "Stalled" bar). */
export function screenGapStats(entries, stallMs) {
	const bySender = {};
	for (const e of entries) {
		bySender[e.senderId] ??= [];
		bySender[e.senderId].push(e.t);
	}
	const out = {};
	for (const [sender, ts] of Object.entries(bySender)) {
		ts.sort((a, b) => a - b);
		const gaps = ts.slice(1).map((t, i) => t - ts[i]);
		out[sender] = {
			frames: ts.length,
			gapP99Ms: percentileStats(gaps)?.p99 ?? null,
			stalls: gaps.filter((g) => g >= stallMs).length,
		};
	}
	return out;
}

const streamKey = (e) => `${e.track}/${e.variant}`;

// Send times per "track/variant/seq", ascending -- a u16 seq recurs after a
// wrap (or a restarted share), so a render joins the latest send at or
// before it rather than the first one with its seq.
function sendIndex(sends) {
	const idx = new Map();
	for (const e of sends) {
		const k = `${streamKey(e)}/${e.seq}`;
		if (!idx.has(k)) idx.set(k, []);
		idx.get(k).push(e.t);
	}
	for (const ts of idx.values()) ts.sort((a, b) => a - b);
	return idx;
}

function latencyOf(idx, e) {
	const ts = idx.get(`${streamKey(e)}/${e.seq}`) ?? [];
	const before = ts.filter((t) => t <= e.wall);
	return before.length === 0 ? null : e.wall - before[before.length - 1];
}

function pairStats(sends, renders, idx) {
	const lat = renders.map((e) => latencyOf(idx, e)).filter((l) => l !== null);
	const p = percentileStats(lat);
	return {
		sent: sends.length,
		rendered: renders.length,
		matched: lat.length,
		p50: p?.p50 ?? null,
		p95: p?.p95 ?? null,
		p99: p?.p99 ?? null,
		max: lat.length === 0 ? null : Math.max(...lat),
	};
}

/** Send-to-render latency per "sender->viewer track/variant": joins each
 * viewer's render taps ({senderId, track, variant, seq, wall}) with the
 * sender's send taps ({track, variant, seq, t}) on seq; t and wall share
 * the Date.now() epoch. sent - rendered is the frames lost on the way. */
export function videoLatencyStats(sendTaps, recvTaps) {
	const out = {};
	for (const [viewer, renders] of Object.entries(recvTaps)) {
		for (const [sender, sends] of Object.entries(sendTaps)) {
			if (sender === viewer) continue;
			const idx = sendIndex(sends);
			for (const k of new Set(sends.map(streamKey))) {
				out[`${sender}->${viewer} ${k}`] = pairStats(
					sends.filter((e) => streamKey(e) === k),
					renders.filter((e) => e.senderId === sender && streamKey(e) === k),
					idx,
				);
			}
		}
	}
	return out;
}

/** One [track, variant, seq, sentAt, drawnAt] row per send tap (Date.now();
 * drawnAt null: not drawn by the end of the window), joined with one
 * viewer's render taps. */
export function frameTimes(sends, renders) {
	const idx = sendIndex(sends);
	const drawn = new Map();
	for (const e of renders)
		drawn.set(`${streamKey(e)}/${e.seq}/${e.wall - latencyOf(idx, e)}`, e.wall);
	return sends.map((e) => [
		e.track,
		e.variant,
		e.seq,
		e.t,
		drawn.get(`${streamKey(e)}/${e.seq}/${e.t}`) ?? null,
	]);
}

/** Freezes in a measured window [t0, t1] (Date.now()): gaps between
 * consecutive rendered frames' wall times, counting the window's edges, so
 * a viewer that rendered nothing shows one freeze as long as the window. */
export function freezeStats(taps, t0, t1) {
	const ts = [t0, ...taps.map((e) => e.wall), t1].sort((a, b) => a - b);
	const gaps = ts.slice(1).map((t, i) => t - ts[i]);
	return {
		over500: gaps.filter((g) => g > 500).length,
		over1000: gaps.filter((g) => g > 1000).length,
		longestMs: Math.max(...gaps),
	};
}
