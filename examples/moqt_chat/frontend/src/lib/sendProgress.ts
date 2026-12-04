// Pure send-progress helpers: a sliding-window transfer rate and the display
// formatters. No timers of its own -- callers pass every timestamp. Decimal
// units throughout: MB here is 10^6 bytes, matching the Mbps (10^6 bits) the
// rate is shown in.

/** Samples older than this before `nowMs` do not count toward the rate. */
export const RATE_WINDOW_MS = 1000;

export interface RateWindow {
	samples: { t: number; sent: number }[];
}

export function rateWindowInit(): RateWindow {
	return { samples: [] };
}

/** Records the cumulative `sentBytes` at `timeMs`, dropping samples that can
 * no longer fall inside a window ending at or after timeMs. */
export function rateWindowPush(
	w: RateWindow,
	timeMs: number,
	sentBytes: number,
): void {
	w.samples.push({ t: timeMs, sent: sentBytes });
	while (w.samples.length > 0 && w.samples[0].t < timeMs - RATE_WINDOW_MS)
		w.samples.shift();
}

/** The rate over the last RATE_WINDOW_MS before nowMs, in bits per second:
 * 0 with fewer than two samples inside the window or when no byte was added
 * inside it, so a stalled send reads 0 instead of the last value. */
export function bitsPerSecond(w: RateWindow, nowMs: number): number {
	const inWindow = w.samples.filter((s) => s.t >= nowMs - RATE_WINDOW_MS);
	if (inWindow.length < 2) return 0;
	const bytes = inWindow[inWindow.length - 1].sent - inWindow[0].sent;
	const ms = inWindow[inWindow.length - 1].t - inWindow[0].t;
	if (bytes <= 0 || ms <= 0) return 0;
	return (bytes * 8 * 1000) / ms;
}

const BIT_UNITS = ["bps", "kbps", "Mbps", "Gbps"];
const BYTE_UNITS = ["B", "kB", "MB", "GB"];

/** NaN, infinities and negatives all display as 0. */
function sanitize(n: number): number {
	return Number.isFinite(n) && n > 0 ? n : 0;
}

/** The unit whose 3-significant-digit rendering of v stays below 1000
 * (999_999 bps is "1.00 Mbps", not "1000 kbps"), capped at the last unit. */
function unitIndexOf(v: number, units: string[]): number {
	let u = 0;
	while (u < units.length - 1 && Number((v / 1000 ** u).toPrecision(3)) >= 1000)
		u++;
	return u;
}

/** 3 significant digits; whole numbers (no decimals) in the base unit. */
function sig3(v: number, whole: boolean): string {
	return whole ? String(Math.round(v)) : v.toPrecision(3);
}

function formatScaled(n: number, units: string[]): string {
	const v = sanitize(n);
	const u = unitIndexOf(v, units);
	return `${sig3(v / 1000 ** u, u === 0)} ${units[u]}`;
}

/** "850 kbps", "18.4 Mbps", "1.20 Gbps" -- decimal, 3 significant digits. */
export function formatBitrate(bps: number): string {
	return formatScaled(bps, BIT_UNITS);
}

/** "512 B", "12.3 MB" -- decimal (MB = 10^6 B), 3 significant digits. */
export function formatBytes(n: number): string {
	return formatScaled(n, BYTE_UNITS);
}

/** "12.3 / 48.0 MB · 26%": both numbers in the unit of the total, the
 * percentage floored, 100% only when sent === total. */
export function formatProgress(sent: number, total: number): string {
	const s = sanitize(sent);
	const t = sanitize(total);
	const u = unitIndexOf(t, BYTE_UNITS);
	const div = 1000 ** u;
	const pct = s === t ? 100 : Math.min(99, Math.floor((s / t) * 100));
	return `${sig3(s / div, u === 0)} / ${sig3(t / div, u === 0)} ${BYTE_UNITS[u]} · ${pct}%`;
}
