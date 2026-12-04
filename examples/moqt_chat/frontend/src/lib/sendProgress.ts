// Pure send-progress helpers: a sliding-window transfer rate and the display
// formatters. No timers of its own -- callers pass every timestamp. Decimal
// units throughout: MB here is 10^6 bytes, matching the Mbps (10^6 bits) the
// rate is shown in.

/** Averaging span: samples older than this before the latest push stop
 * counting, except one kept as the baseline (see rateWindowPush). */
export const RATE_WINDOW_MS = 1000;

/** Stall threshold, deliberately above the window: a slow uplink writing
 * every ~1.6 s must not flap between a value and 0, so only this long
 * without a NEW sample reads 0. */
export const RATE_STALL_MS = 3000;

export interface RateWindow {
	samples: { t: number; sent: number }[];
}

export function rateWindowInit(): RateWindow {
	return { samples: [] };
}

/** Records the cumulative `sentBytes` at `timeMs`. Samples older than
 * RATE_WINDOW_MS are dropped, except the newest of them, kept as the
 * baseline so a send slower than one sample per window still has a rate. */
export function rateWindowPush(
	w: RateWindow,
	timeMs: number,
	sentBytes: number,
): void {
	w.samples.push({ t: timeMs, sent: sentBytes });
	while (w.samples.length > 1 && w.samples[1].t <= timeMs - RATE_WINDOW_MS)
		w.samples.shift();
}

/** The transfer rate in bits per second: (latest.sent - baseline.sent) over
 * baseline.t..nowMs. 0 when there is no progress between the kept samples,
 * when no sample arrived for RATE_STALL_MS (a stalled send reads 0, not the
 * last value), or when time is degenerate -- never NaN or Infinity. */
export function bitsPerSecond(w: RateWindow, nowMs: number): number {
	const s = w.samples;
	if (s.length === 0) return 0;
	const latest = s[s.length - 1];
	if (nowMs - latest.t > RATE_STALL_MS) return 0;
	const base = s[0];
	const bytes = latest.sent - base.sent;
	const ms = nowMs - base.t;
	if (bytes <= 0 || ms <= 0) return 0;
	return (bytes * 8 * 1000) / ms;
}

const BIT_UNITS = ["bps", "kbps", "Mbps", "Gbps"];
const BYTE_UNITS = ["B", "kB", "MB", "GB"];

/** NaN, infinities and negatives all display as 0. */
function sanitize(n: number): number {
	return Number.isFinite(n) && n > 0 ? n : 0;
}

/** The unit whose rounded rendering of v stays below 1000 (999_999 bps is
 * "1.00 Mbps", not "1000 kbps"), capped at the last unit: at the cap the
 * number grows past 1000 ("12300 Gbps") instead of exponent notation. */
function unitIndexOf(v: number, units: string[]): number {
	let u = 0;
	while (u < units.length - 1 && Math.round(v / 1000 ** u) >= 1000) u++;
	return u;
}

/** Whole numbers in the base unit; else 2 decimals below 10, 1 decimal
 * below 100 (3 significant digits), whole from 100 up. */
function scaledText(v: number, whole: boolean): string {
	if (whole || v >= 100) return String(Math.round(v));
	return v < 10 ? v.toFixed(2) : v.toFixed(1);
}

function formatScaled(n: number, units: string[]): string {
	const v = sanitize(n);
	const u = unitIndexOf(v, units);
	return `${scaledText(v / 1000 ** u, u === 0)} ${units[u]}`;
}

/** "850 kbps", "18.4 Mbps", "1.20 Gbps" -- decimal, 3 significant digits. */
export function formatBitrate(bps: number): string {
	return formatScaled(bps, BIT_UNITS);
}

/** "512 B", "12.3 MB" -- decimal (MB = 10^6 B), 3 significant digits. */
export function formatBytes(n: number): string {
	return formatScaled(n, BYTE_UNITS);
}

/** "12.3<sep>48.0 MB": both numbers in the unit of the total. */
function bytePair(sent: number, total: number, sep: string): string {
	const s = sanitize(sent);
	const t = sanitize(total);
	const u = unitIndexOf(t, BYTE_UNITS);
	const div = 1000 ** u;
	return `${scaledText(s / div, u === 0)}${sep}${scaledText(t / div, u === 0)} ${BYTE_UNITS[u]}`;
}

/** "12.3 / 48.0 MB · 26%": both numbers in the unit of the total, the
 * percentage floored (integer-scaled first, so 29/100 is 29%, not a float
 * drift's 28%), 100% only when sent === total. */
export function formatProgress(sent: number, total: number): string {
	const s = sanitize(sent);
	const t = sanitize(total);
	const pct = s === t ? 100 : Math.min(99, Math.floor((s * 100) / t));
	return `${bytePair(sent, total, " / ")} · ${pct}%`;
}

/** "12.3 of 48.0 MB": the failure text's byte pair (sendFailureText). */
export function formatBytesOf(sent: number, total: number): string {
	return bytePair(sent, total, " of ");
}
