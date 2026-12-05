import { describe, expect, it } from "vitest";
import {
	bitsPerSecond,
	formatBitrate,
	formatBytesOf,
	formatProgress,
	RATE_STALL_MS,
	RATE_WINDOW_MS,
	rateWindowInit,
	rateWindowPush,
} from "../sendProgress";

describe("bitsPerSecond", () => {
	it("computes a steady rate over the window", () => {
		const w = rateWindowInit();
		rateWindowPush(w, 0, 0);
		rateWindowPush(w, 500, 62_500);
		rateWindowPush(w, 1000, 125_000);
		expect(bitsPerSecond(w, 1000)).toBe(1_000_000);
	});

	it("a burst of uneven samples uses baseline..latest", () => {
		const w = rateWindowInit();
		rateWindowPush(w, 100, 1000);
		rateWindowPush(w, 150, 90_000);
		rateWindowPush(w, 600, 101_000);
		// (101000 - 1000) bytes over 600 - 100 = 500 ms = 1.6 Mbps
		expect(bitsPerSecond(w, 600)).toBe(1_600_000);
	});

	// Was "fewer than two samples inside the window is 0": a slow uplink
	// (writes > 1 s apart) read 0 while the bar advanced. Now ONE sample
	// older than the window is kept as the baseline, so a slow steady send
	// never reads 0 between samples; only RATE_STALL_MS without a sample
	// reads 0.
	it("steady slow send (one sample per 1.6 s) reads ~300 kbps, never 0", () => {
		const w = rateWindowInit();
		rateWindowPush(w, 0, 0);
		rateWindowPush(w, 1600, 60_000);
		// Between samples: averaged from the kept baseline to nowMs.
		expect(bitsPerSecond(w, 2400)).toBe(200_000);
		rateWindowPush(w, 3200, 120_000);
		// The baseline is the previous sample (1600, 60000): 300 kbps.
		expect(bitsPerSecond(w, 3200)).toBe(300_000);
	});

	it("no progress among the kept samples reads 0, not the last value", () => {
		const w = rateWindowInit();
		rateWindowPush(w, 0, 0);
		rateWindowPush(w, 100, 50_000);
		rateWindowPush(w, 1200, 50_000);
		rateWindowPush(w, 1800, 50_000);
		expect(bitsPerSecond(w, 1800)).toBe(0);
	});

	it("no sample for longer than RATE_STALL_MS reads 0; under it decays", () => {
		const w = rateWindowInit();
		rateWindowPush(w, 0, 0);
		rateWindowPush(w, 1000, 125_000);
		expect(bitsPerSecond(w, 1000 + RATE_STALL_MS)).toBeGreaterThan(0);
		expect(bitsPerSecond(w, 1000 + RATE_STALL_MS + 1)).toBe(0);
	});

	it("resumes after a stall, averaging across the gap", () => {
		const w = rateWindowInit();
		rateWindowPush(w, 0, 0);
		rateWindowPush(w, 1000, 125_000);
		rateWindowPush(w, 6000, 250_000);
		// baseline (1000, 125000) .. now: 125000 B over 5 s = 200 kbps.
		expect(bitsPerSecond(w, 6000)).toBe(200_000);
	});

	it("a single sample is 0", () => {
		const w = rateWindowInit();
		rateWindowPush(w, 0, 1000);
		expect(bitsPerSecond(w, 0)).toBe(0);
	});

	it("no samples is 0", () => {
		expect(bitsPerSecond(rateWindowInit(), 1000)).toBe(0);
	});

	it("equal timestamps read 0, never NaN or Infinity", () => {
		const w = rateWindowInit();
		rateWindowPush(w, 100, 0);
		rateWindowPush(w, 100, 50_000);
		expect(bitsPerSecond(w, 100)).toBe(0);
	});

	it("time going backwards reads 0, never NaN or Infinity", () => {
		const w = rateWindowInit();
		rateWindowPush(w, 1000, 0);
		rateWindowPush(w, 1100, 50_000);
		expect(bitsPerSecond(w, 400)).toBe(0);
	});

	it("push drops samples out of the window but keeps one baseline", () => {
		const w = rateWindowInit();
		for (let t = 0; t <= 10_000; t += 100) rateWindowPush(w, t, t);
		expect(w.samples.length).toBeLessThanOrEqual(RATE_WINDOW_MS / 100 + 2);
		// Everything after the baseline is inside the window.
		expect(w.samples[1].t).toBeGreaterThanOrEqual(10_000 - RATE_WINDOW_MS);
	});
});

describe("formatBitrate", () => {
	it.each([
		[0, "0 bps"],
		[Number.NaN, "0 bps"],
		[-5, "0 bps"],
		[Number.POSITIVE_INFINITY, "0 bps"],
		[850, "850 bps"],
		[950, "950 bps"],
		[999, "999 bps"],
		[1000, "1.00 kbps"],
		[12_300, "12.3 kbps"],
		[850_000, "850 kbps"],
		[999_499, "999 kbps"],
		[999_999, "1.00 Mbps"],
		[18_400_000, "18.4 Mbps"],
		[999_999_999, "1.00 Gbps"],
		[1_200_000_000, "1.20 Gbps"],
		// The top unit clamps instead of switching to exponent notation.
		[999_500_000_000, "1000 Gbps"],
		[12_300_000_000_000, "12300 Gbps"],
	])("%s -> %s", (bps, text) => {
		expect(formatBitrate(bps)).toBe(text);
	});
});

describe("formatProgress", () => {
	it("prints both numbers in the unit of the total, percent floored", () => {
		expect(formatProgress(12_300_000, 48_000_000)).toBe("12.3 / 48.0 MB · 25%");
	});

	// `sent` reads naturally through a whole send: 2 decimals below 10 in
	// the total's unit, 1 decimal to 100, whole beyond -- never exponent or
	// 0.0614-style precision tails.
	it.each([
		[0, "0.00 / 48.0 MB · 0%"],
		[61_440, "0.06 / 48.0 MB · 0%"],
		[983_040, "0.98 / 48.0 MB · 2%"],
		[1_228_800, "1.23 / 48.0 MB · 2%"],
		[12_300_000, "12.3 / 48.0 MB · 25%"],
		[48_000_000, "48.0 / 48.0 MB · 100%"],
	])("sent %s of 48 MB -> %s", (sent, text) => {
		expect(formatProgress(sent, 48_000_000)).toBe(text);
	});

	it.each([
		[29, 100, 29],
		[57, 100, 57],
		[9_999, 10_000, 99],
	])("percent is floored without float drift: %s/%s -> %s%%", (s, t, pct) => {
		expect(formatProgress(s, t)).toContain(`· ${pct}%`);
	});

	it("99.9% still shows 99%", () => {
		expect(formatProgress(99_900_000, 100_000_000)).toBe("99.9 / 100 MB · 99%");
	});

	it("100% only when sent === total", () => {
		expect(formatProgress(100, 100)).toBe("100 / 100 B · 100%");
	});

	it("total 0 is 100% (nothing left to send)", () => {
		expect(formatProgress(0, 0)).toBe("0 / 0 B · 100%");
	});

	it("nothing sent yet", () => {
		expect(formatProgress(0, 1000)).toBe("0.00 / 1.00 kB · 0%");
	});
});

// The failure text's byte pair ("connection closed after 12.3 of 48.0 MB"):
// the same numbers as formatProgress, joined by "of" and without the percent.
describe("formatBytesOf", () => {
	it.each([
		[12_300_000, 48_000_000, "12.3 of 48.0 MB"],
		[500_000, 48_000_000, "0.50 of 48.0 MB"],
		[0, 48_000_000, "0.00 of 48.0 MB"],
		[12, 480, "12 of 480 B"],
	])("%s of %s -> %s", (sent, total, text) => {
		expect(formatBytesOf(sent, total)).toBe(text);
	});

	// The byte-unit boundaries the removed formatBytes pinned (the unit
	// follows the total; rounding picks the unit; the top unit clamps).
	it.each([
		[0, 0, "0 of 0 B"],
		[Number.NaN, Number.NaN, "0 of 0 B"],
		[-1, -1, "0 of 0 B"],
		[999, 999, "999 of 999 B"],
		[1000, 1000, "1.00 of 1.00 kB"],
		[999_950, 999_950, "1.00 of 1.00 MB"],
		[1_200_000_000, 1_200_000_000, "1.20 of 1.20 GB"],
		[999_500_000_000, 999_500_000_000, "1000 of 1000 GB"],
		[12_300_000_000_000, 12_300_000_000_000, "12300 of 12300 GB"],
	])("%s of %s -> %s", (sent, total, text) => {
		expect(formatBytesOf(sent, total)).toBe(text);
	});
});
