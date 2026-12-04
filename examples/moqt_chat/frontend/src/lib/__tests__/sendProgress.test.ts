import { describe, expect, it } from "vitest";
import {
	bitsPerSecond,
	formatBitrate,
	formatBytes,
	formatProgress,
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

	it("a burst of uneven samples uses first..last inside the window", () => {
		const w = rateWindowInit();
		rateWindowPush(w, 100, 1000);
		rateWindowPush(w, 150, 90_000);
		rateWindowPush(w, 600, 101_000);
		// (101000 - 1000) bytes over 500 ms = 1.6 Mbps
		expect(bitsPerSecond(w, 600)).toBe(1_600_000);
	});

	it("a stalled send reads 0, not the last value", () => {
		const w = rateWindowInit();
		rateWindowPush(w, 0, 0);
		rateWindowPush(w, 100, 50_000);
		rateWindowPush(w, 1200, 50_000);
		rateWindowPush(w, 1800, 50_000);
		// Only flat samples are inside the window ending at 1800.
		expect(bitsPerSecond(w, 1800)).toBe(0);
	});

	it("a single sample is 0", () => {
		const w = rateWindowInit();
		rateWindowPush(w, 0, 1000);
		expect(bitsPerSecond(w, 0)).toBe(0);
	});

	it("no samples is 0", () => {
		expect(bitsPerSecond(rateWindowInit(), 1000)).toBe(0);
	});

	it("fewer than two samples inside the window is 0", () => {
		const w = rateWindowInit();
		rateWindowPush(w, 0, 0);
		rateWindowPush(w, 100, 50_000);
		expect(bitsPerSecond(w, 100 + RATE_WINDOW_MS + 1)).toBe(0);
	});

	it("push drops samples that fell out of the window", () => {
		const w = rateWindowInit();
		for (let t = 0; t <= 10_000; t += 100) rateWindowPush(w, t, t);
		expect(w.samples.length).toBeLessThanOrEqual(RATE_WINDOW_MS / 100 + 1);
		expect(w.samples[0].t).toBeGreaterThanOrEqual(10_000 - RATE_WINDOW_MS);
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
	])("%s -> %s", (bps, text) => {
		expect(formatBitrate(bps)).toBe(text);
	});
});

describe("formatBytes", () => {
	it.each([
		[0, "0 B"],
		[Number.NaN, "0 B"],
		[-1, "0 B"],
		[512, "512 B"],
		[999, "999 B"],
		[1000, "1.00 kB"],
		[12_300, "12.3 kB"],
		[999_950, "1.00 MB"],
		[12_300_000, "12.3 MB"],
		[1_200_000_000, "1.20 GB"],
	])("%s -> %s", (n, text) => {
		expect(formatBytes(n)).toBe(text);
	});
});

describe("formatProgress", () => {
	it("prints both numbers in the unit of the total, percent floored", () => {
		expect(formatProgress(12_300_000, 48_000_000)).toBe("12.3 / 48.0 MB · 25%");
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
