import { describe, expect, it } from "vitest";
import type { LinkRow } from "../linkStats";
import { linkVoice } from "../linkVoice";

const row = (packets: number, samples: number, concealed: number): LinkRow => ({
	kind: "audio",
	dir: "in",
	packets,
	lost: 0,
	nack: 0,
	pli: 0,
	samples,
	concealed,
});

describe("linkVoice", () => {
	it("counts from the link's start without an earlier reading", () => {
		expect(linkVoice(undefined, row(100, 96_000, 0))).toBe("good");
		expect(linkVoice(undefined, row(100, 96_000, 0.1))).toBe("degraded");
	});

	it("judges only what came since the earlier reading", () => {
		// 10 % made up in the first half, none in the second; and the reverse.
		expect(linkVoice(row(100, 1000, 0.1), row(200, 2000, 0.05))).toBe("good");
		expect(linkVoice(row(100, 1000, 0), row(200, 2000, 0.05))).toBe("degraded");
	});

	it("up to 2 % is good", () => {
		expect(linkVoice(undefined, row(100, 1000, 0.02))).toBe("good");
		expect(linkVoice(undefined, row(100, 1000, 0.021))).toBe("degraded");
	});

	it("is none while no packets come: muted", () => {
		expect(linkVoice(row(100, 1000, 0), row(100, 2000, 0))).toBe("none");
	});
});
