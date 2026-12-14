import { afterEach, describe, expect, it, vi } from "vitest";
import { HUB_SETUP_TIMEOUT_MS } from "../moqtClient";
import { QMUX_FALLBACK_DELAY_MS } from "../moqtTransport";
import {
	goawayTarget,
	ObjectDeduper,
	type SwitchClient,
	switchTransport,
} from "../transportSwitch";

type Fake = SwitchClient & { connect: () => Promise<void> };

// A client whose session ends when `end` is called; `log` records the order.
function fake(
	log: string[],
	name: string,
	opts: {
		kind?: SwitchClient["transportKind"];
		connect?: () => Promise<void>;
		subs?: string[];
		gone?: boolean; // the session already ended
	} = {},
) {
	let end = () => {};
	const closed = new Promise<void>((res) => {
		end = res;
	});
	const c: Fake = {
		transportKind: opts.kind ?? "webtransport",
		webTransport: opts.gone
			? undefined
			: ({ closed } as unknown as SwitchClient["webTransport"]),
		subscriptions: (opts.subs ?? []).map(
			(l) => [l, new TextEncoder().encode(l)] as [string, Uint8Array],
		),
		connect: vi.fn(async () => {
			log.push(`${name}.connect`);
			await (opts.connect?.() ?? Promise.resolve());
		}),
		subscribeTrack: vi.fn(async (_n: Uint8Array, label: string) => {
			log.push(`${name}.subscribe ${label}`);
			return true;
		}),
		close: vi.fn(() => log.push(`${name}.close`)),
	};
	return { c, end };
}

const depsFor = (log: string[], made: Fake[], current = () => true) => ({
	make: vi.fn((mode: string) => {
		log.push(`make ${mode}`);
		const c = made.shift();
		if (!c) throw new Error("no client left");
		return c;
	}),
	connect: (c: Fake) => c.connect(),
	swap: vi.fn((c: Fake) => {
		log.push("swap");
		return current() && c !== undefined;
	}),
});

afterEach(() => vi.useRealTimers());

describe("switchTransport", () => {
	it("opens and establishes the new session before closing the old", async () => {
		const log: string[] = [];
		const old = fake(log, "old", { subs: ["user2", "user2/audio"] });
		const next = fake(log, "next", { kind: "qmux-ws" });
		const r = await switchTransport(old.c, "qmux", depsFor(log, [next.c]));
		expect(r).toEqual({ ok: true, client: next.c });
		expect(log).toEqual([
			"make qmux",
			"next.connect",
			"next.subscribe user2",
			"next.subscribe user2/audio",
			"swap",
			"old.close",
		]);
	});

	it("keeps the old session and reports when the new one fails", async () => {
		const log: string[] = [];
		const old = fake(log, "old");
		const next = fake(log, "next", {
			connect: async () => {
				throw new Error("Opening handshake failed.");
			},
		});
		const deps = depsFor(log, [next.c]);
		const r = await switchTransport(old.c, "qmux", deps);
		expect(r).toEqual({ ok: false, reason: "Opening handshake failed." });
		expect(old.c.close).not.toHaveBeenCalled();
		expect(next.c.close).toHaveBeenCalledOnce();
		expect(deps.swap).not.toHaveBeenCalled();
	});

	it("does not retry before the fallback delay", async () => {
		vi.useFakeTimers();
		const log: string[] = [];
		const old = fake(log, "old");
		const bad = fake(log, "bad", {
			connect: async () => {
				throw new Error("refused");
			},
		});
		const good = fake(log, "good");
		const deps = depsFor(log, [bad.c, good.c]);
		await switchTransport(old.c, "qmux", deps);
		vi.advanceTimersByTime(QMUX_FALLBACK_DELAY_MS - 1);
		const early = await switchTransport(old.c, "qmux", deps);
		expect(early.ok).toBe(false);
		expect(deps.make).toHaveBeenCalledOnce();
		vi.advanceTimersByTime(1);
		const later = await switchTransport(old.c, "qmux", deps);
		expect(later).toEqual({ ok: true, client: good.c });
	});

	it("reconnects and reports a gap when the old session dies first", async () => {
		const log: string[] = [];
		const old = fake(log, "old", { kind: "qmux-ws", subs: ["user2"] });
		const stuck = fake(log, "stuck", { connect: () => new Promise(() => {}) });
		const again = fake(log, "again", { kind: "qmux-ws" });
		const run = switchTransport(
			old.c,
			"quic",
			depsFor(log, [stuck.c, again.c]),
		);
		await vi.waitFor(() => expect(log).toContain("stuck.connect"));
		old.end();
		const r = await run;
		expect(r).toEqual({ ok: true, client: again.c, gap: true });
		expect(stuck.c.close).toHaveBeenCalledOnce();
		expect(log).toEqual([
			"make quic",
			"stuck.connect",
			"stuck.close",
			"make qmux",
			"again.connect",
			"again.subscribe user2",
			"swap",
		]);
	});

	it("an old session already gone reconnects under its transport at once", async () => {
		const log: string[] = [];
		const old = fake(log, "old", { gone: true });
		const again = fake(log, "again");
		const deps = depsFor(log, [again.c]);
		const r = await switchTransport(old.c, "qmux", deps);
		expect(r).toEqual({ ok: true, client: again.c, gap: true });
		expect(deps.make.mock.calls).toEqual([["quic"]]);
	});

	it("a failure that is not an Error is reported as given", async () => {
		const log: string[] = [];
		const next = fake(log, "next", {
			connect: () => Promise.reject("refused"),
		});
		const r = await switchTransport(
			fake(log, "old").c,
			"qmux",
			depsFor(log, [next.c]),
		);
		expect(r).toEqual({ ok: false, reason: "refused" });
	});

	it("a new session not up within HUB_SETUP_TIMEOUT_MS is closed and the old kept", async () => {
		vi.useFakeTimers();
		const log: string[] = [];
		const old = fake(log, "old");
		const slow = fake(log, "slow", { connect: () => new Promise(() => {}) });
		const run = switchTransport(old.c, "qmux", depsFor(log, [slow.c]));
		await vi.advanceTimersByTimeAsync(HUB_SETUP_TIMEOUT_MS);
		expect(await run).toEqual({
			ok: false,
			reason: "the new session did not come up in time",
		});
		expect(slow.c.close).toHaveBeenCalledOnce();
		expect(old.c.close).not.toHaveBeenCalled();
	});

	it("gives the new session up when another connect took over meanwhile", async () => {
		const log: string[] = [];
		const old = fake(log, "old");
		const next = fake(log, "next");
		const r = await switchTransport(
			old.c,
			"qmux",
			depsFor(log, [next.c], () => false),
		);
		expect(r).toEqual({ ok: false, reason: "superseded" });
		expect(next.c.close).toHaveBeenCalledOnce();
		expect(old.c.close).not.toHaveBeenCalled();
	});
});

describe("ObjectDeduper", () => {
	it("deduper drops a duplicate 4-tuple and reports a gap on discontinuity", () => {
		const d = new ObjectDeduper(8);
		expect(d.accept("a", 0n, 0n, 0n)).toBe("new");
		expect(d.accept("a", 0n, 0n, 1n)).toBe("new");
		expect(d.accept("a", 0n, 0n, 1n)).toBe("dup");
		expect(d.accept("b", 0n, 0n, 1n)).toBe("new"); // other track
		expect(d.accept("a", 0n, 0n, 3n)).toBe("gap");
		expect(d.accept("a", 1n, 0n, 0n)).toBe("new"); // next Group starts at 0
		expect(d.accept("a", 2n, 0n, 1n)).toBe("gap");
		expect(d.accept("a", 2n, 1n, 0n)).toBe("new"); // next Subgroup
	});

	it("remembers only the last `window` objects of a track", () => {
		const d = new ObjectDeduper(2);
		d.accept("a", 0n, 0n, 0n);
		d.accept("a", 0n, 0n, 1n);
		expect(d.accept("a", 0n, 0n, 0n)).toBe("dup");
		d.accept("a", 0n, 0n, 2n);
		expect(d.accept("a", 0n, 0n, 0n)).not.toBe("dup");
	});

	it("a window under 1 is refused", () => {
		expect(() => new ObjectDeduper(0)).toThrow(RangeError);
	});

	it("a late object is reported late and does not move the position back", () => {
		const d = new ObjectDeduper(8);
		d.accept("a", 1n, 0n, 0n);
		d.accept("a", 1n, 0n, 2n);
		expect(d.accept("a", 1n, 0n, 1n)).toBe("late");
		expect(d.accept("a", 0n, 0n, 9n)).toBe("late");
		expect(d.accept("a", 1n, 0n, 3n)).toBe("new");
		expect(d.accept("a", 1n, 0n, 1n)).toBe("dup");
	});

	it("forget drops a track's memory", () => {
		const d = new ObjectDeduper(8);
		d.accept("a", 0n, 0n, 0n);
		d.forget("a");
		expect(d.accept("a", 0n, 0n, 0n)).toBe("new");
	});
});

describe("goawayTarget", () => {
	it("GOAWAY to wss:// from a webtransport session switches to qmux", () => {
		expect(goawayTarget("webtransport", "wss://h2:4433/?room=r")).toBe("qmux");
	});

	it("https:// from a qmux session switches to quic", () => {
		expect(goawayTarget("qmux-ws", "https://h2:4433/")).toBe("quic");
	});

	it("a same-transport or empty URI is no switch", () => {
		expect(goawayTarget("webtransport", "https://h2/")).toBeUndefined();
		expect(goawayTarget("qmux-ws", "wss://h2/")).toBeUndefined();
		expect(goawayTarget("qmux-ws", "moqt://h2")).toBeUndefined();
		expect(goawayTarget("webtransport", "")).toBeUndefined();
		expect(goawayTarget(undefined, "wss://h2/")).toBeUndefined();
	});
});
