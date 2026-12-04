import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import {
	type SendProgress,
	useSendProgressStore,
} from "@/stores/sendProgressStore";
import { trackedSend } from "../sendTracker";

const entry = (id: number) => useSendProgressStore.getState().entries[id];

/** Every value entries[id] takes, in order (undefined = removed). */
function record(id: number): (SendProgress | undefined)[] {
	const seen: (SendProgress | undefined)[] = [];
	useSendProgressStore.subscribe((s) => seen.push(s.entries[id]));
	return seen;
}

/** A send whose progress callback and settlement the test drives. */
function manualSend() {
	let on!: (sent: number, total: number) => void;
	let resolve!: () => void;
	let reject!: (err: unknown) => void;
	const send = (cb: (sent: number, total: number) => void) => {
		on = cb;
		return new Promise<void>((res, rej) => {
			resolve = res;
			reject = rej;
		});
	};
	return {
		send,
		on: (s: number, t: number) => on(s, t),
		resolve: () => resolve(),
		reject: (err: unknown) => reject(err),
	};
}

describe("trackedSend", () => {
	beforeEach(() => vi.useFakeTimers());
	afterEach(() => {
		useSendProgressStore.setState({ entries: {} });
		vi.useRealTimers();
	});

	it("throttles: 10 samples in 100 ms publish at most twice, the final one always", async () => {
		const seen = record(1);
		await trackedSend(1, async (on) => {
			for (let i = 1; i <= 10; i++) {
				on(i * 10, 100);
				vi.advanceTimersByTime(10);
			}
		});
		const published = seen.filter((p) => p !== undefined);
		expect(published.length).toBeLessThanOrEqual(2);
		expect(published.at(-1)).toMatchObject({ sent: 100, total: 100 });
		expect(seen.at(-1)).toBeUndefined(); // settled: the entry is removed
	});

	it("publishes the windowed rate with each sample", async () => {
		await trackedSend(1, async (on) => {
			on(0, 125_000);
			vi.advanceTimersByTime(500);
			on(62_500, 125_000);
			// (62500 - 0) bytes over 500 ms = 1 Mbps
			expect(entry(1)).toEqual({
				sent: 62_500,
				total: 125_000,
				bps: 1_000_000,
			});
		});
	});

	it("the 1 s tick drops a stalled send to 0 bps and a new sample recovers it", async () => {
		const m = manualSend();
		const done = trackedSend(1, m.send);
		m.on(10_000, 100_000);
		expect(entry(1)?.bps).toBe(0); // single sample: no rate yet
		vi.advanceTimersByTime(500);
		m.on(20_000, 100_000);
		expect(entry(1)?.bps).toBeGreaterThan(0);
		// No sample for > RATE_STALL_MS: the ticks re-read the rate as 0.
		vi.advanceTimersByTime(4_000);
		expect(entry(1)).toMatchObject({ sent: 20_000, bps: 0 });
		m.on(30_000, 100_000);
		expect(entry(1)?.bps).toBeGreaterThan(0);
		m.resolve();
		await done;
	});

	it("a text-only send (no samples) never creates an entry, even across ticks", async () => {
		const m = manualSend();
		const done = trackedSend(1, m.send);
		vi.advanceTimersByTime(2_500);
		expect(entry(1)).toBeUndefined();
		m.resolve();
		await done;
		expect(vi.getTimerCount()).toBe(0);
	});

	it("success settles: entry removed, no timer left", async () => {
		const m = manualSend();
		const done = trackedSend(1, m.send);
		m.on(50, 100);
		expect(entry(1)).toBeDefined();
		m.resolve();
		await done;
		expect(entry(1)).toBeUndefined();
		expect(vi.getTimerCount()).toBe(0);
	});

	it("failure settles the same way and rethrows the send's error", async () => {
		const m = manualSend();
		const done = trackedSend(1, m.send);
		m.on(50, 100);
		const boom = new Error("boom");
		m.reject(boom);
		await expect(done).rejects.toBe(boom);
		expect(entry(1)).toBeUndefined();
		expect(vi.getTimerCount()).toBe(0);
	});

	it("two concurrent sends are tracked and settled independently", async () => {
		const a = manualSend();
		const b = manualSend();
		const doneA = trackedSend(1, a.send);
		const doneB = trackedSend(2, b.send);
		a.on(10, 100);
		b.on(30, 60);
		expect(entry(1)).toMatchObject({ sent: 10, total: 100 });
		expect(entry(2)).toMatchObject({ sent: 30, total: 60 });
		a.resolve();
		await doneA;
		expect(entry(1)).toBeUndefined();
		expect(entry(2)).toMatchObject({ sent: 30, total: 60 });
		b.resolve();
		await doneB;
		expect(vi.getTimerCount()).toBe(0);
	});

	it("progress samples never touch the chat store (no page re-render)", async () => {
		const chat = vi.fn();
		const unsub = useMoqtChatStore.subscribe(chat);
		await trackedSend(1, async (on) => {
			on(0, 100);
			vi.advanceTimersByTime(500);
			on(100, 100);
		});
		unsub();
		expect(chat).not.toHaveBeenCalled();
	});
});
