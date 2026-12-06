import { describe, expect, it, vi } from "vitest";
import type { FromWorker, ToWorker } from "../backgroundWorkerProtocol";
import { createWorkerBackgroundProcessor } from "../workerBackgroundProcessor";

const INIT = { basePath: "/b", imageUrl: "/b/bg.jpg" };

function fakeWorker() {
	const sent: { msg: ToWorker; transfer?: unknown[] }[] = [];
	const w = {
		onmessage: null as ((e: { data: FromWorker }) => void) | null,
		onerror: null as (() => void) | null,
		postMessage: vi.fn((msg: ToWorker, transfer?: unknown[]) => {
			sent.push({ msg, transfer });
		}),
		terminate: vi.fn(),
		sent,
		reply: (data: FromWorker) => w.onmessage?.({ data }),
		kinds: () => sent.map((s) => s.msg.kind),
	};
	return w;
}

async function ready() {
	const w = fakeWorker();
	const onFail = vi.fn();
	const p = createWorkerBackgroundProcessor(w, INIT, onFail);
	w.reply({ kind: "ready" });
	return { w, onFail, proc: await p };
}

const frame = (name: string) => ({ name, timestamp: 0, close: vi.fn() });

describe("createWorkerBackgroundProcessor", () => {
	it("sends init with the paths and resolves on ready", async () => {
		const { w } = await ready();
		expect(w.sent[0].msg).toEqual({ kind: "init", ...INIT });
	});

	it("failed before ready rejects and closes the worker", async () => {
		const w = fakeWorker();
		const onFail = vi.fn();
		const p = createWorkerBackgroundProcessor(w, INIT, onFail);
		w.reply({ kind: "failed" });
		await expect(p).rejects.toThrow();
		expect(w.kinds()).toEqual(["init", "close"]);
		expect(onFail).not.toHaveBeenCalled();
	});

	it("a worker error before ready rejects and terminates it", async () => {
		const w = fakeWorker();
		const p = createWorkerBackgroundProcessor(w, INIT, vi.fn());
		w.onerror?.();
		await expect(p).rejects.toThrow();
		expect(w.terminate).toHaveBeenCalled();
	});

	it("a frame is transferred with the mode and the composited frame comes back", async () => {
		const { w, proc } = await ready();
		const f = frame("c1");
		const out = proc.process(f, "image");
		expect(w.sent[1]).toEqual({
			msg: { kind: "frame", frame: f, mode: "image" },
			transfer: [f],
		});
		const comp = frame("comp");
		w.reply({ kind: "out", frame: comp });
		await expect(out).resolves.toBe(comp);
	});

	it("none resolves to no frame", async () => {
		const { w, proc } = await ready();
		const out = proc.process(frame("c1"), "blur");
		w.reply({ kind: "none" });
		await expect(out).resolves.toBeNull();
	});

	it("one frame in flight: a frame arriving meanwhile is not sent", async () => {
		const { w, proc } = await ready();
		const first = proc.process(frame("c1"), "blur");
		await expect(proc.process(frame("c2"), "blur")).resolves.toBeNull();
		expect(w.kinds()).toEqual(["init", "frame"]);
		w.reply({ kind: "none" });
		await first;
		proc.process(frame("c3"), "blur");
		expect(w.kinds()).toEqual(["init", "frame", "frame"]);
	});

	it.each([
		[
			"a lost WebGL context",
			(w: ReturnType<typeof fakeWorker>) => w.reply({ kind: "contextLost" }),
		],
		["a worker error", (w: ReturnType<typeof fakeWorker>) => w.onerror?.()],
	])(
		"%s after ready reports onFail once, ends the frame in flight and closes the worker",
		async (_, lose) => {
			const { w, onFail, proc } = await ready();
			const out = proc.process(frame("c1"), "blur");
			lose(w);
			lose(w);
			await expect(out).resolves.toBeNull();
			expect(onFail).toHaveBeenCalledOnce();
			expect(w.kinds()).toEqual(["init", "frame", "close"]);
			await expect(proc.process(frame("c2"), "blur")).resolves.toBeNull();
			expect(w.kinds()).toHaveLength(3);
		},
	);

	it("stop closes the worker; a result arriving after it is closed", async () => {
		const { w, onFail, proc } = await ready();
		const out = proc.process(frame("c1"), "blur");
		proc.stop();
		expect(w.kinds()).toEqual(["init", "frame", "close"]);
		await expect(out).resolves.toBeNull();
		const late = frame("late");
		w.reply({ kind: "out", frame: late });
		expect(late.close).toHaveBeenCalled();
		w.reply({ kind: "contextLost" });
		expect(onFail).not.toHaveBeenCalled();
		await expect(proc.process(frame("c2"), "blur")).resolves.toBeNull();
	});
});
