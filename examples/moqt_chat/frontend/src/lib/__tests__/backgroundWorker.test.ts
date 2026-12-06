import { describe, expect, it, vi } from "vitest";
import {
	type BackgroundDeps,
	createBackgroundWorkerHandler,
} from "../backgroundWorker";
import type { FromWorker } from "../backgroundWorkerProtocol";

const INIT = { kind: "init", basePath: "/b", imageUrl: "/b/bg.jpg" } as const;

// Segmenter/compositor fakes behind loadBackgroundProcessor's deps.
function bg(
	over: {
		segment?: () => unknown;
		render?: () => void;
		createCompositor?: () => never;
	} = {},
) {
	const comp = {
		render: vi.fn((..._args: unknown[]) => over.render?.()),
		close: vi.fn(),
	};
	const seg = {
		segment: vi.fn(
			over.segment ??
				(() => ({ mask: new Uint8Array(4), width: 2, height: 2 })),
		),
		close: vi.fn(),
	};
	let lost = () => {};
	const deps: BackgroundDeps = {
		loadImage: async () => ({}) as TexImageSource,
		loadSegmenter: async () => seg as never,
		createCompositor: over.createCompositor ?? (() => comp),
		snapshot: (t) => ({ name: `snap@${t}`, timestamp: t }) as never,
		onContextLost: (cb) => {
			lost = cb;
		},
	};
	return { comp, seg, deps, lose: () => lost() };
}

function worker(b = bg()) {
	const posted: { msg: FromWorker; transfer?: unknown[] }[] = [];
	const depsFor = vi.fn(() => b.deps);
	const exit = vi.fn();
	const handle = createBackgroundWorkerHandler({
		backgroundDeps: depsFor,
		post: (msg, transfer) => posted.push({ msg, transfer }),
		exit,
	});
	const frame = (timestamp?: number) => ({ timestamp, close: vi.fn() });
	const kinds = () => posted.map((p) => p.msg.kind);
	return { ...b, posted, depsFor, exit, handle, frame, kinds };
}

describe("background worker handler", () => {
	it("init loads the processor from the init's paths and posts ready", async () => {
		const w = worker();
		await w.handle(INIT);
		expect(w.depsFor).toHaveBeenCalledWith({
			basePath: "/b",
			imageUrl: "/b/bg.jpg",
		});
		expect(w.kinds()).toEqual(["ready"]);
	});

	it("init whose load fails posts failed", async () => {
		const w = worker(
			bg({
				createCompositor: () => {
					throw new Error("WebGL2 unavailable");
				},
			}),
		);
		await w.handle(INIT);
		expect(w.kinds()).toEqual(["failed"]);
		expect(w.seg.close).toHaveBeenCalled();
	});

	it("a frame is segmented, composited and its snapshot transferred back; the input is closed", async () => {
		const w = worker();
		await w.handle(INIT);
		const f = w.frame(1000);
		await w.handle({ kind: "frame", frame: f, mode: "image" });
		expect(w.seg.segment).toHaveBeenCalledWith(f, 1);
		expect(w.comp.render.mock.calls[0][2]).toBe("image");
		const out = { name: "snap@1000", timestamp: 1000 };
		expect(w.posted.at(-1)).toEqual({
			msg: { kind: "out", frame: out },
			transfer: [out],
		});
		expect(f.close).toHaveBeenCalled();
	});

	it("a frame without a timestamp is segmented and snapshotted at 0", async () => {
		const w = worker();
		await w.handle(INIT);
		await w.handle({ kind: "frame", frame: w.frame(), mode: "blur" });
		expect(w.seg.segment).toHaveBeenCalledWith(expect.anything(), 0);
		expect(w.posted.at(-1)?.msg).toEqual({
			kind: "out",
			frame: { name: "snap@0", timestamp: 0 },
		});
	});

	it.each([
		[
			"segment throws",
			{
				segment: () => {
					throw new Error("wasm");
				},
			},
		],
		["segment returns no mask", { segment: () => undefined }],
		[
			"render throws",
			{
				render: () => {
					throw new Error("gl");
				},
			},
		],
	])("%s: none, the input is closed", async (_, over) => {
		const w = worker(bg(over));
		await w.handle(INIT);
		const f = w.frame(1000);
		await w.handle({ kind: "frame", frame: f, mode: "blur" });
		expect(w.kinds()).toEqual(["ready", "none"]);
		expect(f.close).toHaveBeenCalled();
	});

	it("a frame before the processor is ready is closed: none", async () => {
		const w = worker();
		const f = w.frame(0);
		await w.handle({ kind: "frame", frame: f, mode: "blur" });
		expect(w.kinds()).toEqual(["none"]);
		expect(f.close).toHaveBeenCalled();
	});

	it("a lost WebGL context posts contextLost and later frames get none", async () => {
		const w = worker();
		await w.handle(INIT);
		w.lose();
		await w.handle({ kind: "frame", frame: w.frame(0), mode: "blur" });
		expect(w.kinds()).toEqual(["ready", "contextLost", "none"]);
		expect(w.comp.render).not.toHaveBeenCalled();
	});

	it("close stops the compositor and the segmenter, then exits", async () => {
		const w = worker();
		await w.handle(INIT);
		await w.handle({ kind: "close" });
		expect(w.comp.close).toHaveBeenCalled();
		expect(w.seg.close).toHaveBeenCalled();
		expect(w.exit).toHaveBeenCalled();
	});

	it("close without a processor just exits", async () => {
		const w = worker();
		await w.handle({ kind: "close" });
		expect(w.exit).toHaveBeenCalled();
	});
});
