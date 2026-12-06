// Inside background.worker.ts: the segmenter + compositor that turn a
// camera frame into a composited one, and the handler for the page's
// messages (backgroundWorkerProtocol.ts). Every browser API is injected.

import type {
	BackgroundCompositor,
	BackgroundMode,
} from "./backgroundCompositor";
import type {
	FromWorker,
	ToWorker,
	WorkerInit,
} from "./backgroundWorkerProtocol";
import type { SegmentMask } from "./segmenter";
import type { FrameLike } from "./videoSourceController";

export type BackgroundDeps = {
	loadImage: () => Promise<TexImageSource>;
	loadSegmenter: () => Promise<{
		segment(frame: never, timestampMs: number): SegmentMask | undefined;
		close(): void;
	}>;
	createCompositor: (
		background: TexImageSource,
	) => Pick<BackgroundCompositor, "render" | "close">;
	/** The compositor's canvas as a new frame at `timestamp` (µs). */
	snapshot: (timestamp: number) => FrameLike;
	onContextLost: (cb: () => void) => void;
};

type FrameProcessor = {
	process(frame: FrameLike, mode: BackgroundMode): FrameLike | null;
	stop(): void;
};

/** Segmenter + compositor. A frame without a mask, a throwing
 * segment/render, or a lost WebGL context yields no frame; a lost context
 * also reports onFail. */
async function loadBackgroundProcessor(
	deps: BackgroundDeps,
	onFail: () => void,
): Promise<FrameProcessor> {
	const image = await deps.loadImage();
	const seg = await deps.loadSegmenter();
	let comp: Pick<BackgroundCompositor, "render" | "close">;
	try {
		comp = deps.createCompositor(image);
	} catch (err) {
		seg.close();
		throw err;
	}
	let lost = false;
	deps.onContextLost(() => {
		lost = true;
		onFail();
	});
	return {
		process(frame, mode) {
			if (lost) return null;
			const t = frame.timestamp ?? 0;
			const m = seg.segment(frame as never, t / 1000);
			if (!m?.mask) return null;
			comp.render(
				frame as VideoFrame,
				{ data: m.mask, width: m.width, height: m.height },
				mode,
			);
			return deps.snapshot(t);
		},
		stop() {
			comp.close();
			seg.close();
		},
	};
}

export type WorkerHandlerDeps = {
	backgroundDeps: (init: WorkerInit) => BackgroundDeps;
	post: (msg: FromWorker, transfer?: FrameLike[]) => void;
	/** Ends the worker (self.close()). */
	exit: () => void;
};

/** Handles one message (calls may overlap while init awaits; the page
 * sends no frame before `ready`). A frame is always closed here: it is processed
 * synchronously, so the worker holds no frame between messages. */
export function createBackgroundWorkerHandler(
	deps: WorkerHandlerDeps,
): (msg: ToWorker) => Promise<void> {
	let proc: FrameProcessor | null = null;
	const tryProcess = (frame: FrameLike, mode: BackgroundMode) => {
		try {
			return proc?.process(frame, mode) ?? null;
		} catch {
			return null;
		} finally {
			frame.close?.();
		}
	};
	const handlers: {
		[K in ToWorker["kind"]]: (msg: ToWorker & { kind: K }) => Promise<void>;
	} = {
		init: async ({ basePath, imageUrl }) => {
			try {
				proc = await loadBackgroundProcessor(
					deps.backgroundDeps({ basePath, imageUrl }),
					() => deps.post({ kind: "contextLost" }),
				);
				deps.post({ kind: "ready" });
			} catch {
				deps.post({ kind: "failed" });
			}
		},
		frame: async ({ frame, mode }) => {
			const out = tryProcess(frame, mode);
			if (out) deps.post({ kind: "out", frame: out }, [out]);
			else deps.post({ kind: "none" });
		},
		close: async () => {
			proc?.stop();
			deps.exit();
		},
	};
	return (msg) => handlers[msg.kind](msg as never);
}
