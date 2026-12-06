// The page's side of background.worker.ts: the controller's
// BackgroundProcessor, with segmentation and compositing off the main
// thread. At most one frame is in flight; a frame arriving meanwhile is
// not sent (the caller closes it). A worker error, `failed` or
// `contextLost` reports onFail once (rejects before ready) and closes the
// worker.

import type {
	FromWorker,
	ToWorker,
	WorkerInit,
} from "./backgroundWorkerProtocol";
import type { BackgroundProcessor, FrameLike } from "./videoSourceController";

export type WorkerLike = {
	postMessage(msg: ToWorker, transfer?: never[]): void;
	onmessage: ((e: { data: FromWorker }) => void) | null;
	onerror: (() => void) | null;
	terminate(): void;
};

export function createWorkerBackgroundProcessor(
	worker: WorkerLike,
	init: WorkerInit,
	onFail: () => void,
): Promise<BackgroundProcessor> {
	let pending: ((out: FrameLike | null) => void) | null = null;
	let open = true;
	// A result nobody waits for (after stop or a failure) is closed.
	const settle = (out: FrameLike | null) => {
		const p = pending;
		pending = null;
		if (p) p(out);
		else out?.close?.();
	};
	const shut = () => {
		open = false;
		settle(null);
		worker.postMessage({ kind: "close" });
	};
	const proc: BackgroundProcessor = {
		process: (frame, mode) =>
			new Promise((resolve) => {
				if (!open || pending) return resolve(null);
				worker.postMessage({ kind: "frame", frame, mode }, [frame as never]);
				pending = resolve;
			}),
		stop: shut,
	};
	return new Promise((resolve, reject) => {
		let ready = false;
		const fail = () => {
			if (!open) return;
			shut();
			if (ready) onFail();
			else reject(new Error("background worker failed"));
		};
		const on: {
			[K in FromWorker["kind"]]: (m: FromWorker & { kind: K }) => void;
		} = {
			ready: () => {
				ready = true;
				resolve(proc);
			},
			out: (m) => settle(m.frame),
			none: () => settle(null),
			failed: fail,
			contextLost: fail,
		};
		worker.onmessage = ({ data }) => on[data.kind](data as never);
		worker.onerror = () => {
			fail();
			worker.terminate();
		};
		worker.postMessage({ kind: "init", ...init });
	});
}
