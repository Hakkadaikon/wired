// Worker running the camera background (MediaPipe + the WebGL2
// compositor on an OffscreenCanvas) off the page's main thread; the page
// side is workerBackgroundProcessor.ts, the logic backgroundWorker.ts.

/* v8 ignore start -- browser-only (OffscreenCanvas, VideoFrame, MediaPipe wasm): e2e s35/s22 run it */
import { createBackgroundCompositor } from "./backgroundCompositor";
import { createBackgroundWorkerHandler } from "./backgroundWorker";
import { loadSegmenter } from "./segmenter";

const canvas = new OffscreenCanvas(1, 1);

const handle = createBackgroundWorkerHandler({
	backgroundDeps: ({ basePath, imageUrl }) => ({
		loadImage: async () =>
			createImageBitmap(await (await fetch(imageUrl)).blob()),
		loadSegmenter: async () =>
			loadSegmenter({
				vision: await import("@mediapipe/tasks-vision"),
				basePath,
			}),
		createCompositor: (bg) => createBackgroundCompositor(canvas, bg),
		snapshot: (timestamp) => new VideoFrame(canvas, { timestamp }),
		onContextLost: (cb) => canvas.addEventListener("webglcontextlost", cb),
	}),
	post: (msg, transfer) =>
		self.postMessage(msg, { transfer: transfer as Transferable[] }),
	exit: () => self.close(),
});

self.onmessage = (e) => void handle(e.data);
/* v8 ignore stop */
