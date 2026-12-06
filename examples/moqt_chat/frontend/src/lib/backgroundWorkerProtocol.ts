// Messages between the page and background.worker.ts. Frames are
// transferred, never copied: whoever receives one closes it.

import type { BackgroundMode } from "./backgroundCompositor";
import type { FrameLike } from "./videoSourceController";

export type WorkerInit = { basePath: string; imageUrl: string };

export type ToWorker =
	| ({ kind: "init" } & WorkerInit)
	| { kind: "frame"; frame: FrameLike; mode: BackgroundMode }
	| { kind: "close" };

export type FromWorker =
	| { kind: "ready" }
	| { kind: "failed" }
	| { kind: "out"; frame: FrameLike }
	| { kind: "none" }
	| { kind: "contextLost" };
