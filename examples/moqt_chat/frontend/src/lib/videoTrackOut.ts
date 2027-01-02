// VideoFrames in, a MediaStreamTrack out, for the direct links to send. The
// camera controller's frames come here after the background is composited, so
// the track can never carry a raw picture: nothing else feeds it, and the
// capture track itself is never handed to a peer connection.
//
// Chrome has a track generator. Elsewhere (Firefox) the frames are drawn on
// a canvas whose captured stream is the track.

import { fitCanvasToFrame } from "./screenTileSize";

export type VideoTrackOut = {
	track: MediaStreamTrack;
	/** Sends a copy; the caller still closes `frame`. */
	push(frame: VideoFrame): void;
	close(): void;
};

export type VideoTrackOutOptions = {
	/** What the encoder should favour (MediaStreamTrack.contentHint). */
	contentHint?: string;
	/** Sends the last frame again after this long without one. A capture of a
	 * still screen gives no frames, and the receiver would take the silence
	 * for a dead link. */
	repeatMs?: number;
};

type Generator = {
	track: MediaStreamTrack;
	writable: WritableStream<VideoFrame>;
};

export type VideoTrackOutDeps = {
	makeGenerator(): Generator | undefined;
	makeCanvas(): HTMLCanvasElement;
	/** A copy of the frame at another timestamp (µs). */
	retime(frame: VideoFrame, timestamp: number): VideoFrame;
};

type Sink = {
	track: MediaStreamTrack;
	/** Borrows the frame; `atUs`: show it at this timestamp instead. */
	send(frame: VideoFrame, atUs?: number): void;
};

function generatorSink(g: Generator, retime: VideoTrackOutDeps["retime"]) {
	const writer = g.writable.getWriter();
	const send: Sink["send"] = (frame, atUs) => {
		if ((writer.desiredSize ?? 0) <= 0) return; // backed up: skip one
		const copy = atUs === undefined ? frame.clone() : retime(frame, atUs);
		// The track closes what it takes.
		writer.write(copy).catch(() => copy.close());
	};
	return { track: g.track, send };
}

function canvasSink(canvas: HTMLCanvasElement): Sink {
	const ctx = canvas.getContext("2d");
	return {
		track: canvas.captureStream().getVideoTracks()[0],
		send: (frame) => {
			fitCanvasToFrame(canvas, frame.displayWidth, frame.displayHeight);
			ctx?.drawImage(frame, 0, 0, canvas.width, canvas.height);
		},
	};
}

// Keeps a copy of the latest frame and sends it again when its turn comes.
function createRepeater(repeatMs: number, send: Sink["send"]) {
	let kept: VideoFrame | undefined;
	let keptAt = 0;
	let timer: ReturnType<typeof setTimeout> | undefined;
	const again = () => {
		if (!kept) return;
		const age = performance.now() - keptAt;
		send(kept, Math.round(kept.timestamp + age * 1000));
		timer = setTimeout(again, repeatMs);
	};
	const stop = () => {
		clearTimeout(timer);
		kept?.close();
		kept = undefined;
	};
	return {
		keep: (frame: VideoFrame) => {
			stop();
			kept = frame.clone();
			keptAt = performance.now();
			timer = setTimeout(again, repeatMs);
		},
		stop,
	};
}

/* v8 ignore start -- browser-only */
type GeneratorCtor = new (init: {
	kind: "video";
}) => MediaStreamTrack & { writable: WritableStream<VideoFrame> };

const BROWSER: VideoTrackOutDeps = {
	makeGenerator: () => {
		const Ctor = (globalThis as { MediaStreamTrackGenerator?: GeneratorCtor })
			.MediaStreamTrackGenerator;
		const track = Ctor && new Ctor({ kind: "video" });
		return track && { track, writable: track.writable };
	},
	makeCanvas: () => document.createElement("canvas"),
	retime: (frame, timestamp) => new VideoFrame(frame, { timestamp }),
};
/* v8 ignore stop */

export function createVideoTrackOut(
	{ contentHint, repeatMs }: VideoTrackOutOptions = {},
	deps: VideoTrackOutDeps = BROWSER,
): VideoTrackOut {
	const generator = deps.makeGenerator();
	const sink = generator
		? generatorSink(generator, deps.retime)
		: canvasSink(deps.makeCanvas());
	const { track } = sink;
	if (contentHint !== undefined) track.contentHint = contentHint;
	const repeater = repeatMs ? createRepeater(repeatMs, sink.send) : undefined;
	let closed = false;
	return {
		track,
		push: (frame) => {
			if (closed) return;
			sink.send(frame);
			repeater?.keep(frame);
		},
		close: () => {
			closed = true;
			repeater?.stop();
			track.stop();
		},
	};
}
