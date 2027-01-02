// Send side of the camera track: drives videoSourceMachine.ts and carries
// out every effect it returns -- acquiring and releasing the camera / file /
// background processor, starting the encoder pipeline, publishing -- and
// pumps the held source's frames through the machine's frame gate. Every
// browser API is injected, so tests run it with fakes.
//
// A completion goes to the machine first: if the machine releases it as
// stale, it is stopped right there, otherwise it moves into `held`.

import type { BackgroundMode as CompositeMode } from "./backgroundCompositor";
import {
	FPS_START,
	type FpsState,
	fpsInit,
	fpsSample,
} from "./frameRateControl";
import type { ScreenVariant } from "./moqtScreenClient";
import { videoSet } from "./screenTap";
import {
	type BackgroundMode,
	frameAction,
	initialVideoSource,
	type Selection,
	step,
	type VideoFailure,
	type VideoSourceEffect,
	type VideoSourceEvent,
	videoErrorMessage,
} from "./videoSourceMachine";

export type FrameLike = { close?: () => void; timestamp?: number };
type TrackLike = {
	stop: () => void;
	applyConstraints?: (c: { frameRate: { ideal: number } }) => Promise<void>;
};
type ProcessorLike = {
	readable: {
		getReader: () => { read: () => Promise<{ value: unknown; done: boolean }> };
	};
};

/** A playing camera or file: the video track to read and how to end it. */
export type SourceHandle = { track: TrackLike; stop: () => void };

/** Person/background compositing off the main thread; null when this
 * frame has no result. The caller still closes `frame`. */
export type BackgroundProcessor = {
	process(frame: FrameLike, mode: CompositeMode): Promise<FrameLike | null>;
	stop(): void;
};

export type PipelineLike = {
	/** True: dropped, the encoder or send path is backed up. */
	pushFrame: (frame: FrameLike) => boolean;
	requestKeyframe: (byViewer?: boolean) => void;
	congested: (variant: ScreenVariant) => void;
	stop: () => void;
};

export type VideoSourceView = {
	source: Selection;
	background: BackgroundMode;
	error: string | null;
};

export type VideoSourceDeps = {
	getUserMedia: (c: {
		video: { frameRate: { ideal: number } };
		audio: false;
	}) => Promise<{ getVideoTracks: () => TrackLike[] }>;
	playFile: (url: string) => Promise<SourceHandle>;
	defaultFileUrl: string;
	makeProcessor: (track: TrackLike) => ProcessorLike;
	/** `onFail`: the processor broke after loading (WebGL context lost). */
	loadBackground: (onFail: () => void) => Promise<BackgroundProcessor>;
	/** `onError`: the running encoder failed. */
	startPipeline: (onError: () => void) => Promise<PipelineLike>;
	publish: () => Promise<void>;
	unpublish: () => void;
	drawPreview: (frame: FrameLike) => void;
	/** Each frame that goes out, just before the encoder takes it: with a
	 * background on, only ever the composited one. Must not close it. */
	onFrame?: (frame: FrameLike) => void;
	onChange: (view: VideoSourceView) => void;
};

export type VideoSourceController = {
	/** Pressing the active source turns it off; the other one switches. */
	toggle: (source: "camera" | "file") => void;
	/** Streams a picked file (its object URL) instead of the sample. */
	pickFile: (url: string) => void;
	setBackground: (mode: BackgroundMode) => void;
	leave: () => void;
	/** The send stream was reopened, or a viewer asked (`byViewer`): the
	 * running pipeline's requestKeyframe. */
	requestKeyframe: (byViewer?: boolean) => void;
	/** The uplink does not carry the video: the encoder's bitrate goes down. */
	congested: (variant: ScreenVariant) => void;
};

type Resource = { stop: () => void };
type Source = "camera" | "file" | "segmenter";

const DONE: Record<
	Source,
	[VideoSourceEvent["kind"], VideoSourceEvent["kind"]]
> = {
	camera: ["cameraAcquired", "cameraFailed"],
	file: ["filePlaying", "fileFailed"],
	segmenter: ["segmenterReady", "segmenterFailed"],
};

/** What the frame loop does with one read: a held source that ends by
 * itself (unplugged, revoked) is a failure; a released one just ends, and
 * its in-flight frame is closed. */
export function frameStep(
	done: boolean,
	held: boolean,
): "fail" | "end" | "close" | "send" {
	if (done) return held ? "fail" : "end";
	return held ? "send" : "close";
}

/** True when `effects` release `source`'s completion at `gen` as stale. */
export function isStale(
	effects: readonly VideoSourceEffect[],
	source: Source,
	gen: number,
): boolean {
	return effects.some(
		(fx) =>
			fx.kind === "releaseStale" && fx.source === source && fx.gen === gen,
	);
}

/** One pump's pacing at the current `fps()` on the frame timestamp (µs),
 * so a camera ignoring the constraint is not processed faster. Keeps a
 * cadence (`next += period`) so a jittery 10 fps source is not halved; the
 * first frame and a backwards timestamp (file loop) restart it. */
function createPacer(fps: () => number): (frame: FrameLike) => boolean {
	let last = Number.POSITIVE_INFINITY;
	let next = 0;
	return (frame) => {
		const ts = frame.timestamp ?? performance.now() * 1000;
		if (ts < last) next = ts;
		last = ts;
		if (ts < next) return false;
		next = Math.max(next + 1_000_000 / fps(), ts);
		return true;
	};
}

/** frameRateControl's sample window. */
const SAMPLE_MS = 1000;
type Window = { start: number; dropped: number; busyMs: number; n: number };
const freshWindow = (): Window => ({
	start: performance.now(),
	dropped: 0,
	busyMs: 0,
	n: 0,
});

/** Once per SAMPLE_MS: the window's drops and mean worker round trip (0
 * with no background) step the rate, and `win` starts over; the capture
 * follows (ideal only, the pacer stays the guard). */
function adaptRate(rate: FpsState, track: TrackLike, win: Window): FpsState {
	const now = performance.now();
	if (now - win.start < SAMPLE_MS) return rate;
	const busyMs = win.busyMs / Math.max(1, win.n);
	const next = fpsSample(rate, { busyMs, dropped: win.dropped }, now);
	Object.assign(win, freshWindow());
	if (next.fps === rate.fps) return next;
	videoSet("camera.fps", next.fps);
	// Never below FPS_START: a busy worker takes the first frame after it
	// frees up, and a 5 fps capture would make it wait on a 200 ms grid.
	void track
		.applyConstraints?.({
			frameRate: { ideal: Math.max(next.fps, FPS_START) },
		})
		.catch(() => {});
	return next;
}

export function createVideoSourceController(
	deps: VideoSourceDeps,
): VideoSourceController {
	let state = initialVideoSource;
	let pipeline: PipelineLike | null = null;
	// Bumped by unpublish: a pipeline start begun before it is stale.
	let pubSeq = 0;
	const held: Partial<Record<Source, Resource>> = {};
	// Processors holding a frame: frames for one meanwhile are closed.
	const busy = new Set<BackgroundProcessor>();
	const workerBusy = () =>
		frameAction(state) === "composite" &&
		busy.has(held.segmenter as BackgroundProcessor);
	const win = freshWindow();

	const dispatch = (e: VideoSourceEvent) => {
		const r = step(state, e);
		state = r.state;
		for (const fx of r.effects) run(fx);
		deps.onChange({
			source: state.sel,
			background: state.bg,
			error: videoErrorMessage(state),
		});
		return r.effects;
	};

	const release = (source: Source) => {
		held[source]?.stop();
		held[source] = undefined;
	};

	const fail = (source: Source, gen: number) =>
		dispatch({ kind: DONE[source][1], gen } as VideoSourceEvent);
	// A failure of the published track, whichever source feeds it now.
	const failNow = (failure: VideoFailure) =>
		dispatch({ kind: "failed", gen: state.gen, failure });

	const arrive = (source: Source, gen: number, res: Resource) => {
		const fx = dispatch({ kind: DONE[source][0], gen } as VideoSourceEvent);
		if (isStale(fx, source, gen)) return res.stop();
		held[source] = res;
		if (source !== "segmenter")
			void pump(res as SourceHandle).catch(() =>
				dispatch({ kind: "failed", gen, failure: "frames" }),
			);
	};

	const acquire = (
		source: Source,
		gen: number,
		start: () => Promise<Resource>,
	) => {
		Promise.resolve()
			.then(start)
			.then(
				(res) => arrive(source, gen, res),
				() => fail(source, gen),
			);
	};

	const startCamera = async (): Promise<SourceHandle> => {
		// ideal only: a mandatory max fails some cameras (OverconstrainedError)
		const media = await deps.getUserMedia({
			video: { frameRate: { ideal: FPS_START } },
			audio: false,
		});
		const track = media.getVideoTracks()[0];
		if (!track) throw new Error("no camera track");
		return { track, stop: () => track.stop() };
	};

	const loadBackground = () => {
		const slot: { res?: BackgroundProcessor } = {};
		const onFail = () => {
			if (slot.res && held.segmenter === slot.res)
				dispatch({ kind: "segmenterLost" });
		};
		return deps.loadBackground(onFail).then((res) => {
			slot.res = res;
			return res;
		});
	};

	const startPublish = async () => {
		const seq = ++pubSeq;
		try {
			const p = await deps.startPipeline(() => {
				if (seq === pubSeq) failNow("encode");
			});
			if (seq !== pubSeq) return p.stop();
			pipeline = p;
			await deps.publish();
			if (seq !== pubSeq) deps.unpublish(); // an announce that raced the off
		} catch {
			if (seq === pubSeq) failNow("publish");
		}
	};

	const unpublish = () => {
		pubSeq++;
		pipeline?.stop();
		pipeline = null;
		deps.unpublish();
	};

	const effects: {
		[K in VideoSourceEffect["kind"]]: (
			fx: VideoSourceEffect & { kind: K },
		) => void;
	} = {
		acquireCamera: (fx) => acquire("camera", fx.gen, startCamera),
		playFile: (fx) => acquire("file", fx.gen, () => deps.playFile(fx.url)),
		loadSegmenter: (fx) => acquire("segmenter", fx.gen, loadBackground),
		releaseCamera: () => release("camera"),
		releaseFile: () => release("file"),
		closeSegmenter: () => release("segmenter"),
		publish: () => void startPublish(),
		unpublish,
		keyframe: () => pipeline?.requestKeyframe(),
		// Only the completion being dispatched can be stale; arrive stops it.
		releaseStale: () => {},
	};
	const run = (fx: VideoSourceEffect) => effects[fx.kind](fx as never);

	// Callers have checked that the pipeline exists.
	const emit = (out: FrameLike) => {
		try {
			deps.drawPreview(out);
		} catch {
			// the preview is cosmetic; the frame still goes out
		}
		deps.onFrame?.(out);
		if ((pipeline as PipelineLike).pushFrame(out)) win.dropped++;
	};

	// Never the raw frame (fail-closed): no result, no frame. The result
	// comes back later and goes out only if frames still go out composited
	// through the same processor and a pipeline; otherwise it is closed.
	const composite = (frame: FrameLike) => {
		// "composite" means the segmenter is ready, so it is held
		const proc = held.segmenter as BackgroundProcessor;
		busy.add(proc);
		const t0 = performance.now();
		const result = proc.process(frame, state.bg as CompositeMode);
		frame.close?.();
		const live = () =>
			frameAction(state) === "composite" &&
			held.segmenter === proc &&
			pipeline !== null;
		void result
			.finally(() => {
				busy.delete(proc);
				win.busyMs += performance.now() - t0;
				win.n++;
			})
			.then((out) => {
				if (!out) return;
				if (live()) emit(out);
				else out.close?.();
			})
			.catch(() => failNow("frames"));
	};

	const send = (frame: FrameLike) => {
		const action = frameAction(state);
		if (action === "drop" || !pipeline) return frame.close?.();
		if (action === "composite") return composite(frame);
		emit(frame);
	};

	const pump = async (res: SourceHandle) => {
		const reader = deps.makeProcessor(res.track).readable.getReader();
		const isHeld = () => held.camera === res || held.file === res;
		let rate = fpsInit(performance.now());
		Object.assign(win, freshWindow());
		videoSet("camera.fps", rate.fps);
		const due = createPacer(() => rate.fps);
		for (;;) {
			const { value, done } = await reader.read();
			const frame = value as FrameLike;
			const next = frameStep(done, isHeld());
			if (next === "fail") throw new Error("source ended");
			if (next === "end") return;
			if (next === "close") return frame.close?.();
			rate = adaptRate(rate, res.track, win);
			// A busy worker closes the frame before the pacer, so the cadence
			// is not used up and the first frame after it frees goes through.
			if (!workerBusy() && due(frame)) send(frame);
			else frame.close?.();
		}
	};

	return {
		toggle: (source) => {
			if (state.sel === source) return dispatch({ kind: "off" });
			if (source === "camera") return dispatch({ kind: "selectCamera" });
			dispatch({ kind: "selectFile", url: deps.defaultFileUrl });
		},
		pickFile: (url) => dispatch({ kind: "selectFile", url }),
		setBackground: (mode) => dispatch({ kind: "setBackground", mode }),
		leave: () => dispatch({ kind: "leave" }),
		requestKeyframe: (byViewer) => pipeline?.requestKeyframe(byViewer),
		congested: (variant) => pipeline?.congested(variant),
	};
}

export type VideoElementLike = {
	src: string;
	loop: boolean;
	muted: boolean;
	play: () => Promise<void>;
	pause: () => void;
	removeAttribute: (name: string) => void;
	load: () => void;
	captureStream: () => {
		getVideoTracks: () => TrackLike[];
		getTracks: () => TrackLike[];
	};
};

/** Plays `url` looped and muted (its audio is neither heard nor sent) and
 * hands over the captured video track. Stopping or failing unloads the
 * element and revokes a picked file's object URL. */
export async function playLoopedVideo(
	video: VideoElementLike,
	url: string,
	revoke: (url: string) => void,
): Promise<SourceHandle> {
	const unload = () => {
		video.pause();
		video.removeAttribute("src");
		video.load();
		if (url.startsWith("blob:")) revoke(url);
	};
	video.loop = true;
	video.muted = true;
	video.src = url;
	try {
		await video.play();
		const stream = video.captureStream();
		const track = stream.getVideoTracks()[0];
		if (!track) throw new Error("no video track");
		return {
			track,
			stop: () => {
				for (const t of stream.getTracks()) t.stop();
				unload();
			},
		};
	} catch (err) {
		unload();
		throw err;
	}
}
