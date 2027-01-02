// Plays what the direct links bring: a peer's remote audio track goes into
// the Web Audio mix (behind a gate that is open only while the direct link
// is the chosen source), its video tracks become VideoFrames for the same
// drawing code the hub's decoded frames go to.

import type { Kind } from "./rtcSignal";
import { rmsLevel } from "./voiceQuality";

const FADE_S = 0.02;
const LEVEL_SAMPLES = 2048;

export type AudioHandle = {
	setOpen(open: boolean): void;
	/** rmsLevel (0..100) of what is playing. */
	level(): number;
	close(): void;
};

/** A remote audio track, silent until opened, into `dest` (the peer's gain
 * node). The gate fades, so a change of source does not click. Chrome
 * decodes a remote track for Web Audio only while an element plays it too,
 * hence the muted one; the packets of a track nobody plays are not counted
 * either (directLink.ts's audioPackets). */
export function attachRemoteAudio(
	ctx: AudioContext,
	dest: AudioNode,
	track: MediaStreamTrack,
	makeElement: () => HTMLAudioElement = () => new Audio(),
): AudioHandle {
	const stream = new MediaStream([track]);
	const element = makeElement();
	element.muted = true;
	element.srcObject = stream;
	element.play().catch(() => {}); // closed before it began
	const source = ctx.createMediaStreamSource(stream);
	const analyser = ctx.createAnalyser();
	analyser.fftSize = LEVEL_SAMPLES;
	const gate = ctx.createGain();
	gate.gain.value = 0;
	source.connect(analyser);
	source.connect(gate);
	gate.connect(dest);
	const scratch = new Float32Array(LEVEL_SAMPLES);
	let isOpen = false;
	return {
		setOpen: (open) => {
			isOpen = open;
			const { gain } = gate;
			const now = ctx.currentTime;
			gain.cancelScheduledValues(now);
			gain.setValueAtTime(gain.value, now);
			gain.linearRampToValueAtTime(open ? 1 : 0, now + FADE_S);
		},
		level: () => {
			if (!isOpen) return 0;
			analyser.getFloatTimeDomainData(scratch);
			return rmsLevel(scratch);
		},
		close: () => {
			source.disconnect();
			gate.disconnect();
			element.pause();
			element.srcObject = null;
		},
	};
}

/** MediaStreamTrackProcessor's shape. */
export type FrameSource = { readable: ReadableStream<VideoFrame> };

/* v8 ignore start -- browser-only */
// Where there is no MediaStreamTrackProcessor (Firefox): a <video> element
// plays the track, and each picture it presents is a frame.
function videoElementSource(track: MediaStreamTrack): FrameSource {
	const video = document.createElement("video");
	video.muted = true;
	video.srcObject = new MediaStream([track]);
	video.play().catch(() => {}); // cancelled before it began
	const nextFrame = (c: ReadableStreamDefaultController<VideoFrame>) =>
		new Promise<void>((resolve) => {
			video.requestVideoFrameCallback((now) => {
				if (video.srcObject)
					c.enqueue(
						new VideoFrame(video, { timestamp: Math.round(now * 1000) }),
					);
				resolve();
			});
		});
	// Polled: a track stopped on this side (the camera turned off) fires no
	// "ended".
	let watch: ReturnType<typeof setInterval> | undefined;
	const unload = () => {
		clearInterval(watch);
		video.pause();
		video.srcObject = null;
	};
	return {
		// Nothing is buffered: a slow reader gets the newest picture.
		readable: new ReadableStream<VideoFrame>(
			{
				start: (c) => {
					watch = setInterval(() => {
						if (track.readyState !== "ended") return;
						unload();
						c.close();
					}, 500);
				},
				pull: nextFrame,
				cancel: unload,
			},
			{ highWaterMark: 0 },
		),
	};
}

type ProcessorCtor = new (init: { track: MediaStreamTrack }) => FrameSource;

/** A video track's frames. */
export function videoFrameSource(track: MediaStreamTrack): FrameSource {
	const Ctor = (globalThis as { MediaStreamTrackProcessor?: ProcessorCtor })
		.MediaStreamTrackProcessor;
	return Ctor ? new Ctor({ track }) : videoElementSource(track);
}
/* v8 ignore stop */

/** Hands every frame to `onFrame`, which closes it. Returns the way to stop;
 * a frame on its way then is closed here. */
export function readFrames(
	source: FrameSource,
	onFrame: (frame: VideoFrame) => void,
): () => void {
	const reader = source.readable.getReader();
	let stopped = false;
	const loop = async () => {
		for (;;) {
			const { value, done } = await reader.read();
			if (done) return;
			if (stopped) value.close();
			else onFrame(value);
		}
	};
	loop().catch(() => {}); // the track failed: its frames just end
	return () => {
		stopped = true;
		reader.cancel().catch(() => {});
	};
}

export type DirectPlaybackDeps = {
	attachAudio(peer: string, track: MediaStreamTrack): AudioHandle;
	/** One direct video frame; the callee closes it. */
	onFrame(peer: string, kind: VideoKind, frame: VideoFrame): void;
	makeSource?(track: MediaStreamTrack): FrameSource;
};

export type VideoKind = Exclude<Kind, "audio">;

export type DirectPlayback = {
	/** A new connection to `peer`: its tracks replace the ones before. */
	attach(peer: string, tracks: Record<Kind, MediaStreamTrack>): void;
	setAudioOpen(peer: string, open: boolean): void;
	level(peer: string): number;
	detach(peer: string): void;
	close(): void;
};

export function createDirectPlayback({
	attachAudio,
	onFrame,
	makeSource = videoFrameSource,
}: DirectPlaybackDeps): DirectPlayback {
	type Playing = { audio: AudioHandle; stops: (() => void)[] };
	const peers = new Map<string, Playing>();

	const readVideo = (peer: string, kind: VideoKind, t: MediaStreamTrack) => {
		try {
			return readFrames(makeSource(t), (f) => onFrame(peer, kind, f));
		} catch {
			return () => {}; // no frames: this kind stays on the hub
		}
	};

	const detach = (peer: string) => {
		const p = peers.get(peer);
		peers.delete(peer);
		p?.audio.close();
		for (const stop of p?.stops ?? []) stop();
	};

	return {
		attach: (peer, tracks) => {
			detach(peer);
			peers.set(peer, {
				audio: attachAudio(peer, tracks.audio),
				stops: [
					readVideo(peer, "camera", tracks.camera),
					readVideo(peer, "screen", tracks.screen),
				],
			});
		},
		setAudioOpen: (peer, open) => peers.get(peer)?.audio.setOpen(open),
		level: (peer) => peers.get(peer)?.audio.level() ?? 0,
		detach,
		close: () => {
			for (const peer of [...peers.keys()]) detach(peer);
		},
	};
}
