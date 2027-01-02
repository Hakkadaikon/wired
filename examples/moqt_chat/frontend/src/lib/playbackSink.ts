// Renders decoded voice AudioData through Web Audio, one running playhead
// PER SENDER: a single shared playhead would serialize every speaker onto
// one timeline, so a room of 3 people talking at once would play their
// voices one after another instead of together, and each additional
// speaker would push everyone else's audio further into the future
// (audible, growing delay). Each sender gets its own playhead so
// concurrent speakers overlap in playback exactly as they do in real life,
// and each sender's own playhead still keeps their own frames back-to-back
// and gapless.

import { type AudioHandle, attachRemoteAudio } from "./directPlayback";
import { rmsLevel } from "./voiceQuality";
import { voiceTap } from "./voiceTap";

// A scheduled-but-unplayed backlog beyond this many seconds means playback
// has fallen behind real time badly enough that catching up audibly (by
// speeding up or padding) is worse than dropping the frame outright. Under
// this cap only deps.trim shortens the backlog, slowly, so a catch-up burst's
// leftover stands for seconds: 140 ms keeps it under the quality lamp's
// 150 ms play-lag threshold. 100 ms skipped 2-7 % of frames on a real
// 4-window call (2026-12-07).
const MAX_LAG_S = 0.14;
// rmsLevel (0..100) of a pause between words, -40 dBFS: far below the
// speaking indicator's threshold, which soft speech does not reach.
const QUIET_LEVEL_MAX = 1;
// The playhead accumulates via repeated float addition (N * 20ms frame
// duration), so a lag that is exactly at the cap in real seconds can land a
// ULP to either side of it; round to microseconds before comparing so the
// boundary follows the intended real-valued cap, not float drift.
const roundToMicros = (s: number) => Math.round(s * 1e6) / 1e6;

// Output mix: each sender's src -> that sender's GainNode (peer volume) ->
// one shared master GainNode -> destination. Both gains default to 1 (unity)
// until outputMixer/page.tsx's controls call setPeerGain/setMasterGain.
export type PlaybackSink = {
	play: (senderKey: string, frame: unknown) => void;
	setPeerGain: (senderKey: string, value: number) => void;
	setMasterGain: (value: number) => void;
	/** A direct link's audio track under the same volume controls, silent
	 * until opened. */
	attachTrack: (senderKey: string, track: MediaStreamTrack) => AudioHandle;
};

export type PlaybackSinkDeps = {
	// Fed the per-channel-averaged RMS level (rmsLevel.ts) of each played
	// frame's PCM, so a caller can drive the remote speaking indicator
	// (voiceQuality.ts's onLevel) without this sink knowing about it.
	onLevel?: (senderKey: string, level: number) => void;
	// Asked per frame that fits under the cap, with the backlog ahead of it in
	// ms: true drops the frame to shorten a standing delay
	// (JitterBufferManager.trim owns the policy).
	trim?: (senderKey: string, lagMs: number, quiet: boolean) => boolean;
};

export function createPlaybackSink(
	ctx: AudioContext,
	deps: PlaybackSinkDeps = {},
): PlaybackSink {
	const playheads = new Map<string, number>();
	const peerGains = new Map<string, GainNode>();
	let masterGain: GainNode | null = null;

	const getMasterGain = () => {
		if (!masterGain) {
			masterGain = ctx.createGain();
			masterGain.connect(ctx.destination);
		}
		return masterGain;
	};

	const tapSkipped = (senderKey: string) =>
		voiceTap({
			dir: "play",
			seq: -1,
			src: senderKey,
			t: performance.now(),
			skipped: true,
		});

	const getPeerGain = (senderKey: string) => {
		let node = peerGains.get(senderKey);
		if (!node) {
			node = ctx.createGain();
			node.connect(getMasterGain());
			peerGains.set(senderKey, node);
		}
		return node;
	};

	return {
		play: (senderKey, frame) => {
			const audio = frame as AudioData;
			const playhead = Math.max(playheads.get(senderKey) ?? 0, ctx.currentTime);
			const lagS = playhead - ctx.currentTime;
			// seconds, same units ctx.createBuffer's own .duration would report --
			// computed up front so the cap check can run before doing any of the
			// per-channel copy work below.
			const durationS = audio.numberOfFrames / audio.sampleRate;
			// Judge the cap on the backlog this frame's OWN duration would add:
			// 5 back-to-back 20ms frames sit exactly at the 100ms cap (still
			// fine), the 6th's duration would push the backlog to 120ms (skip).
			if (roundToMicros(lagS + durationS) > MAX_LAG_S) {
				// Too far behind real time to catch up gracefully: drop this frame
				// without moving the playhead, so the next arrival re-checks the
				// same (unmoved) backlog against currentTime instead of compounding it.
				audio.close();
				tapSkipped(senderKey);
				return;
			}
			const buf = ctx.createBuffer(
				audio.numberOfChannels,
				audio.numberOfFrames,
				audio.sampleRate,
			);
			let level = 0;
			for (let ch = 0; ch < audio.numberOfChannels; ch++) {
				const data = new Float32Array(audio.numberOfFrames);
				audio.copyTo(data, { planeIndex: ch, format: "f32-planar" });
				buf.copyToChannel(data, ch);
				// channel 0 alone is representative enough for a speaking indicator
				if (ch === 0) level = rmsLevel(data);
			}
			audio.close();
			deps.onLevel?.(senderKey, level);
			if (deps.trim?.(senderKey, lagS * 1000, level <= QUIET_LEVEL_MAX)) {
				tapSkipped(senderKey);
				return;
			}
			const src = ctx.createBufferSource();
			src.buffer = buf;
			src.connect(getPeerGain(senderKey));
			// seq doesn't survive decoding (AudioDecoder emits bare AudioData), so
			// this reports only the scheduling lag time series; lag is milliseconds.
			voiceTap({
				dir: "play",
				seq: -1,
				src: senderKey,
				t: performance.now(),
				lag: lagS * 1000,
			});
			src.start(playhead);
			playheads.set(senderKey, playhead + buf.duration);
		},
		setPeerGain: (senderKey, value) => {
			getPeerGain(senderKey).gain.value = value;
		},
		setMasterGain: (value) => {
			getMasterGain().gain.value = value;
		},
		attachTrack: (senderKey, track) =>
			attachRemoteAudio(ctx, getPeerGain(senderKey), track),
	};
}
