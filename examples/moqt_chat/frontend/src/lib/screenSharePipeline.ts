// Screen-share capture -> VP8 encode -> chunk -> send pipeline. Mirrors
// micPipeline.ts's shape exactly: getDisplayMedia and VideoEncoder are both
// injected so tests can supply fakes instead of real browser APIs, and
// sendGate.ts (not a new gate) serializes sends against the one long-lived
// stream moqtScreenClient.ts's sendVideoFrame writes to. A frame's pieces go
// out in one call, so the browser packs them into full packets.
//
// createSendGate's declared signature carries Uint8Array, but its body
// (sendGate.ts) never touches the payload's type -- it only forwards
// whatever `send` returns. sendVideoFrame takes a frame's ScreenChunks
// (not raw bytes, unlike sendVoiceFrame) plus their Group, so the gate is
// instantiated over a { chunks, group } item via an `as` cast at this one
// call site (gateFor) rather than widening sendGate.ts's own type for every
// other caller.
//
// Track switching (sendLoVideoFrame set): a second encoder makes the "lo"
// variant (screenLoSize, SCREEN_LO_BITRATE) from the same frames. Each
// variant has its own gate and send chain; one keyframe decision covers
// both, and each keyframe decision draws one Group from allocateGroup, so
// Group g of hi and lo start on the same captured frame. Every encode()
// records its frame's Group; each output takes the Group of the frame it
// came from (matched by timestamp, so a frame one encoder drops shifts
// nothing). Without sendLoVideoFrame nothing of this runs: one encoder, and
// sendVideoFrame gets no Group (the transport opens one per keyframe).

import {
	type Bitrate,
	bitrateCongested,
	bitrateInit,
	bitrateTick,
	bitrateWithMax,
} from "./bitrateControl";
import type { ScreenVariant } from "./moqtScreenClient";
import type { ScreenChunk } from "./moqtScreenWire";
import {
	type VideoTrackName,
	videoCount,
	videoSendTap,
	videoSet,
} from "./screenTap";
import { createSendGate } from "./sendGate";

// getDisplayMedia's width/height are IDEAL constraints, not a promise: a
// portrait window or a non-16:9 monitor is captured at its own size (a 4K
// screen is scaled down to fit 1080p, a 1080p one comes through as is).
// The encoder is configured to whatever size the frames actually have --
// configuring it to a fixed size would make VideoEncoder scale the frames
// into that shape without keeping their aspect, and the bitstream itself
// would then be the distorted one.
const CAPTURE_WIDTH = 1920;
const CAPTURE_HEIGHT = 1080;
// Encoder size until the first frame reports its own.
const DEFAULT_WIDTH = 1280;
const DEFAULT_HEIGHT = 720;
/** Screen capture frame rate (the camera adapts its own,
 * frameRateControl.ts). */
export const FRAME_RATE = 10;
const CODEC = "vp8";
const MAX_CHUNK_BYTES = 480;
// A keyframe lets a late-joining/reassembling receiver resync. Not longer:
// the hub drops and switches at a Group's start, so on a slow or lossy link
// longer Groups freeze the picture for longer.
const KEYFRAME_INTERVAL_MS = 2000;
// The requests of all viewers together get one keyframe per this time; an
// earlier request waits for it.
const VIEWER_KEYFRAME_MS = 1000;
// A request (NEW_GROUP_REQUEST) takes about this long to help: with the
// regular keyframe nearer than that, it is left to that one.
const REQUEST_MS = 500;
// Latest wins: once this many frames sit unencoded (encoder or send path
// not keeping up), a new frame is dropped instead of queued -- a queued
// backlog only adds delay the viewer can never get back.
const MAX_ENCODE_QUEUE = 2;
// The same rule for the send side: once more than this many encoded frames
// wait on the network (the link carries less than the encoder's bitrate --
// e.g. a full-screen share showing its own viewer turns every frame into
// full-screen motion), new frames are dropped before encode(), so the
// backlog, and the delay it adds, stays bounded.
const MAX_SEND_BACKLOG = 1;
// Bitrate scales with the pixel rate so 1080p text stays legible instead of
// being squeezed into 720p's budget: 0.12 bit per pixel per frame is
// 1.1 Mbps at 720p10 and 2.5 Mbps at 1080p10, clamped to [1, 4] Mbps.
const BITS_PER_PIXEL_FRAME = 0.12;
const MIN_BITRATE = 1_000_000;
const MAX_BITRATE = 4_000_000;
/** hi's bitrate band (screenBitrate's clamp), for the SSTS threshold. */
export const SCREEN_HI_MIN_BITRATE = MIN_BITRATE;
export const SCREEN_HI_MAX_BITRATE = MAX_BITRATE;

// The low-quality variant (track switching, moqtScreenClient.ts): at most
// 640 wide, a flat ~350 kbps -- inside the 300-400 kbps the hub's
// switching set treats as "lo" (SSTS threshold 400 kbps) -- same fps.
export const SCREEN_LO_MAX_WIDTH = 640;
export const SCREEN_LO_BITRATE = 350_000;

// Bitrate adaptation floors (bitrateControl.ts), the lowest a send reset
// cuts to. Full-size screen text: 250 kbps is 25 kbit a frame at 10 fps,
// where VP8 still keeps large UI text readable. A small picture (the
// camera, the screen's lo variant, both <= 640 wide): 150 kbps, the low end
// of what video calls send for a recognizable face.
const SCREEN_MIN_BITRATE = 250_000;
const SMALL_MIN_BITRATE = 150_000;

const even = (n: number) => Math.max(2, n - (n % 2));

/** The lo variant's encoded size for a capture of width x height: width
 * scaled down to SCREEN_LO_MAX_WIDTH keeping the aspect, both even. */
export function screenLoSize(
	width: number,
	height: number,
): { width: number; height: number } {
	const scale = Math.min(1, SCREEN_LO_MAX_WIDTH / width);
	return {
		width: even(Math.round(width * scale)),
		height: even(Math.round(height * scale)),
	};
}

export function screenBitrate(
	width: number,
	height: number,
	fps = FRAME_RATE,
): number {
	const wanted = Math.round(width * height * fps * BITS_PER_PIXEL_FRAME);
	return Math.min(MAX_BITRATE, Math.max(MIN_BITRATE, wanted));
}

type EncodedChunk = {
	byteLength: number;
	type: string;
	/** The input frame's timestamp (EncodedVideoChunk.timestamp). */
	timestamp?: number;
	copyTo: (dst: Uint8Array) => void;
};

type MediaStreamTrackLike = {
	stop: () => void;
	addEventListener: (type: "ended", cb: () => void) => void;
	// "detail" tells the browser's encoder this is text/UI, not motion video
	// (MediaStreamTrack.contentHint).
	contentHint?: string;
	getSettings?: () => { width?: number; height?: number };
};

export type ScreenSharePipelineDeps = {
	getDisplayMedia: (constraints: {
		video: { width: number; height: number; frameRate: number };
		audio: boolean;
	}) => Promise<{ getVideoTracks: () => MediaStreamTrackLike[] }>;
	VideoEncoderCtor: new (init: {
		output: (chunk: EncodedChunk, metadata: unknown) => void;
		error: (err: unknown) => void;
	}) => {
		configure: (config: unknown) => void;
		encode: (frame: unknown, opts?: { keyFrame: boolean }) => void;
		close: () => void;
		encodeQueueSize?: number;
	};
	/** Sends one frame's pieces together. `group` is set only with
	 * sendLoVideoFrame (the variants' aligned Group); without it the
	 * transport opens a Group per keyframe itself. */
	sendVideoFrame: (
		chunks: ScreenChunk[],
		group?: bigint,
	) => void | Promise<void>;
	/** Present: also encode the low-quality variant from the same frames
	 * (track switching). Each encoded frame of either variant then carries
	 * the Group its encode() call was made in. */
	sendLoVideoFrame?: (
		chunks: ScreenChunk[],
		group: bigint,
	) => void | Promise<void>;
	/** The Group counter both variants share (MoqtScreenClient.allocateGroup):
	 * called once per keyframe decision. A local counter from 0 without it. */
	allocateGroup?: () => bigint;
	/** Whether the lo encoder runs (default always): false while the lo
	 * track is not published (MoqtScreenClient.loPublished), so a refused lo
	 * PUBLISH costs no second encode. Turning on forces a keyframe, so lo's
	 * first Group starts aligned with hi's. */
	loActive?: () => boolean;
	/** Whether anyone is served by the hub (default always): while false
	 * nothing is encoded, and the first frame after it is a keyframe. */
	hubActive?: () => boolean;
	/** The captured track's contentHint (default "detail", text/UI; the
	 * camera passes "motion"). When given it also goes to the encoder's
	 * config, since pushed frames (the camera) have no captured track. */
	contentHint?: string;
	/** Which track the e2e taps name (default "screen"). */
	track?: VideoTrackName;
	onError?: (err: unknown) => void;
	onEncodeError?: (err: unknown) => void;
};

export type ScreenFrameLike = {
	close?: () => void;
	codedWidth?: number;
	codedHeight?: number;
	displayWidth?: number;
	displayHeight?: number;
	/** VideoFrame.timestamp: matches each encoder output to its frame. */
	timestamp?: number;
};

export type ScreenSharePipeline = {
	stop: () => void;
	stopped: boolean;
	/** Feeds one captured video frame to the encoder. Exposed so tests can
	 * drive frames without a real MediaStreamTrackProcessor; production
	 * wiring (Task 7) reads frames off the track the same way micPipeline.ts
	 * reads audio frames off its processor. True when the frame was dropped
	 * because an encoder or the send path is backed up. */
	pushFrame: (frame: ScreenFrameLike) => boolean;
	/** Makes the next pushed frame a keyframe regardless of the cadence --
	 * for when the send stream was reopened and the receiver needs to
	 * resync (moqtScreenClient.ts's onStreamReset). `byViewer`: a viewer
	 * asked (onNewGroupRequest), so not within VIEWER_KEYFRAME_MS of the
	 * last keyframe. */
	requestKeyframe: (byViewer?: boolean) => void;
	/** The uplink does not carry `variant`: cuts its bitrate, as a rejected
	 * send does (moqtScreenClient.ts's onUplinkFull). */
	congested: (variant: ScreenVariant) => void;
};

function splitIntoChunks(bytes: Uint8Array): Uint8Array[] {
	const pieces: Uint8Array[] = [];
	for (let off = 0; off < bytes.length; off += MAX_CHUNK_BYTES) {
		pieces.push(bytes.slice(off, off + MAX_CHUNK_BYTES));
	}
	return pieces.length > 0 ? pieces : [bytes];
}

function toScreenChunks(
	seq: number,
	isKeyframe: boolean,
	buffer: Uint8Array,
	width: number,
	height: number,
): ScreenChunk[] {
	const pieces = splitIntoChunks(buffer);
	return pieces.map((data, idx) => ({
		seq,
		idx,
		count: pieces.length,
		keyframe: isKeyframe,
		timestampUs: 0,
		data,
		...(isKeyframe && idx === 0 ? { width, height, codec: CODEC } : {}),
	}));
}

type SendItem = { chunks: ScreenChunk[]; group?: bigint };

type Encoder = InstanceType<ScreenSharePipelineDeps["VideoEncoderCtor"]>;

/** One encoder and its send path: the hi (as captured) or lo variant. */
type Lane = {
	encoder: Encoder;
	variant: "hi" | "lo";
	size: (w: number, h: number) => { width: number; height: number };
	// The max bitrate at a size; the encoder runs at rate.target <= it.
	bitrate: (w: number, h: number) => number;
	rate: Bitrate;
	// The size the encoder is configured to (stamped on its keyframes).
	width: number;
	height: number;
	seq: number;
	// Serializes this lane's frames (see onOutput's doc below).
	sendChain: Promise<void>;
	// Encoded frames of this lane not fully sent yet.
	unsent: number;
	gatedSend: (item: SendItem) => Promise<void>;
	// Every frame handed to encode(), in order, until its output arrives:
	// its Group (variants only) and when it went in (the e2e send tap).
	inFlight: { timestamp?: number; group: bigint; at: number }[];
	// Variants only: the last Group a keyframe opened.
	keyedGroup?: bigint;
};

// The in-flight frame an encoder output came from: the oldest one with its
// timestamp (entries before it are frames the encoder dropped); none left,
// no Group and now.
function takeEntry(
	lane: Lane,
	timestamp: number | undefined,
): { group?: bigint; at: number } {
	for (;;) {
		const entry = lane.inFlight.shift();
		if (!entry) return { at: Date.now() };
		if (
			timestamp === undefined ||
			entry.timestamp === undefined ||
			entry.timestamp === timestamp
		)
			return entry;
	}
}

// `onFail`: a send rejected -- the transport reset its stream (write
// timeout or error, moqtScreenClient.ts).
function gateFor(
	send: (chunks: ScreenChunk[], group?: bigint) => void | Promise<void>,
	onFail: () => void,
) {
	const forward = (item: SendItem) =>
		item.group === undefined
			? send(item.chunks)
			: send(item.chunks, item.group);
	return createSendGate(
		forward as unknown as (bytes: Uint8Array) => void | Promise<void>,
		onFail,
	) as unknown as (item: SendItem) => Promise<void>;
}

export async function startScreenSharePipeline(
	deps: ScreenSharePipelineDeps,
): Promise<ScreenSharePipeline> {
	let media: { getVideoTracks: () => MediaStreamTrackLike[] };
	try {
		media = await deps.getDisplayMedia({
			video: {
				width: CAPTURE_WIDTH,
				height: CAPTURE_HEIGHT,
				frameRate: FRAME_RATE,
			},
			audio: false,
		});
	} catch (err) {
		deps.onError?.(err);
		throw err;
	}
	const track = media.getVideoTracks()[0];
	if (track) track.contentHint = deps.contentHint ?? "detail";
	const settings = track?.getSettings?.() ?? {};
	let width = settings.width ?? DEFAULT_WIDTH;
	let height = settings.height ?? DEFAULT_HEIGHT;

	const variants = deps.sendLoVideoFrame !== undefined;
	const trackName = deps.track ?? "screen";
	let localGroup = 0n;
	const allocateGroup = deps.allocateGroup ?? (() => localGroup++);
	// Variants only: the Group the next encoded frame belongs to.
	let currentGroup = 0n;
	let lastKeyframeAt = -Infinity;
	let viewerAsked = false; // since the last keyframe
	const keyframeDue = (age: number) =>
		age >= KEYFRAME_INTERVAL_MS ||
		(viewerAsked &&
			age >= VIEWER_KEYFRAME_MS &&
			age < KEYFRAME_INTERVAL_MS - REQUEST_MS);
	let loWasActive = false;
	let wasActive = true;
	const paused = () => {
		const active = deps.hubActive?.() ?? true;
		if (active && !wasActive) lastKeyframeAt = -Infinity;
		wasActive = active;
		return !active;
	};
	// The lanes fed this frame: hi always, lo while loActive() holds.
	const activeLanes = (): Lane[] => {
		const loOn = variants && (deps.loActive?.() ?? true);
		if (loOn && !loWasActive) lastKeyframeAt = -Infinity;
		loWasActive = loOn;
		return loOn ? lanes : lanes.slice(0, 1);
	};

	const configure = (lane: Lane) => {
		const size = lane.size(width, height);
		lane.width = size.width;
		lane.height = size.height;
		lane.rate = bitrateWithMax(lane.rate, lane.bitrate(width, height));
		lane.encoder.configure({
			codec: CODEC,
			width: size.width,
			height: size.height,
			bitrate: lane.rate.target,
			latencyMode: "realtime",
			...(deps.contentHint && { contentHint: deps.contentHint }),
		});
	};

	// A frame of a new size (the shared window was resized, or the first
	// frame differs from the track's advertised settings) re-configures the
	// encoders and forces a keyframe, since only a keyframe carries the size
	// the receiver decodes against.
	const followFrameSize = (frame: ScreenFrameLike) => {
		// The visible size: a decoded video's coded size can carry padding rows.
		const fw = frame.displayWidth ?? frame.codedWidth;
		const fh = frame.displayHeight ?? frame.codedHeight;
		if (!fw || !fh || (fw === width && fh === height)) return;
		width = fw;
		height = fh;
		lanes.forEach(configure);
		lastKeyframeAt = -Infinity;
	};

	// A new bitrate target: configure() again at the same size. Only a size
	// change forces a keyframe (followFrameSize); WebCodecs applies a new
	// config to the frames encoded after it. shortcut: whether Chrome's VP8
	// encoder emits a keyframe on a rate-only reconfigure is not measured;
	// if it does, count key outputs and defer the rate to the next keyframe.
	const adapt = (lane: Lane, next: Bitrate) => {
		const changed = next.target !== lane.rate.target;
		lane.rate = next;
		if (!changed || pipeline.stopped) return;
		configure(lane);
		videoSet(`${trackName}.bitrate.${lane.variant}`, next.target);
	};

	const backedUp = (lane: Lane) =>
		(lane.encoder.encodeQueueSize ?? 0) > MAX_ENCODE_QUEUE ||
		lane.unsent > MAX_SEND_BACKLOG;

	const lanes: Lane[] = [];
	const pipeline: ScreenSharePipeline = {
		stopped: false,
		stop: () => {
			pipeline.stopped = true;
			track?.stop();
			for (const lane of lanes) lane.encoder.close();
		},
		requestKeyframe: (byViewer = false) => {
			videoCount(`${trackName}.keyframe${byViewer ? "Asked" : "Requested"}`);
			if (byViewer) viewerAsked = true;
			else lastKeyframeAt = -Infinity;
		},
		congested: (variant) => {
			const lane = lanes.find((l) => l.variant === variant);
			if (lane) adapt(lane, bitrateCongested(lane.rate, performance.now()));
		},
		pushFrame: (frame) => {
			if (pipeline.stopped) return false;
			if (paused()) {
				frame.close?.();
				return false;
			}
			const now = performance.now();
			for (const lane of lanes) adapt(lane, bitrateTick(lane.rate, now));
			const fed = activeLanes();
			// Latest wins, for every variant at once: a frame one encoder cannot
			// take is dropped for both, so they stay frame-aligned.
			if (fed.some(backedUp)) {
				frame.close?.();
				return true;
			}
			followFrameSize(frame);
			const forceKeyframe = keyframeDue(now - lastKeyframeAt);
			if (forceKeyframe) {
				lastKeyframeAt = now;
				viewerAsked = false;
				videoCount(`${trackName}.keyframe`);
			}
			// One keyframe decision for every variant, and with variants one new
			// Group: Group g of hi and lo both open on this very frame.
			if (variants && forceKeyframe) currentGroup = allocateGroup();
			for (const lane of fed) {
				lane.inFlight.push({
					timestamp: frame.timestamp,
					group: currentGroup,
					at: Date.now(), // the taps' epoch, shared by both ends
				});
				lane.encoder.encode(frame, { keyFrame: forceKeyframe });
			}
			frame.close?.();
			return false;
		},
	};

	// Sends one encoder output of `lane`, cut into <=480-byte Objects.
	const onOutput = (lane: Lane, chunk: EncodedChunk) => {
		if (pipeline.stopped) return;
		const buffer = new Uint8Array(chunk.byteLength);
		chunk.copyTo(buffer);
		const isKey = chunk.type === "key";
		const entry = takeEntry(lane, chunk.timestamp);
		let group: bigint | undefined;
		if (variants) {
			group = entry.group ?? lane.keyedGroup ?? currentGroup;
			if (isKey) lane.keyedGroup = group;
			// This Group's keyframe never came out of this encoder (dropped): its
			// stream would open on a delta no receiver can decode, so the delta
			// is not sent and the next frame starts a fresh Group.
			else if (group !== lane.keyedGroup) {
				pipeline.requestKeyframe();
				return;
			}
		}
		// ponytail: the size stamped here is the CURRENT encoder size; a
		// resize between encode() and this output() would stamp the new size
		// on the old frame. The keyframe forced by the resize follows right
		// behind, so the receiver resyncs within one frame either way.
		videoSendTap({
			track: trackName,
			variant: lane.variant,
			seq: lane.seq & 0xffff, // the wire's u16 (putU16), so taps join after a wrap
			t: entry.at,
		});
		const chunks = toScreenChunks(
			lane.seq++,
			isKey,
			buffer,
			lane.width,
			lane.height,
		);
		// Chained, NOT fire-and-forget: output() can fire again before the
		// prior frame's send has finished (real encode() is async), and
		// sendGate's latest-wins coalescing (right for standalone voice frames)
		// would then drop a frame later deltas build on. .catch keeps one
		// frame's rejection from wedging the chain.
		lane.unsent++;
		lane.sendChain = lane.sendChain
			.then(() => {
				if (pipeline.stopped) return; // the transport may carry a new share
				return lane.gatedSend({ chunks, group });
			})
			.catch(() => {})
			.finally(() => lane.unsent--);
	};

	const makeLane = (
		variant: Lane["variant"],
		send: (chunks: ScreenChunk[], group?: bigint) => void | Promise<void>,
		size: Lane["size"],
		bitrate: Lane["bitrate"],
		floor: number,
	): Lane => {
		const lane = {
			variant,
			size,
			bitrate,
			rate: bitrateInit(bitrate(width, height), floor),
			width,
			height,
			seq: 0,
			unsent: 0,
			sendChain: Promise.resolve(),
			gatedSend: gateFor(send, () => pipeline.congested(variant)),
			inFlight: [],
		} as unknown as Lane;
		lane.encoder = new deps.VideoEncoderCtor({
			output: (chunk) => onOutput(lane, chunk),
			error: (err) => {
				deps.onEncodeError?.(err);
			},
		});
		configure(lane);
		return lane;
	};

	lanes.push(
		makeLane(
			"hi",
			deps.sendVideoFrame,
			(w, h) => ({ width: w, height: h }),
			screenBitrate,
			trackName === "camera" ? SMALL_MIN_BITRATE : SCREEN_MIN_BITRATE,
		),
	);
	if (deps.sendLoVideoFrame) {
		const sendLo = deps.sendLoVideoFrame;
		lanes.push(
			makeLane(
				"lo",
				(chunks, group) => sendLo(chunks, group ?? 0n),
				screenLoSize,
				() => SCREEN_LO_BITRATE,
				SMALL_MIN_BITRATE,
			),
		);
	}

	track?.addEventListener("ended", () => {
		pipeline.stop();
	});

	return pipeline;
}
