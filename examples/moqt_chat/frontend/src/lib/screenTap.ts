// Optional per-frame trace taps for the e2e video checks: one entry per
// drawn screen-share / camera frame on window.__wiredScreenTap /
// __wiredCameraTap (run-screenshare-check.mjs, s13, s22, s32), one per
// encoded frame on __wiredVideoSendTap, and event counts on
// __wiredVideoCounters, and the direct links' counts on
// __wiredLinkTap. Unset in normal use -- the optional push is the
// whole overhead.
//
// Latency without a wire change: the frame's wire seq (u16) and variant ride
// the decoder input chunk's local timestamp (videoStamp), come back on the
// decoded VideoFrame (WebCodecs copies it; VP8 has no reordering), and are
// tapped with Date.now() at draw time; the e2e joins them with the send tap.

import type { LinkRow } from "./linkStats";
import type { ScreenVariant } from "./moqtScreenClient";

export type ScreenTapEvent = {
	senderId: string;
	width: number;
	height: number;
	/** performance.now() (the stall detector's clock). */
	t: number;
	seq: number;
	variant: ScreenVariant;
	/** Date.now(): the send tap's epoch. */
	wall: number;
};

export type VideoTrackName = "screen" | "camera";

export type VideoSendTapEvent = {
	track: VideoTrackName;
	variant: ScreenVariant;
	seq: number;
	/** Date.now() when the frame went into the encoder. */
	t: number;
};

type TappedFrame = {
	codedWidth?: number;
	codedHeight?: number;
	displayWidth?: number;
	displayHeight?: number;
	timestamp?: number;
};

/** One reading of one direct link (linkStats.ts). */
export type LinkTapEvent = {
	peer: string;
	/** Which connection: a peer can have several, one after the other. */
	link: number;
	/** Date.now(). */
	t: number;
	rows: LinkRow[];
};

type Taps = {
	__wiredLinkTap?: LinkTapEvent[];
	__wiredScreenTap?: ScreenTapEvent[];
	__wiredCameraTap?: ScreenTapEvent[];
	__wiredVideoSendTap?: VideoSendTapEvent[];
	__wiredVideoCounters?: Record<string, number>;
};
const taps = globalThis as Taps;

const LO_BIT = 0x10000;

/** The decoder chunk timestamp carrying a frame's wire seq and variant. */
export const videoStamp = (seq = 0, variant: ScreenVariant = "hi") =>
	seq + (variant === "lo" ? LO_BIT : 0);

/** videoStamp's inverse, read off a decoded VideoFrame's timestamp. */
export const stampOf = (
	timestamp = 0,
): { seq: number; variant: ScreenVariant } => ({
	seq: timestamp & 0xffff,
	variant: timestamp >= LO_BIT ? "lo" : "hi",
});

/** A failed receive stream's cause: the WebTransportError's
 * streamErrorCode (the hub's RESET_STREAM code; "null" when the browser
 * does not expose it), or "other" for a non-stream error. */
export const resetCode = (err: unknown): string =>
	typeof err === "object" && err !== null && "streamErrorCode" in err
		? String(err.streamErrorCode)
		: "other";

export function videoCount(key: string): void {
	const c = taps.__wiredVideoCounters;
	if (c) c[key] = (c[key] ?? 0) + 1;
}

/** A latest-value entry (e.g. the current bitrate) beside the counts. */
export function videoSet(key: string, value: number): void {
	const c = taps.__wiredVideoCounters;
	if (c) c[key] = value;
}

export function videoSendTap(e: VideoSendTapEvent): void {
	taps.__wiredVideoSendTap?.push(e);
}

// The visible size: a decoded frame's coded size can carry padding.
const tapEvent = (
	senderId: string,
	vf: TappedFrame,
	t: number,
): ScreenTapEvent => ({
	senderId,
	width: vf.displayWidth ?? vf.codedWidth ?? 0,
	height: vf.displayHeight ?? vf.codedHeight ?? 0,
	t,
	...stampOf(vf.timestamp),
	wall: Date.now(),
});

export function screenTap(
	senderId: string,
	vf: TappedFrame,
	t = performance.now(),
): void {
	taps.__wiredScreenTap?.push(tapEvent(senderId, vf, t));
}

/** The same per-frame trace for camera tiles (s22-camera.mjs). */
export function cameraTap(senderId: string, vf: TappedFrame, t: number): void {
	taps.__wiredCameraTap?.push(tapEvent(senderId, vf, t));
}

export function linkTap(e: LinkTapEvent): void {
	taps.__wiredLinkTap?.push(e);
}
