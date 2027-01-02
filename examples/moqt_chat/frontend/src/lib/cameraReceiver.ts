// Receive side of the camera tracks: one decoder per sender
// (screenReceivePipeline.ts), a tile per sender while its frames arrive, and
// stall removal -- kept apart from the screen tiles' own maps so the two
// never share a decoder.
// A sender that turns the camera off withdraws its namespace (forget); a
// sender that vanishes without that stalls and is forgotten by tick().

import {
	createScreenReceivePipeline,
	type ScreenFrameInput,
	type ScreenReceivePipelineDeps,
} from "./screenReceivePipeline";
import { cameraTap } from "./screenTap";
import {
	createStallDetector,
	SCREEN_STALL_MS,
	type StallDetector,
} from "./stallDetector";

type DecodedFrame = {
	close?: () => void;
	codedWidth?: number;
	codedHeight?: number;
	displayWidth?: number;
	displayHeight?: number;
	timestamp?: number;
};

export type CameraReceiverDeps = Pick<
	ScreenReceivePipelineDeps,
	"VideoDecoderCtor" | "EncodedVideoChunkCtor" | "onNeedKeyframe"
> & {
	draw: (senderId: string, frame: DecodedFrame) => void;
	addTile: (senderId: string) => void;
	removeTile: (senderId: string) => void;
	onError: (msg: string) => void;
	/** False: a decoded frame is not shown, the sender's picture comes from
	 * a direct link (show). Decoding goes on, so it can be back at once. */
	isShown?: (senderId: string) => boolean;
	now: () => number;
};

export type CameraReceiver = {
	onFrame: (senderId: string, frame: ScreenFrameInput) => void;
	/** Shows a frame that came over a direct link, then closes it. */
	show: (senderId: string, frame: unknown) => void;
	/** Forgets every sender whose frames stalled. */
	tick: (now: number) => void;
	/** Drops a sender's tile and decoder. */
	forget: (senderId: string) => void;
};

const DECODE_FAILED = "a peer's camera could not be decoded";
const DRAW_FAILED = "a peer's camera could not be shown";

export function createCameraReceiver(deps: CameraReceiverDeps): CameraReceiver {
	const stalls = new Map<string, StallDetector>();

	const show = (senderId: string, frame: unknown) => {
		const vf = frame as DecodedFrame;
		try {
			const now = deps.now();
			deps.addTile(senderId);
			deps.draw(senderId, vf);
			if (!stalls.has(senderId))
				stalls.set(senderId, createStallDetector(SCREEN_STALL_MS));
			stalls.get(senderId)?.frame(now);
			cameraTap(senderId, vf, now);
		} catch {
			// runs in the decoder's output callback: onFrame's catch is long gone
			deps.onError(DRAW_FAILED);
		} finally {
			vf.close?.();
		}
	};

	const pipeline = createScreenReceivePipeline({
		VideoDecoderCtor: deps.VideoDecoderCtor,
		EncodedVideoChunkCtor: deps.EncodedVideoChunkCtor,
		onFrame: (senderId, frame) => {
			if (deps.isShown?.(senderId) ?? true) show(senderId, frame);
			else (frame as DecodedFrame).close?.();
		},
		onDecodeError: () => deps.onError(DECODE_FAILED),
		onNeedKeyframe: deps.onNeedKeyframe,
	});

	const forget = (senderId: string) => {
		stalls.delete(senderId);
		pipeline.closeSender(senderId);
		deps.removeTile(senderId);
	};

	return {
		onFrame: (senderId, frame) => {
			try {
				pipeline.handleFrame(senderId, frame);
			} catch {
				// a bad camera stream must never break chat, voice or screen
				deps.onError(DECODE_FAILED);
			}
		},
		show,
		tick: (now) => {
			for (const [id, d] of stalls) if (d.isStalled(now)) forget(id);
		},
		forget,
	};
}
