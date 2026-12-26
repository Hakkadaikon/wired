// The screen share's receive side between MoqtScreenClient, the decoder and
// the page.
import type {
	MoqtScreenCallbacks,
	MoqtScreenClient,
	ScreenVariant,
} from "@/lib/moqtScreenClient";
import {
	type ScreenChunk,
	screenFrameReassemblerInit,
	screenFrameReassemblerPush,
} from "@/lib/moqtScreenWire";
import type { ScreenReceivePipeline } from "@/lib/screenReceivePipeline";
import type { ScreenSharePipeline } from "@/lib/screenSharePipeline";
import { screenTap } from "@/lib/screenTap";
import type { DrawableFrame } from "@/lib/screenTileSize";
import {
	createStallDetector,
	SCREEN_STALL_MS,
	type StallDetector,
} from "@/lib/stallDetector";
import { type MoqtChatState, useMoqtChatStore } from "@/stores/moqtChatStore";

// A remote tile's HI/LO badge: a keyframe is where a switch lands, so the
// label follows keyframes -- only with track switching on (sessions
// against an extension-less hub have one variant and show no badge).
export function noteScreenTileVariant(
	store: Pick<MoqtChatState, "setScreenTileVariant">,
	switching: boolean,
	participantId: string,
	keyframe: boolean,
	variant: ScreenVariant,
): void {
	if (switching && keyframe) store.setScreenTileVariant(participantId, variant);
}

// Draws a decoded remote screen frame and feeds its sender's stall detector.
export function screenFrameSink(
	stalls: Map<string, StallDetector>,
	drawScreenFrame: (key: string, frame: DrawableFrame) => void,
): (senderKey: string, frame: unknown) => void {
	return (senderKey, frame) => {
		const vf = frame as CanvasImageSource & {
			close?: () => void;
			timestamp?: number;
		};
		try {
			drawScreenFrame(senderKey, vf);
			let stall = stalls.get(senderKey);
			if (!stall) {
				stall = createStallDetector(SCREEN_STALL_MS);
				stalls.set(senderKey, stall);
			}
			stall.frame(performance.now());
			screenTap(senderKey, vf);
		} finally {
			vf.close?.();
		}
	};
}

type ScreenChunkRefs = {
	screenReassemblers: {
		current: Map<string, ReturnType<typeof screenFrameReassemblerInit>>;
	};
	screenKeyframeMeta: {
		current: Map<string, { width?: number; height?: number; codec?: string }>;
	};
	screen: { current: MoqtScreenClient | null };
	screenReceive: { current: ScreenReceivePipeline | null };
};

// A remote screen chunk into its sender+variant reassembler, a whole frame
// on to the decoder. Outside useMoqtChat, which is at its Halstead cap.
export function screenChunkSink(refs: ScreenChunkRefs) {
	const screenReassemblersRef = refs.screenReassemblers;
	const screenKeyframeMetaRef = refs.screenKeyframeMeta;
	const screenRef = refs.screen;
	const screenReceiveRef = refs.screenReceive;
	return (
		participantId: string,
		chunk: ScreenChunk,
		variant: ScreenVariant,
	) => {
		try {
			const key = `${participantId}/${variant}`;
			let reassembler = screenReassemblersRef.current.get(key);
			if (!reassembler) {
				reassembler = screenFrameReassemblerInit();
				screenReassemblersRef.current.set(key, reassembler);
			}
			if (chunk.keyframe && chunk.idx === 0) {
				screenKeyframeMetaRef.current.set(key, {
					width: chunk.width,
					height: chunk.height,
					codec: chunk.codec,
				});
			}
			const frameBytes = screenFrameReassemblerPush(reassembler, chunk);
			if (!frameBytes) return;
			useMoqtChatStore.getState().addScreenTile(participantId);
			const switching = screenRef.current?.variantsEnabled ?? false;
			noteScreenTileVariant(
				useMoqtChatStore.getState(),
				switching,
				participantId,
				chunk.keyframe,
				variant,
			);
			const meta = screenKeyframeMetaRef.current.get(key);
			screenReceiveRef.current?.handleFrame(participantId, {
				data: frameBytes,
				seq: chunk.seq,
				variant,
				keyframe: chunk.keyframe,
				width: meta?.width,
				height: meta?.height,
				codec: meta?.codec,
			});
		} catch {
			// A malformed/incoming screen stream must never break chat or
			// voice, which share this same onUnknownUniStream callback.
			// A fixed text: the raw error can carry wire-derived data
			// (e.g. the peer's codec string in a configure() throw) and
			// would vary per chunk, flooding the notification history.
			useMoqtChatStore
				.getState()
				.setScreenShareError("Screen share receive failed");
		}
	};
}

/** The screen client's callbacks: the running share's keyframes, and the
 * peers' chunks into screenChunkSink. */
export function screenClientCallbacks(
	refs: ScreenChunkRefs & {
		screenShare: { current: ScreenSharePipeline | null };
	},
): MoqtScreenCallbacks {
	return {
		// The send stream was reopened: the receiver's reassembler and decoder
		// can only resync on a keyframe.
		onStreamReset: () => refs.screenShare.current?.requestKeyframe(),
		onNewGroupRequest: () => refs.screenShare.current?.requestKeyframe(true),
		onUplinkFull: (variant) => refs.screenShare.current?.congested(variant),
		onScreenChunk: screenChunkSink(refs),
	};
}

/** The screen receive pipeline's callbacks: a decoded frame to its tile, a
 * decode error to the store, a broken picture to its sender. */
export function screenReceiveCallbacks(
	screen: ScreenChunkRefs["screen"],
	...sink: Parameters<typeof screenFrameSink>
) {
	return {
		onFrame: screenFrameSink(...sink),
		onDecodeError: () =>
			useMoqtChatStore
				.getState()
				.setScreenShareError("A peer's screen share could not be decoded"),
		onNeedKeyframe: (id: string) => screen.current?.requestNewGroup(id),
	};
}
