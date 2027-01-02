"use client";

// The camera track for useMoqtChat: per session, a MoqtScreenClient on
// CAMERA_TRACK, its receive side (cameraReceiver.ts -> camera tiles) and
// the send-side source controller (videoSourceController.ts) wired to real
// browser APIs -- the default camera, a looped muted <video> for the mp4,
// a worker (background.worker.ts) for the background, and the
// screen-share encoder pipeline. Assets come from the app's own base path
// (next.config.ts), the same way noiseSuppressor's worklet does. A failure
// of our own source stays in the store's video error, never in chat, voice
// or screen sharing; a peer's undecodable camera only goes to the console.

import { useCallback, useRef } from "react";
import { createCameraReceiver } from "@/lib/cameraReceiver";
import type { MoqtChatClient } from "@/lib/moqtClient";
import { CAMERA_TRACK, MoqtScreenClient } from "@/lib/moqtScreenClient";
import type { SubgroupHeader } from "@/lib/moqtWire";
import { startScreenSharePipeline } from "@/lib/screenSharePipeline";
import { type DrawableFrame, drawFrameInto } from "@/lib/screenTileSize";
import { CANDIDATE_PARTICIPANT_IDS } from "@/lib/trackAlias";
import {
	CAMERA_LOST_TEXT,
	dropCapture,
	reattachCapture,
} from "@/lib/videoHandover";
import {
	createVideoSourceController,
	playLoopedVideo,
	type VideoElementLike,
	type VideoSourceController,
	type VideoSourceDeps,
} from "@/lib/videoSourceController";
import type { BackgroundMode } from "@/lib/videoSourceMachine";
import {
	createWorkerBackgroundProcessor,
	type WorkerLike,
} from "@/lib/workerBackgroundProcessor";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { direct, type VideoSink } from "./directSession";

const BASE_PATH = process.env.NEXT_PUBLIC_BASE_PATH ?? "";

/* v8 ignore start -- browser-only (Worker): e2e s35/s22-camera run it */
function loadBrowserBackground(onFail: () => void) {
	// Classic, not module: Turbopack's worker bootstrap loads its chunks
	// with importScripts, which a module worker does not have.
	const worker = new Worker(
		new URL("../lib/background.worker.ts", import.meta.url),
	);
	return createWorkerBackgroundProcessor(
		worker as unknown as WorkerLike,
		{ basePath: BASE_PATH, imageUrl: `${BASE_PATH}/backgrounds/default.jpg` },
		onFail,
	);
}
/* v8 ignore stop */

/** One session's camera track, as useMoqtChat drives it. */
export type CameraSession = {
	/** Reads an incoming camera-track uni stream (uniStreamRoute.ts). */
	handleIncomingStream(
		header: SubgroupHeader,
		firstChunk: Uint8Array,
		reader: ReadableStreamDefaultReader<Uint8Array>,
	): void;
	subscribe(id: string): Promise<void>;
	/** Where a peer's camera frames from a direct link go. */
	sink: VideoSink;
	/** A peer's camera went away: its tile and its subscription state. */
	forget(id: string): void;
	tick(now: number): void;
	source: VideoSourceController;
	leave(): void;
	/** A new session (every connect() but Leave keeps the camera, see
	 * videoHandover.ts): a fresh track client and receiver on `chat`; the
	 * source and its encoder keep running and now send to it. */
	rejoin(chat: MoqtChatClient): void;
	/** A transport switch (transportSwitch.ts): the same client and receiver
	 * move to `chat`, so the decoders go on without a keyframe wait. */
	rebind(chat: MoqtChatClient): void;
	/** Once the new session is up: PUBLISH a running camera there, unless
	 * `live` turned false meanwhile (videoHandover.ts). */
	reattach(live?: () => boolean): Promise<void>;
	/** No session will take the camera: stop it with a warning. */
	drop(): void;
};

function startPipeline(
	client: () => MoqtScreenClient,
	onEncodeError: () => void,
) {
	// The frames come from the controller (pushFrame), not a capture.
	return startScreenSharePipeline({
		getDisplayMedia: async () => ({ getVideoTracks: () => [] }),
		VideoEncoderCtor: VideoEncoder as never,
		sendVideoFrame: (chunks) => client().sendVideoFrame(chunks),
		contentHint: "motion",
		track: "camera",
		hubActive: () => direct.hubActive("camera"),
		onEncodeError,
	});
}

function createSource(
	client: () => MoqtScreenClient,
	canvases: Map<string, HTMLCanvasElement>,
	makeProcessor: VideoSourceDeps["makeProcessor"],
	published: (on: boolean) => void,
): VideoSourceController {
	return createVideoSourceController({
		getUserMedia: (c) => navigator.mediaDevices.getUserMedia(c),
		playFile: (url) =>
			playLoopedVideo(
				document.createElement("video") as unknown as VideoElementLike,
				url,
				(u) => URL.revokeObjectURL(u),
			),
		defaultFileUrl: `${BASE_PATH}/videos/sample.mp4`,
		makeProcessor,
		loadBackground: loadBrowserBackground,
		startPipeline: (onError) => startPipeline(client, onError),
		publish: async () => {
			await client().publishScreenTrack();
			published(true);
		},
		unpublish: () => {
			published(false);
			client().close();
			direct.endVideo("camera");
		},
		drawPreview: (frame) =>
			drawFrameInto(canvases, "own", frame as DrawableFrame),
		onFrame: (frame) => direct.pushVideo("camera", frame),
		onChange: (view) => useMoqtChatStore.getState().setVideo(view),
	});
}

function createCameraSession(
	chat: MoqtChatClient,
	canvases: Map<string, HTMLCanvasElement>,
	makeProcessor: VideoSourceDeps["makeProcessor"],
): CameraSession {
	const store = useMoqtChatStore.getState;
	store().setVideo({ source: "off", background: "none", error: null });
	// Per session: the receiver (its tiles) and the track's client.
	const attach = (c: MoqtChatClient) => {
		const receive = createCameraReceiver({
			VideoDecoderCtor: VideoDecoder as never,
			EncodedVideoChunkCtor: EncodedVideoChunk as never,
			draw: (id, frame) => drawFrameInto(canvases, id, frame as DrawableFrame),
			addTile: (id) => store().addCameraTile(id),
			removeTile: (id) => store().removeCameraTile(id),
			onError: (msg) => console.warn(msg),
			isShown: (id) => direct.takeHubVideo(id, "camera"),
			onNeedKeyframe: (id) => client.requestNewGroup(id),
			now: () => performance.now(),
		});
		const client = new MoqtScreenClient(
			c,
			{
				onStreamReset: () => source.requestKeyframe(),
				onUplinkFull: (variant) => source.congested(variant),
				onNewGroupRequest: () => source.requestKeyframe(true),
				onScreenFrame: receive.onFrame,
			},
			CAMERA_TRACK,
		);
		return { receive, client };
	};
	let link = attach(chat);
	let published = false;
	const source = createSource(
		() => link.client,
		canvases,
		makeProcessor,
		(on) => {
			published = on;
			// Frames before the PUBLISH were dropped (sendVideoFrame).
			if (on) source.requestKeyframe();
		},
	);
	const running = () =>
		published
			? { requestKeyframe: source.requestKeyframe, stop: source.leave }
			: null;
	return {
		handleIncomingStream: (header, firstChunk, reader) =>
			link.client.handleIncomingStream(header, firstChunk, reader),
		subscribe: (id) => link.client.subscribeToScreenTrack(id),
		sink: {
			show: (id, frame) => link.receive.show(id, frame),
			requestNewGroup: (id) => link.client.requestNewGroup(id),
		},
		forget: (id) => {
			link.receive.forget(id);
			link.client.forgetParticipant(id);
		},
		tick: (now) => link.receive.tick(now),
		source,
		// Turning the source off releases the camera/file and, if published,
		// unpublishes (client.close()); unpublished there is nothing to close.
		leave: () => source.leave(),
		rejoin: (c) => {
			// The old session's decoders and send streams go with it.
			for (const id of CANDIDATE_PARTICIPANT_IDS) link.receive.forget(id);
			link.client.close();
			link = attach(c);
		},
		rebind: (c) => link.client.rebind(c),
		reattach: async (live) => {
			const { client } = link;
			await reattachCapture(
				running(),
				() => client.publishScreenTrack(),
				CAMERA_LOST_TEXT,
				live,
			);
		},
		drop: () => dropCapture(running(), CAMERA_LOST_TEXT),
	};
}

export function useCameraVideo(
	makeProcessor: VideoSourceDeps["makeProcessor"],
) {
	const session = useRef<CameraSession | null>(null);
	// One <canvas> per camera tile, "own" for the local preview.
	const canvases = useRef<Map<string, HTMLCanvasElement>>(new Map());
	const start = useCallback(
		(chat: MoqtChatClient) => {
			// A session kept by the teardown (not Leave) follows the new chat.
			if (session.current) return session.current.rejoin(chat);
			session.current = createCameraSession(
				chat,
				canvases.current,
				makeProcessor,
			);
		},
		[makeProcessor],
	);
	const registerCameraCanvas = useCallback(
		(id: string, el: HTMLCanvasElement | null) => {
			if (el) canvases.current.set(id, el);
			else canvases.current.delete(id);
		},
		[],
	);
	const toggleVideoSource = useCallback((source: "camera" | "file") => {
		session.current?.source.toggle(source);
	}, []);
	const pickVideoFile = useCallback((file: File) => {
		session.current?.source.pickFile(URL.createObjectURL(file));
	}, []);
	const setVideoBackground = useCallback((mode: BackgroundMode) => {
		session.current?.source.setBackground(mode);
	}, []);
	return {
		session,
		start,
		api: {
			registerCameraCanvas,
			toggleVideoSource,
			pickVideoFile,
			setVideoBackground,
		},
	};
}
