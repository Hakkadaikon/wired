// The direct links of the page's call, between lib/directRoom.ts and the
// rest: what they send (the microphone, the camera controller's finished
// frames, the shared screen), where what they bring goes (the same tiles,
// stall detectors and volume controls the hub's media uses), and the
// setting that turns them off.
//
// An overlay: without it, and wherever a link does not come up, everything
// runs over the hub as before. A capture track is never handed out for the
// camera, only frames that come after the background (pushVideo).

import { createDirectPc, directCodecs } from "@/lib/directLink";
import {
	type AudioHandle,
	createDirectPlayback,
	type DirectPlayback,
	type VideoKind,
} from "@/lib/directPlayback";
import { createDirectRoom, type DirectRoom } from "@/lib/directRoom";
import type { MoqtChatClient } from "@/lib/moqtClient";
import { MoqtSignalClient } from "@/lib/moqtSignalClient";
import type { Kind, Path } from "@/lib/rtcSignal";
import { createVideoTrackOut, type VideoTrackOut } from "@/lib/videoTrackOut";
import { useMoqtChatStore } from "@/stores/moqtChatStore";

/** The hub's copy of the last words before a mute reaches a peer later than
 * ours. To the peer a direct link that ends first looks lost, and it would
 * play them again from the hub: silence covers the difference. */
export const MUTE_TAIL_MS = 1000;

/** Where a peer's video is shown, whichever way it came. */
export type VideoSink = {
	/** Draws the frame, then closes it. */
	show(peer: string, frame: VideoFrame): void;
	requestNewGroup(peer: string): void;
};

export type DirectSinks = Record<VideoKind, VideoSink> & {
	audio: {
		attachTrack(peer: string, track: MediaStreamTrack): AudioHandle;
		/** Drops the hub voice still waiting to be played. */
		forget(peer: string): void;
	};
};

export type DirectEnv = {
	supported(): boolean;
	/** Whether the hub gets this browser's voice. Firefox's does not: there
	 * the direct links are all it has (useMoqtChat.ts makeProcessor). */
	hubVoice(): boolean;
	createPc(): RTCPeerConnection;
	codecs: typeof directCodecs;
	makeOut(kind: VideoKind): VideoTrackOut;
};

/* v8 ignore start -- browser-only */
const BROWSER: DirectEnv = {
	supported: () =>
		typeof RTCPeerConnection !== "undefined" &&
		"setCodecPreferences" in RTCRtpTransceiver.prototype,
	hubVoice: () => "MediaStreamTrackProcessor" in globalThis,
	// Unset: no STUN server, so only peers that reach each other's own
	// addresses connect directly.
	createPc: () => createDirectPc(process.env.NEXT_PUBLIC_STUN_URL ?? ""),
	codecs: directCodecs,
	makeOut: (kind) =>
		createVideoTrackOut(
			kind === "screen"
				? // A still screen gives no frames: keep the link visibly alive.
					{ contentHint: "detail", repeatMs: 500 }
				: { contentHint: "motion" },
		),
};
/* v8 ignore stop */

type Timer = ReturnType<typeof setTimeout>;

type Joined = { chat: MoqtChatClient; sinks: DirectSinks };

type Call = {
	signal: MoqtSignalClient;
	room: DirectRoom;
	playback: DirectPlayback;
};

export function createDirectSession(env: DirectEnv = BROWSER) {
	const store = useMoqtChatStore;
	let joined: Joined | undefined;
	let call: Call | undefined;
	// The session our signal tracks were PUBLISHed on: once per session.
	let published: MoqtChatClient | undefined;
	// The session whose hub had no room for them (giveWay): it goes without
	// direct links, whatever the setting says.
	let crowded: MoqtChatClient | undefined;
	let mic: MediaStreamTrack | null = null;
	const outs: Partial<Record<VideoKind, VideoTrackOut>> = {};
	const members = new Set<string>();
	// Who announces a camera or a share: a late direct frame must not bring
	// back the tile of one that was turned off.
	const live = { camera: new Set<string>(), screen: new Set<string>() };

	let hush: { track: MediaStreamTrack; end: Timer } | undefined;
	const endHush = () => {
		clearTimeout(hush?.end);
		hush?.track.stop();
		hush = undefined;
	};

	const sendMic = () => {
		call?.room.setTrack("audio", store.getState().muted ? null : mic);
		endHush();
	};

	const fallSilent = () => {
		if (!call || !mic) return;
		const track = mic.clone();
		track.enabled = false; // sends silence
		hush = { track, end: setTimeout(sendMic, MUTE_TAIL_MS) };
		call.room.setTrack("audio", track);
	};

	const greet = (c: Call, peer: string) => {
		c.room.addPeer(peer);
		void c.signal.subscribe(peer);
	};

	const draw = (peer: string, kind: VideoKind, frame: VideoFrame) => {
		if (joined && live[kind].has(peer)) joined.sinks[kind].show(peer, frame);
		else frame.close();
	};

	const onPath = (peer: string, kind: Kind, path: Path) => {
		store.getState().setPeerPath(peer, kind, path);
		if (kind === "audio") joined?.sinks.audio.forget(peer);
		// The hub's decoder can only go on from a keyframe.
		else if (path === "hub" && live[kind].has(peer))
			joined?.sinks[kind].requestNewGroup(peer);
	};

	const createCall = (
		signal: MoqtSignalClient,
		localId: string,
		sinks: DirectSinks,
	): Call => {
		const playback = createDirectPlayback({
			attachAudio: sinks.audio.attachTrack,
			onFrame: (peer, kind, frame) => room.onDirectFrame(peer, kind, frame),
		});
		const room = createDirectRoom({
			localId,
			createPc: env.createPc,
			codecs: env.codecs,
			send: (peer, m) => signal.send(peer, m),
			playback,
			draw,
			onPath,
		});
		return { signal, room, playback };
	};

	const startsAt = (at: Joined) =>
		joined === at &&
		at.chat !== crowded &&
		!call &&
		store.getState().directEnabled;

	const open = async () => {
		const at = joined;
		if (!at || !startsAt(at) || !env.supported()) return;
		const signal = new MoqtSignalClient(at.chat, {
			onSignal: (peer, m, fresh) => {
				if (call?.signal === signal) call.room.onSignal(peer, m, fresh);
			},
			onGiveWay: env.hubVoice() ? giveWay : undefined,
		});
		if (published !== at.chat) {
			published = at.chat;
			await signal.publish();
		}
		if (startsAt(at)) connectAll(signal, at);
	};

	const connectAll = (signal: MoqtSignalClient, at: Joined) => {
		const c = createCall(signal, at.chat.localId, at.sinks);
		call = c;
		sendMic();
		for (const kind of ["camera", "screen"] as const)
			c.room.setTrack(kind, outs[kind]?.track ?? null);
		for (const peer of members) greet(c, peer);
	};

	const close = async () => {
		const was = call;
		call = undefined;
		endHush();
		was?.room.close(); // says bye through the signal client
		await was?.signal.close();
	};

	// A hub that takes fewer tracks than we have: the signal tracks leave
	// their room to the camera and the share.
	const giveWay = async (chat: MoqtChatClient) => {
		if (joined?.chat !== chat) return;
		crowded = chat;
		await close();
	};

	const endVideo = (kind: VideoKind) => {
		call?.room.setTrack(kind, null);
		outs[kind]?.close();
		delete outs[kind];
	};

	const onMember = (peer: string, active: boolean) => {
		if (active) {
			members.add(peer);
			if (call) greet(call, peer);
			return;
		}
		members.delete(peer);
		live.camera.delete(peer);
		live.screen.delete(peer);
		call?.room.removePeer(peer);
		call?.signal.forget(peer);
	};

	store.subscribe((s, prev) => {
		if (s.muted !== prev.muted) (s.muted ? fallSilent : sendMic)();
		if (s.directEnabled === prev.directEnabled) return;
		if (s.directEnabled) void open();
		else void close();
	});

	return {
		/** The session is up and its own tracks are PUBLISHed; announce() comes
		 * after this, so a peer that hears of us can read our signals. */
		start: async (chat: MoqtChatClient, sinks: DirectSinks) => {
			joined = { chat, sinks };
			await open();
		},
		/** The session ends. `keepCapture`: another one follows, the camera and
		 * the share go on. */
		stop: (keepCapture = false) => {
			void close();
			joined = undefined;
			mic = null;
			members.clear();
			live.camera.clear();
			live.screen.clear();
			if (keepCapture) return;
			endVideo("camera");
			endVideo("screen");
		},
		/** A transport switch moved the call to `chat`; the links stay up. */
		rebind: async (chat: MoqtChatClient) => {
			if (joined) joined.chat = chat;
			published = call && chat;
			await call?.signal.rebind(chat);
		},
		tick: (now: number) => {
			call?.signal.tick(now);
			call?.room.tick(now);
		},
		/** MoqtChatClient's onNamespace. */
		onNamespace: ([peer, sub]: string[], active: boolean) => {
			if (sub === undefined) return onMember(peer, active);
			if (sub !== "camera" && sub !== "screen") return;
			if (active) live[sub].add(peer);
			else live[sub].delete(peer);
		},
		/** uniStreamRoute's signal sink. */
		handleIncomingStream: (
			...stream: Parameters<MoqtSignalClient["handleIncomingStream"]>
		) => {
			if (call) call.signal.handleIncomingStream(...stream);
			else stream[2].cancel().catch(() => {});
		},
		/** The microphone as the peers should hear it. */
		setMic: (track: MediaStreamTrack) => {
			mic = track;
			sendMic();
		},
		/** A frame just as it goes to the hub's encoder: for the camera, after
		 * the background. The caller still closes it. Never throws: the hub's
		 * copy must go out regardless. */
		pushVideo: (kind: VideoKind, frame: unknown) => {
			if (!call) return;
			try {
				if (!outs[kind]) {
					outs[kind] = env.makeOut(kind);
					call.room.setTrack(kind, outs[kind].track);
				}
				outs[kind].push(frame as VideoFrame);
			} catch {
				// no direct video: the peers stay on the hub
			}
		},
		/** The camera or the share is off. */
		endVideo,
		/** Whether the hub needs our copy of `kind`. */
		hubActive: (kind: VideoKind) => call?.room.hubActive(kind) ?? true,
		/** A hub voice frame came in; false: the direct link plays, drop it. */
		takeHubVoice: (peer: string) => call?.room.takeHubVoice(peer) ?? true,
		/** False: the direct link's picture is shown, drop the hub's. */
		takeHubVideo: (peer: string, kind: VideoKind) =>
			call?.room.pathOf(peer, kind) !== "direct",
		/** rmsLevel of the peer's direct voice; undefined while the hub's is
		 * played. */
		level: (peer: string) =>
			call?.room.pathOf(peer, "audio") === "direct"
				? call.playback.level(peer)
				: undefined,
		/** How good the peer's direct voice is; undefined as in level. */
		voiceOf: (peer: string) =>
			call?.room.pathOf(peer, "audio") === "direct"
				? call.room.voiceOf(peer)
				: undefined,
	};
}

export type DirectSession = ReturnType<typeof createDirectSession>;

/** The page has one call at most. */
export const direct = createDirectSession();
