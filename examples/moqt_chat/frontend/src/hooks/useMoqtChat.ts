"use client";

// Glue layer: wraps MoqtChatClient/MoqtVoiceClient and mirrors their
// callbacks into moqtChatStore. UI components read/write only the store;
// the client/pipeline instances themselves live in refs here, never in
// component state.
//
// Voice wiring keeps the datagram voice chat's jitter
// buffer -> AudioDecoder -> audioGate -> playbackSink pipeline, adapted to
// MOQT Objects instead of WebTransport DATAGRAMs: sendOpusFrame/
// handleIncomingStream replace sendDatagram/handleDatagram, and the
// participant id itself is the sender key (no senderId bytes to hex-encode).

import type { Event as NostrEvent } from "nostr-tools/pure";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
	type AudioContextGate,
	createAudioContextGate,
} from "@/lib/audioContextGate";
import { createDrainClock } from "@/lib/drainClock";
import { JitterBufferManager } from "@/lib/jitterBuffer";
import { urlError } from "@/lib/joinForm";
import { type MicPipeline, startMicPipeline } from "@/lib/micPipeline";
import { MoqNostr, type NostrTrack } from "@/lib/moqNostr";
import {
	HUB_SETUP_TIMEOUT_MS,
	type MoqtChatCallbacks,
	MoqtChatClient,
	type ChatAttachment as WireChatAttachment,
} from "@/lib/moqtClient";
import {
	MoqtScreenClient,
	type ScreenQuality,
	type ScreenVariant,
} from "@/lib/moqtScreenClient";
import {
	type ScreenChunk,
	screenFrameReassemblerInit,
	screenFrameReassemblerPush,
} from "@/lib/moqtScreenWire";
import { TRANSPORT_NAME, type TransportMode } from "@/lib/moqtTransport";
import { relayHttps } from "@/lib/moqtUri";
import { MoqtVoiceClient } from "@/lib/moqtVoiceClient";
import { startNicknameSync } from "@/lib/nicknameSync";
import {
	type NoiseSuppressorHandle,
	startNoiseSuppressor,
} from "@/lib/noiseSuppressor";
import { checkOwnChatEvent, LIVE_CHAT_KIND, signChatEvent } from "@/lib/nostr";
import {
	acceptPresence,
	MEETING_KIND,
	PRESENCE_KIND,
	SPACE_KIND,
	signedFor,
} from "@/lib/nostrRoom";
import { effectiveGain } from "@/lib/outputMixer";
import { registerPageLifecycleCleanup } from "@/lib/pageLifecycle";
import { createPlaybackSink, type PlaybackSink } from "@/lib/playbackSink";
import { closeMessage, roomSession } from "@/lib/roomAuth";
import { activeRoom } from "@/lib/roomLink";
import {
	createScreenReceivePipeline,
	type ScreenReceivePipeline,
} from "@/lib/screenReceivePipeline";
import {
	type ScreenSharePipeline,
	startScreenSharePipeline,
} from "@/lib/screenSharePipeline";
import { screenTap } from "@/lib/screenTap";
import { type DrawableFrame, drawFrameInto } from "@/lib/screenTileSize";
import { requireConnected, sendFailureText } from "@/lib/sendErrors";
import { trackedSend } from "@/lib/sendTracker";
import {
	createStallDetector,
	SCREEN_STALL_MS,
	type StallDetector,
} from "@/lib/stallDetector";
import {
	goawayTarget,
	SWITCH_RETRY_DELAY_MS,
	type SwitchDeps,
	schemeTransport,
	switchTransport,
} from "@/lib/transportSwitch";
import { routeUniStream } from "@/lib/uniStreamRoute";
import {
	type Capture,
	currentScreenSends,
	dropCapture,
	handOverVideo,
	movedOrigin,
	publishCapture,
	SCREEN_LOST_TEXT,
	SCREEN_MOVED_TEXT,
	shareCapture,
} from "@/lib/videoHandover";
import {
	createQualityWindow,
	isSpeaking,
	type QualityWindow,
	qualityLevel,
	rmsLevel,
} from "@/lib/voiceQuality";
import {
	createVoiceReceivePipeline,
	type VoiceReceivePipeline,
} from "@/lib/voiceReceivePipeline";
import type { VoiceTapEvent } from "@/lib/voiceTap";
import {
	type ConnectionState,
	lookupNostrName,
	type MoqtChatState,
	useMoqtChatStore,
} from "@/stores/moqtChatStore";
import { notify } from "@/stores/notificationsStore";
import {
	clearGuestSent,
	type GuestSender,
	republishGuest,
	sendGuest,
} from "./guestSend";
import {
	endNostrRoom,
	NostrRoomSession,
	nostrRoom,
	toggleMute,
} from "./nostrRoomSession";
import { type CameraSession, useCameraVideo } from "./useCameraVideo";

const JITTER_BUFFER_CAPACITY = 8;
const DRAIN_INTERVAL_MS = 20;
// Most drain ticks one fire may owe: 1 s, Chrome's timer floor for a
// silent hidden page; a longer freeze resyncs (the buffer holds 160 ms).
const DRAIN_MAX_TICKS = 50;
// screenStallRef/stalledScreenTiles key for this client's own preview tile,
// alongside remote senders' participant ids.
export const OWN_SCREEN_KEY = "own";
// How often the quality window is snapshotted into the store (task brief:
// "every 1s"); independent of DRAIN_INTERVAL_MS, which paces jitter-buffer
// pulls, not quality reporting.
const QUALITY_SNAPSHOT_INTERVAL_MS = 1000;
// Speaking indicator sample rate: 100ms, for both local (AnalyserNode poll)
// and remote (quality window snapshot).
const SPEAKING_SNAPSHOT_INTERVAL_MS = 100;
// AnalyserNode.fftSize per the task brief; getFloatTimeDomainData's buffer
// is exactly this many samples.
const ANALYSER_FFT_SIZE = 1024;

// voiceReceivePipeline hands the decoder raw Opus payloads; the real
// AudioDecoder wants EncodedAudioChunk, so wrap each payload here with a
// running timestamp (one 20 ms Opus frame per chunk) -- same shape as the
// datagram voice chat's decoder wrapper.
const OPUS_FRAME_US = 20_000;
class OpusChunkDecoder {
	private dec: AudioDecoder;
	private ts = 0;
	constructor(init: {
		output: (frame: unknown) => void;
		error: (err: unknown) => void;
	}) {
		this.dec = new AudioDecoder(init as never);
	}
	configure(config: unknown) {
		this.dec.configure(config as never);
	}
	decode(payload: Uint8Array) {
		this.dec.decode(
			new EncodedAudioChunk({
				type: "key",
				timestamp: this.ts,
				data: payload as BufferSource,
			}),
		);
		this.ts += OPUS_FRAME_US;
	}
}

type ProcessorLike = {
	readable: {
		getReader: () => { read: () => Promise<{ value: unknown; done: boolean }> };
	};
};

function makeProcessor(track: unknown): ProcessorLike {
	const Ctor = (
		window as unknown as {
			MediaStreamTrackProcessor: new (init: {
				track: unknown;
			}) => ProcessorLike;
		}
	).MediaStreamTrackProcessor;
	return new Ctor({ track });
}

// Pure translation from MoqtChatClient's callbacks to store actions --
// exported so a test can exercise it against a store instance and a fake
// client shaped like MoqtChatClient, without touching WebTransport.
// Builds one Blob URL per received attachment (moqtClient.ts's ChatAttachment
// carries only bytes/mimeType; the store's ChatAttachment additionally wants
// a url the UI can render directly).
function attachBlobUrls(attachments: WireChatAttachment[]) {
	return attachments.map((a) => ({
		...a,
		url: URL.createObjectURL(
			new Blob([a.bytes as BlobPart], { type: a.mimeType }),
		),
	}));
}

// The page's one MoQ session's Nostr client (openMoqNostr); module scope
// keeps it out of useMoqtChat, which is at its Halstead cap.
const chatNostr: { current: MoqNostr | null } = { current: null };

// How far back a transport switch re-sends own chat (republishRecent): the
// old session closes a few RTTs after the swap, so anything older than a
// few seconds has long been delivered.
const REPUBLISH_CHAT_MS = 5000;

/** Drops the session's MoqNostr and guest re-send list (teardownSession): a
 * later send must not reach a closed session's client. */
export function closeMoqNostr(): void {
	chatNostr.current = null;
	clearGuestSent();
	nostrRoom.current?.stop();
	nostrRoom.current = null;
}

// The host's "meeting ended" gets this long to go out before leave closes
// the session.
const LEAVE_WAIT_MS = 1500;

/** leave: shows "disconnected" now, but the host's meeting-ended event
 * still needs the session, so done (the teardown) runs once it is out (or
 * LEAVE_WAIT_MS passed) -- unless a new join replaced the session by then. */
export function afterRoomEnd(
	clientRef: { current: unknown },
	done: () => void,
) {
	useMoqtChatStore.getState().setConnectionState("disconnected");
	const client = clientRef.current;
	void endNostrRoom(LEAVE_WAIT_MS).then(() => {
		if (clientRef.current === client) done();
	});
}

/** The join's last step: the Nostr tracks (after audio, so a hub short of
 * track slots refuses these, not voice), discovery, then the room's
 * presence (and, for the host, its meeting). */
export async function announceRoom(
	client: Pick<MoqtChatClient, "publishNostrTracks" | "announce">,
): Promise<void> {
	const published = await client.publishNostrTracks();
	await client.announce();
	if (published) void nostrRoom.current?.start().catch(() => {});
	else useMoqtChatStore.getState().setNostrRoom({ unavailable: true });
}

// Longer content is shown cut (the payload itself is capped by MoqNostr).
const NOSTR_TEXT_MAX = 4000;

/** A verified room chat event from MoqNostr; the key drops the history
 * fill's repeat on a rejoin. */
export function addNostrMessage(
	store: Pick<MoqtChatState, "addMessage">,
	ev: Pick<NostrEvent, "id" | "pubkey" | "content" | "created_at">,
	raw: string,
): void {
	store.addMessage({
		senderId: ev.pubkey,
		text: ev.content.slice(0, NOSTR_TEXT_MAX),
		at: ev.created_at * 1000,
		own: false,
		author: ev.pubkey,
		key: `nostr:${ev.id}`,
		raw,
	});
	void lookupNostrName(ev.pubkey);
}

// The participant's own track carried an event that names its pubkey: one
// signed for that participant (PARTICIPANT_TAG -- re-carrying someone else's
// event claims nothing), and a live chat event or a fresh presence (its
// track's fill holds only the latest one).
function namesParticipant(
	ev: NostrEvent,
	live: boolean,
	participant: string,
): boolean {
	if (!signedFor(ev, participant)) return false;
	if (ev.kind === PRESENCE_KIND) return acceptPresence(ev, activeRoom.space);
	return live;
}

// The space and its meetings count only from the room link's host.
const fromHostIfRoom = (ev: NostrEvent) =>
	(ev.kind !== SPACE_KIND && ev.kind !== MEETING_KIND) ||
	ev.pubkey === activeRoom.host;

/** This session's MoqNostr (moqNostr.ts) over client's chat and Nostr
 * tracks, subscribed to the room's live chat, plus its meeting space
 * (nostrRoomSession.ts); returns the client's onNostrEvent. A
 * participant's Room label follows the pubkey of a verified event on its
 * own track (namesParticipant) -- never its self-chosen nickname. */
export function openMoqNostr(
	client: () => Pick<MoqtChatClient, "sendNostrEvent" | "localId">,
	store: Pick<MoqtChatState, "addMessage" | "setPeerPubkey">,
): (
	json: string,
	live: boolean,
	participant?: string,
	track?: NostrTrack,
) => void {
	const nostr = new MoqNostr(async (json, track) => {
		const c = client();
		try {
			await c.sendNostrEvent(json, track);
		} catch (err) {
			// A transport switch swapped the session mid-write: the hub
			// STOP_SENDINGs the old one's write once the new PUBLISH took the
			// id (s40). Send again on the new one (held until its PUBLISH is
			// answered); receivers drop a repeat by event id.
			if (client() === c) throw err;
			await client().sendNostrEvent(json, track);
		}
	}, fromHostIfRoom);
	nostr.subscribe(
		{ kinds: [LIVE_CHAT_KIND], a: activeRoom.space },
		{ onEvent: (ev, raw) => addNostrMessage(store, ev, raw) },
	);
	chatNostr.current = nostr;
	nostrRoom.current?.stop();
	nostrRoom.current = new NostrRoomSession({
		nostr,
		participant: () => client().localId, // client is still being built here
		service: `${location.origin}${location.pathname}`,
		watchPeers: (fn) =>
			useMoqtChatStore.subscribe((s, prev) => {
				if (s.peers !== prev.peers) fn();
			}),
	});
	return (json, live, participant, track) => {
		const ev = nostr.receive(json, live, track);
		if (ev && participant && namesParticipant(ev, live, participant)) {
			store.setPeerPubkey(participant, ev.pubkey);
			lookupNostrName(ev.pubkey);
		}
	};
}

/** The https URL a connect opens (a moqt:// URI mapped; only it is used
 * from then on), or null after reporting why there is none, left down.
 * Outside useMoqtChat, which is at its Halstead cap. */
function connectUrl(
	input: string,
	fail: (why: string) => void,
	store: Pick<MoqtChatState, "setConnectionState">,
): string | null {
	const why = urlError(input);
	if (!why) return relayHttps(input);
	fail(why);
	store.setConnectionState("disconnected");
	return null;
}

// The session's client, under the page's room (roomLink.ts), signing a
// fresh NIP-98 token per connect when logged in; a close reason token ends
// the room for us (no rejoin: handleSessionStatus). Outside useMoqtChat,
// which is at its Halstead cap.
// A client a transport switch is still bringing in (settling) reports
// neither its status nor its close reason: the switch handles both, so an
// id-taken there never reaches useIdTakenRetry (no other id is tried).
const roomClient = (
	localId: string,
	callbacks: MoqtChatCallbacks,
	mode = useMoqtChatStore.getState().transportMode,
) => {
	const c: MoqtChatClient = new MoqtChatClient(
		localId,
		activeRoom.id,
		{
			...callbacks,
			onStatusChange: (status) => {
				if (settling.has(c)) return;
				if (status === "connected")
					useMoqtChatStore.getState().setActiveTransport(c.transportKind);
				callbacks.onStatusChange(status);
			},
			onCloseReason: (reason) => {
				if (!settling.has(c) && !replacedAfterSwitch(c, reason))
					noteCloseReason(reason);
			},
		},
		(url) =>
			authSession(() =>
				roomSession(url, activeRoom, useMoqtChatStore.getState().nostrPubkey),
			),
		mode,
	);
	return c;
};

const settling = new WeakSet<MoqtChatClient>();
// Clients a switch moved (or tried to move) away from. The hub closes such
// an old session `replaced` once its id went to our new session: that is
// no end of the room. A live new session carries on; a lost one rejoins
// through its own status.
const retired = new WeakSet<MoqtChatClient>();
const replacedAfterSwitch = (c: MoqtChatClient, reason: string) =>
	reason === "replaced" && retired.has(c);

// Starts the session's nickname re-announce subscription for `typed` (the
// TYPED name; the announced value is derived from the current login/profile,
// mirrored into the own `nicknames` entry, and re-sent on a late profile
// resolve -- lib/nicknameSync.ts). Best-effort: a failed send must not fail
// the connection (chat/voice already work without a nickname). Outside
// useMoqtChat, which is at its Halstead cap; exported for its test.
export const syncNickname = (
	typed: string,
	localId: string,
	client: Pick<MoqtChatClient, "sendNickname">,
	setNickname: MoqtChatState["setNickname"],
) =>
	startNicknameSync({
		typed,
		localId,
		state: useMoqtChatStore.getState,
		subscribe: useMoqtChatStore.subscribe,
		send: (name) => client.sendNickname(name),
		setNickname,
	});

/** run (a connect's signing), remembering whether it failed: a declined
 * NIP-07 prompt is not retried automatically (handleSessionStatus). */
export async function authSession<T>(run: () => Promise<T>): Promise<T> {
	const s = useMoqtChatStore.getState();
	s.setAuthFailed(false);
	try {
		return await run();
	} catch (err) {
		s.setAuthFailed(true);
		throw err;
	}
}

export function noteCloseReason(reason: string): void {
	if (closeMessage(reason)) useMoqtChatStore.getState().setRoomClosed(reason);
}

// client: when given, Nostr payloads go to a fresh openMoqNostr session.
export function moqtChatCallbacks(
	store: Pick<
		MoqtChatState,
		| "setConnectionState"
		| "addPeer"
		| "addMessage"
		| "setNickname"
		| "setPeerPubkey"
	>,
	client?: () => Pick<MoqtChatClient, "sendNostrEvent" | "localId">,
): Pick<
	MoqtChatCallbacks,
	"onStatusChange" | "onMessage" | "onNickname" | "onNostrEvent"
> {
	return {
		...(client && { onNostrEvent: openMoqNostr(client, store) }),
		onStatusChange: (status) => store.setConnectionState(status),
		onMessage: (participantId, text, attachments, key) => {
			store.addPeer(participantId);
			store.addMessage({
				senderId: participantId,
				text,
				at: Date.now(),
				own: false,
				attachments: attachBlobUrls(attachments),
				key,
			});
		},
		onNickname: (participantId, nickname) => {
			store.addPeer(participantId);
			store.setNickname(participantId, nickname);
		},
	};
}

// The two-stage connect/startVoice sequencing pulled out of connect()'s own
// closure so it's testable without a real WebTransport: chat and voice fail
// independently on purpose. connectChat failing (e.g. cert hash mismatch)
// never even attempts startVoice and reports "disconnected". connectChat
// succeeding but startVoice failing (audio track PUBLISH/SUBSCRIBE, mic
// permission, AudioContext setup) must NOT undo that success -- an earlier
// version awaited both under one try/catch, so a voice failure alone sent
// the join screen back to "Connecting..." even though chat was already
// working (see moqtClient.ts's connect(): onStatusChange("connected") has
// already fired by the time connectChat resolves).
// One call for both a plain text message (attachments: []) and a message
// with attachments -- moqtClient.ts's sendMessage already sends the text
// part and every attachment's chunks as one unit. On success, the sender
// sees their own message (with local Blob URLs, own: true) in their own
// timeline right away rather than round-tripping through the wire. On
// failure, the message still appears (failed: true) rather than vanishing --
// the old sendChat behavior this replaces kept a failed send visible so the
// user knows what didn't go out, instead of just an error toast and no
// timeline trace of the attempt. Pulled out of the hook's own closure so
// it's testable without a real MoqtChatClient (same pattern as
// connectChatThenVoice below).
// Logged in via NIP-07 (nostrPubkey), a text-only message is a signed kind
// 1311 event published through MoqNostr -- after checkOwnChatEvent, since
// the extension's answer is untrusted; a message with attachments keeps the
// extension-less format.
export async function sendChatMessage(
	client: () => GuestSender | null, // re-read after a failed write (sendGuest)
	store: Pick<MoqtChatState, "addMessage" | "updateMessage" | "nostrPubkey">,
	senderId: string,
	text: string,
	attachments: WireChatAttachment[],
	nostr: Pick<MoqNostr, "publish"> | null = chatNostr.current,
	sign: (text: string) => Promise<NostrEvent> = (text) =>
		signChatEvent(text, nostrRoom.current?.liveMeeting(), senderId),
): Promise<void> {
	const first = client();
	// D-24: shown at once as pending; the signed id becomes its key before
	// publish, so the event's echo lands on this entry (store.addMessage).
	const id = store.addMessage({
		senderId,
		text,
		at: Date.now(),
		own: true,
		pending: true,
		attachments: attachBlobUrls(attachments),
	});
	try {
		// I-1: throw before sign() -- not connected must neither prompt the
		// NIP-07 extension nor fake-succeed through a stale MoqNostr.
		const c = requireConnected(first);
		const pubkey = nostr && attachments.length === 0 && store.nostrPubkey;
		const ev = pubkey
			? checkOwnChatEvent(await sign(text), pubkey, text)
			: undefined;
		if (ev) {
			store.updateMessage(id, {
				author: ev.pubkey,
				key: `nostr:${ev.id}`,
				raw: JSON.stringify(ev), // what MoqNostr.publish sends
			});
			await nostr?.publish(ev);
		} else
			await trackedSend(id, (onProgress) =>
				sendGuest(c, client, text, attachments, onProgress),
			);
		store.updateMessage(id, { pending: false });
	} catch (err) {
		// Event-like: every failed send notifies, even with the same text
		// (lib/noticeEdges.ts). The bubble keeps "Not sent" + Retry;
		// trackedSend already removed the message's progress entry.
		notify("error", sendFailureText(err));
		store.updateMessage(id, { pending: false, failed: true });
	}
}

/** The hook's sendMessage: the client is read from the ref at each use,
 * so a send a transport switch cut off goes on to the swapped-in client. */
export function chatSender(
	clientRef: { current: GuestSender | null },
	localIdRef: { current: string },
) {
	return (text: string, attachments: WireChatAttachment[]) =>
		sendChatMessage(
			() => clientRef.current,
			useMoqtChatStore.getState(), // per send: a login changes nostrPubkey
			localIdRef.current,
			text,
			attachments,
		);
}

export async function connectChatThenVoice(
	connectChat: () => Promise<void>,
	startVoice: () => Promise<void>,
	onChatFailed: (err: unknown) => void,
	onVoiceFailed: (err: unknown) => void,
	// Joins the room's discovery (MoqtChatClient.announce) last: by then the
	// chat and (when voice came up) audio tracks are PUBLISHed, so a peer
	// reacting to our namespace finds them. Voice failing does not keep us
	// out of the room.
	announce: () => Promise<void> = async () => {},
): Promise<void> {
	try {
		await connectChat();
	} catch (err) {
		onChatFailed(err);
		return;
	}
	try {
		await startVoice();
	} catch (err) {
		onVoiceFailed(err);
	}
	await announce().catch(() => {});
}

// Namespace discovery -> room state (MoqtChatClient's onNamespace): a peer's
// own namespace is its presence -- add/remove it and subscribe its audio
// (its chat subscription is the client's own) -- and <peer>/screen means a
// share started: subscribe the screen track. A share's withdrawal needs
// nothing here; the tile's stall detector already retires it.
// <peer>/camera is the same for the camera track, except that its
// withdrawal (the sender turned its source off) removes the tile at once.
export function handleRoomNamespace(
	suffix: string[],
	active: boolean,
	deps: {
		store: Pick<MoqtChatState, "addPeer" | "removePeer">;
		voice: {
			subscribeToAudioTrack(id: string): Promise<void>;
			forgetParticipant?(id: string): void;
		} | null;
		jitterBuffer?: { forget(id: string): void } | null;
		screen: {
			subscribeToScreenTrack(id: string): Promise<void>;
			forgetParticipant?(id: string): void;
		} | null;
		camera?: {
			subscribe(id: string): Promise<void>;
			forget(id: string): void;
		} | null;
	},
): void {
	const [peer, sub] = suffix;
	if (sub === "screen") {
		if (active) void deps.screen?.subscribeToScreenTrack(peer).catch(() => {});
		return;
	}
	if (sub === "camera") {
		if (active) void deps.camera?.subscribe(peer).catch(() => {});
		else deps.camera?.forget(peer);
		return;
	}
	if (sub !== undefined) return;
	if (!active) {
		deps.store.removePeer(peer);
		deps.voice?.forgetParticipant?.(peer);
		deps.jitterBuffer?.forget(peer);
		deps.screen?.forgetParticipant?.(peer);
		deps.camera?.forget(peer);
		return;
	}
	deps.store.addPeer(peer);
	void deps.voice?.subscribeToAudioTrack(peer).catch(() => {});
}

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

// A finished setScreenQuality call writes what the screen client settled
// on -- unless a newer choice for that tile superseded it (no flicker back)
// or the peer left meanwhile (removePeer already cleared the entry).
export function settleScreenTileQuality(
	state: Pick<MoqtChatState, "peers" | "setScreenTileQuality">,
	id: string,
	settled: ScreenQuality,
	latest: boolean,
): void {
	if (!latest || !state.peers.includes(id)) return;
	state.setScreenTileQuality(id, settled);
}

// The capture-before-publish ordering pulled out of startScreenShare's own
// closure so the contract is directly testable: getDisplayMedia() requires
// transient user activation (a real-browser constraint the e2e harness's
// faked getDisplayMedia cannot exercise, per its own doc comment), so
// startCapture must be the first thing awaited after a click -- publish
// only needs to complete before the first sendVideoChunk, which happens
// later once frames start flowing. If startCapture rejects (permission
// denied, user cancelled the picker), publish is never called -- no track
// gets PUBLISHed for a share that never started.
export async function captureThenPublishScreen<T>(
	startCapture: () => Promise<T>,
	publish: (captured: T) => Promise<void>,
): Promise<T> {
	const pipeline = await startCapture();
	await publish(pipeline);
	return pipeline;
}

// getMicTracks for registerPageLifecycleCleanup: [] when no mic pipeline is
// running (before connect, or after it has been torn down), otherwise the
// started pipeline's own tracks -- so beforeunload can actually stop the
// device instead of a hardcoded empty list. Pure so it's testable without
// rendering the hook.
export function micTracksFrom(
	mic: { tracks: { stop: () => void }[] } | null,
): { stop: () => void }[] {
	return mic?.tracks ?? [];
}

// Local speaking sample: reads the AnalyserNode's current time-domain
// buffer into `scratch` (a caller-owned Float32Array, so the 100ms poll
// below doesn't allocate) and reduces it with the same rmsLevel used for
// remote levels (playbackSink.ts). Pure aside from the injected read, so
// it's testable without a real AudioContext/AnalyserNode.
export function sampleLocalLevel(
	analyser: Pick<AnalyserNode, "getFloatTimeDomainData">,
	scratch: Float32Array<ArrayBuffer>,
): number {
	analyser.getFloatTimeDomainData(scratch);
	return rmsLevel(scratch);
}

// Routes one voiceTap event (moqtVoiceClient/voiceReceivePipeline/
// playbackSink's shared trace point, voiceTap.ts) into the quality window.
// "send" carries no sender key from the receiver's own perspective and is
// ignored, same as any event missing src. Pure so it's testable without
// installing globalThis.__wiredVoiceTap.
export function applyVoiceTapEvent(
	window: QualityWindow,
	e: VoiceTapEvent,
): void {
	if (!e.src) return;
	if (e.dir === "recv") window.onFrame(e.src);
	else if (e.dir === "drain") {
		if (e.plc) window.onLost(e.src);
		else if (e.depth !== undefined) window.onDepth(e.src, e.depth);
	} else if (e.dir === "play" && e.lag !== undefined)
		window.onPlay(e.src, e.lag);
}

// Wraps a possibly-preexisting globalThis.__wiredVoiceTap (the e2e load
// harness installs its own before navigation, voiceTap.ts's own doc) so
// installing the quality feed never drops the harness's trace collection.
export function chainVoiceTap(
	window: QualityWindow,
	previous: ((e: VoiceTapEvent) => void) | undefined,
): (e: VoiceTapEvent) => void {
	return (e) => {
		applyVoiceTapEvent(window, e);
		previous?.(e);
	};
}

// The current session's live resources -- everything a manual Rejoin
// (connect() called while a previous session is still up) would otherwise
// duplicate: the drain loop, the mic, and the
// page-unload handler. Pulled out of leave()'s own teardown so connect() can
// call the identical logic before starting a new session, instead of only
// leave() ever stopping the previous one. Plain ref-shaped params (not React
// refs) so it's testable without rendering the hook -- same pattern as
// registerPageLifecycleCleanup's own deps/target split.
export type SessionRefs = {
	drainTimer: { current: ReturnType<typeof setTimeout> | null };
	qualityTimer: { current: ReturnType<typeof setInterval> | null };
	speakingTimer: { current: ReturnType<typeof setInterval> | null };
	// Whatever globalThis.__wiredVoiceTap held immediately before this session
	// chained its own quality tap onto it (chainVoiceTap's own doc) -- restored
	// verbatim on teardown so repeated connect/leave/rejoin cycles don't nest
	// one more closure onto the global every time.
	previousVoiceTap: { current: ((e: VoiceTapEvent) => void) | undefined };
	mic: { current: { stop: () => void } | null };
	voice: { current: { close: () => void } | null };
	receivePipeline: { current: unknown };
	knownSenders: { current: Set<string> };
	screenShare: { current: { stop: () => void } | null };
	screen: { current: { close: () => void } | null };
	screenReceive: { current: unknown };
	screenReassemblers: { current: Map<string, unknown> };
	screenKeyframeMeta: { current: Map<string, unknown> };
	screenStall: { current: Map<string, unknown> };
	camera: { current: { leave: () => void } | null };
	client: { current: { close: () => void } | null };
	unregisterLifecycle: { current: (() => void) | null };
	stopNicknameSync: { current: (() => void) | null };
	audioCtx: { current: { close: () => Promise<void> } | null };
};

type TeardownStore = Pick<
	MoqtChatState,
	| "setScreenSharing"
	| "setScreenShareError"
	| "setScreenTileStalled"
	| "clearCameraTiles"
>;

// The local capture: the share pipeline and the camera session.
function stopCapture(refs: SessionRefs, store: TeardownStore): void {
	try {
		refs.screenShare.current?.stop();
	} catch {
		// torn down regardless; see stopScreenShare's own doc
	}
	refs.screenShare.current = null;
	store.setScreenSharing(false);
	refs.camera.current?.leave();
	refs.camera.current = null;
}

// Every sender's stall detector and flag -- but a kept share keeps its own:
// a capture the user ended during the rejoin gap sends no more frames, and
// only that detector turns it into the stopped state.
function clearStalls(
	stalls: Map<string, unknown>,
	store: Pick<MoqtChatState, "setScreenTileStalled">,
	keepOwn: boolean,
): void {
	for (const id of stalls.keys()) {
		if (keepOwn && id === OWN_SCREEN_KEY) continue;
		store.setScreenTileStalled(id, false);
		stalls.delete(id);
	}
}

// One pull per 20 ms elapsed, not per timer fire: timers fire late, and
// one pull per fire falls behind the 50 frames/s arrival (lib/drainClock.ts).
function drainDue(
	pipeline: VoiceReceivePipeline | null,
	senders: Set<string>,
	ticks: number,
): void {
	for (let n = ticks; pipeline && n > 0; n--) {
		for (const key of senders) pipeline.drainAndDecode(key);
	}
}

/** `keepCapture`: a connect() (not Leave) replaces the session; the share
 * and the camera keep running for the next one (lib/videoHandover.ts). */
export function teardownSession(
	refs: SessionRefs,
	store: TeardownStore,
	keepCapture = false,
): void {
	if (!keepCapture) stopCapture(refs, store);
	closeMoqNostr();
	if (refs.drainTimer.current !== null) {
		clearTimeout(refs.drainTimer.current);
		refs.drainTimer.current = null;
	}
	if (refs.qualityTimer.current !== null) {
		clearInterval(refs.qualityTimer.current);
		refs.qualityTimer.current = null;
		// Only restore if THIS session actually chained a tap on (guarded by
		// the same startVoice step that starts qualityTimer) -- an unconditional
		// overwrite here would stomp an e2e harness tap installed before a
		// chat-only connect failure that never reached startVoice at all.
		(globalThis as { __wiredVoiceTap?: unknown }).__wiredVoiceTap =
			refs.previousVoiceTap.current;
		refs.previousVoiceTap.current = undefined;
	}
	if (refs.speakingTimer.current !== null) {
		clearInterval(refs.speakingTimer.current);
		refs.speakingTimer.current = null;
	}
	refs.mic.current?.stop();
	refs.mic.current = null;
	refs.voice.current?.close();
	refs.voice.current = null;
	refs.receivePipeline.current = null;
	refs.knownSenders.current.clear();
	refs.screen.current?.close();
	refs.screen.current = null;
	refs.screenReceive.current = null;
	refs.screenReassemblers.current.clear();
	refs.screenKeyframeMeta.current.clear();
	clearStalls(refs.screenStall.current, store, keepCapture);
	store.setScreenShareError(null);
	store.clearCameraTiles();
	refs.client.current?.close();
	refs.client.current = null;
	refs.unregisterLifecycle.current?.();
	refs.unregisterLifecycle.current = null;
	refs.stopNicknameSync.current?.();
	refs.stopNicknameSync.current = null;
	// close() rejects on an already-closed context; swallow it since teardown
	// is idempotent and there is nothing left to release either way.
	refs.audioCtx.current?.close().catch(() => {});
	refs.audioCtx.current = null;
}

// Edge-triggered gate for the own-tile auto-stop below: fires only the
// instant "own" transitions into stalled while still armed. `armed` is
// disarmed by the caller the moment this returns true, and re-armed by the
// next successful startScreenShare -- so a capture stuck stalled for
// minutes triggers stopScreenShare's cleanup exactly once, not on every
// DRAIN_INTERVAL_MS tick.
export function shouldAutoStopOwnScreen(
	key: string,
	isStalled: boolean,
	armed: boolean,
): boolean {
	return key === OWN_SCREEN_KEY && isStalled && armed;
}

// Drops only the own-tile stall detector (stopScreenShare's own doc) --
// unlike teardownSession, a plain "Stop sharing" click must leave every
// REMOTE sender's detector/flag alone.
export function clearOwnScreenStall(
	screenStall: Map<string, unknown>,
	store: Pick<MoqtChatState, "setScreenTileStalled">,
): void {
	if (!screenStall.delete(OWN_SCREEN_KEY)) return;
	store.setScreenTileStalled(OWN_SCREEN_KEY, false);
}

// Back-off schedule for the automatic rejoin after a transport-level
// disconnect: 1 s, 2 s, 4 s, 8 s, then capped at 10 s. null after five
// failed attempts means "give up until the user acts" (the Rejoin button
// keeps working either way).
// AudioEncoder.isConfigSupported, when the global exists -- pickEncoderConfig
// (micPipeline.ts) uses it to probe VOIP_CONFIG before falling back to
// BASE_CONFIG. Environments without AudioEncoder (older browsers, tests)
// omit the dep entirely rather than reference the missing global.
export function micPipelineIsConfigSupported():
	| ((config: unknown) => Promise<{ supported: boolean }>)
	| undefined {
	if (typeof AudioEncoder === "undefined") return undefined;
	return async (config) => ({
		supported:
			(await AudioEncoder.isConfigSupported(config as AudioEncoderConfig))
				.supported ?? false,
	});
}

export function reconnectDelayMs(attempt: number): number | null {
	return attempt >= 5 ? null : Math.min(10000, 1000 * 2 ** attempt);
}

export type ReconnectRefs = {
	timer: { current: ReturnType<typeof setTimeout> | null };
	attempt: { current: number };
};

// Drives the auto-rejoin back-off from session status changes: reaching
// "connected" resets the counter; a "disconnected" while the user still
// wants the session schedules the next attempt (or gives up once the
// schedule is exhausted). A room closed with a reason token is not
// rejoined: the token may land after the "disconnected" of a failed
// connect, so the timer checks it when it fires. Nor is a connect whose
// signing failed (authSession): the user rejoins by button. Plain ref-shaped params, same testability pattern
// as teardownSession above. `giveUp`: no automatic rejoin will come (the
// schedule is exhausted, or the timer found it barred), so the capture kept
// for it is dropped.
export function handleSessionStatus(
	refs: ReconnectRefs,
	status: ConnectionState,
	wantsSession: boolean,
	reconnect: () => void,
	giveUp: () => void = () => {},
): void {
	if (status === "connected") {
		refs.attempt.current = 0;
		return;
	}
	if (status !== "disconnected" || !wantsSession) return;
	const delay = reconnectDelayMs(refs.attempt.current);
	if (delay === null) {
		giveUp();
		return;
	}
	refs.attempt.current += 1;
	refs.timer.current = setTimeout(() => {
		refs.timer.current = null;
		const s = useMoqtChatStore.getState();
		if (!s.roomClosed && !s.authFailed) reconnect();
		else giveUp();
	}, delay);
}

// GOAWAY / session draining (MoqtChatClient's onGoaway): while the user
// still wants the room, reconnect right away -- to the New Session URI when
// the hub named one, else to the same URI. The fresh connect() publishes,
// announces and subscribes everything again, the running screen share and
// camera included (lib/videoHandover.ts) -- but a screen share does not
// follow the session to another origin without the user acting: `moved`
// stops it first.
// A URI naming the other transport (wss:// on WebTransport, https:// on
// QMux) goes to `sw` instead: the make-before-break switch
// (lib/transportSwitch.ts), at the URI mapped to https.
export function handleGoaway(
	args: { url: string } | null,
	newUri: string,
	reconnect: (url: string, mode?: TransportMode) => void,
	moved: () => void = () => {},
	sw?: {
		kind: MoqtChatClient["transportKind"];
		to: (target: TransportMode, url: string) => void;
	},
): void {
	if (!args) return;
	const target = sw && goawayTarget(sw.kind, newUri);
	// An unmappable New Session URI goes on as is: connect() reports it.
	const next =
		relayHttps(newUri.replace(/^wss:/, "https:") || args.url) ?? newUri;
	if (movedOrigin(args.url, next)) moved();
	// The selector governs the seamless switch too: a forbidden target gets
	// allowedTransport's notice here and the stored-mode rejoin below.
	const allowed = target && allowedTransport(target);
	if (allowed) sw.to(allowed, next);
	// The plain reconnect dials the transport the URI's scheme names: a
	// wss:// target may not listen for WebTransport at all (finding 7).
	else reconnect(next, target ? undefined : schemeTransport(newUri));
}

/** The transport a GOAWAY told the rejoin to use, unless the user's
 * selector pins the other one: then a notice, and the stored behavior. */
export function allowedTransport(
	mode?: TransportMode,
): TransportMode | undefined {
	const selector = useMoqtChatStore.getState().transportMode;
	if (!mode || mode === "auto" || selector === "auto" || selector === mode)
		return mode;
	notify(
		"warning",
		`Staying on ${TRANSPORT_NAME[KIND_OF[selector]]}: the server asked for ` +
			`${TRANSPORT_NAME[KIND_OF[mode]]}, which the transport setting does not allow`,
	);
	return undefined;
}

type SessionArgs = {
	url: string;
	localId: string;
	certHashesHex: string[];
	nickname: string;
	/** Pinned by a GOAWAY whose URI named a transport (allowedTransport);
	 * undefined dials under the user's selector. */
	mode?: TransportMode;
};

/** What switchSession moves from the old client to the new one: the
 * hook's refs, plus a client factory with the session's callbacks. */
export type SwitchCtx = {
	client: { current: MoqtChatClient | null };
	voice: {
		current: Pick<MoqtVoiceClient, "rebind" | "publishAudioTrack"> | null;
	};
	screen: {
		current: Pick<MoqtScreenClient, "rebind" | "publishScreenTrack"> | null;
	};
	camera: { current: Pick<CameraSession, "rebind" | "reattach"> | null };
	nickSync: { current: (() => void) | null };
	args: { current: SessionArgs | null };
	reconnect: ReconnectRefs;
	make(mode: TransportMode): MoqtChatClient;
	ownShare(): Capture | null;
	/** The plain rejoin, when a switch lost the session. */
	rejoin(): void;
};

const KIND_OF = { quic: "webtransport", qmux: "qmux-ws" } as const;

/** Moves the call to `target` (at `url`, else the session's): the new
 * client subscribes what the old one has, the old one closes, then the own
 * tracks go out on the new one -- after the close, since the hub lets one
 * session hold a participant id and a PUBLISH claims it. The mic, the
 * share and the camera keep running; the voice, screen and camera clients
 * move along (rebind). Auto, or the transport in use, keeps the session.
 * False when the switch failed (the old session is kept). */
export async function switchSession(
	ctx: SwitchCtx,
	target: TransportMode,
	url?: string,
): Promise<boolean> {
	const old = ctx.client.current;
	const args = ctx.args.current;
	if (!old || !args || !moves(old, target)) return true;
	const store = useMoqtChatStore.getState();
	if (store.transportSwitching) return true; // one at a time: ignored
	store.setTransportSwitching(true);
	retired.add(old);
	try {
		const ok = await runSwitch(ctx, old, args, target, url ?? args.url);
		// Kept: its id stays its own, so a later `replaced` is real.
		if (ctx.client.current === old) retired.delete(old);
		return ok;
	} finally {
		useMoqtChatStore.getState().setTransportSwitching(false);
		const act = pendingGoaway;
		pendingGoaway = null;
		act?.();
	}
}

// A GOAWAY that came while a switch ran: acted on once it settles.
let pendingGoaway: (() => void) | null = null;

/** Runs a GOAWAY's handling now, or after the running switch settles (the
 * latest one wins): the switch would ignore it, and the URI is lost. */
export function deferGoaway(act: () => void): void {
	if (useMoqtChatStore.getState().transportSwitching) pendingGoaway = act;
	else act();
}

// switchTransport's deps from `from`: a new client is settling until
// adopted; the swap is refused once a connect() took over or the user left.
function switchDeps(
	ctx: SwitchCtx,
	from: MoqtChatClient,
	args: SessionArgs,
	to: string,
): SwitchDeps<MoqtChatClient> {
	return {
		make: (mode) => {
			const c = ctx.make(mode);
			settling.add(c);
			return c;
		},
		connect: (c) => c.connect(to, args.certHashesHex, false),
		swap: (c) => {
			if (ctx.client.current !== from || !ctx.args.current) return false;
			ctx.client.current = c;
			return true;
		},
	};
}

async function runSwitch(
	ctx: SwitchCtx,
	old: MoqtChatClient,
	args: SessionArgs,
	target: TransportMode,
	to: string,
): Promise<boolean> {
	const oldClosed = old.webTransport?.closed;
	const deps = switchDeps(ctx, old, args, to);
	// The old session joined with a key: the hub hands our id over to the
	// new session on PUBLISH, so it publishes before the old one closes and
	// peers see no leave. A refused chat PUBLISH moved nothing: the old one
	// stays open.
	let held: Promise<Adopt> | undefined;
	if (old.signed)
		deps.adopt = async (c) => {
			held = adopted(ctx, c, args);
			return (await held) !== "refused";
		};
	const r = await switchTransport(old, target, deps);
	if (!r.ok) return kept(ctx, old, r.reason);
	moveUrl(ctx, args, to);
	const got = await (held ?? adopted(ctx, r.client, args));
	if (got === "ok") return switched(r.client, r.gap);
	if (held && got === "refused") return keep(ctx, old, r.client, args);
	if (held) return lost(ctx); // no same-id retry: the id went over already
	return retrySameId(ctx, r.client, args, target, to, oldClosed);
}

// Keyless: the hub saw our PUBLISH before the old close (id-taken). Once
// more under the same id, after the old close has landed (bounded wait).
async function retrySameId(
	ctx: SwitchCtx,
	c: MoqtChatClient,
	args: SessionArgs,
	target: TransportMode,
	to: string,
	oldClosed: Promise<unknown> | undefined,
): Promise<boolean> {
	await Promise.race([
		Promise.allSettled([oldClosed]),
		new Promise((r) => setTimeout(r, SWITCH_RETRY_DELAY_MS)),
	]);
	const again = await switchTransport(c, target, switchDeps(ctx, c, args, to));
	if (again.ok && (await adopted(ctx, again.client, args)) === "ok")
		return switched(again.client, true);
	return lost(ctx);
}

// The new session's chat PUBLISH was refused before the old one closed:
// back to the old one (unless the user left meanwhile, or it died during
// the round trip: then the session is lost).
function keep(
	ctx: SwitchCtx,
	old: MoqtChatClient,
	c: MoqtChatClient,
	args: SessionArgs,
): boolean {
	c.close();
	if (!ctx.args.current) {
		old.close();
		return false;
	}
	if (!old.webTransport) return lost(ctx);
	ctx.client.current = old;
	ctx.args.current = args;
	return kept(ctx, old, "the hub refused the new session");
}

// "superseded": another connection took over and reports itself, so no
// notice.
function kept(ctx: SwitchCtx, old: MoqtChatClient, why: string): false {
	if (ctx.args.current && why !== "superseded")
		notify("warning", `Kept ${kindName(old)}: ${why}`);
	return false;
}

// The switch's URL becomes the session's; left meanwhile, the args stay
// cleared.
function moveUrl(ctx: SwitchCtx, args: SessionArgs, to: string): void {
	if (ctx.args.current) ctx.args.current = { ...args, url: to };
}

function lost(ctx: SwitchCtx): true {
	if (!ctx.args.current) return true; // left meanwhile
	notify("warning", "Lost the session while switching: rejoining");
	ctx.rejoin();
	return true;
}

function switched(c: MoqtChatClient, gap?: boolean): true {
	const name = kindName(c);
	if (gap)
		notify(
			"warning",
			`Reconnected over ${name}: what was sent in the gap may be missing`,
		);
	else notify("info", `Switched to ${name}`);
	return true;
}

// "refused": the chat PUBLISH was refused, nothing moved yet; "lost":
// the session closed, or the adopt timed out, midway.
type Adopt = "ok" | "refused" | "lost";

// adoptClient settled `c` as the session's client; it reports again.
// Bounded: a hub that answers nothing fails the adopt after
// HUB_SETUP_TIMEOUT_MS, and the adopt stops at its next step.
async function adopted(
	ctx: SwitchCtx,
	c: MoqtChatClient,
	args: SessionArgs,
): Promise<Adopt> {
	let timer: ReturnType<typeof setTimeout> | undefined;
	let over = false;
	const late = new Promise<Adopt>((r) => {
		timer = setTimeout(() => {
			over = true;
			r("lost");
		}, HUB_SETUP_TIMEOUT_MS);
	});
	const live = () => !over && ctx.client.current === c;
	const got = await Promise.race([
		adoptClient(ctx, c, args, live).catch((): Adopt => "lost"),
		late,
	]);
	clearTimeout(timer);
	if (got === "ok") settling.delete(c);
	return got;
}

// Whether `target` is another transport than `c`'s (Auto keeps it).
const moves = (c: MoqtChatClient, target: TransportMode) =>
	target !== "auto" && KIND_OF[target] !== c.transportKind;

// A connected client always has a transport kind.
const kindName = (c: MoqtChatClient) =>
	TRANSPORT_NAME[c.transportKind as keyof typeof TRANSPORT_NAME];

// The session's own tracks on the newly current client `c`, step by step
// while `live` holds.
async function adoptClient(
	ctx: SwitchCtx,
	c: MoqtChatClient,
	args: SessionArgs,
	live: () => boolean,
): Promise<Adopt> {
	if (!(await c.publishChat())) return "refused";
	for (const step of adoptSteps(ctx, c, args, live)) {
		if (!live()) return "lost";
		await step();
	}
	return live() && c.webTransport ? "ok" : "lost";
}

// After the chat PUBLISH: the store, voice, video (awaited: a same-key
// switch closes the old session right after), nickname, Nostr + announce.
function adoptSteps(
	ctx: SwitchCtx,
	c: MoqtChatClient,
	args: SessionArgs,
	live: () => boolean,
): (() => Promise<unknown>)[] {
	const store = useMoqtChatStore.getState();
	const { voice, screen, camera } = {
		voice: ctx.voice.current,
		screen: ctx.screen.current,
		camera: ctx.camera.current,
	};
	return [
		async () => {
			cancelReconnect(ctx.reconnect);
			ctx.reconnect.attempt.current = 0;
			store.setConnectionState("connected");
			store.setScreenSwitching(c.trackSwitching);
			store.setActiveTransport(c.transportKind);
			voice?.rebind(c);
			await voice?.publishAudioTrack().catch(() => {});
		},
		() => {
			screen?.rebind(c);
			camera?.rebind(c);
			return handOverVideo({
				screen: ctx.ownShare(),
				publishScreen: async () => screen?.publishScreenTrack(),
				onScreenBack: () => store.addScreenTile("own"),
				camera,
				live,
			}).catch(() => {});
		},
		async () => {
			ctx.nickSync.current?.();
			ctx.nickSync.current = syncNickname(
				args.nickname,
				args.localId,
				c,
				store.setNickname,
			);
			await c.publishNostrTracks();
			await c.announce();
			// Gate B's residual (s40 runs 1/4): a chat write still unconfirmed
			// on the old session dies with its close -- re-send what just went
			// out; every page drops the repeat by event id (a guest's by
			// "<sender>:<messageId>"). Neither rejects.
			await chatNostr.current?.republishRecent(REPUBLISH_CHAT_MS);
			await republishGuest(c, REPUBLISH_CHAT_MS);
		},
	];
}

// Draws a decoded remote screen frame and feeds its sender's stall detector.
// Outside useMoqtChat, which is at its Halstead cap.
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

export function cancelReconnect(refs: ReconnectRefs): void {
	if (refs.timer.current !== null) {
		clearTimeout(refs.timer.current);
		refs.timer.current = null;
	}
}

// Apply the rail's master/per-peer volume controls to the live gain
// nodes: the peer GainNode carries that peer's own slider (clamped by
// outputMixer.ts's effectiveGain against unity), the master GainNode
// carries the master slider -- the two multiply acoustically once
// connected in series (playbackSink.ts), so neither setter folds the
// other's value in.
function useVolumes(sinkRef: { current: PlaybackSink | null }): void {
	const masterVolume = useMoqtChatStore((s) => s.masterVolume);
	const peerVolumes = useMoqtChatStore((s) => s.peerVolumes);
	useEffect(() => {
		const sink = sinkRef.current;
		if (!sink) return;
		sink.setMasterGain(effectiveGain(masterVolume, 1));
		for (const [id, v] of Object.entries(peerVolumes)) {
			sink.setPeerGain(id, effectiveGain(v, 1));
		}
	}, [sinkRef, masterVolume, peerVolumes]);
}

/** The store's functions. They never change, unlike its values, which a
 * long-lived callback must read through getState(). */
type StoreActions = {
	[K in keyof MoqtChatState as MoqtChatState[K] extends (
		...args: never[]
	) => unknown
		? K
		: never]: MoqtChatState[K];
};

export function useMoqtChat() {
	// No subscription: the page would render on every store change, and every
	// callback below would be a new one.
	const store: StoreActions = useMoqtChatStore.getInitialState();
	const [micError, setMicError] = useState<string | null>(null);
	// Why the last connect attempt failed (e.g. the hub did not negotiate
	// moqt-23); cleared once a connect succeeds or the user leaves.
	const [connectError, setConnectError] = useState<string | null>(null);

	const clientRef = useRef<MoqtChatClient | null>(null);
	const voiceRef = useRef<MoqtVoiceClient | null>(null);
	const screenRef = useRef<MoqtScreenClient | null>(null);
	const {
		session: cameraRef,
		start: startCamera,
		api: cameraApi,
	} = useCameraVideo(makeProcessor);
	// One frame reassembler per remote sender AND variant ("<id>/hi",
	// "<id>/lo"): moqtScreenWire.ts's reassembler is single-stream state (a
	// `pending` frame keyed by seq), so sharing one across senders would
	// corrupt whichever sender's frame wasn't currently being assembled the
	// moment two people share at once -- and each variant has its own seq
	// count, so a switch must not splice one variant's chunks onto the
	// other's pending frame. The decoder stays one per sender.
	const screenReassemblersRef = useRef<
		Map<string, ReturnType<typeof screenFrameReassemblerInit>>
	>(new Map());
	// width/height/codec ride only on a keyframe's idx===0 chunk (wire
	// format, moqtScreenWire.ts), but a frame reassembles on its LAST
	// arriving chunk, whose own fields are undefined -- so the keyframe's
	// metadata has to be remembered per-sender and reapplied at reassembly.
	const screenKeyframeMetaRef = useRef<
		Map<string, { width?: number; height?: number; codec?: string }>
	>(new Map());
	// One stall detector per remote sender, fed by onFrame below and polled
	// from the drain loop's tick into the store's stalledScreenTiles.
	const screenStallRef = useRef<Map<string, StallDetector>>(new Map());
	// Arms the drain tick's own-stall auto-stop (shouldAutoStopOwnScreen):
	// true while a fresh share is running, flipped false the instant the
	// auto-stop fires so a capture stuck stalled for minutes only triggers
	// stopScreenShare's cleanup once. Re-armed by the next startScreenShare.
	const ownStallArmedRef = useRef(true);
	// stopScreenShare's identity is created below (after this ref), so the
	// drain tick calls through this indirection -- same shape as connectRef's
	// own doc for why a ref, not a direct closure, is needed here.
	const stopScreenShareRef = useRef<() => void>(() => {});
	const screenReceiveRef = useRef<ScreenReceivePipeline | null>(null);
	const screenShareRef = useRef<ScreenSharePipeline | null>(null);
	const micRef = useRef<MicPipeline | null>(null);
	// The RNNoise AudioWorklet graph, when the noiseSuppressor dep above
	// actually ran (rnnoiseOn was true and it didn't throw) -- stopped
	// alongside the mic in teardownCurrentSession so its AudioContext doesn't
	// leak across a manual Rejoin.
	const noiseSuppressorRef = useRef<NoiseSuppressorHandle | null>(null);
	const receivePipelineRef = useRef<VoiceReceivePipeline | null>(null);
	const jitterBufferRef = useRef<JitterBufferManager | null>(null);
	// Per-peer voice quality: fed by chainVoiceTap (installed in startVoice)
	// and snapshotted into the store every QUALITY_SNAPSHOT_INTERVAL_MS by
	// qualityTimerRef, same shape as the drain loop's own timer ref.
	const qualityWindowRef = useRef<QualityWindow>(createQualityWindow());
	const qualityTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
	// Local speaking indicator: an AnalyserNode on whichever stream the
	// mic pipeline's encoder actually consumes (micPipeline.ts's onStream
	// dep), sampled every SPEAKING_SNAPSHOT_INTERVAL_MS.
	const localAnalyserRef = useRef<AnalyserNode | null>(null);
	// The source node feeding localAnalyserRef, held only so teardown can
	// disconnect it (it has no other use) -- otherwise the mic track's audio
	// graph node outlives the AudioContext.close() a manual Rejoin implies.
	const localSourceRef = useRef<MediaStreamAudioSourceNode | null>(null);
	const localScratchRef = useRef<Float32Array<ArrayBuffer>>(
		new Float32Array(ANALYSER_FFT_SIZE),
	);
	const speakingTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
	const previousVoiceTapRef = useRef<((e: VoiceTapEvent) => void) | undefined>(
		undefined,
	);
	const audioGateRef = useRef<AudioContextGate | null>(null);
	// The playback sink and the AudioContext it owns: page.tsx's volume
	// sliders apply through sinkRef (see the store-subscription effect
	// below), and its output-device select calls audioCtxRef's setSinkId.
	const sinkRef = useRef<PlaybackSink | null>(null);
	const audioCtxRef = useRef<AudioContext | null>(null);
	const knownSendersRef = useRef<Set<string>>(new Set());
	const localIdRef = useRef<string>("");
	const drainTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
	// registerPageLifecycleCleanup's own unregister, so teardownSession can
	// remove the beforeunload handler instead of piling up a new one on
	// every connect() (a manual Rejoin would otherwise leave the previous
	// session's handler still attached).
	const unregisterLifecycleRef = useRef<(() => void) | null>(null);
	// The session's nickname re-announce subscription (lib/nicknameSync.ts).
	const stopNicknameSyncRef = useRef<(() => void) | null>(null);
	// Auto-rejoin state: the back-off timer/attempt pair handleSessionStatus
	// drives, the last connect()'s arguments (non-null while the user wants
	// the session, i.e. between connect() and leave()), and the latest
	// connect() itself -- the timer outlives the render that scheduled it.
	const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
	const reconnectAttemptRef = useRef(0);
	const sessionArgsRef = useRef<SessionArgs | null>(null);
	// The current session's switchSession (set by connect).
	const switchRef = useRef<
		(target: TransportMode, url?: string) => Promise<boolean>
	>(async () => true);
	const connectRef = useRef<
		| ((
				url: string,
				localId: string,
				certHashesHex: string[],
				nickname?: string,
				mode?: TransportMode,
				dialMode?: TransportMode,
		  ) => Promise<void>)
		| null
	>(null);
	// One <canvas> per screen-share tile (remote senders keyed by participant
	// id, own outgoing preview keyed by "own"). page.tsx registers/unregisters
	// as tiles mount/unmount; the decode pipeline's onFrame draws into
	// whichever canvas is currently registered for that sender, or drops the
	// frame if the tile isn't mounted (e.g. between store update and render).
	const screenCanvasRefs = useRef<Map<string, HTMLCanvasElement>>(new Map());
	const registerScreenCanvas = useCallback(
		(id: string, el: HTMLCanvasElement | null) => {
			if (el) screenCanvasRefs.current.set(id, el);
			else screenCanvasRefs.current.delete(id);
		},
		[],
	);

	// Draws one decoded/captured frame into whichever tile canvas is
	// currently registered for `key` ("own" for the local outgoing preview,
	// a participant id for a remote sender) -- shared by the receive-side
	// onFrame callback below and startScreenShare's own-preview draw, so both
	// tiles use the identical draw-then-close contract. Every tile's backing
	// store follows the frame's own size (screenTileSize.ts) so CSS can
	// scale it without changing its aspect -- the own preview included, so
	// a portrait share previews as portrait.
	const drawScreenFrame = useCallback(
		(key: string, frame: DrawableFrame) =>
			drawFrameInto(screenCanvasRefs.current, key, frame),
		[],
	);

	const startDrainLoop = useCallback(() => {
		const clock = createDrainClock(DRAIN_INTERVAL_MS, DRAIN_MAX_TICKS);
		const tick = () => {
			const now = performance.now();
			drainDue(
				receivePipelineRef.current,
				knownSendersRef.current,
				clock.ticksDue(now),
			);
			cameraRef.current?.tick(now);
			for (const [key, d] of screenStallRef.current) {
				const stalled = d.isStalled(now);
				useMoqtChatStore.getState().setScreenTileStalled(key, stalled);
				if (shouldAutoStopOwnScreen(key, stalled, ownStallArmedRef.current)) {
					ownStallArmedRef.current = false;
					useMoqtChatStore
						.getState()
						.setScreenShareError(
							"Screen sharing stopped. Press Start sharing to share again.",
						);
					stopScreenShareRef.current();
				}
			}
			drainTimerRef.current = setTimeout(tick, DRAIN_INTERVAL_MS);
		};
		tick();
	}, [cameraRef]);

	const teardownCurrentSession = useCallback(
		(keepCapture = false) => {
			teardownSession(
				{
					drainTimer: drainTimerRef,
					qualityTimer: qualityTimerRef,
					speakingTimer: speakingTimerRef,
					previousVoiceTap: previousVoiceTapRef,
					mic: micRef,
					voice: voiceRef,
					receivePipeline: receivePipelineRef,
					knownSenders: knownSendersRef,
					screenShare: screenShareRef,
					screen: screenRef,
					screenReceive: screenReceiveRef,
					screenReassemblers: screenReassemblersRef,
					screenKeyframeMeta: screenKeyframeMetaRef,
					screenStall: screenStallRef,
					camera: cameraRef,
					client: clientRef,
					unregisterLifecycle: unregisterLifecycleRef,
					stopNicknameSync: stopNicknameSyncRef,
					audioCtx: audioCtxRef,
				},
				store,
				keepCapture,
			);
			sinkRef.current = null;
			localSourceRef.current?.disconnect();
			localSourceRef.current = null;
			localAnalyserRef.current?.disconnect();
			localAnalyserRef.current = null;
			store.setLocalSpeaking(false);
			noiseSuppressorRef.current?.stop();
			noiseSuppressorRef.current = null;
		},
		[store, cameraRef],
	);

	const startVoice = useCallback(
		async (localId: string, chat: MoqtChatClient) => {
			const audioCtx = new AudioContext();
			audioCtxRef.current = audioCtx;
			const sink = createPlaybackSink(audioCtx, {
				// Remote speaking indicator: same window/threshold as the local side
				// (voiceQuality.ts's onLevel), snapshotted by the same timer below.
				onLevel: (senderKey, level) =>
					qualityWindowRef.current.onLevel(senderKey, level),
				trim: (senderKey, lagMs, quiet) =>
					jitterBufferRef.current?.trim(senderKey, lagMs, quiet) ?? false,
			});
			sinkRef.current = sink;
			// Pick up whatever the rail's sliders were already set to (e.g. a
			// manual Rejoin after tuning volumes) -- the effect below only fires
			// on a later slider change, not on sink creation itself.
			const state = useMoqtChatStore.getState();
			sink.setMasterGain(effectiveGain(state.masterVolume, 1));
			for (const [id, v] of Object.entries(state.peerVolumes)) {
				sink.setPeerGain(id, effectiveGain(v, 1));
			}
			const audioGate = createAudioContextGate(
				() =>
					audioCtx as unknown as {
						state: "suspended" | "running" | "closed";
						resume: () => Promise<void>;
					},
				{
					onResumeFailed: () =>
						setMicError("Audio playback permission was blocked by the browser"),
					play: sink.play,
				},
			);
			audioGateRef.current = audioGate;
			await audioGate.resumeFromUserGesture();

			jitterBufferRef.current = new JitterBufferManager(
				localId,
				JITTER_BUFFER_CAPACITY,
			);
			receivePipelineRef.current = createVoiceReceivePipeline({
				jitterBuffer: jitterBufferRef.current,
				AudioDecoderCtor: OpusChunkDecoder as never,
				enqueuePlayback: (senderKey, frame) =>
					audioGate.enqueue(senderKey, frame),
			});
			startDrainLoop();

			// Feed the quality window from the same tap point the load harness
			// uses, chained so an already-installed harness tap keeps working
			// (chainVoiceTap's own doc), then snapshot it into the store once a
			// second per the task brief. previousVoiceTapRef remembers exactly
			// what was installed before THIS session's own chain, so teardown can
			// restore it verbatim instead of nesting one more closure per
			// connect/rejoin cycle.
			const globalTap = globalThis as {
				__wiredVoiceTap?: (e: VoiceTapEvent) => void;
			};
			previousVoiceTapRef.current = globalTap.__wiredVoiceTap;
			globalTap.__wiredVoiceTap = chainVoiceTap(
				qualityWindowRef.current,
				previousVoiceTapRef.current,
			);
			qualityTimerRef.current = setInterval(() => {
				for (const key of knownSendersRef.current) {
					const level = qualityLevel(qualityWindowRef.current.snapshot(key));
					useMoqtChatStore.getState().setVoiceQuality(key, level);
				}
			}, QUALITY_SNAPSHOT_INTERVAL_MS);

			// Speaking indicator, both directions, on one 100ms timer: local reads
			// the AnalyserNode micPipeline's onStream dep attaches below; remote
			// reads the quality window's speaking flag (fed by the sink's onLevel
			// above).
			speakingTimerRef.current = setInterval(() => {
				const analyser = localAnalyserRef.current;
				if (analyser) {
					const level = sampleLocalLevel(analyser, localScratchRef.current);
					useMoqtChatStore.getState().setLocalSpeaking(isSpeaking(level));
				}
				for (const key of knownSendersRef.current) {
					useMoqtChatStore
						.getState()
						.setSpeaking(key, qualityWindowRef.current.snapshotSpeaking(key));
				}
			}, SPEAKING_SNAPSHOT_INTERVAL_MS);

			const voice = new MoqtVoiceClient(chat, {
				onOpusFrame: (participantId, payload) => {
					knownSendersRef.current.add(participantId);
					receivePipelineRef.current?.handleObjectPayload(
						payload,
						participantId,
					);
				},
			});
			voiceRef.current = voice;
			await voice.publishAudioTrack();
			// Peers' audio is subscribed as discovery reports them
			// (handleRoomNamespace), once announce() runs after this.

			startMicPipeline({
				getUserMedia: (c) => navigator.mediaDevices.getUserMedia(c),
				makeProcessor,
				AudioEncoderCtor: AudioEncoder as never,
				sendVoiceFrame: (bytes) => voice.sendOpusFrame(bytes),
				isMuted: () => useMoqtChatStore.getState().muted,
				isConfigSupported: micPipelineIsConfigSupported(),
				rnnoiseOn: useMoqtChatStore.getState().noiseSuppressionEnabled,
				noiseSuppressor: async (track) => {
					// VAD consumption is a later task's job (brief); onVad is wired
					// here only so the worklet has somewhere to post to.
					const handle = await startNoiseSuppressor(
						track as unknown as MediaStreamTrack,
						() => {},
						// Deployed under a subpath (GitHub Pages' /wired/moqt_chat/),
						// and startNoiseSuppressor's own worklet/wasm fetches are the
						// one place in this app that build a URL by hand instead of
						// going through Next's own basePath-aware asset helpers --
						// without this, both fetches 404 against the site root and
						// noise suppression silently falls back to the browser's
						// built-in NS on every real deployment (never caught by e2e,
						// which always runs with NS off, see joinPrefs.ts).
						process.env.NEXT_PUBLIC_BASE_PATH ?? "",
					);
					noiseSuppressorRef.current = handle;
					return handle.outputTrack as unknown as { stop: () => void };
				},
				onError: () => setMicError("Microphone permission was denied"),
				onEncodeError: () =>
					setMicError("Microphone audio could not be encoded"),
				onSendFailing: () =>
					setMicError(
						"Voice isn't reaching other participants (connection trouble)",
					),
				// Local half of the speaking indicator: attach an analyser to
				// whichever track the encoder ends up consuming (the RNNoise output
				// track when NS succeeded, the raw mic track otherwise --
				// micPipeline.ts's own doc).
				onStream: (track) => {
					const analyser = audioCtx.createAnalyser();
					analyser.fftSize = ANALYSER_FFT_SIZE;
					const source = audioCtx.createMediaStreamSource(
						new MediaStream([track as unknown as MediaStreamTrack]),
					);
					source.connect(analyser);
					localSourceRef.current = source;
					localAnalyserRef.current = analyser;
				},
			})
				.then((mic) => {
					micRef.current = mic;
				})
				.catch(() => {});
		},
		[startDrainLoop],
	);

	const connect = useCallback(
		async (
			input: string,
			localId: string,
			certHashesHex: string[],
			nickname = "",
			mode?: TransportMode,
			// A reconnect address's scheme names the transport for THAT dial
			// only; `mode` is what the session stores for later rejoins.
			dialMode?: TransportMode,
		) => {
			const reconnectRefs = {
				timer: reconnectTimerRef,
				attempt: reconnectAttemptRef,
			};
			// A manual Rejoin (connect() called while a previous session is
			// still up) must not stack a second drain loop / retry timer / mic /
			// lifecycle handler on top of the first -- tear the old session down
			// before starting the new one. leave() itself calls the same
			// teardown for the "give up on the room" path. It also cancels any
			// pending automatic rejoin, and drops the session args across the
			// teardown so the old session's own close cannot schedule one.
			cancelReconnect(reconnectRefs);
			sessionArgsRef.current = null;
			teardownCurrentSession(true); // not Leave: the capture goes on
			const url = connectUrl(input, setConnectError, store);
			if (url === null) return;
			// The running share as lib/videoHandover.ts's Capture.
			const ownShare = () =>
				shareCapture(screenShareRef.current, stopScreenShareRef.current);
			sessionArgsRef.current = { url, localId, certHashesHex, nickname, mode };
			localIdRef.current = localId;
			setMicError(null);
			store.clearPeers();
			// Messages are kept: an automatic rejoin after a drop must not wipe
			// the history the user was reading. leave() clears them (it is the
			// "done with this room" path). Remote screen tiles are dropped --
			// they belong to the previous session's senders, and a sender who is
			// still sharing re-appears on its first decoded frame.
			store.clearScreenTiles();

			// Every status report for this session -- the client's own
			// onStatusChange and a failed connect()'s rejection below -- funnels
			// through here, so the store and the auto-rejoin back-off see one
			// consistent stream. A torn-down session's late report is dropped.
			// `rejoin`: the automatic rejoin and GOAWAY's (to `next`, else the
			// same URL), through the latest connect().
			const rejoin = (next?: string, wanted?: TransportMode) => {
				const args = sessionArgsRef.current;
				if (args)
					void connectRef.current?.(
						next || args.url,
						args.localId,
						args.certHashesHex,
						args.nickname,
						args.mode,
						allowedTransport(wanted),
					);
			};
			// `self`: the client reporting; only the current one counts (a
			// transport switch's other client stays silent).
			const reportStatus = (status: ConnectionState, self = client) => {
				if (clientRef.current !== self) return;
				store.setConnectionState(status);
				handleSessionStatus(
					reconnectRefs,
					status,
					sessionArgsRef.current !== null,
					rejoin,
					() => {
						dropCapture(ownShare(), SCREEN_LOST_TEXT);
						cameraRef.current?.drop();
					},
				);
			};
			// Shared by this session's clients: a transport switch's new one
			// (switchSession) gets the same, with its own status report.
			const callbacks: MoqtChatCallbacks = {
				...moqtChatCallbacks(store, () => clientRef.current ?? client),
				onUnknownUniStream: (header, firstChunkTail, reader) =>
					routeUniStream(header, firstChunkTail, reader, {
						camera: cameraRef.current,
						screen: screenRef.current,
						voice: voiceRef.current,
					}),
				// Only voice sends OBJECT_DATAGRAMs (moqtVoiceClient.ts's
				// sendOpusFrame); screen is stream-borne, so no alias dispatch is
				// needed here yet.
				onUnknownDatagram: (datagram) => {
					voiceRef.current?.handleIncomingDatagram(datagram);
				},
				// Track switching is known once the hub's SETUP is in: it shows
				// the per-tile quality selector.
				onHubSetup: () =>
					store.setScreenSwitching(Boolean(clientRef.current?.trackSwitching)),
				onGoaway: (uri) =>
					deferGoaway(() =>
						handleGoaway(
							sessionArgsRef.current,
							uri,
							rejoin,
							() => dropCapture(ownShare(), SCREEN_MOVED_TEXT),
							{
								kind: clientRef.current?.transportKind,
								// A failed switch away from a going-away session: rejoin
								// over the GOAWAY's own transport (finding 7).
								to: (t, u) =>
									void switchRef.current(t, u).then((ok) => ok || rejoin(u, t)),
							},
						),
					),
				onNamespace: (suffix, active) =>
					handleRoomNamespace(suffix, active, {
						store,
						voice: voiceRef.current,
						jitterBuffer: jitterBufferRef.current,
						screen: screenRef.current,
						camera: cameraRef.current,
					}),
			};
			const make = (mode?: TransportMode) => {
				const c: MoqtChatClient = roomClient(
					localId,
					{ ...callbacks, onStatusChange: (s) => reportStatus(s, c) },
					mode,
				);
				return c;
			};
			const client = make(dialMode ?? mode);
			clientRef.current = client;
			switchRef.current = (target, to) =>
				switchSession(
					{
						client: clientRef,
						voice: voiceRef,
						screen: screenRef,
						camera: cameraRef,
						nickSync: stopNicknameSyncRef,
						args: sessionArgsRef,
						reconnect: reconnectRefs,
						make,
						ownShare,
						rejoin: () => rejoin(),
					},
					target,
					to,
				);

			// Screen-share receive side. Wrapped so a decode-pipeline throw can
			// never propagate into onUnknownUniStream's routing (which chat/voice
			// streams also flow through) -- see startScreenShare's own doc for
			// the send-side half of this isolation guarantee.
			screenReceiveRef.current = createScreenReceivePipeline({
				VideoDecoderCtor: VideoDecoder as never,
				EncodedVideoChunkCtor: EncodedVideoChunk,
				onFrame: screenFrameSink(screenStallRef.current, drawScreenFrame),
				onDecodeError: () =>
					useMoqtChatStore
						.getState()
						.setScreenShareError("A peer's screen share could not be decoded"),
			});
			const screen = new MoqtScreenClient(client, {
				// The send stream was reopened: the receiver's reassembler and
				// decoder can only resync on a keyframe.
				onStreamReset: () => screenShareRef.current?.requestKeyframe(),
				onUplinkFull: (variant) => screenShareRef.current?.congested(variant),
				onScreenChunk: screenChunkSink({
					screenReassemblers: screenReassemblersRef,
					screenKeyframeMeta: screenKeyframeMetaRef,
					screen: screenRef,
					screenReceive: screenReceiveRef,
				}),
			});
			screenRef.current = screen;
			startCamera(client);

			unregisterLifecycleRef.current = registerPageLifecycleCleanup({
				closeTransport: () => clientRef.current?.close(),
				getMicTracks: () => micTracksFrom(micRef.current),
			});

			await connectChatThenVoice(
				async () => {
					await client.connect(url, certHashesHex);
					setConnectError(null);
					void handOverVideo({
						screen: ownShare(),
						publishScreen: () => screen.publishScreenTrack(),
						onScreenBack: () => store.addScreenTile("own"),
						camera: cameraRef.current,
						live: () => clientRef.current === client,
					});
					stopNicknameSyncRef.current = syncNickname(
						nickname,
						localId,
						client,
						store.setNickname,
					);
				},
				() => startVoice(localId, client),
				// Connection failed (e.g. cert hash mismatch): fall back to
				// disconnected instead of leaving the join screen stuck on
				// "Connecting..." forever. The client itself stays silent on this
				// path, so this is the session's one "disconnected" -- and it
				// schedules the automatic rejoin.
				(err) => {
					// A torn-down session's late rejection: leave() already cleared it.
					if (clientRef.current === client)
						setConnectError(err instanceof Error ? err.message : null);
					reportStatus("disconnected");
				},
				(err) =>
					setMicError(
						err instanceof Error ? err.message : "Voice setup failed",
					),
				() => announceRoom(client),
			);
		},
		[
			store,
			startVoice,
			drawScreenFrame,
			teardownCurrentSession,
			startCamera,
			cameraRef,
		],
	);

	const sendMessage = useMemo(() => chatSender(clientRef, localIdRef), []);

	// Screen-share start/stop, modeled on startVoice/mic's shape but kept
	// fully independent: any failure here (getDisplayMedia rejection,
	// encoder error, decode error, publish/send failure) is caught and
	// surfaced ONLY through screenShareError, never through micError or the
	// chat connection state -- a screen-share failure must never break or
	// block chat/voice (task brief's isolation requirement). Verified by
	// reading every await/callback below: each is inside its own try/catch
	// or an error-only callback (onError/onEncodeError), and none of those
	// paths touch clientRef, voiceRef, or store.setConnectionState.
	const startScreenShare = useCallback(async () => {
		const client = clientRef.current;
		const screen = screenRef.current;
		if (!client || !screen) return;
		try {
			let capturedTrack: MediaStreamTrack | undefined;
			const pipeline = await captureThenPublishScreen(
				() =>
					startScreenSharePipeline({
						getDisplayMedia: async (c) => {
							const stream = await navigator.mediaDevices.getDisplayMedia(c);
							capturedTrack = stream.getVideoTracks()[0];
							return stream;
						},
						VideoEncoderCtor: VideoEncoder as never,
						// The current session's client: the share outlives a rejoin.
						...currentScreenSends(
							() => screenRef.current,
							screen.variantsEnabled,
						),
						onError: () =>
							store.setScreenShareError("Screen share permission was denied"),
						onEncodeError: () =>
							store.setScreenShareError("Screen share could not be encoded"),
					}),
				(p) => publishCapture(p, () => screen.publishScreenTrack()),
			);
			screenShareRef.current = pipeline;
			store.setScreenSharing(true);
			store.setScreenShareError(null);
			// Re-arm the own-stall auto-stop for this fresh share (see
			// ownStallArmedRef's own doc) -- a previous share's stall must not
			// suppress detection of a NEW stall in this one.
			ownStallArmedRef.current = true;
			store.addScreenTile("own");

			// Pump captured frames into the pipeline the same way micPipeline's
			// caller pumps audio frames -- read off a MediaStreamTrackProcessor
			// until the pipeline is stopped or the track ends.
			if (capturedTrack) {
				const processor = makeProcessor(capturedTrack);
				const reader = processor.readable.getReader();
				void (async () => {
					for (;;) {
						const { value, done } = await reader.read();
						if (done || pipeline.stopped) return;
						if (value) {
							// Draw the local preview BEFORE handing the frame to
							// pushFrame, which closes it once encode() has copied what it
							// needs -- drawing after would read a closed VideoFrame. A
							// draw failure (e.g. a transient canvas error) must not kill
							// the encode/send path -- the preview is cosmetic, the share
							// itself is not.
							try {
								drawScreenFrame(
									"own",
									value as CanvasImageSource & { close?: () => void },
								);
							} catch {
								// preview draw is best-effort; the network path continues below
							}
							// Same stall tracking as the receive side (onFrame's own doc):
							// getDisplayMedia's captured track can stop delivering frames
							// without ever firing "ended" (Chromium's known screen-capture
							// wedge). "own" shares screenStallRef/stalledScreenTiles with
							// the remote senders -- the drain tick below already polls
							// every key in the map generically.
							let ownStall = screenStallRef.current.get(OWN_SCREEN_KEY);
							if (!ownStall) {
								ownStall = createStallDetector(SCREEN_STALL_MS);
								screenStallRef.current.set(OWN_SCREEN_KEY, ownStall);
							}
							ownStall.frame(performance.now());
							pipeline.pushFrame(value as { close?: () => void });
						}
					}
				})().catch((err) =>
					store.setScreenShareError(
						err instanceof Error ? err.message : "Screen share capture failed",
					),
				);
			}
		} catch (err) {
			store.setScreenShareError(
				err instanceof Error ? err.message : "Screen share failed to start",
			);
		}
	}, [store, drawScreenFrame]);

	const stopScreenShare = useCallback(() => {
		try {
			screenShareRef.current?.stop();
		} catch {
			// stop() failing is not actionable -- the pipeline is being torn down
			// regardless, so surfacing an error here would only be noise.
		}
		screenShareRef.current = null;
		// Drop the own-tile stall detector and clear its flag -- without this a
		// stall raised right before "Stop sharing" would linger stale (and a
		// fresh createStallDetector on the next startScreenShare would otherwise
		// inherit nothing wrong, but the OLD flag would still read true until
		// the next drain tick recomputes it from a detector that no longer
		// exists here).
		clearOwnScreenStall(screenStallRef.current, store);
		// Also FIN the long-lived send stream (MoqtScreenClient.close(), same
		// shape as teardownSession's voice.close()): without this, a later
		// startScreenShare() reuses the OLD stream's writer (sendVideoChunk's
		// #write only opens a new one when #writer is unset) and never sends a
		// fresh SUBGROUP_HEADER. The hub clears its relay entry on every
		// re-PUBLISH, so those un-headered bytes classify as neither a
		// continuation nor a fresh stream and are silently dropped forever --
		// every viewer, rejoined or not, stops receiving frames from the very
		// moment sharing restarts.
		screenRef.current?.close();
		store.setScreenSharing(false);
		store.removeScreenTile("own");
	}, [store]);

	// The drain tick's auto-stop (above) calls through this ref rather than
	// stopScreenShare directly, since the tick is defined before
	// stopScreenShare exists (same indirection as connectRef's own doc).
	useEffect(() => {
		stopScreenShareRef.current = stopScreenShare;
	}, [stopScreenShare]);

	// Keep the auto-rejoin timer retrying through the CURRENT connect(): a
	// timer scheduled by an older render must not resurrect a stale closure's
	// session.
	useEffect(() => {
		connectRef.current = connect;
	}, [connect]);

	useVolumes(sinkRef);

	const leave = useCallback(() => {
		// The user no longer wants the session: cancel any pending automatic
		// rejoin, and drop the args first so the teardown below cannot
		// schedule a new one.
		cancelReconnect({ timer: reconnectTimerRef, attempt: reconnectAttemptRef });
		sessionArgsRef.current = null;
		afterRoomEnd(clientRef, () => {
			teardownCurrentSession();
			setMicError(null);
			setConnectError(null);
			store.clearPeers();
			store.clearMessages();
		});
	}, [teardownCurrentSession, store]);

	// Routes voice output to a chosen audiooutput device (AudioContext.setSinkId,
	// not yet in TS's DOM lib -- same as makeProcessor's MediaStreamTrackProcessor
	// cast above). No-ops before startVoice has created a context, or in a
	// browser without setSinkId (page.tsx's select isn't rendered there anyway,
	// via outputMixer.ts's canPickOutput).
	const setOutputDevice = useCallback((deviceId: string) => {
		const ctx = audioCtxRef.current as unknown as {
			setSinkId?: (id: string) => Promise<void>;
		} | null;
		void ctx?.setSinkId?.(deviceId);
	}, []);

	// A remote tile's quality selector (auto / high / low). The store shows
	// the choice at once and settles on what the screen client actually holds
	// (a refused SWITCH_FROM keeps the old one).
	// Only the participant's LATEST choice settles the store: an earlier one
	// finishing later must not flick the selector back.
	const screenQualityCallRef = useRef<Map<string, number>>(new Map());
	const setScreenQuality = useCallback(
		(id: string, quality: ScreenQuality) => {
			const screen = screenRef.current;
			if (!screen) return;
			const call = (screenQualityCallRef.current.get(id) ?? 0) + 1;
			screenQualityCallRef.current.set(id, call);
			store.setScreenTileQuality(id, quality);
			void screen
				.setScreenQuality(id, quality)
				.catch(() => {})
				.finally(() => {
					if (screenRef.current !== screen) return;
					const latest = screenQualityCallRef.current.get(id) === call;
					settleScreenTileQuality(
						useMoqtChatStore.getState(),
						id,
						screen.screenQuality(id),
						latest,
					);
				});
		},
		[store],
	);

	return {
		connect,
		// The in-call transport selector: Auto keeps the current transport.
		switchTransport: (mode: TransportMode) => void switchRef.current(mode),
		sendMessage,
		toggleMute,
		leave,
		micError,
		connectError,
		startScreenShare,
		stopScreenShare,
		registerScreenCanvas,
		setOutputDevice,
		setScreenQuality,
		...cameraApi,
	};
}
