// MOQT chat transport: wires the browser WebTransport API to the
// draft-ietf-moq-transport-23 codec in moqtWire.ts, matching the fixed hub
// protocol implemented by wired_server (examples/moqt_chat/server/,
// src/app/moqt/run/moqtrun.c). The draft is the WebTransport subprotocol
// (6.2.1): the client offers only "moqt-23" and refuses a session that
// negotiated anything else.
//
//  - Control streams (6.3): each side opens one uni stream starting with
//    SETUP (Type 0x2F00, which is also the stream type) and keeps it open
//    for the session's lifetime; GOAWAY arrives on the hub's.
//  - Every request (PUBLISH, SUBSCRIBE, PUBLISH_NAMESPACE,
//    SUBSCRIBE_NAMESPACE) opens its own bidirectional request stream
//    (6.4.2) with an even, client-chosen Request ID; its answer comes back
//    on that stream, so it is matched by stream, never by arrival order.
//    Resetting the stream cancels the request (6.4.2.3).
//  - Room membership is namespace discovery (4.1-4.2): each participant
//    announces wired/moqt_chat/<room>/<id> once its tracks are PUBLISHed
//    and watches the wired/moqt_chat/<room> prefix. A NAMESPACE subscribes that peer's
//    chat track with its history -- SUBSCRIBE's FILL_PARAMETERS (3.4) --
//    and a NAMESPACE_DONE cancels every subscription to it. Nothing is
//    polled.
//  - Chat messages are sent as one uni stream each: SUBGROUP_HEADER + one
//    Object (1 message = 1 Object = 1 Group = 1 Subgroup; an attachment
//    stream instead carries one Object per chunk in a Group of its own, see
//    sendMessage), matching moqdata.h's moqdata_msg_build layout on the
//    server side.

import { NOSTR_TRACKS, type NostrTrack } from "./moqNostr";
import {
	type AttachmentReassembler,
	attachmentReassemblerInit,
	buildAttachmentSubgroupHeader,
	decodeAttachmentChunkMessage,
	decodeTextPartMessage,
	encodeAttachmentChunkMessage,
	encodeTextPartMessage,
	isAttachmentChunkPayload,
	isTextPartPayload,
	pruneExpired,
	splitAttachmentIntoChunks,
	takeAttachmentChunk,
	takeTextPart,
	type WholeMessage,
} from "./moqtAttachmentWire";
import { authTokenOption } from "./moqtAuthWire";
import {
	MOQT_WT_PROTOCOL,
	type MoqtTransport,
	openTransport,
	sendOrderOf,
	TRACK_PRIORITY,
	TRANSPORT_DEPS,
	type TrackKind,
	type TransportDeps,
	type TransportMode,
} from "./moqtTransport";
import {
	bytesToUtf8,
	closingCodeOf,
	concatBytes,
	decodeControlFrame,
	decodeFetchObject,
	decodeGoaway,
	decodeNamespaceSuffix,
	decodeObjectDatagram,
	decodeParams,
	decodePublish,
	decodeRequestError,
	decodeSetup,
	decodeSubgroupHeader,
	decodeSubgroupObject,
	decodeSubscribeOk,
	decodeVarint,
	encodeControlFrame,
	encodeFillParameters,
	encodeLocationFilter,
	encodeNamespaceRequest,
	encodeParams,
	encodePublish,
	encodeRequestError,
	encodeRequestOk,
	encodeSetup,
	encodeSstsAlgorithms,
	encodeSubscribe,
	encodeVarint,
	type FetchObject,
	type FetchSeq,
	hasUnknownMandatoryProperty,
	hexToBytes,
	type Location,
	largestObjectOf,
	type MessageParam,
	MoqtDecodeError,
	MoqtMalformedTrackError,
	MoqtTruncatedError,
	newFetchSeq,
	type ObjectDatagram,
	PARAM_FILL_PARAMETERS,
	PARAM_LOCATION_FILTER,
	PARAM_NEW_GROUP_REQUEST,
	SETUP_OPTION_SSTS_ALGORITHMS,
	SSTS_ALGORITHM_BACKPRESSURE,
	SSTS_ALGORITHM_DEFAULT,
	type SubgroupHeader,
	sstsAlgorithmsOf,
	utf8ToBytes,
} from "./moqtWire";
import {
	NotConnectedError,
	requireConnected,
	SendFailedError,
} from "./sendErrors";
import {
	CANDIDATE_PARTICIPANT_IDS,
	chatRouteOf,
	nostrTrackAlias,
	ownTrackAlias,
} from "./trackAlias";
import { TrackGate } from "./trackGate";
import { readUniStreamHeader } from "./uniStreamHeader";

// Incoming datagrams queued before the read loop takes them. Chrome's
// default is 1, and it drops the oldest beyond that: a hub hiccup's burst
// of audio (s40: four frames in one task) lost all but the newest two.
// Three peers' 100 ms of audio (the playback backlog cap) is 15 frames;
// 32 doubles it. QMux's own default (1024) is kept.
const INCOMING_DATAGRAM_HWM = 32;

// Message type IDs used on the wire here (9, Table 5).
const MSG_TYPE_PUBLISH = 0x1dn;
const MSG_TYPE_SUBSCRIBE = 0x3n;
const MSG_TYPE_SUBSCRIBE_OK = 0x4n;
const MSG_TYPE_REQUEST_ERROR = 0x5n;
// REQUEST_ERROR code INTERNAL_ERROR (12.3, 16.12.2): what the hub answers
// a SUBSCRIBE whose fill it has no room for (moqtrun_fill_room).
const REQUEST_ERROR_INTERNAL = 0x0n;
// REQUEST_ERROR code NOT_SUPPORTED (12.3): this client serves no request
// the hub opens to it.
const REQUEST_ERROR_NOT_SUPPORTED = 0x3n;
// REQUEST_ERROR code UNSUPPORTED_EXTENSION (12.3): the answer to a PUBLISH
// carrying a Mandatory Track Property this client does not know (3.7).
const REQUEST_ERROR_UNSUPPORTED_EXTENSION = 0x33n;
// Every REQUEST_ERROR code draft-23 defines (16.12.2 Table 21); any other
// one counts as INTERNAL_ERROR (13).
const REQUEST_ERROR_CODES = new Set(
	[0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x9, 0xa, 0x10, 0x11, 0x12, 0x20, 0x31]
		.concat([0x33, 0x34, 0x35, 0x36])
		.map(BigInt),
);
const MSG_TYPE_REQUEST_OK = 0x7n;
const MSG_TYPE_REQUEST_UPDATE = 0x2n;
const MSG_TYPE_PUBLISH_NAMESPACE = 0x6n;
const MSG_TYPE_SUBSCRIBE_NAMESPACE = 0x50n;
const MSG_TYPE_NAMESPACE = 0x8n;
const MSG_TYPE_NAMESPACE_DONE = 0xen;
const MSG_TYPE_GOAWAY = 0x10n;
// The Track Property that lets subscribers ask for a new Group (10.6).
const PROPERTY_DYNAMIC_GROUPS = 0x30n;
const PROPERTY_MAX_CACHE_DURATION = 0x04n;
// SETUP (9.1): its Type doubles as the control stream's type (6.4.1).
const MSG_TYPE_SETUP = 0x2f00n;

// LOCATION_FILTER (9.19.9) of type Next Object (0x05): live delivery starts
// after the Largest Object. Paired with an open-ended fill range the hub
// ends at the Largest Object, every Object arrives exactly once (3.4).
const NEXT_OBJECT_FILTER = {
	type: PARAM_LOCATION_FILTER,
	value: encodeLocationFilter({ type: 0x5n, fields: [] }),
};

/** FILL_PARAMETERS (9.19.15) asking for the joiningStart Groups before the
 * Largest Object's Group plus that Group: Location Filter Relative Start
 * N = joiningStart + 1, i.e. from {Largest.Group + 1 - N, 0} (9.19.9) up to
 * the Largest Object. */
function fillParam(joiningStart: bigint): MessageParam {
	const relativeStart = encodeLocationFilter({
		type: 0x1n,
		fields: [joiningStart + 1n],
	});
	return {
		type: PARAM_FILL_PARAMETERS,
		value: encodeFillParameters([
			{ type: PARAM_LOCATION_FILTER, value: relativeStart },
		]),
	};
}

// The SSTS algorithms this client takes part in, most preferred first
// (tasks/moqt-trackswitch-plan.md 1): backpressure, then the default
// weighted-bandwidth one. Advertised in our own SETUP; the negotiated
// algorithm is the first of these the hub's SETUP also lists.
export const CLIENT_SSTS_ALGORITHMS = [
	SSTS_ALGORITHM_BACKPRESSURE,
	SSTS_ALGORITHM_DEFAULT,
];

/** Sorts parameters by ascending Type, as encodeParams' Type deltas need. */
function byType(params: MessageParam[]): MessageParam[] {
	return [...params].sort((a, b) =>
		a.type < b.type ? -1 : a.type > b.type ? 1 : 0,
	);
}

// Chat history a joiner asks for: the last CHAT_HISTORY_GROUPS Groups of
// each peer's chat track (one Group per message text, attachment or
// nickname), as far as the hub's cache still holds them.
const CHAT_HISTORY_GROUPS = 64n;

// A refused Nostr track SUBSCRIBE is sent once more after this long.
const NOSTR_RETRY_MS = 3000;

/** Chunk Objects per writer.write() on an attachment stream: 4 chunks of
 * MAX_ATTACHMENT_CHUNK_BYTES ~= 60 KiB per write, so send progress is
 * reported at Object boundaries without concatenating the attachment. */
export const ATTACHMENT_WRITE_BATCH_CHUNKS = 4;

// SUBGROUP_HEADER Type (moqdata.h MOQDATA_MSG builder): PROPERTIES off,
// SUBGROUP_ID_MODE 0b00, no end-of-group, DEFAULT_PRIORITY off, FIRST_OBJECT
// on: 0x10 (base) | 0x40 (FIRST_OBJECT) = 0x50. One Publisher Priority byte
// (TRACK_PRIORITY) follows the Group ID (draft-23 11.3.1).
// Exported for the voice, video and attachment wire files, which build the
// same shape of header.
export const SUBGROUP_HEADER_TYPE = 0x50n;

/** How long a connect waits for the hub's SETUP: the room hub's own
 * deadline for ours (CHATPEND_SETUP_MS, examples/moqt_chat/server/gate/chatpend.c). */
export const HUB_SETUP_TIMEOUT_MS = 5000;

// --- certificate fingerprint pinning --------------------------------------

export interface WebTransportConnectOptions {
	serverCertificateHashes?: { algorithm: "sha-256"; value: ArrayBuffer }[];
}

/** Parses colon/whitespace-tolerant SHA-256 hex fingerprints into the
 * WebTransport constructor's serverCertificateHashes option. Empty input
 * means "no pinning" (browser falls back to the WebPKI CA check). */
export function certHashesToWebTransportOptions(
	hexList: string[],
): WebTransportConnectOptions {
	if (hexList.length === 0) return {};
	const serverCertificateHashes = hexList.map((hex) => {
		const bytes = hexToBytes(hex.replace(/[^0-9a-fA-F]/g, ""));
		if (bytes.length !== 32) {
			throw new Error(
				`certificate hash must be 32 bytes (SHA-256), got ${bytes.length}`,
			);
		}
		return {
			algorithm: "sha-256" as const,
			value: bytes.buffer as ArrayBuffer,
		};
	});
	return { serverCertificateHashes };
}

// --- chat Object wire framing (SUBGROUP_HEADER + one Object) --------------

export interface ChatObjectInput {
	trackAlias: bigint;
	groupId: bigint;
	text: string;
}

/** Builds one complete SUBGROUP stream payload carrying a single chat
 * message: SUBGROUP_HEADER (Track Alias, Group ID) followed by one Object
 * (Object ID Delta 0 -- FIRST_OBJECT makes the delta the absolute id). */
export function buildChatObjectMessage(input: ChatObjectInput): Uint8Array {
	const payload = utf8ToBytes(input.text);
	return concatBytes([
		encodeVarint(SUBGROUP_HEADER_TYPE),
		encodeVarint(input.trackAlias),
		encodeVarint(input.groupId),
		Uint8Array.of(TRACK_PRIORITY.chat),
		encodeVarint(0n), // Object ID Delta (first object -> absolute id 0)
		encodeVarint(BigInt(payload.length)),
		payload,
	]);
}

export interface ParsedChatObject {
	trackAlias: bigint;
	groupId: bigint;
	text: string;
}

/** Inverse of buildChatObjectMessage: decodes a full SUBGROUP wire message
 * back into the track alias and chat text. Throws MoqtDecodeError on
 * malformed/truncated input. */
export function parseChatObjectMessage(wire: Uint8Array): ParsedChatObject {
	const { header, len } = decodeSubgroupHeader(wire);
	const { object } = decodeSubgroupObject(
		wire,
		len,
		header.flags.properties,
		0n,
		true,
	);
	return {
		trackAlias: header.trackAlias,
		groupId: header.groupId,
		text: bytesToUtf8(object.payload),
	};
}

// --- nickname self-announce (rides the same Object channel as chat) -------

// Rides in the chat Object's text (buildChatObjectMessage's own wire, no hub
// change): a marker no real chat message can produce by hand (NUL is not
// valid input to Compose's <input>), so parseNicknameFromChatText tells an
// announce apart from a normal message without a new SUBGROUP header field.
const NICKNAME_MARKER = "\u0000nick:";

export interface NicknameObjectInput {
	trackAlias: bigint;
	groupId: bigint;
	nickname: string;
}

/** Builds one self-announce message: same SUBGROUP_HEADER + Object framing
 * as buildChatObjectMessage, with the nickname marked so the receiver never
 * shows it in the chat log. */
export function buildNicknameObjectMessage(
	input: NicknameObjectInput,
): Uint8Array {
	if (!input.nickname) throw new Error("nickname must not be empty");
	return buildChatObjectMessage({
		trackAlias: input.trackAlias,
		groupId: input.groupId,
		text: NICKNAME_MARKER + input.nickname,
	});
}

/** Extracts the nickname from a parsed chat Object's text, or undefined if
 * it is an ordinary chat message. */
export function parseNicknameFromChatText(text: string): string | undefined {
	return text.startsWith(NICKNAME_MARKER)
		? text.slice(NICKNAME_MARKER.length)
		: undefined;
}

/** Classifies a raw chat-track Object payload before it is decoded any
 * further: an attachment chunk/text-part carries a binary marker byte
 * (0xFD/0xFE) that is not a valid UTF-8 lead byte (RFC 3629 caps lead bytes
 * at 0xF4), so neither can ever collide with real chat text; the nickname
 * marker (NUL, 0x00) is likewise not producible by hand in the chat input.
 * A payload starting with "{" is a Nostr event (nostr.ts): own text is never
 * sent bare (sendMessage wraps it in a 0xFE text part), so no collision.
 * #readChatObjectStream uses this to pick a decode path without running
 * binary attachment bytes through the UTF-8 decoder. */
export function classifyChatPayload(
	payload: Uint8Array,
): "text" | "nickname" | "attachment-text" | "attachment-chunk" | "nostr" {
	if (isAttachmentChunkPayload(payload)) return "attachment-chunk";
	if (isTextPartPayload(payload)) return "attachment-text";
	if (payload[0] === 0x7b) return "nostr";
	if (bytesToUtf8(payload).startsWith(NICKNAME_MARKER)) return "nickname";
	return "text";
}

// --- MOQT session over one WebTransport connection -------------------------

/** The room's Track Namespace, wired/moqt_chat/<room id> (roomLink.ts):
 * every track and announcement of the room sits under it. */
const roomNamespace = (room: string) =>
	["wired", "moqt_chat", room].map(utf8ToBytes);

export interface ChatAttachment {
	bytes: Uint8Array;
	mimeType: string;
}

export interface MoqtChatCallbacks {
	onStatusChange(status: "connecting" | "connected" | "disconnected"): void;
	// Fires once per message, whether it carries attachments or not (a
	// plain-text message fires with attachments: []) -- the text-part and
	// attachment-chunk streams are reassembled into one call by
	// #handleMessagePart before this ever runs.
	// key ("<sender>:<messageId>") names the message across sessions: a
	// rejoin's history FETCH re-delivers messages already shown.
	onMessage(
		participantId: string,
		text: string,
		attachments: ChatAttachment[],
		key?: string,
	): void;
	// A Nostr event's JSON from a peer's chat or Nostr track, still
	// unverified: moqNostr.ts verifies and filters it. live is false for a
	// history fill; participant and track name the track it came on.
	onNostrEvent?(
		json: string,
		live: boolean,
		participant: string,
		track: NostrTrack,
	): void;
	// A nickname self-announce (buildNicknameObjectMessage) from participantId
	// -- never forwarded to onMessage, so it never appears in the chat log.
	onNickname?(participantId: string, nickname: string): void;
	// Fires for an incoming uni stream whose SUBGROUP_HEADER's Track Alias is
	// not this client's chat candidate-list mapping -- the audio track uses a
	// separate alias range (moqtVoiceClient.ts's ownAudioTrackAlias), the
	// screen-share track sits above it (moqtScreenClient.ts's
	// SCREEN_ALIAS_OFFSET), and neither is read to completion here (audio is a
	// long-lived stream the publisher keeps appending Objects to). The
	// header is already decoded (avoids re-parsing it); firstChunkTail is
	// whatever bytes followed the header in the SAME first chunk (often the
	// stream's first Object, since MoqtVoiceClient.sendOpusFrame writes the
	// header and first Object in one write() call) -- it must be handed to
	// the caller's own incremental reader before anything further pulled
	// from `reader`, or that Object's bytes are silently lost. reader lets
	// the caller keep consuming the same stream from exactly where this
	// class stopped -- no bytes are skipped or duplicated.
	onUnknownUniStream?(
		header: SubgroupHeader,
		firstChunkTail: Uint8Array,
		reader: ReadableStreamDefaultReader<Uint8Array>,
	): void;
	// The datagram counterpart to onUnknownUniStream: fires for an incoming
	// OBJECT_DATAGRAM whose Track Alias is outside the chat range (only the
	// audio track sends datagrams -- moqtVoiceClient.ts's sendOpusFrame). A
	// datagram is one whole Object, already decoded here; a malformed one is
	// dropped before this fires.
	onUnknownDatagram?(datagram: ObjectDatagram): void;
	// A NAMESPACE (active) or NAMESPACE_DONE (!active) from the room watch
	// (announce()): the suffix after wired/moqt_chat/<room>, e.g. ["user2"] for a
	// peer joining/leaving or ["user2", "screen"] for its screen share. Own
	// and out-of-pool ids never fire. A peer's chat subscription is already
	// handled here; the caller adds its own tracks (audio, screen).
	onNamespace?(suffix: string[], active: boolean): void;
	// The session is going away (draft-ietf-moq-transport-23 6.6.1): a GOAWAY
	// (9.2) on the hub's control stream (uri = its New Session URI, "" to
	// reuse the current one) or the WebTransport session draining (uri "").
	// Fires at most once per session; the caller reconnects.
	onGoaway?(uri: string): void;
	// The hub's SETUP arrived: the SSTS_ALGORITHMS it advertised ([] without
	// the option -- an extension-less hub).
	onHubSetup?(sstsAlgorithms: bigint[]): void;
	// The session closed cleanly with a non-empty reason (the hub's reason
	// token, roomAuth.ts), connected or not; fires before "disconnected".
	onCloseReason?(reason: string): void;
}

/** Per connect: the WebTransport URL to use for the server URL given and
 * the AUTHORIZATION TOKEN value for its SETUP (none when undefined). */
export type RoomSessionOf = (
	url: string,
) => Promise<{ url: string; token?: string }>;

// In ascending type order, as encodeKvpList needs them.
function trackProperties(dynamicGroups: boolean, maxCacheMs?: bigint) {
	return [
		...(maxCacheMs === undefined
			? []
			: [{ type: PROPERTY_MAX_CACHE_DURATION, num: maxCacheMs }]),
		...(dynamicGroups ? [{ type: PROPERTY_DYNAMIC_GROUPS, num: 1n }] : []),
	];
}

/** subscribeTrack's extra options. `params`: experimental extension
 * parameters (SWITCH_FROM, SWITCHING_SET_ASSIGNMENT) -- sent only when the
 * hub advertised SSTS_ALGORITHMS (trackSwitching), silently left out
 * otherwise, since there they are unknown parameters and close the
 * session. */
export interface SubscribeOptions {
	params?: MessageParam[];
}

/** A subscription's history: the joiningStart Groups before the Largest
 * Object's Group, plus that Group itself -- a fill (3.4) of Relative Start
 * joiningStart + 1 requested by the SUBSCRIBE itself. onObject sees every
 * fetched Object (End of Range / Group / Track indicators skipped); onDone
 * fires once, when the fill stream ends or none comes at all (nothing
 * published yet, refused, failed). */
export interface JoiningFetch {
	joiningStart: bigint;
	onObject(object: FetchObject): void;
	onDone(): void;
}

type Reply = { type: bigint; body: Uint8Array };

/** Writes one control message on a request stream. */
type Send = (type: bigint, body: Uint8Array) => void;

/** One request stream (6.4.2). */
interface Request {
	requestId: bigint;
	/** The first answer, undefined if the stream ended without one. */
	first: Promise<Reply | undefined>;
	/** Sends a REQUEST_UPDATE (9.5), or nothing while the last one is not
	 * answered: any MAX_REQUEST_UPDATES (9.1.7) allows one outstanding. */
	update(parameters: MessageParam[]): void;
	/** Resolves when the hub's side of the stream is over. */
	ended: Promise<void>;
	/** FIN our side: the request stays alive (6.4.2.2). */
	close(): void;
	/** Reset our side and stop reading: cancels the request (6.4.2.3). */
	cancel(): void;
	/** Cancels the request too; resolves once the hub ended its side, so it
	 * has let go of what the request held. */
	withdraw(): Promise<void>;
}

/** What became of a PUBLISH. */
type Published = { req?: Request; accepted: boolean; refused: boolean };

/** The tracks of publishSpareTrack. */
interface SpareTracks {
	sent: Promise<Published>[];
	onGiveWay: () => Promise<void>;
	/** Set once they have to go; resolves when the hub let go of them. */
	gone?: Promise<void>;
}

async function endSpares({ sent, onGiveWay }: SpareTracks): Promise<void> {
	await onGiveWay();
	const tracks = await Promise.all(sent);
	await Promise.all(tracks.map((t) => t.req?.withdraw()));
}

/** WebTransport.close() throws on a session the browser already ended
 * (a closing tab, a dropped connection); either way it is closed. */
function closeQuietly(wt: MoqtTransport, info?: WebTransportCloseInfo): void {
	try {
		wt.close(info);
	} catch {
		// already closed
	}
}

/** The REQUEST_ERROR code refusing a hub-opened request: UNSUPPORTED_EXTENSION
 * for a PUBLISH with an unknown Mandatory Track Property (3.7), else
 * NOT_SUPPORTED. */
function refusalCode({ type, body }: Reply): bigint {
	if (type !== MSG_TYPE_PUBLISH) return REQUEST_ERROR_NOT_SUPPORTED;
	try {
		return hasUnknownMandatoryProperty(decodePublish(body).trackProperties)
			? REQUEST_ERROR_UNSUPPORTED_EXTENSION
			: REQUEST_ERROR_NOT_SUPPORTED;
	} catch {
		return REQUEST_ERROR_NOT_SUPPORTED;
	}
}

/** 6.4.2: a request stream the hub opened to this client -- an upstream
 * FETCH or SUBSCRIBE for a track it PUBLISHed, or a PUBLISH. It serves
 * none: once the request is read, REQUEST_ERROR (refusalCode) goes back
 * (a publisher must answer a request; Retry Interval 0, do not retry), so
 * the hub serves what it has instead of waiting out its own budget. */
function refuseHubRequest(
	stream: WebTransportBidirectionalStream,
	onViolation: (err: MoqtDecodeError) => void,
): void {
	let answered = false;
	const answer = (request: Reply) => {
		if (answered) return;
		answered = true;
		const writer = stream.writable.getWriter();
		const err = encodeRequestError({
			errorCode: refusalCode(request),
			retryInterval: 0n,
			errorReason: new Uint8Array(0),
		});
		void writer
			.write(encodeControlFrame(MSG_TYPE_REQUEST_ERROR, err))
			.then(() => writer.close())
			.catch(() => {});
	};
	void readControlFrames(stream.readable.getReader(), answer, onViolation);
}

/** Refuses every request stream reader yields until the session ends. */
async function refuseHubRequests(
	reader: ReadableStreamDefaultReader<WebTransportBidirectionalStream>,
	onViolation: (err: MoqtDecodeError) => void,
): Promise<void> {
	for (;;) {
		const { value: stream, done } = await reader.read();
		if (done || !stream) return;
		refuseHubRequest(stream, onViolation);
	}
}

/** Decodes items off buffered (decode(pos) -> [item, length]) and hands
 * each to use, until the bytes run out: returns the rest to wait on. Any
 * other decode failure -- a protocol violation -- is rethrown. use runs
 * outside the try: nothing it throws is taken for running out of bytes. */
function untilTruncated<T>(
	buffered: Uint8Array,
	decode: (pos: number) => [T, number],
	use: (item: T) => void,
): Uint8Array {
	for (let pos = 0; ; ) {
		let item: T;
		let len: number;
		try {
			[item, len] = decode(pos);
		} catch (err) {
			if (!(err instanceof MoqtTruncatedError)) throw err;
			return buffered.slice(pos);
		}
		pos += len;
		use(item);
	}
}

/** Whether a REQUEST_ERROR body carries INTERNAL_ERROR, or a code draft-23
 * does not define, which counts as one (13). */
function isInternalError(body: Uint8Array): boolean {
	try {
		const code = decodeRequestError(body).errorCode;
		return code === REQUEST_ERROR_INTERNAL || !REQUEST_ERROR_CODES.has(code);
	} catch {
		return false;
	}
}

/** SUBSCRIBE_OK's Largest Object (undefined: nothing published yet), or
 * null when the track must not be processed: the body does not decode,
 * it carries a Mandatory Track Property this client does not know (3.7), or
 * its Track Alias is not `confirm`ed (another subscription has it). */
function subscribeOkLargest(
	body: Uint8Array,
	confirm: (alias: bigint) => boolean,
): Location | undefined | null {
	try {
		const ok = decodeSubscribeOk(body);
		if (hasUnknownMandatoryProperty(ok.trackProperties)) return null;
		if (!confirm(ok.trackAlias)) return null;
		return largestObjectOf(ok.parameters);
	} catch {
		return null;
	}
}

/** REQUEST_UPDATE (0x2; 9.5). Here and not in moqtWire.ts, which is at its
 * Halstead file cap. */
export interface RequestUpdateMessage {
	/** The update's own Request ID, not the updated request's. */
	requestId: bigint;
	parameters: MessageParam[];
}

export function decodeRequestUpdate(body: Uint8Array): RequestUpdateMessage {
	const rid = decodeVarint(body, 0);
	const { params, len } = decodeParams(body, rid.len);
	if (rid.len + len !== body.length)
		throw new MoqtDecodeError("MALFORMED_MESSAGE: bytes after REQUEST_UPDATE");
	return { requestId: rid.value, parameters: params };
}

export function encodeRequestUpdate(msg: RequestUpdateMessage): Uint8Array {
	return concatBytes([
		encodeVarint(msg.requestId),
		encodeParams(msg.parameters),
	]);
}

/** Whether a SUBSCRIBE_OK body's Track has DYNAMIC_GROUPS 1 (10.6). */
const hasDynamicGroups = (body: Uint8Array): boolean =>
	decodeSubscribeOk(body).trackProperties.some(
		(p) => p.type === PROPERTY_DYNAMIC_GROUPS && p.num === 1n,
	);

/** A PUBLISH stream's later messages: each REQUEST_UPDATE is answered once
 * (9.5 MUST), its NEW_GROUP_REQUEST (9.19.19) handed on. */
const onPublishUpdate =
	(onNewGroupRequest?: (group: bigint) => void) =>
	({ type, body }: Reply, send: Send): void => {
		if (type !== MSG_TYPE_REQUEST_UPDATE) return;
		const { parameters } = decodeRequestUpdate(body);
		send(
			MSG_TYPE_REQUEST_OK,
			encodeRequestOk({ parameters: [], trackProperties: [] }),
		);
		const ask = parameters.find((p) => p.type === PARAM_NEW_GROUP_REQUEST);
		if (ask) onNewGroupRequest?.(ask.value as bigint);
	};

/** Hands every whole fetch Object in buffered to onObject (indicators are
 * skipped) and returns the undecoded rest; throws on a malformed one. */
function drainFetchObjects(
	buffered: Uint8Array,
	seq: FetchSeq,
	onObject: (o: FetchObject) => void,
): Uint8Array {
	return untilTruncated(
		buffered,
		(pos) => {
			const item = decodeFetchObject(buffered, pos, seq);
			return [item.object, item.len];
		},
		(o) => {
			if (!o.marker) onObject(o);
		},
	);
}

/** Hands every whole control message in buffered to onFrame and returns
 * the undecoded rest; throws on a malformed one (e.g. a Length over 65535). */
function drainControlFrames(
	buffered: Uint8Array,
	onFrame: (r: Reply) => void,
): Uint8Array {
	return untilTruncated(
		buffered,
		(pos) => {
			const decoded = decodeControlFrame(buffered, pos);
			return [decoded.frame, decoded.len];
		},
		onFrame,
	);
}

/** Feeds every whole control message the reader yields -- after any bytes
 * already taken off the same stream (`buffered`) -- to onFrame, until the
 * stream ends or fails; a malformed one goes to onViolation and ends it. */
async function readControlFrames(
	reader: ReadableStreamDefaultReader<Uint8Array>,
	onFrame: (r: Reply) => void,
	onViolation: (err: MoqtDecodeError) => void,
	buffered: Uint8Array = new Uint8Array(0),
): Promise<void> {
	try {
		for (;;) {
			buffered = drainControlFrames(buffered, onFrame);
			const { value, done } = await reader.read();
			if (done) return;
			buffered = concatBytes([buffered, value]);
		}
	} catch (err) {
		// else reset or cancelled: the request is over
		if (err instanceof MoqtDecodeError) onViolation(err);
	}
}

// More than any chat Object holds: a text part's or a Nostr event's 64 KiB,
// or an attachment chunk. An Object that passes it is not waited for.
const CHAT_OBJECT_MAX_BYTES = 128 * 1024;

// A fixed starting point (e.g. 1) collides across page reloads: a receiver
// can still hold a pending (attachment-only) entry keyed by a messageId the
// previous session used, and a fresh session restarting from the same value
// would have its own unrelated text-only send absorbed into that stale
// entry's leftover attachments. Seeding from crypto.getRandomValues instead
// makes a same-id collision between two independent sessions vanishingly
// unlikely.
function randomMessageIdSeed(): number {
	return crypto.getRandomValues(new Uint32Array(1))[0];
}

/** Drives one chat participant's MOQT session: connects, PUBLISHes its own
 * track, announces itself and follows the room through namespace discovery,
 * and relays incoming SUBGROUP / FETCH Objects to onMessage. */
export class MoqtChatClient {
	#wt?: MoqtTransport;
	#localId: string;
	#localTrackAlias: bigint;
	#groupId = 0n;
	#nextMessageId = randomMessageIdSeed();
	// Each sender's messages and attachments still under way.
	#attachmentReassemblers = new Map<string, AttachmentReassembler>();
	// Client-initiated Request IDs are even (draft-ietf-moq-transport-23 6.4.2.1).
	#nextRequestId = 0n;
	// Every SUBSCRIBE by its caller's label ("user2", "user2/audio", ...):
	// in flight or established. A label is never subscribed twice at once.
	#subs = new Map<string, Promise<Request | undefined>>();
	#spares: SpareTracks | undefined;
	#subscribed = new Set<string>();
	// Each label's track name: what a transport switch subscribes again.
	#trackNames = new Map<string, Uint8Array>();
	// The Track Aliases those subscriptions' Objects may come under.
	#gate = new TrackGate();
	#kind?: "webtransport" | "qmux-ws";
	// Histories by the Request ID their fill stream's FETCH_HEADER carries
	// (the SUBSCRIBE's), until it ends.
	#fetches = new Map<bigint, JoiningFetch>();
	// The hub's SETUP's SSTS_ALGORITHMS: undefined until it arrives or when
	// it carries no such option (the extension is off on that hub).
	#hubSsts: bigint[] | undefined;
	// Resolves the current connect's wait for the hub's SETUP.
	#hubSetupSeen?: () => void;
	#callbacks: MoqtChatCallbacks;
	#roomNs: Uint8Array[];
	#session?: RoomSessionOf;
	#transport: TransportMode;
	// Aborted by close() and by the next connect: openTransport closes the
	// attempts still in flight.
	#leave = new AbortController();
	// Advanced by every connect and close(): a connect whose generation moved
	// on (the user left while the extension was signing, or while `ready`
	// was pending) stops at its next step instead of opening a ghost session.
	#gen = 0;
	#signed = false;
	// Set while this session's chat track is not yet claimed (a transport
	// switch's connect publishes nothing; the adopt PUBLISHes later):
	// outgoing uni streams wait on it, or their Objects land on a track the
	// hub has not attached subscribers to and are relayed to nobody
	// (finding 6). Only an ACCEPTED publishChat resolves it; a refused one,
	// close() and the session dying REJECT it (NotConnectedError), so a held
	// send fails deterministically into the UI's Retry instead of riding a
	// session whose track was never claimed (racing its close).
	#chatClaimed: Promise<void> | undefined;
	#chatClaimDone: ((err?: Error) => void) | undefined;

	#releaseChatGate(err?: Error): void {
		this.#chatClaimDone?.(err);
		this.#chatClaimDone = undefined;
		this.#chatClaimed = undefined;
	}

	#alive(gen: number): void {
		if (gen !== this.#gen) throw new Error("closed");
	}

	constructor(
		localId: string,
		room: string,
		callbacks: MoqtChatCallbacks,
		session?: RoomSessionOf,
		transport: TransportMode = "quic",
	) {
		this.#localId = localId;
		this.#roomNs = roomNamespace(room);
		this.#localTrackAlias = ownTrackAlias(localId);
		this.#callbacks = callbacks;
		this.#session = session;
		this.#transport = transport;
	}

	/** The transport factories, each attempt's close watched from its
	 * construction: a refused SETUP or a session refused before ready closes
	 * while connect is still running, and its reason is all the client
	 * learns. Not for a session close()d since: that client is torn down. */
	#watched(gen: number): TransportDeps {
		const watch = <T extends { closed: Promise<unknown> }>(t: T): T => {
			t.closed.then(
				(info) => {
					const reason = (info as { reason?: string } | undefined)?.reason;
					if (reason && gen === this.#gen)
						this.#callbacks.onCloseReason?.(reason);
				},
				() => {},
			);
			return t;
		};
		return {
			makeWebTransport: (u, o) => watch(TRANSPORT_DEPS.makeWebTransport(u, o)),
			makeQmux: (u, o) => watch(TRANSPORT_DEPS.makeQmux(u, o)),
		};
	}

	/** `publish` false: no chat PUBLISH yet (publishChat), so the session
	 * claims no participant id while another session still holds it
	 * (transportSwitch.ts). */
	async connect(
		server: string,
		certHashesHex: string[],
		publish = true,
	): Promise<void> {
		this.#callbacks.onStatusChange("connecting");
		const gen = ++this.#gen;
		this.#leave.abort();
		this.#leave = new AbortController();
		this.#releaseChatGate(new NotConnectedError()); // a previous gate's holds
		if (!publish) {
			this.#chatClaimed = new Promise((resolve, reject) => {
				this.#chatClaimDone = (err) => (err ? reject(err) : resolve());
			});
			// A rejected gate nobody holds a send on must not be an unhandled
			// rejection; each held send still sees the rejection itself.
			this.#chatClaimed.catch(() => {});
		}
		const { url, token } = this.#session
			? await this.#session(server)
			: { url: server, token: undefined };
		this.#alive(gen);
		this.#signed = token !== undefined;
		// `protocols` (WebTransportOptions, not yet in lib.dom): a browser that
		// ignores it negotiates nothing, and connect refuses the session.
		const opts = {
			...certHashesToWebTransportOptions(certHashesHex),
			protocols: [MOQT_WT_PROTOCOL],
		};
		const { t: wt, kind } = await openTransport(
			this.#transport,
			url,
			opts as WebTransportOptions,
			this.#watched(gen),
			this.#leave.signal,
		);
		if (gen !== this.#gen) closeQuietly(wt);
		this.#alive(gen); // a winner after close() or a newer connect is stale
		this.#wt = wt;
		this.#kind = kind;
		try {
			await wt.ready;
			this.#alive(gen);

			// Transport-level death detection (hub crash/restart, network loss):
			// both settle paths of `closed` funnel into #onClosed, which reports
			// "disconnected" exactly once per session (stale epochs are ignored).
			// Subscribed only once ready succeeded: a failed attempt's one
			// "disconnected" is the rejection below, and the browser promises no
			// order between the ready and closed rejections.
			const protocol = (wt as { protocol?: string }).protocol;
			if (protocol !== MOQT_WT_PROTOCOL)
				throw new Error(
					`hub did not negotiate ${MOQT_WT_PROTOCOL} (got "${protocol ?? ""}")`,
				);
			wt.closed.then(
				() => this.#onClosed(wt),
				() => this.#onClosed(wt),
			);

			this.#nextRequestId = 0n;
			this.#subs.clear();
			this.#subscribed.clear();
			this.#spares = undefined;
			this.#gate = new TrackGate();
			this.#fetches.clear();
			this.#hubSsts = undefined;
			const hubSetup = new Promise<void>((resolve) => {
				this.#hubSetupSeen = resolve;
			});
			// Both readers end by rejecting once the session closes.
			this.#readIncomingUniStreams().catch(() => {});
			this.#readIncomingDatagrams().catch(() => {});
			// WebTransport.draining (draft-ietf-webtrans-http3-15 4.7): the
			// server asked the session to wind down.
			void (wt as { draining?: Promise<void> }).draining?.then(
				() => this.#goAway(wt, ""),
				() => {}, // rejected when the session closes: not a drain
			);
			void refuseHubRequests(wt.incomingBidirectionalStreams.getReader(), (e) =>
				this.#violation(wt, e),
			).catch(() => {});
			await this.#openControlStream(wt, token);
			// No request before the hub's SETUP: a hub with admission sends it
			// only once our SETUP is admitted, and a request stream written as
			// a refusal closes the session can crash Chrome 146's renderer.
			// A hub that answers neither SETUP nor close must not hold the
			// client in "connecting": the failure reports "disconnected" and the
			// usual rejoin runs.
			let setupTimer: ReturnType<typeof setTimeout> | undefined;
			await Promise.race([
				hubSetup,
				wt.closed.then(() => {
					throw new Error("closed");
				}),
				new Promise<never>((_, reject) => {
					setupTimer = setTimeout(
						() => reject(new Error("no hub SETUP in time")),
						HUB_SETUP_TIMEOUT_MS,
					);
				}),
			]).finally(() => clearTimeout(setupTimer));
			this.#alive(gen);
			if (publish) await this.publishChat();
			this.#alive(gen);

			this.#callbacks.onStatusChange("connected");
		} catch (err) {
			// A failed attempt reports "disconnected" through this rejection
			// (the caller's own failure handling); stale the transport first so
			// its closed settling does not report a second one for the session.
			if (this.#wt === wt) {
				this.#wt = undefined;
				closeQuietly(wt);
			}
			// a held send fails instead of hanging
			this.#releaseChatGate(new NotConnectedError());
			throw err;
		}
	}

	/** The underlying WebTransport session, once connected -- exported so
	 * moqtVoiceClient.ts can open its own long-lived uni stream for the audio
	 * track's Objects without this class re-exposing a send/receive API for
	 * every future track type. */
	get webTransport(): MoqtTransport | undefined {
		return this.#wt;
	}

	/** Which transport the session runs on, once one won. */
	get transportKind(): "webtransport" | "qmux-ws" | undefined {
		return this.#kind;
	}

	/** The established subscriptions as [label, track name]. */
	get subscriptions(): [string, Uint8Array][] {
		// subscribeTrack names every label before it can be established.
		return [...this.#subscribed].map(
			(l) => [l, this.#trackNames.get(l)] as [string, Uint8Array],
		);
	}

	/** PUBLISHes this client's own chat track (connect does, unless told
	 * not to). Accepted, it releases the sends held since a publish-less
	 * connect; refused, it rejects them (the track was never claimed). */
	publishChat(): Promise<boolean> {
		const p = this.publishTrack(
			utf8ToBytes(this.#localId),
			this.#localTrackAlias,
		);
		// #request never rejects, but a leak would hang sends.
		const done = (ok: unknown) =>
			this.#releaseChatGate(ok === true ? undefined : new NotConnectedError());
		void p.then(done, done);
		return p;
	}

	get localId(): string {
		return this.#localId;
	}

	/** Whether the last connect joined with a sign-in token: the hub ties the
	 * participant id to that key (and hands it over to the key's next
	 * session). */
	get signed(): boolean {
		return this.#signed;
	}

	/** The SSTS algorithm ids the hub's SETUP advertised ([] when none
	 * did). */
	get sstsAlgorithms(): bigint[] {
		return [...(this.#hubSsts ?? [])];
	}

	/** Whether the experimental track switching extension is on for this
	 * session: the hub's SETUP carried SSTS_ALGORITHMS -- with any list,
	 * even an empty one or ids this client does not know. That
	 * alone gates SWITCH_FROM and the screen share's low-quality variant;
	 * SSTS (SWITCHING_SET_ASSIGNMENT) additionally needs a negotiated
	 * sstsAlgorithm. False until the hub's SETUP is in (normally right after
	 * connect; onHubSetup reports it). */
	get trackSwitching(): boolean {
		return this.#hubSsts !== undefined;
	}

	/** The negotiated SSTS algorithm: the first of CLIENT_SSTS_ALGORITHMS the
	 * hub also advertised, undefined when there is none. */
	get sstsAlgorithm(): bigint | undefined {
		const hub = this.sstsAlgorithms;
		return CLIENT_SSTS_ALGORITHMS.find((id) => hub.includes(id));
	}

	/** Sends this client's nickname self-announce once, over the same Object
	 * channel as chat -- see moqtClient.ts's own doc on why no hub change is
	 * needed. No-op for an empty nickname (the "don't use the feature" case). */
	async sendNickname(nickname: string): Promise<void> {
		if (!this.#wt || !nickname) return;
		const wire = buildNicknameObjectMessage({
			trackAlias: this.#localTrackAlias,
			groupId: this.#groupId++,
			nickname,
		});
		await this.#sendUniStream(wire);
	}

	/** Sends one signed Nostr event's JSON (unchanged) as one Object in a
	 * Group of its own on `track` (chat, or a Nostr track: publishNostrTracks). */
	async sendNostrEvent(
		json: string,
		track: NostrTrack = "chat",
	): Promise<void> {
		requireConnected(this.#wt);
		const chat = track === "chat";
		if (!chat && !this.#nostrPublished.has(track))
			throw new Error(`${track} is not published`);
		const groupId = chat ? this.#groupId++ : this.#nextNostrGroup(track);
		await this.#sendUniStream(
			buildChatObjectMessage({
				trackAlias: chat
					? this.#localTrackAlias
					: nostrTrackAlias(this.#localId, track),
				groupId,
				text: json,
			}),
		);
	}

	#nostrGroups = new Map<NostrTrack, bigint>();
	#nostrPublished = new Set<NostrTrack>();
	#nextNostrGroup(track: NostrTrack): bigint {
		const g = this.#nostrGroups.get(track) ?? 0n;
		this.#nostrGroups.set(track, g + 1n);
		return g;
	}

	/** PUBLISHes "<id>/<track>" for every NOSTR_TRACKS entry; resolves true
	 * when the hub accepted them all. sendNostrEvent refuses a track the hub
	 * did not accept. */
	async publishNostrTracks(): Promise<boolean> {
		this.#nostrGroups.clear();
		this.#nostrPublished.clear();
		const ok = await Promise.all(
			NOSTR_TRACKS.map(async ({ track }) => {
				const accepted = await this.publishTrack(
					utf8ToBytes(`${this.#localId}/${track}`),
					nostrTrackAlias(this.#localId, track),
				);
				if (accepted) this.#nostrPublished.add(track);
				return accepted;
			}),
		);
		return ok.every(Boolean);
	}

	/** SUBSCRIBEs peer's Nostr tracks: a latest-only track's fill asks for
	 * its latest Group (Relative Start 1), the others for the chat depth. A
	 * refused one is tried once more after NOSTR_RETRY_MS while the peer is
	 * still here (a busy fill table; the host's 30312 goes out once). */
	async subscribeNostrTracks(peer: string): Promise<void> {
		await Promise.all(NOSTR_TRACKS.map((t) => this.#subscribeNostr(peer, t)));
	}

	async #subscribeNostr(
		peer: string,
		t: (typeof NOSTR_TRACKS)[number],
		retry = true,
	): Promise<void> {
		const label = `${peer}/${t.track}`;
		await this.subscribeTrack(utf8ToBytes(label), label, {
			joiningStart: t.latest ? 0n : CHAT_HISTORY_GROUPS,
			onObject: (o) =>
				this.#callbacks.onNostrEvent?.(
					bytesToUtf8(o.payload),
					false,
					peer,
					t.track,
				),
			onDone: () => {},
		});
		if (!retry || this.#subs.has(label)) return;
		await new Promise((r) => setTimeout(r, NOSTR_RETRY_MS));
		if (this.#subs.has(peer)) await this.#subscribeNostr(peer, t, false);
	}

	/** Sends one chat message: one text-part uni stream, then one uni stream
	 * per attachment carrying every chunk as consecutive Objects
	 * (splitAttachmentIntoChunks, moqtAttachmentWire.ts). All streams share
	 * one messageId so the receiving end's reassembler can regroup them
	 * regardless of arrival order. onProgress(sent, total) fires after each
	 * attachment-stream write with the data bytes written so far (headers
	 * count nothing); total is the attachments' summed byte length, so a
	 * text-only message never calls it. An attachment failure rejects with a
	 * SendFailedError carrying sent/total and the original cause. Resolves
	 * to the messageId; passing one re-sends under it (a transport switch). */
	async sendMessage(
		text: string,
		attachments: ChatAttachment[],
		onProgress?: (sent: number, total: number) => void,
		messageId?: number,
	): Promise<number> {
		requireConnected(this.#wt);
		messageId ??= this.takeMessageId();
		const total = attachments.reduce((n, a) => n + a.bytes.length, 0);
		await this.#sendTextPart(messageId, attachments.length, text);
		let sent = 0;
		const report = (dataBytes: number) => {
			sent += dataBytes;
			try {
				onProgress?.(sent, total);
			} catch {
				// A throwing onProgress must not break or abort the send.
			}
		};
		try {
			for (let i = 0; i < attachments.length; i++) {
				await this.#sendAttachment(messageId, i, attachments[i], report);
			}
		} catch (err) {
			throw new SendFailedError(sent, total, err);
		}
		return messageId;
	}

	/** A fresh messageId for sendMessage: known before the write, so a send
	 * a transport switch cut off can go again under it. */
	takeMessageId(): number {
		return this.#nextMessageId++;
	}

	async #sendTextPart(
		messageId: number,
		attachmentCount: number,
		text: string,
	): Promise<void> {
		const body = encodeTextPartMessage(messageId, attachmentCount, text);
		const wire = concatBytes([
			buildAttachmentSubgroupHeader(
				"chat",
				this.#localTrackAlias,
				this.#groupId++,
			),
			concatBytes([encodeVarint(0n), encodeVarint(BigInt(body.length)), body]),
		]);
		await this.#sendUniStream(wire);
	}

	async #sendAttachment(
		messageId: number,
		attachmentIdx: number,
		attachment: ChatAttachment,
		report: (dataBytes: number) => void,
	): Promise<void> {
		const chunks = splitAttachmentIntoChunks(
			messageId,
			attachmentIdx,
			attachment.mimeType,
			attachment.bytes,
		);
		// One SUBGROUP_HEADER, then every chunk as its own Object: Object ID
		// Delta 0 on each (FIRST_OBJECT makes the first one absolute, the
		// decoder's prevId + delta + 1 rule increments the rest, exactly as
		// moqtScreenClient.ts's sendVideoFrame does) + Length + body --
		// encodeAttachmentChunkMessage only encodes the payload bytes.
		const objects = chunks.map((chunk) => {
			const body = encodeAttachmentChunkMessage(chunk);
			return concatBytes([
				encodeVarint(0n),
				encodeVarint(BigInt(body.length)),
				body,
			]);
		});
		// The header, then the Objects ATTACHMENT_WRITE_BATCH_CHUNKS at a
		// time: the concatenation of all writes is byte-identical to one
		// whole-attachment write, and every write ends on an Object boundary,
		// so an aborted send never leaves a torn Object behind a FIN.
		const parts = [
			buildAttachmentSubgroupHeader(
				"attachment",
				this.#localTrackAlias,
				this.#groupId++,
			),
		];
		const dataLens = [0];
		for (let i = 0; i < objects.length; i += ATTACHMENT_WRITE_BATCH_CHUNKS) {
			const batch = i + ATTACHMENT_WRITE_BATCH_CHUNKS;
			parts.push(concatBytes(objects.slice(i, batch)));
			dataLens.push(
				chunks.slice(i, batch).reduce((n, c) => n + c.data.length, 0),
			);
		}
		await this.#sendUniStreamParts("attachment", parts, (i) =>
			report(dataLens[i]),
		);
	}

	async #sendUniStream(wire: Uint8Array): Promise<void> {
		await this.#sendUniStreamParts("chat", [wire], () => {});
	}

	// One uni stream: each part is one writer.write ending on an Object
	// boundary; onPart(i) fires once part i's write resolved (the browser
	// accepted the bytes -- not the receiver's acknowledgement). close() (FIN)
	// only after every write succeeded: a failed write aborts instead
	// (RESET_STREAM, which #readChatObjectStream's caller drops silently,
	// #readIncomingUniStreams) and rethrows the ORIGINAL error -- a FIN here
	// would be a FIN inside an Object, which dataStreamEnded turns into a
	// TRUNCATED_OBJECT close of the receiver's whole session.
	async #sendUniStreamParts(
		kind: TrackKind,
		parts: Uint8Array[],
		onPart: (i: number) => void,
	): Promise<void> {
		await this.#chatClaimed; // held until the chat track is claimed
		const wt = requireConnected(this.#wt);
		const stream = await wt.createUnidirectionalStream(sendOrderOf(kind));
		const writer = stream.getWriter();
		try {
			for (let i = 0; i < parts.length; i++) {
				await writer.write(parts[i]);
				onPart(i);
			}
		} catch (err) {
			// Not awaited: an abort that never settles must not hang the
			// rejection; its own rejection is swallowed.
			void writer.abort(err).catch(() => {});
			throw err;
		}
		await writer.close();
	}

	close(): void {
		this.#gen++;
		this.#releaseChatGate(new NotConnectedError());
		this.#leave.abort(); // a connect still racing transports stops
		const wt = this.#wt;
		if (!wt) return; // already down -- its "disconnected" was reported once
		this.#wt = undefined; // stale first: our own closed settling reports nothing
		closeQuietly(wt);
		this.#callbacks.onStatusChange("disconnected");
	}

	// The transport died out from under us. A settling for anything but the
	// CURRENT transport is stale -- a close()d session's own wind-down or a
	// replaced epoch after a reconnect -- and reports nothing.
	#onClosed(wt: MoqtTransport): void {
		if (this.#wt !== wt) return;
		this.#wt = undefined;
		this.#releaseChatGate(new NotConnectedError());
		this.#callbacks.onStatusChange("disconnected");
	}

	// 6.3: our own control stream -- a uni stream whose first bytes are
	// SETUP (9.1) -- kept open for the session's lifetime. Its Setup Options:
	// the room's AUTHORIZATION TOKEN (9.1.4) when there is one, then
	// SSTS_ALGORITHMS (an odd Type: a hub without the extension ignores it
	// like any unknown option, 9.1). Ascending Types: 0x03 first.
	// The hub holds our requests until both SETUPs are exchanged, so connect
	// goes on without waiting for the hub's (#readServerControl reads it).
	async #openControlStream(wt: MoqtTransport, token?: string): Promise<void> {
		const stream = await wt.createUnidirectionalStream();
		const writer = stream.getWriter();
		const ssts = {
			type: SETUP_OPTION_SSTS_ALGORITHMS,
			raw: encodeSstsAlgorithms(CLIENT_SSTS_ALGORITHMS),
		};
		// Token Type 0: negotiated out of band (8.9) -- a NIP-98 event's JSON.
		const auth =
			token === undefined ? [] : [authTokenOption(0n, utf8ToBytes(token))];
		await writer.write(
			encodeControlFrame(
				MSG_TYPE_SETUP,
				encodeSetup({ setupOptions: [...auth, ssts] }),
			),
		);
	}

	// The hub's control stream (6.4.1 stream type 0x2F00): its SETUP, then
	// session-wide messages, of which GOAWAY (9.2) is acted on.
	async #readServerControl(
		first: Uint8Array,
		reader: ReadableStreamDefaultReader<Uint8Array>,
	): Promise<void> {
		const wt = this.#wt;
		if (!wt) return;
		await readControlFrames(
			reader,
			this.#onControlFrame(wt),
			(e) => this.#violation(wt, e),
			first,
		);
	}

	#onControlFrame(wt: MoqtTransport): (r: Reply) => void {
		return ({ type, body }) => {
			if (type === MSG_TYPE_SETUP) {
				this.#onHubSetup(wt, body);
				return;
			}
			if (type !== MSG_TYPE_GOAWAY) return;
			let uri = "";
			try {
				uri = bytesToUtf8(decodeGoaway(body).newSessionUri);
			} catch {
				// a malformed GOAWAY still means "go": reconnect to the same URI
			}
			this.#goAway(wt, uri);
		};
	}

	// The hub's SETUP (9.1): only its SSTS_ALGORITHMS is acted on.
	#onHubSetup(wt: MoqtTransport, body: Uint8Array): void {
		if (this.#wt !== wt) return;
		try {
			this.#hubSsts = sstsAlgorithmsOf(decodeSetup(body).setupOptions);
		} catch {
			this.#hubSsts = undefined; // a malformed SETUP advertises nothing
		}
		this.#callbacks.onHubSetup?.(this.sstsAlgorithms);
		this.#hubSetupSeen?.();
	}

	// A protocol violation on the current session closes it with the
	// draft-23 code the decode failure names (12.2, 16.12.1); its closed
	// settling then reports "disconnected" like any other drop.
	#violation(wt: MoqtTransport, err: MoqtDecodeError): void {
		if (this.#wt !== wt) return;
		closeQuietly(wt, {
			closeCode: closingCodeOf(err),
			reason: err.message.slice(0, 100),
		});
	}

	#goneAway?: MoqtTransport;

	// Reports the session's first going-away signal; a stale or closed
	// session's, or a second one, reports nothing.
	#goAway(wt: MoqtTransport, uri: string): void {
		if (this.#wt !== wt || this.#goneAway === wt) return;
		this.#goneAway = wt;
		this.#callbacks.onGoaway?.(uri);
	}

	// Opens one request stream (6.4.2) and writes the request built for its
	// fresh even Request ID. The first answer resolves `first`; every later
	// message on the stream goes to onLater.
	async #request(
		type: bigint,
		build: (requestId: bigint) => Uint8Array,
		onLater: (r: Reply, send: Send) => void = () => {},
	): Promise<Request | undefined> {
		const wt = this.#wt;
		if (!wt) return undefined;
		const requestId = this.#nextRequestId;
		this.#nextRequestId += 2n;
		try {
			return await this.#openRequest(wt, requestId, type, build, onLater);
		} catch {
			return undefined; // the session is closing: there is no request to make
		}
	}

	async #openRequest(
		wt: MoqtTransport,
		requestId: bigint,
		type: bigint,
		build: (requestId: bigint) => Uint8Array,
		onLater: (r: Reply, send: Send) => void,
	): Promise<Request> {
		const stream = await wt.createBidirectionalStream();
		const writer = stream.writable.getWriter();
		const reader = stream.readable.getReader();
		let resolveFirst: ((r: Reply | undefined) => void) | undefined;
		const first = new Promise<Reply | undefined>(
			(resolve) => (resolveFirst = resolve),
		);
		const send: Send = (t, body) =>
			void writer.write(encodeControlFrame(t, body)).catch(() => {});
		let updating = false;
		const ended = readControlFrames(
			reader,
			(r) => {
				if (!resolveFirst) {
					// Its REQUEST_OK or REQUEST_ERROR ends the wait.
					if (r.type !== MSG_TYPE_REQUEST_UPDATE) updating = false;
					return onLater(r, send);
				}
				resolveFirst(r);
				resolveFirst = undefined;
			},
			(e) => this.#violation(wt, e),
		).finally(() => resolveFirst?.(undefined));
		await writer.write(encodeControlFrame(type, build(requestId)));
		return {
			requestId,
			first,
			ended,
			update: (parameters) => {
				if (updating) return;
				updating = true;
				const updateId = this.#nextRequestId;
				this.#nextRequestId += 2n;
				send(
					MSG_TYPE_REQUEST_UPDATE,
					encodeRequestUpdate({ requestId: updateId, parameters }),
				);
			},
			close: () => void writer.close().catch(() => {}),
			cancel: () => {
				void writer.abort().catch(() => {});
				void reader.cancel().catch(() => {});
			},
			withdraw: () => {
				void writer.abort().catch(() => {});
				return ended;
			},
		};
	}

	/** PUBLISHes a track under this room's fixed namespace (moqtVoiceClient
	 * and moqtScreenClient PUBLISH "<id>/audio" / "<id>/screen" through it).
	 * Resolves true once the hub answers REQUEST_OK, so a namespace announced
	 * after it only ever names tracks a subscriber can already find.
	 * `onNewGroupRequest`: the track has dynamic Groups (10.6), and a
	 * subscriber asks for one newer than Group `group` - 1 (0: any).
	 * `maxCacheMs`: how long the hub may keep an Object for later readers
	 * (MAX_CACHE_DURATION); absent, as long as it likes.
	 * A hub takes only so many tracks per session: when it refuses this one,
	 * the spare ones (publishSpareTrack) end, and it is tried once more. */
	async publishTrack(
		trackName: Uint8Array,
		trackAlias: bigint,
		onNewGroupRequest?: (group: bigint) => void,
		maxCacheMs?: bigint,
	): Promise<boolean> {
		const send = () =>
			this.#publish(trackName, trackAlias, onNewGroupRequest, maxCacheMs);
		const before = this.#spares;
		const first = await send();
		const spares = before ?? this.#spares;
		if (!first.refused || !spares) return first.accepted;
		spares.gone ??= endSpares(spares);
		await spares.gone;
		this.#spares = undefined;
		return (await send()).accepted;
	}

	/** publishTrack for a track the session can do without. Before these end
	 * to make room for another track, `onGiveWay` may send a last word on
	 * them. */
	async publishSpareTrack(
		trackName: Uint8Array,
		trackAlias: bigint,
		maxCacheMs: bigint,
		onGiveWay: () => Promise<void>,
	): Promise<boolean> {
		const sent = this.#publish(trackName, trackAlias, undefined, maxCacheMs);
		this.#spares ??= { sent: [], onGiveWay };
		this.#spares.sent.push(sent);
		return (await sent).accepted;
	}

	async #publish(
		trackName: Uint8Array,
		trackAlias: bigint,
		onNewGroupRequest?: (group: bigint) => void,
		maxCacheMs?: bigint,
	): Promise<Published> {
		const req = await this.#request(
			MSG_TYPE_PUBLISH,
			(requestId) =>
				encodePublish({
					requestId,
					trackNamespace: this.#roomNs,
					trackName,
					trackAlias,
					parameters: [],
					trackProperties: trackProperties(
						onNewGroupRequest !== undefined,
						maxCacheMs,
					),
				}),
			onPublishUpdate(onNewGroupRequest),
		);
		const reply = await req?.first;
		const accepted = reply?.type === MSG_TYPE_REQUEST_OK;
		if (!accepted) req?.close();
		return { req, accepted, refused: reply?.type === MSG_TYPE_REQUEST_ERROR };
	}

	/** Whether the SUBSCRIBE sent under this label (a participant id for
	 * chat, or "<id>/audio", "<id>/screen") has been answered SUBSCRIBE_OK on
	 * this session. */
	isSubscribed(label: string): boolean {
		return this.#subscribed.has(label);
	}

	/** SUBSCRIBEs to a track under this room's namespace, once per label at
	 * a time: a label already in flight or established is not sent again,
	 * and a refused one (REQUEST_ERROR) may be. With history, the SUBSCRIBE
	 * starts at the Next Object and the Groups before it are fetched through
	 * its own FILL_PARAMETERS (3.4, a fill fetch stream under the
	 * SUBSCRIBE's Request ID). Resolves false when the label was already in flight or
	 * established (nothing sent, history untouched), else true once the
	 * SUBSCRIBE is answered. */
	async subscribeTrack(
		trackName: Uint8Array,
		label: string,
		history?: JoiningFetch,
		opts: SubscribeOptions = {},
	): Promise<boolean> {
		if (this.#subs.has(label)) return false;
		this.#trackNames.set(label, trackName);
		this.#gate.ask(label, bytesToUtf8(trackName));
		const fill = history !== undefined;
		const extra = this.trackSwitching ? (opts.params ?? []) : [];
		// The fill's Request ID, registered before the SUBSCRIBE goes out (its
		// fill stream may beat SUBSCRIBE_OK).
		let fillId: bigint | undefined;
		const send = (parameters: MessageParam[], withFill: boolean) =>
			this.#request(MSG_TYPE_SUBSCRIBE, (requestId) => {
				if (withFill && history) {
					fillId = requestId;
					this.#fetches.set(requestId, history);
				}
				return encodeSubscribe({
					requestId,
					trackNamespace: this.#roomNs,
					trackName,
					parameters: byType([...parameters, ...extra]),
				});
			});
		// No history will come (refused, failed, or nothing published so no
		// fill stream opens, 3.4): end it once, unless its fill already ended
		// it.
		let ended = false;
		const noHistory = () => {
			if (ended) return;
			ended = true;
			if (fillId === undefined || this.#fetches.delete(fillId))
				history?.onDone();
		};
		let pending = send(
			history ? [NEXT_OBJECT_FILTER, fillParam(history.joiningStart)] : [],
			fill,
		);
		this.#subs.set(label, pending);
		let req = await pending;
		let reply = await req?.first;
		// With no room for the fill the hub refuses the whole SUBSCRIBE
		// (INTERNAL_ERROR; 3.4.1 lets no accepted fill go unopened). Retry once
		// live-only: the history is lost, the live part need not be.
		if (
			fill &&
			req &&
			reply?.type === MSG_TYPE_REQUEST_ERROR &&
			isInternalError(reply.body) &&
			this.#subs.get(label) === pending
		) {
			req.close();
			noHistory();
			pending = send([NEXT_OBJECT_FILTER], false);
			this.#subs.set(label, pending);
			req = await pending;
			reply = await req?.first;
		}
		const ok = reply?.type === MSG_TYPE_SUBSCRIBE_OK;
		// An answer to a subscription already given up (below) opens nothing.
		const mine = this.#subs.get(label) === pending;
		const confirm = (alias: bigint) =>
			!mine || this.#gate.confirm(label, alias);
		const largest =
			req && reply && ok ? subscribeOkLargest(reply.body, confirm) : null;
		if (!req || largest === null) {
			if (mine) this.#endSub(label);
			// A SUBSCRIBE_OK we cannot process is cancelled (3.7), as is one under
			// another live subscription's alias; a refusal FINed.
			if (ok) req?.cancel();
			else req?.close();
			noHistory();
			return true;
		}
		// The label was given up (unsubscribe / forgetSubscription) or taken by
		// a newer SUBSCRIBE while this answer was in flight: it is not ours to
		// mark, and nobody wants the subscription any more.
		if (!mine) {
			req?.cancel();
			noHistory();
			return true;
		}
		this.#subscribed.add(label);
		// Else the fill stream's end ends the history (#readFetchStream).
		if (!largest || !history) noHistory();
		return true;
	}

	/** Asks the publisher of the subscription under `label` for a Group with
	 * an ID of at least `group` (9.19.19; 0: any new one). Nothing goes out
	 * for a track without dynamic Groups. */
	async requestNewGroup(label: string, group: bigint): Promise<void> {
		const req = await this.#subs.get(label);
		const reply = await req?.first;
		if (reply?.type !== MSG_TYPE_SUBSCRIBE_OK || !hasDynamicGroups(reply.body))
			return;
		req?.update([{ type: PARAM_NEW_GROUP_REQUEST, value: group }]);
	}

	/** The Request ID of the SUBSCRIBE under `label` (what a SWITCH_FROM
	 * names), undefined when none is in flight or established. */
	async subscriptionRequestId(label: string): Promise<bigint | undefined> {
		return (await this.#subs.get(label))?.requestId;
	}

	/** Forgets the subscription under `label` without cancelling it: the hub
	 * ends it itself (a SWITCH_FROM's old subscription, finished with
	 * PUBLISH_DONE). Our side of its request stream is FINed (6.4.2.2),
	 * not reset -- a reset would cut the Soft switch's tail. */
	forgetSubscription(label: string): void {
		const pending = this.#subs.get(label);
		if (!pending) return;
		this.#subs.delete(label);
		this.#subscribed.delete(label);
		this.#gate.retire(
			label,
			pending.then((req) => req?.ended),
		);
		void pending.then((req) => req?.close());
	}

	/** Cancels the subscription under `label` (6.4.2.3: a reset), ending
	 * any history still waiting on it; the label may be subscribed again. */
	unsubscribe(label: string): void {
		const pending = this.#subs.get(label);
		if (!pending) return;
		this.#endSub(label);
		this.#cancelSub(pending);
	}

	#endSub(label: string): void {
		this.#subs.delete(label);
		this.#subscribed.delete(label);
		this.#gate.close(label);
	}

	#cancelSub(pending: Promise<Request | undefined>): void {
		void pending.then((req) => {
			req?.cancel();
			if (req) this.#endFetch(req.requestId);
		});
	}

	/** PUBLISH_NAMESPACEs wired/moqt_chat/<room>/<suffix...>; the returned handle's
	 * cancel() withdraws it (6.4.2.3: a reset, not a FIN). */
	async publishNamespace(
		suffix: string[],
	): Promise<{ cancel(): void; first: Promise<unknown> } | undefined> {
		return this.#request(MSG_TYPE_PUBLISH_NAMESPACE, (requestId) =>
			encodeNamespaceRequest({
				requestId,
				namespace: [...this.#roomNs, ...suffix.map(utf8ToBytes)],
				parameters: [],
			}),
		);
	}

	/** Joins the room's discovery: announces wired/moqt_chat/<room>/<own id>
	 * and watches the wired/moqt_chat/<room> prefix (4.1-4.2). Call once every
	 * track a peer should find is PUBLISHed. Resolves once the hub has taken
	 * the announcement: a switch closes its old session then, and with no
	 * successor known the peers would see us leave. */
	async announce(): Promise<void> {
		const own = await this.publishNamespace([this.#localId]);
		await this.#request(
			MSG_TYPE_SUBSCRIBE_NAMESPACE,
			(requestId) =>
				encodeNamespaceRequest({
					requestId,
					namespace: this.#roomNs,
					parameters: [],
				}),
			(r) => this.#onNamespacePush(r),
		);
		await own?.first;
	}

	#onNamespacePush({ type, body }: Reply): void {
		if (type !== MSG_TYPE_NAMESPACE && type !== MSG_TYPE_NAMESPACE_DONE) return;
		let suffix: string[];
		try {
			suffix = decodeNamespaceSuffix(body, type === MSG_TYPE_NAMESPACE).map(
				bytesToUtf8,
			);
		} catch {
			return;
		}
		const peer = suffix[0];
		if (peer === this.#localId || !CANDIDATE_PARTICIPANT_IDS.includes(peer))
			return;
		const active = type === MSG_TYPE_NAMESPACE;
		if (suffix.length === 1 && active) this.#subscribePeer(peer);
		if (suffix.length === 1 && !active) this.#dropPeer(peer);
		this.#callbacks.onNamespace?.(suffix, active);
	}

	// A peer's chat track and its Nostr tracks (subscribeNostrTracks).
	#subscribePeer(peer: string): void {
		void this.#subscribeChat(peer);
		void this.subscribeNostrTracks(peer);
	}

	#subscribeChat(peer: string): Promise<boolean> {
		return this.subscribeTrack(utf8ToBytes(peer), peer, {
			joiningStart: CHAT_HISTORY_GROUPS,
			onObject: (o) => this.#dispatchChatPayload(peer, o.payload, false),
			onDone: () => {},
		});
	}

	// The peer left: every subscription to it is cancelled (6.4.2.3),
	// freeing the hub's request slots, and its unfinished messages go; a
	// rejoin subscribes afresh.
	#dropPeer(peer: string): void {
		this.#attachmentReassemblers.delete(peer);
		for (const [label, pending] of this.#subs) {
			if (label !== peer && !label.startsWith(`${peer}/`)) continue;
			this.#endSub(label);
			this.#cancelSub(pending);
		}
		this.#gate.closeMember(peer);
	}

	// Ends the history waiting under rid, if any is still waiting: a
	// cancelled SUBSCRIBE's fill that never got a hub slot is dropped
	// without a stream (moqtrun_fetches_cancel), so nothing else would.
	#endFetch(rid: bigint): void {
		const history = this.#fetches.get(rid);
		if (history && this.#fetches.delete(rid)) history.onDone();
	}

	// A fill fetch stream (3.4; the FETCH data stream shape, 11.4):
	// FETCH_HEADER names the SUBSCRIBE, then fetch Objects until FIN. An
	// unknown Request ID is not ours.
	async #readFetchStream(
		rid: bigint,
		buffered: Uint8Array,
		reader: ReadableStreamDefaultReader<Uint8Array>,
	): Promise<void> {
		const wt = this.#wt; // the session this stream belongs to
		const history = this.#fetches.get(rid);
		if (!history) {
			void reader.cancel().catch(() => {});
			return;
		}
		const seq = newFetchSeq();
		try {
			for (;;) {
				// A cancel (#dropPeer) ended this history: drop bytes still in flight.
				if (this.#fetches.get(rid) !== history) {
					void reader.cancel().catch(() => {});
					break;
				}
				buffered = drainFetchObjects(buffered, seq, history.onObject);
				const { value, done } = await reader.read();
				if (done) return this.dataStreamEnded(wt, buffered);
				buffered = concatBytes([buffered, value]);
			}
		} catch (err) {
			this.#fetchFailed(wt, rid, err);
		} finally {
			// Once: a cancel (#dropPeer) may have ended this history already.
			if (this.#fetches.get(rid) === history) this.#endFetch(rid);
		}
	}

	// A Malformed Track (12.1) cancels the SUBSCRIBE the fill belongs to; any
	// other malformed fetch item (11.4.1) closes the session; else the stream
	// was reset and the history just ends.
	#fetchFailed(wt: MoqtTransport | undefined, rid: bigint, err: unknown): void {
		if (err instanceof MoqtMalformedTrackError) {
			for (const [label, pending] of this.#subs)
				void pending.then((req) => {
					if (req?.requestId === rid) this.dataStreamFailed(label, err);
				});
		} else if (wt && err instanceof MoqtDecodeError) this.#violation(wt, err);
	}

	/** A subgroup or fetch stream's FIN (11.3): bytes of an Object still
	 * undecoded close wt's session with TRUNCATED_OBJECT. */
	dataStreamEnded(wt: MoqtTransport | undefined, rest: Uint8Array): void {
		if (wt && rest.length > 0)
			this.#violation(
				wt,
				new MoqtDecodeError("TRUNCATED_OBJECT: a FIN inside an Object"),
			);
	}

	/** A subgroup or fetch stream that failed: a Malformed Track (12.1)
	 * cancels the subscription under label; anything else (a reset, a bad
	 * payload) only ends the stream. */
	dataStreamFailed(label: string, err: unknown): void {
		if (err instanceof MoqtMalformedTrackError) this.unsubscribe(label);
	}

	async #readIncomingUniStreams(): Promise<void> {
		if (!this.#wt) return;
		const reader = this.#wt.incomingUnidirectionalStreams.getReader();
		for (;;) {
			const { value: stream, done } = await reader.read();
			if (done || !stream) break;
			this.#readOneUniStream(stream).catch(() => {
				/* a malformed/aborted stream is dropped, not fatal to the session */
			});
		}
	}

	// Same routing as #readOneUniStream, over the session's datagram
	// path: only the audio track sends OBJECT_DATAGRAMs (chat and every other
	// track are stream-borne), so a chat-range alias here has no consumer and
	// is dropped, and anything else goes to onUnknownDatagram. A datagram
	// that does not decode is dropped, not fatal to the session.
	async #readIncomingDatagrams(): Promise<void> {
		const datagrams = this.#wt?.datagrams;
		if (!datagrams) return;
		datagrams.incomingHighWaterMark = Math.max(
			datagrams.incomingHighWaterMark,
			INCOMING_DATAGRAM_HWM,
		);
		const reader = datagrams.readable.getReader();
		for (;;) {
			const { value, done } = await reader.read();
			if (done || !value) break;
			void this.#routeDatagram(value);
		}
	}

	async #routeDatagram(bytes: Uint8Array): Promise<void> {
		let datagram: ReturnType<typeof decodeObjectDatagram>;
		try {
			datagram = decodeObjectDatagram(bytes);
		} catch {
			return;
		}
		const trackAlias = await this.#gate.trackOf(datagram.trackAlias);
		if (trackAlias !== undefined && !chatRouteOf(trackAlias))
			this.#callbacks.onUnknownDatagram?.({ ...datagram, trackAlias });
	}

	// Reads only enough of the stream to decode its header, then routes by
	// kind and by the track's number in the room's table, which replaces the
	// session's Track Alias in the header (trackGate.ts): a chat alias (0..N-1, this room's candidate-list
	// range) has its chat Objects parsed here; anything else (the audio
	// track's separate alias range, moqtVoiceClient.ts's ownAudioTrackAlias,
	// or the screen track's alias range, moqtScreenClient.ts) is handed to
	// onUnknownUniStream instead. A stream of no track we subscribed to is
	// cancelled unread.
	async #readOneUniStream(stream: ReadableStream<Uint8Array>): Promise<void> {
		const reader = stream.getReader();
		const head = await readUniStreamHeader(reader);
		if (!head) return;
		const rest = head.bytes.subarray(head.len);
		if (head.kind === "fetch")
			return this.#readFetchStream(head.requestId, rest, reader);
		if (head.kind === "control") return this.#readServerControl(rest, reader);
		const trackAlias = await this.#gate.trackOf(head.header.trackAlias);
		if (trackAlias === undefined) return void reader.cancel().catch(() => {});
		const header = { ...head.header, trackAlias };
		const route = chatRouteOf(trackAlias);
		if (!route) {
			this.#callbacks.onUnknownUniStream?.(header, rest, reader);
			return;
		}
		await this.#readChatObjectStream(
			route,
			header.flags.properties,
			rest,
			reader,
		);
	}

	// Objects are handed on as they arrive: a slow attachment's chunks keep its
	// message waiting (#handleMessagePart). The payload stays bytes
	// until classifyChatPayload has seen its marker (a chunk is not UTF-8). An
	// Object cut by the FIN closes the session TRUNCATED_OBJECT (11.3); a
	// Malformed Track (3.7) cancels the sender's chat subscription.
	async #readChatObjectStream(
		{ participant, track }: { participant: string; track: NostrTrack },
		hasProperties: boolean,
		firstChunk: Uint8Array,
		reader: ReadableStreamDefaultReader<Uint8Array>,
	): Promise<void> {
		const wt = this.#wt; // the session this stream belongs to
		const label = track === "chat" ? participant : `${participant}/${track}`;
		let buffered = firstChunk;
		let prev: bigint | undefined;
		const decode = (pos: number): [Uint8Array, number] => {
			const { object, len } = decodeSubgroupObject(
				buffered,
				pos,
				hasProperties,
				prev ?? 0n,
				prev === undefined,
			);
			prev = object.objectId;
			return [object.payload, len];
		};
		const use = (payload: Uint8Array) => {
			if (track === "chat") this.#dispatchChatPayload(participant, payload);
			else
				this.#callbacks.onNostrEvent?.(
					bytesToUtf8(payload),
					true,
					participant,
					track,
				);
		};
		try {
			for (;;) {
				buffered = untilTruncated(buffered, decode, use);
				if (buffered.length > CHAT_OBJECT_MAX_BYTES)
					throw new MoqtDecodeError("chat Object too long");
				const { value, done } = await reader.read();
				if (done) return this.dataStreamEnded(wt, buffered);
				buffered = concatBytes([buffered, value]);
			}
		} catch (err) {
			reader.cancel().catch(() => {});
			this.dataStreamFailed(label, err);
		}
	}

	#dispatchChatPayload(
		participant: string,
		payload: Uint8Array,
		live = true,
	): void {
		const kind = classifyChatPayload(payload);
		if (kind === "attachment-chunk") {
			this.#handleMessagePart(participant, (r) => {
				const chunk = decodeAttachmentChunkMessage(payload);
				return [chunk.messageId, takeAttachmentChunk(r, chunk)];
			});
			return;
		}
		if (kind === "attachment-text") {
			this.#handleMessagePart(participant, (r) => {
				const part = decodeTextPartMessage(payload);
				return [part.messageId, takeTextPart(r, part)];
			});
			return;
		}
		const text = bytesToUtf8(payload);
		if (kind === "nostr") {
			this.#callbacks.onNostrEvent?.(text, live, participant, "chat");
			return;
		}
		if (kind === "nickname") {
			this.#callbacks.onNickname?.(
				participant,
				parseNicknameFromChatText(text) ?? "",
			);
			return;
		}
		this.#callbacks.onMessage(participant, text, []);
	}

	// One text part or attachment chunk of participant's: every sender's
	// expired leftovers go first, then onMessage fires if `take` finds the
	// message whole. A malformed payload is dropped.
	#handleMessagePart(
		participant: string,
		take: (r: AttachmentReassembler) => [number, WholeMessage | null],
	): void {
		const now = Date.now();
		for (const r of this.#attachmentReassemblers.values()) pruneExpired(r, now);
		let r = this.#attachmentReassemblers.get(participant);
		if (!r) {
			r = attachmentReassemblerInit();
			this.#attachmentReassemblers.set(participant, r);
		}
		let messageId: number;
		let whole: WholeMessage | null;
		try {
			[messageId, whole] = take(r);
		} catch {
			return;
		}
		if (whole)
			this.#callbacks.onMessage(
				participant,
				whole.text,
				whole.attachments,
				`${participant}:${messageId}`,
			);
	}
}
