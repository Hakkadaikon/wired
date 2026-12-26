// Multi-attachment chat Object wire framing on top of moqtWire.ts's generic
// MOQT codec, extended so one text message can carry several attachments
// (messageId + attachmentIdx identify which attachment a chunk belongs to)
// plus a separate text-part message.

import {
	ATTACHMENT_MAX_BYTES,
	ATTACHMENT_MAX_COUNT,
	isAllowedAttachmentMimeType,
} from "./attachmentValidation";
import { type ChatAttachment, SUBGROUP_HEADER_TYPE } from "./moqtClient";
import { TRACK_PRIORITY } from "./moqtTransport";
import { concatBytes, encodeVarint, MoqtDecodeError } from "./moqtWire";

/** Max bytes of attachment data per chunk (15 KiB). The hub forwards a
 * stream at Object boundaries and holds at most 16384 bytes of a torn
 * Object between rounds (moqtrun.h WIRED_MOQTRUN_RELAY_FRAG_MAX), so a
 * framed Object -- Object ID Delta (1) + Payload Length (2) + payload --
 * must fit 16384, i.e. payload <= 16380: 14 (marker + chunk header) +
 * 1 + MIME type (<= 255) + 4 (idx===0 only) + data leaves 16106 for data;
 * 15360 keeps headroom. */
export const MAX_ATTACHMENT_CHUNK_BYTES = 15 * 1024;

/** First byte of every Object payload carrying an attachment chunk. */
export const ATTACHMENT_CHUNK_MARKER = 0xfd;

/** First byte of every Object payload carrying a text part. */
export const TEXT_PART_MARKER = 0xfe;

const CHUNK_HEADER_LEN = 4 + 1 + 4 + 2 + 2; // messageId u32 | attachmentIdx u8 | seq u32 | idx u16 | count u16

export interface AttachmentChunk {
	messageId: number;
	attachmentIdx: number;
	seq: number;
	idx: number;
	count: number;
	/** Present only when idx===0. */
	mimeType?: string;
	totalBytes?: number;
	data: Uint8Array;
}

/** Builds the SUBGROUP_HEADER a message's text part ("chat") or one of its
 * attachments opens its own stream with (once), before any Objects. */
export function buildAttachmentSubgroupHeader(
	kind: "chat" | "attachment",
	trackAlias: bigint,
	groupId: bigint,
): Uint8Array {
	return concatBytes([
		encodeVarint(SUBGROUP_HEADER_TYPE),
		encodeVarint(trackAlias),
		encodeVarint(groupId),
		Uint8Array.of(TRACK_PRIORITY[kind]),
	]);
}

function putU32(view: DataView, offset: number, value: number): void {
	view.setUint32(offset, value, false);
}

function putU16(view: DataView, offset: number, value: number): void {
	view.setUint16(offset, value, false);
}

/** Encodes one attachment chunk as a MoQT Object body: marker u8 |
 * messageId u32 BE | attachmentIdx u8 | seq u32 BE | idx u16 BE |
 * count u16 BE, then (idx===0 only) mimeType len u8 + mimeType UTF-8 bytes +
 * totalBytes u32 BE, then the raw chunk data. */
export function encodeAttachmentChunkMessage(
	chunk: AttachmentChunk,
): Uint8Array {
	const meta = attachmentChunkMeta(chunk);
	const out = new Uint8Array(
		1 + CHUNK_HEADER_LEN + meta.length + chunk.data.length,
	);
	const view = new DataView(out.buffer);

	out[0] = ATTACHMENT_CHUNK_MARKER;
	putU32(view, 1, chunk.messageId);
	out[5] = chunk.attachmentIdx;
	putU32(view, 6, chunk.seq);
	putU16(view, 10, chunk.idx);
	putU16(view, 12, chunk.count);

	out.set(meta, 1 + CHUNK_HEADER_LEN);
	out.set(chunk.data, 1 + CHUNK_HEADER_LEN + meta.length);
	return out;
}

/** mimeType len u8 + mimeType + totalBytes u32 BE on the idx===0 chunk;
 * empty for every other chunk. */
function attachmentChunkMeta(chunk: AttachmentChunk): Uint8Array {
	if (chunk.idx !== 0) return new Uint8Array(0);
	const mimeBytes = new TextEncoder().encode(chunk.mimeType ?? "");
	const meta = new Uint8Array(1 + mimeBytes.length + 4);
	meta[0] = mimeBytes.length;
	meta.set(mimeBytes, 1);
	putU32(
		new DataView(meta.buffer),
		1 + mimeBytes.length,
		chunk.totalBytes ?? 0,
	);
	return meta;
}

/** Decodes one attachment chunk from a MoQT Object body; the inverse of
 * encodeAttachmentChunkMessage. */
export function decodeAttachmentChunkMessage(
	bytes: Uint8Array,
): AttachmentChunk {
	if (bytes.length < 1 + CHUNK_HEADER_LEN) {
		throw new MoqtDecodeError(
			"attachment Object payload shorter than chunk header",
		);
	}
	if (bytes[0] !== ATTACHMENT_CHUNK_MARKER) {
		throw new MoqtDecodeError("attachment Object payload missing marker byte");
	}
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	const messageId = view.getUint32(1, false);
	const attachmentIdx = bytes[5];
	const seq = view.getUint32(6, false);
	const idx = view.getUint16(10, false);
	const count = view.getUint16(12, false);

	let pos = 1 + CHUNK_HEADER_LEN;
	let mimeType: string | undefined;
	let totalBytes: number | undefined;
	if (idx === 0) {
		if (pos + 1 > bytes.length) {
			throw new MoqtDecodeError("attachment Object metadata truncated");
		}
		const mimeLen = bytes[pos];
		pos += 1;
		if (pos + mimeLen + 4 > bytes.length) {
			throw new MoqtDecodeError("attachment Object metadata truncated");
		}
		mimeType = new TextDecoder().decode(bytes.slice(pos, pos + mimeLen));
		pos += mimeLen;
		totalBytes = new DataView(
			bytes.buffer,
			bytes.byteOffset + pos,
			4,
		).getUint32(0, false);
		pos += 4;
	}

	return {
		messageId,
		attachmentIdx,
		seq,
		idx,
		count,
		mimeType,
		totalBytes,
		data: bytes.slice(pos),
	};
}

/** Lightweight marker check used by moqtClient.ts's receive-side dispatch. */
export function isAttachmentChunkPayload(bytes: Uint8Array): boolean {
	return bytes[0] === ATTACHMENT_CHUNK_MARKER;
}

/** Splits `data` into MAX_ATTACHMENT_CHUNK_BYTES-sized chunks for one
 * attachment. Pure function; a 0-byte attachment still yields one empty
 * chunk (count=1, idx=0). */
export function splitAttachmentIntoChunks(
	messageId: number,
	attachmentIdx: number,
	mimeType: string,
	data: Uint8Array,
): AttachmentChunk[] {
	const count = Math.max(
		1,
		Math.ceil(data.length / MAX_ATTACHMENT_CHUNK_BYTES),
	);
	const chunks: AttachmentChunk[] = [];
	for (let idx = 0; idx < count; idx++) {
		const start = idx * MAX_ATTACHMENT_CHUNK_BYTES;
		const end = Math.min(start + MAX_ATTACHMENT_CHUNK_BYTES, data.length);
		chunks.push({
			messageId,
			attachmentIdx,
			seq: 0,
			idx,
			count,
			mimeType: idx === 0 ? mimeType : undefined,
			totalBytes: idx === 0 ? data.length : undefined,
			data: data.slice(start, end),
		});
	}
	return chunks;
}

/** Encodes a text-part message: marker u8 | messageId u32 BE |
 * attachmentCount u8 | textLen u16 BE | text UTF-8 bytes. */
export function encodeTextPartMessage(
	messageId: number,
	attachmentCount: number,
	text: string,
): Uint8Array {
	const textBytes = new TextEncoder().encode(text);
	// M2: textLen is a u16 field -- silently wrapping past 65535 would encode
	// a truncated length and the receiver would decode a shorter, possibly
	// mid-character string with no indication anything was cut.
	if (textBytes.length > 0xffff) {
		throw new MoqtDecodeError(
			"text part UTF-8 byte length exceeds u16 textLen",
		);
	}
	const out = new Uint8Array(1 + 4 + 1 + 2 + textBytes.length);
	const view = new DataView(out.buffer);

	out[0] = TEXT_PART_MARKER;
	putU32(view, 1, messageId);
	out[5] = attachmentCount;
	putU16(view, 6, textBytes.length);
	out.set(textBytes, 8);
	return out;
}

/** Decodes a text-part message; the inverse of encodeTextPartMessage. */
export function decodeTextPartMessage(bytes: Uint8Array): {
	messageId: number;
	attachmentCount: number;
	text: string;
} {
	if (bytes.length < 8) {
		throw new MoqtDecodeError("text part payload shorter than header");
	}
	if (bytes[0] !== TEXT_PART_MARKER) {
		throw new MoqtDecodeError("text part payload missing marker byte");
	}
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	const messageId = view.getUint32(1, false);
	const attachmentCount = bytes[5];
	const textLen = view.getUint16(6, false);
	if (8 + textLen > bytes.length) {
		throw new MoqtDecodeError("text part payload truncated");
	}
	const text = new TextDecoder().decode(bytes.slice(8, 8 + textLen));
	return { messageId, attachmentCount, text };
}

/** Lightweight marker check used by moqtClient.ts's receive-side dispatch. */
export function isTextPartPayload(bytes: Uint8Array): boolean {
	return bytes[0] === TEXT_PART_MARKER;
}

// What one sender has under way. Its attachments' chunks are collected by
// `messageId:attachmentIdx`, each emitted once every idx in [0, count) has
// arrived; its messages wait until their text and every attachment are in,
// in any order. There is no timer: what expired is dropped silently the next
// time any text part or chunk comes in, and the key starts a fresh cycle.

/** How long an attachment may stop growing, and a message wait while none of
 * its sender's attachments grows: the hub sends one sender's attachments
 * strictly one after the other, but the texts overtake them. */
const ATTACHMENT_IDLE_MS = 30_000;

/** The slowest transfer still waited for, 2 KiB/s in bytes/ms: a third of the
 * 6 to 9 kB/s that attachments get beside camera and screen on a 600 kbps
 * downlink, which several senders share. */
const ATTACHMENT_MIN_BYTES_PER_MS = 2048 / 1000;

/** Attachments held per sender, whole or not, at ATTACHMENT_MAX_BYTES each:
 * one full message, and the next one's. */
const MAX_HELD_ATTACHMENTS = 2 * ATTACHMENT_MAX_COUNT;

/** Messages waiting per sender: a joiner's history of them. */
const MAX_WAITING_MESSAGES = 64;

interface PendingAttachment {
	count: number;
	mimeType: string;
	chunks: (Uint8Array | undefined)[];
	received: number;
	receivedBytes: number;
	/** When the first and the last new chunk came. */
	since: number;
	progressAt: number;
}

interface PendingMessage {
	text?: string;
	attachmentCount: number; // 0 until the text part names it
	attachments: Map<number, ChatAttachment>;
	/** When the text part came, or without one yet the first attachment. */
	since: number;
	/** The attachments of its own counted in declaredBytes. */
	declared: Set<number>;
	/** Sizes of its attachments and of those before them in the queue. */
	declaredBytes: number;
}

export interface AttachmentReassembler {
	pending: Map<string, PendingAttachment>;
	messages: Map<number, PendingMessage>;
	/** When any attachment of this sender last grew. */
	progressAt: number;
}

export function attachmentReassemblerInit(): AttachmentReassembler {
	return { pending: new Map(), messages: new Map(), progressAt: 0 };
}

function keyOf(chunk: AttachmentChunk): string {
	return `${chunk.messageId}:${chunk.attachmentIdx}`;
}

// chunk.count * MAX_ATTACHMENT_CHUNK_BYTES over- rather than under-estimates
// the real size (the last chunk is usually smaller).
const declaredSize = (a: { count: number }) =>
	a.count * MAX_ATTACHMENT_CHUNK_BYTES;

// Silent for ATTACHMENT_IDLE_MS, or slower than the slowest transfer: an
// attachment pays with the bytes it brought, so a trickle ends early.
const expired = (
	now: number,
	since: number,
	progressAt: number,
	bytes: number,
) =>
	now - ATTACHMENT_IDLE_MS >=
	Math.min(
		Math.max(since, progressAt),
		since + bytes / ATTACHMENT_MIN_BYTES_PER_MS,
	);

/** Drops the sender's attachments and messages that expired by `now`. */
export function pruneExpired(r: AttachmentReassembler, now: number): void {
	for (const [key, a] of r.pending)
		if (expired(now, a.since, a.progressAt, a.receivedBytes))
			r.pending.delete(key);
	for (const [id, m] of r.messages)
		if (expired(now, m.since, r.progressAt, m.declaredBytes))
			r.messages.delete(id);
}

function heldAttachments(r: AttachmentReassembler): number {
	let n = r.pending.size;
	for (const m of r.messages.values()) n += m.attachments.size;
	return n;
}

// A new attachment's size counts, once, for its message and those that came
// after it (Map order): only what a message queues behind may prolong it.
function declare(r: AttachmentReassembler, chunk: AttachmentChunk): void {
	const own = r.messages.get(chunk.messageId);
	if (!own || own.declared.has(chunk.attachmentIdx)) return;
	own.declared.add(chunk.attachmentIdx);
	let behind = false;
	for (const m of r.messages.values()) {
		behind ||= m === own;
		if (behind) m.declaredBytes += declaredSize(chunk);
	}
}

function waitingMessage(
	r: AttachmentReassembler,
	messageId: number,
	now: number,
): PendingMessage {
	let m = r.messages.get(messageId);
	if (!m) {
		if (r.messages.size >= MAX_WAITING_MESSAGES)
			r.messages.delete([...r.messages.keys()][0]);
		m = {
			attachmentCount: 0,
			attachments: new Map(),
			since: now,
			declared: new Set(),
			declaredBytes: [...r.pending.values()].reduce(
				(n, a) => n + declaredSize(a),
				0,
			),
		};
		r.messages.set(messageId, m);
	}
	return m;
}

/** A message whose text and attachments are all in, in attachmentIdx order. */
export interface WholeMessage {
	text: string;
	attachments: ChatAttachment[];
}

function takeWhole(
	r: AttachmentReassembler,
	messageId: number,
	m: PendingMessage,
): WholeMessage | null {
	if (m.text === undefined || m.attachments.size < m.attachmentCount)
		return null;
	r.messages.delete(messageId);
	const attachments = [...m.attachments]
		.sort(([a], [b]) => a - b)
		.map(([, v]) => v);
	return { text: m.text, attachments };
}

/** Takes in a text part; the message if that completes it. One naming more
 * attachments than this app ever sends is untrusted and dropped whole. */
export function takeTextPart(
	r: AttachmentReassembler,
	part: ReturnType<typeof decodeTextPartMessage>,
): WholeMessage | null {
	if (part.attachmentCount > ATTACHMENT_MAX_COUNT) return null;
	const now = Date.now();
	const m = waitingMessage(r, part.messageId, now);
	if (m.text === undefined) m.since = now;
	m.text = part.text;
	m.attachmentCount = part.attachmentCount;
	return takeWhole(r, part.messageId, m);
}

/** Takes in an attachment chunk; the message if that completes it. Once the
 * text part named the message's attachmentCount, a chunk outside it is
 * untrusted and dropped. */
export function takeAttachmentChunk(
	r: AttachmentReassembler,
	chunk: AttachmentChunk,
): WholeMessage | null {
	const known = r.messages.get(chunk.messageId);
	if (known?.text !== undefined && chunk.attachmentIdx >= known.attachmentCount)
		return null;
	const attachment = attachmentReassemblerPush(r, chunk);
	if (!attachment) return null;
	const m = waitingMessage(r, chunk.messageId, Date.now());
	m.attachments.set(chunk.attachmentIdx, attachment);
	return takeWhole(r, chunk.messageId, m);
}

// Trust-boundary guards on an incoming chunk, checked before it is ever
// buffered (a rejected chunk starts/extends no pending frame at all):
// - attachmentIdx must fit the app's own attachment-per-message limit.
// - count===0 would otherwise satisfy `0 < 0` as "already complete" and
//   emit a bogus empty attachment on the very first (and only) chunk.
// - the chunk's own declared count, at MAX_ATTACHMENT_CHUNK_BYTES each,
//   must not imply a total past the per-attachment byte limit, nor may its
//   data be longer than that.
// - an idx===0 chunk's mimeType must be one Compose/Message can render.
function isTrustedChunk(chunk: AttachmentChunk): boolean {
	if (chunk.attachmentIdx >= ATTACHMENT_MAX_COUNT) return false;
	if (chunk.count === 0) return false;
	if (declaredSize(chunk) > ATTACHMENT_MAX_BYTES) return false;
	if (chunk.data.length > MAX_ATTACHMENT_CHUNK_BYTES) return false;
	if (chunk.idx === 0 && !isAllowedAttachmentMimeType(chunk.mimeType ?? ""))
		return false;
	return true;
}

function newPendingAttachment(
	chunk: AttachmentChunk,
	now: number,
): PendingAttachment {
	return {
		count: chunk.count,
		mimeType: "",
		chunks: new Array(chunk.count),
		received: 0,
		receivedBytes: 0,
		since: now,
		progressAt: now,
	};
}

/** Feeds one chunk into the reassembler. Returns the reassembled attachment
 * once `count` distinct chunks for the same messageId+attachmentIdx key have
 * all arrived, else null. A pending frame that expired is dropped silently
 * before being fed further; so is a chunk that fails isTrustedChunk's
 * guards, or that would start one attachment more than MAX_HELD_ATTACHMENTS
 * (no log, matching this module's existing silent-drop pattern). */
export function attachmentReassemblerPush(
	reassembler: AttachmentReassembler,
	chunk: AttachmentChunk,
): ChatAttachment | null {
	if (!isTrustedChunk(chunk)) return null;

	const now = Date.now();
	pruneExpired(reassembler, now);

	const key = keyOf(chunk);
	let frame = reassembler.pending.get(key);
	if (!frame) {
		if (heldAttachments(reassembler) >= MAX_HELD_ATTACHMENTS) return null;
		frame = newPendingAttachment(chunk, now);
		reassembler.pending.set(key, frame);
		declare(reassembler, chunk);
	}
	if (chunk.idx === 0 && chunk.mimeType !== undefined) {
		frame.mimeType = chunk.mimeType;
	}
	if (chunk.idx < frame.count && frame.chunks[chunk.idx] === undefined) {
		frame.chunks[chunk.idx] = chunk.data;
		frame.received++;
		frame.receivedBytes += chunk.data.length;
		frame.progressAt = now;
		reassembler.progressAt = now;
	}
	if (frame.received < frame.count) return null;

	reassembler.pending.delete(key);
	return {
		bytes: concatBytes(frame.chunks as Uint8Array[]),
		mimeType: frame.mimeType,
	};
}
