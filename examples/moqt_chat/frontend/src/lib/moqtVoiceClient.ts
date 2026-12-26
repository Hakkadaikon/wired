// MOQT voice transport: PUBLISHes/SUBSCRIBEs the "<id>/audio" track over
// the same MOQT session moqtClient.ts's MoqtChatClient already manages
// (M1's hub tracks up to 2 tracks per peer -- see moqtrun.h), and carries
// Opus frames as MOQT Objects (moqtVoiceWire.ts) instead of a raw
// WebTransport DATAGRAM.
//
// One long-lived uni stream per publish, not one stream per frame: the hub
// (moqtrun.c) now appends each relayed Object to a per-subscriber stream it
// keeps open for the whole call, mirroring this side. Opening a fresh
// stream per 20ms Opus frame exhausted the server's WT uni-stream receive
// slots (WIRED_SRVLOOP_MAX_WT_UNI_STREAMS) under normal chat+voice load and
// silently dropped both chat and voice traffic sharing those slots.
//
// Track Alias space: chat aliases are 0..N-1 (moqtClient.ts's
// ownTrackAlias, N = CANDIDATE_PARTICIPANT_IDS.length); audio aliases are
// offset by N so the two never collide on the wire (moqtClient.ts's
// onUnknownUniStream routes anything >= N here).

import {
	CANDIDATE_PARTICIPANT_IDS,
	type MoqtChatClient,
	ownTrackAlias,
	participantForTrackAlias,
} from "./moqtClient";
import type { MoqtTransport } from "./moqtTransport";
import {
	buildVoiceSubgroupHeader,
	decodePreviousOpus,
	decodeVoiceObjectPayload,
	drainVoiceObjectStream,
	encodePreviousOpus,
	encodeVoiceObjectMessage,
	encodeVoiceObjectPayload,
	type VoiceObjectPayload,
	voiceObjectSeqInit,
} from "./moqtVoiceWire";
import {
	concatBytes,
	encodeObjectDatagram,
	type ObjectDatagram,
	type SubgroupHeader,
} from "./moqtWire";
import { ObjectDeduper } from "./transportSwitch";
import { voiceTap } from "./voiceTap";

const AUDIO_ALIAS_OFFSET = BigInt(CANDIDATE_PARTICIPANT_IDS.length);

// With outgoingMaxAge unset, ~99 % of voice datagrams queued behind a
// video-filled congestion window never reached the hub (s34, 300 kbps
// uplink: 0.1-0.5 % delivered; 68 % with this set). 100 ms lets them wait
// for a send slot and matches the playback backlog cap (playbackSink.ts).
export const VOICE_DATAGRAM_MAX_AGE_MS = 100;
// Frames remembered per peer for dedup: 5 s at 50 frames/s, longer than a
// switch's overlap.
const VOICE_DEDUP_WINDOW = 256;
// Frames held while a transport switch's PUBLISH is in flight: 100 ms at
// one 20 ms frame per call, the datagram max age / playback backlog cap --
// an older frame would be dropped as late anyway. The measured window is
// 11-14 ms (task-23-step4-report.md Round 3), so this is ample headroom
// while bounding a slow PUBLISH_OK (up to HUB_SETUP_TIMEOUT_MS).
export const VOICE_SWITCH_HELD_FRAMES = 5;
// The copy of the previous frame (#copyFor). A frame older than one 20 ms
// interval plus one of timer lateness is from before a pause: the receiver
// has moved on, and the late sound would open the next sentence.
const COPY_MAX_AGE_MS = 40;
// A full uplink shows as datagram writes that wait: measured, 99.8 % of the
// writes took under 5 ms on a free link, and 74-92 % took 5-50 ms on a full
// one (300 kbps, s34). Two in a row are a full link, not the odd slow one.
const SLOW_WRITE_MS = 5;
const SLOW_WRITES = 2;
// Copies return this long after the last such pair, the quiet time the video
// bitrate also waits for (BITRATE_QUIET_MS). On a link that stays full, 200
// frames without a pair do not happen, so the copies do not come and go.
const COPY_PAUSE_MS = 4000;

export function ownAudioTrackAlias(localId: string): bigint {
	return ownTrackAlias(localId) + AUDIO_ALIAS_OFFSET;
}

function participantForAudioTrackAlias(trackAlias: bigint): string | undefined {
	if (trackAlias < AUDIO_ALIAS_OFFSET) return undefined;
	return participantForTrackAlias(trackAlias - AUDIO_ALIAS_OFFSET);
}

function audioTrackName(participantId: string): Uint8Array {
	return new TextEncoder().encode(`${participantId}/audio`);
}

export interface MoqtVoiceCallbacks {
	onOpusFrame(participantId: string, payload: VoiceObjectPayload): void;
}

export class MoqtVoiceClient {
	#chat: MoqtChatClient;
	#callbacks: MoqtVoiceCallbacks;
	#trackAlias = 0n;
	#groupId = 0n;
	// Wire seq counter (u16 wrap, encodeVoiceObjectPayload's own contract):
	// the receive side keys its jitter buffer on this, and drops any seq it
	// has already buffered as a duplicate -- a constant seq would deliver
	// exactly ONE frame per call and silently discard every later one.
	#seq = 0;
	#writer: WritableStreamDefaultWriter<Uint8Array> | undefined;
	#datagramWriter: WritableStreamDefaultWriter<Uint8Array> | undefined;
	// The session the writers belong to, while a rebind waits for the PUBLISH.
	#sending: MoqtChatClient | undefined;
	// Held frames, set while the new session's PUBLISH is in flight: the hub
	// retires the old session's track the moment it processes the PUBLISH, so
	// a frame written to the old session in that window is dropped (finding
	// 6). Newest VOICE_SWITCH_HELD_FRAMES only; flushed on PUBLISH_OK.
	#held: { seq: number; opus: Uint8Array }[] | undefined;
	// The last frame sent as a datagram, and when.
	#previous: { seq: number; opus: Uint8Array; at: number } | undefined;
	#slowWrites = 0; // in a row
	#noCopyUntil = 0;
	// Frames by seq: during a transport switch both sessions deliver them, and
	// every datagram repeats the frame before it.
	#dedup = new ObjectDeduper(VOICE_DEDUP_WINDOW);

	constructor(chat: MoqtChatClient, callbacks: MoqtVoiceCallbacks) {
		this.#chat = chat;
		this.#callbacks = callbacks;
	}

	/** A transport switch moved the call to `chat`: the seq goes on
	 * (publishAudioTrack next). Frames keep going out on the old session
	 * until the new one's PUBLISH goes out, are held while it is in flight,
	 * and follow it to the new session; then the old send stream goes. */
	rebind(chat: MoqtChatClient): void {
		this.#sending ??= this.#chat;
		this.#chat = chat;
	}

	/** A peer left: its next session's seq starts over. */
	forgetParticipant(participant: string): void {
		this.#dedup.forget(`${participant}/audio`);
	}

	// The one way out to onOpusFrame: a frame seen already is dropped.
	#emit(participant: string, payload: VoiceObjectPayload): void {
		const seq = BigInt(payload.seq);
		if (this.#dedup.accept(`${participant}/audio`, 0n, 0n, seq) === "dup")
			return;
		this.#callbacks.onOpusFrame(participant, payload);
	}

	/** PUBLISHes this client's "<id>/audio" track. No stream is opened here
	 * -- sendOpusFrame opens the one long-lived stream on its first call
	 * (class doc). On a switch (rebind came first), frames are held from the
	 * PUBLISH to its answer, then flushed to the new session in order; a
	 * failed or refused PUBLISH sheds them, stays on the old session and
	 * rejects. */
	async publishAudioTrack(): Promise<void> {
		this.#trackAlias = ownAudioTrackAlias(this.#chat.localId);
		// Held iff this PUBLISH is a switch's (rebind came first); the array
		// reference stays the one sendOpusFrame fills while we await.
		const held = this.#sending ? [] : undefined;
		this.#held = held;
		try {
			const accepted = await this.#chat.publishTrack(
				audioTrackName(this.#chat.localId),
				this.#trackAlias,
			);
			if (!accepted) throw new Error("the hub refused the audio track");
		} catch (err) {
			this.#held = undefined;
			throw err;
		}
		if (!held) return;
		this.#sending = undefined;
		// Cleared before the flush awaits: a frame sent meanwhile goes straight
		// to the new session, a reorder the receiver's jitter buffer absorbs.
		this.#held = undefined;
		await this.#flushHeld(held);
	}

	// FINs the old session's send stream and waits for it (its last writes
	// flush before switchTransport closes the session), then the held frames
	// go out on the new session in order.
	async #flushHeld(held: { seq: number; opus: Uint8Array }[]): Promise<void> {
		await this.#writer?.close().catch(() => {});
		this.#writer = undefined;
		this.#datagramWriter?.releaseLock();
		this.#datagramWriter = undefined;
		for (const f of held) await this.#writeFrame(f.seq, f.opus);
	}

	/** SUBSCRIBEs to participantId's "<id>/audio" track (live only, no
	 * history); called when discovery reports the peer. A successful
	 * SUBSCRIBE shows up as datagrams / uni streams once the peer talks,
	 * routed here via handleIncomingDatagram / handleIncomingStream. */
	async subscribeToAudioTrack(participantId: string): Promise<void> {
		await this.#chat.subscribeTrack(
			audioTrackName(participantId),
			`${participantId}/audio`,
		);
	}

	/** Sends one Opus frame, preferring one OBJECT_DATAGRAM per frame (Type
	 * 0x08, DEFAULT_PRIORITY: no priority byte on the wire) when the session
	 * has a datagram path and the encoded frame fits maxDatagramSize -- a
	 * lost 20ms frame is better skipped than delivered late, which is what a
	 * datagram's fire-and-forget gives over the stream's retransmits. A frame
	 * that does not fit (or a transport without a usable datagram path) falls
	 * back to the long-lived uni stream (#sendOnStream). Both paths carry the
	 * same Object payload shape, seq u16 BE + opus, so the receive side's
	 * jitter buffer and taps cannot tell them apart. No-op before
	 * publishAudioTrack() completes or if the WebTransport session is
	 * unavailable. Callers must serialize calls (micPipeline.ts's sendGate)
	 * -- this method does not lock the writers itself. */
	async sendOpusFrame(payload: Uint8Array): Promise<void> {
		const seq = this.#seq++;
		// & 0xffff matches the wire's own u16 wrap (encodeVoiceObjectPayload),
		// so the receive side's tap sees the same seq value.
		voiceTap({
			dir: "send",
			seq: seq & 0xffff,
			t: performance.now(),
			bytes: payload.byteLength,
		});
		if (this.#held) {
			this.#held.push({ seq, opus: payload });
			if (this.#held.length > VOICE_SWITCH_HELD_FRAMES) this.#held.shift();
			return;
		}
		await this.#writeFrame(seq, payload);
	}

	// One frame onto the sending session, datagram path first (sendOpusFrame's
	// doc); also the flush path for frames held across a switch.
	async #writeFrame(seq: number, payload: Uint8Array): Promise<void> {
		const wt = (this.#sending ?? this.#chat).webTransport;
		if (!wt) return;
		const object = {
			type: 0x08n,
			trackAlias: this.#trackAlias,
			groupId: 0n,
			objectId: BigInt(seq),
			payload: encodeVoiceObjectPayload({ seq, opus: payload }),
		};
		const datagram = encodeObjectDatagram(object);
		const max = wt.datagrams?.maxDatagramSize;
		if (max !== undefined && datagram.length <= max) {
			const copy = this.#copyFor(seq);
			const both =
				copy &&
				encodeObjectDatagram({
					...object,
					type: 0x09n,
					properties: encodePreviousOpus(copy),
				});
			this.#previous = { seq, opus: payload, at: performance.now() };
			await this.#writeDatagram(
				wt,
				both && both.length <= max ? both : datagram,
			);
			return;
		}
		await this.#sendOnStream(
			wt,
			encodeVoiceObjectMessage(0n, { seq, opus: payload }),
		);
	}

	// The frame before `seq`, to go out again with it (the receiver restores a
	// single lost frame from it, 20 ms late): undefined when that frame was no
	// datagram or is old, while the uplink is full, and over QMux, whose
	// datagrams ride a reliable WebSocket.
	#copyFor(seq: number): Uint8Array | undefined {
		const now = performance.now();
		const prev = this.#previous;
		if (prev?.seq !== seq - 1 || now - prev.at > COPY_MAX_AGE_MS)
			return undefined;
		const reliable = (this.#sending ?? this.#chat).transportKind === "qmux-ws";
		return reliable || now < this.#noCopyUntil ? undefined : prev.opus;
	}

	// One datagram write, timed: see SLOW_WRITE_MS.
	async #writeDatagram(wt: MoqtTransport, datagram: Uint8Array): Promise<void> {
		if (!this.#datagramWriter) {
			wt.datagrams.outgoingMaxAge = VOICE_DATAGRAM_MAX_AGE_MS;
			this.#datagramWriter = wt.datagrams.writable.getWriter();
		}
		const start = performance.now();
		await this.#datagramWriter.write(datagram);
		const end = performance.now();
		this.#slowWrites = end - start < SLOW_WRITE_MS ? 0 : this.#slowWrites + 1;
		if (this.#slowWrites >= SLOW_WRITES)
			this.#noCopyUntil = end + COPY_PAUSE_MS;
	}

	/** The stream fallback: one long-lived uni stream kept open for the whole
	 * call. The SUBGROUP_HEADER (fixed Group ID) goes out once, on the first
	 * call that opens the stream; every call after that appends a bare Object
	 * (moqtrun.c's own hub-side doc: a header-less call on an already-bound
	 * stream is exactly this shape). Object ID Delta 0 on every call is
	 * correct either way -- FIRST_OBJECT mode makes the first one's delta the
	 * absolute id (0), and decodeSubgroupObject's own chaining rule
	 * (prevId + delta + 1) turns a delta of 0 into a plain increment for
	 * every Object after that. */
	async #sendOnStream(wt: MoqtTransport, object: Uint8Array): Promise<void> {
		if (!this.#writer) {
			const stream = await wt.createUnidirectionalStream();
			this.#writer = stream.getWriter();
			await this.#writer.write(
				concatBytes([
					buildVoiceSubgroupHeader(this.#trackAlias, this.#groupId),
					object,
				]),
			);
		} else {
			await this.#writer.write(object);
		}
	}

	/** Routes one incoming OBJECT_DATAGRAM (already decoded by
	 * moqtClient.ts's datagram read loop) to onOpusFrame if its Track Alias
	 * resolves to a known participant's audio track, after the copy of the
	 * frame before it, if that one was lost; anything else -- an
	 * alias outside the audio range, or a payload too short to carry the seq
	 * header -- is dropped without throwing, mirroring handleIncomingStream's
	 * own tolerance. */
	handleIncomingDatagram(datagram: ObjectDatagram): void {
		const participant = participantForAudioTrackAlias(datagram.trackAlias);
		if (!participant) return;
		let payload: VoiceObjectPayload;
		try {
			payload = decodeVoiceObjectPayload(datagram.payload);
		} catch {
			return;
		}
		const previous = decodePreviousOpus(datagram.properties);
		if (previous)
			this.#emit(participant, {
				seq: (payload.seq - 1) & 0xffff,
				opus: previous,
			});
		this.#emit(participant, payload);
	}

	/** Routes one incoming uni stream (the publisher's long-lived audio relay
	 * stream) to onOpusFrame if its Track Alias resolves to a known
	 * participant's audio track -- called from moqtClient.ts's
	 * onUnknownUniStream. Unlike chat's one-shot-per-message stream, this one
	 * stays open for the whole call: reading it to EOF before decoding (chat's
	 * own #readChatObjectStream shape) would delay every frame until the call
	 * ends, so this decodes incrementally as chunks arrive instead
	 * (drainVoiceObjectStream). */
	handleIncomingStream(
		header: SubgroupHeader,
		firstChunk: Uint8Array,
		reader: ReadableStreamDefaultReader<Uint8Array>,
	): void {
		const participant = participantForAudioTrackAlias(header.trackAlias);
		if (!participant) {
			reader.cancel().catch(() => {});
			return;
		}
		this.#readOneVoiceStream(
			participant,
			header.flags.properties,
			firstChunk,
			reader,
		);
	}

	async #readOneVoiceStream(
		participant: string,
		hasProperties: boolean,
		firstChunk: Uint8Array,
		reader: ReadableStreamDefaultReader<Uint8Array>,
	): Promise<void> {
		const wt = this.#chat.webTransport; // the session this stream belongs to
		const seq = voiceObjectSeqInit();
		const onPayload = (payload: VoiceObjectPayload) =>
			this.#emit(participant, payload);
		let buffered = firstChunk;
		try {
			for (;;) {
				buffered = drainVoiceObjectStream(
					buffered,
					hasProperties,
					seq,
					onPayload,
				);
				const { value, done } = await reader.read();
				if (done) return this.#chat.dataStreamEnded(wt, buffered);
				buffered = concatBytes([buffered, value]);
			}
		} catch (err) {
			// aborted mid-stream: whatever wasn't decoded yet is dropped
			this.#chat.dataStreamFailed(`${participant}/audio`, err);
		}
	}

	/** FINs the long-lived send stream, if one was ever opened, and drops the
	 * datagram writer (datagrams have no FIN; the session teardown ends
	 * them). */
	close(): void {
		this.#writer?.close().catch(() => {});
		this.#writer = undefined;
		this.#datagramWriter?.releaseLock();
		this.#datagramWriter = undefined;
	}
}
