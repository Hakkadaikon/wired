// The "screen" names are historical: the camera track uses this class too, via its VideoTrackKind.
// MOQT screen-share transport: PUBLISHes/SUBSCRIBEs the "<id>/screen" track
// over the same MOQT session moqtClient.ts's MoqtChatClient already manages.
// Like moqtVoiceClient.ts, frames are appended to a long-lived uni stream
// rather than one stream per frame, but every keyframe starts a new Group
// on a fresh stream, so a late joiner's history of the current Group --
// a fill of Relative Start 1 (draft-ietf-moq-transport-23 3.4, 9.19.9) --
// begins at a keyframe. Each
// Object carries one video chunk (moqtScreenWire.ts); the caller
// (Task 7's screen-share pipeline) is responsible for chunking a frame and
// reassembling it on receive (screenFrameReassemblerPush).
//
// Track Alias space: chat aliases are 0..N-1, audio N..2N-1
// (moqtVoiceClient.ts). Screen aliases are offset from
// CANDIDATE_PARTICIPANT_IDS.length * 2 (relative, not a bare 8) so they
// self-adjust if CANDIDATE_PARTICIPANT_IDS.length ever changes; the extra
// +2 leaves a 2-alias gap above the audio range for future use.

// Track switching (tasks/moqt-trackswitch-plan.md, sessions whose hub
// advertised SSTS_ALGORITHMS only -- MoqtChatClient.trackSwitching): a
// share is published as two variants with ALIGNED Group IDs, "<id>/screen"
// (hi) and "<id>/screen-lo" (lo, <= 640 wide, screenSharePipeline.ts), both
// cut from the same captured frames with one keyframe decision. A watcher
// subscribes both into one sender-side switching set (SWITCHING_SET_ASSIGNMENT
// 0x41), so the hub forwards one of them per Group, or -- the per-tile
// quality selector -- just one, moving between them with SWITCH_FROM (0x24).
// Both variants feed the participant's one decoder; a Group gate keeps
// the other variant's copy of a Group and a switched-away variant's tail out
// of it. Against an extension-less hub: hi only, one plain subscription;
// the gate then keeps out the late tail of an older Group.
//
// Lo aliases sit right above the hi range: SCREEN_LO_ALIAS_OFFSET =
// SCREEN_ALIAS_OFFSET + N.
//
// The camera track "<id>/camera" (CAMERA_TRACK) rides this same transport
// as a hi-only kind, aliases right above lo: CAMERA_ALIAS_OFFSET =
// SCREEN_LO_ALIAS_OFFSET + N.

import {
	CANDIDATE_PARTICIPANT_IDS,
	type MoqtChatClient,
	ownTrackAlias,
	participantForTrackAlias,
} from "./moqtClient";
import {
	buildScreenSubgroupHeader,
	decodeScreenObjectMessage,
	encodeScreenObjectMessage,
	type ScreenChunk,
} from "./moqtScreenWire";
import {
	concatBytes,
	decodeSubgroupObject,
	encodeVarint,
	type MessageParam,
	MoqtTruncatedError,
	type SubgroupHeader,
	SWITCH_MODE_SOFT,
	switchFromParam,
	switchingSetAssignmentParam,
} from "./moqtWire";
import { resetCode, videoCount } from "./screenTap";
import { SCREEN_STALL_MS } from "./stallDetector";
import { ObjectDeduper } from "./transportSwitch";

/** hi: the share as captured; lo: the low-quality copy (track switching). */
export type ScreenVariant = "hi" | "lo";
/** A remote tile's quality choice: the SSTS pair, or one variant only. */
export type ScreenQuality = "auto" | "high" | "low";

const POOL = BigInt(CANDIDATE_PARTICIPANT_IDS.length);
export const SCREEN_ALIAS_OFFSET = POOL * 2n + 2n;
export const SCREEN_LO_ALIAS_OFFSET = SCREEN_ALIAS_OFFSET + POOL;
export const CAMERA_ALIAS_OFFSET = SCREEN_LO_ALIAS_OFFSET + POOL;

/** One kind of video track this transport carries: its track-name suffix
 * and alias range per variant. A kind without lo never publishes variants. */
export interface VideoTrackKind {
	hiSuffix: string;
	loSuffix?: string;
	hiOffset: bigint;
	loOffset?: bigint;
}
export const SCREEN_TRACK: VideoTrackKind = {
	hiSuffix: "screen",
	loSuffix: "screen-lo",
	hiOffset: SCREEN_ALIAS_OFFSET,
	loOffset: SCREEN_LO_ALIAS_OFFSET,
};
export const CAMERA_TRACK: VideoTrackKind = {
	hiSuffix: "camera",
	hiOffset: CAMERA_ALIAS_OFFSET,
};

function variantOffset(kind: VideoTrackKind, variant: ScreenVariant): bigint {
	return (variant === "lo" ? kind.loOffset : undefined) ?? kind.hiOffset;
}

const QUALITY_VARIANT: Record<"high" | "low", ScreenVariant> = {
	high: "hi",
	low: "lo",
};

// SWITCHING_SET_ASSIGNMENT values: each variant's bandwidth threshold, equal
// weights, and Activate 2 (the set switches once both members are in).
// hi's bitrate is not one number -- screenBitrate scales it with the
// capture, clamped to [SCREEN_HI_MIN_BITRATE, SCREEN_HI_MAX_BITRATE] =
// [1, 4] Mbps -- so its threshold is a fixed point inside that band: 2000
// kbps sits just under 1080p10's 2.5 Mbps (the common share) and above
// every smaller capture's need, without demanding the 4 Mbps cap that a
// 4K share alone reaches. lo's 400 kbps is SCREEN_LO_BITRATE (350 kbps)
// plus headroom.
export const SCREEN_SSTS_THRESHOLD_KBPS: Record<ScreenVariant, bigint> = {
	hi: 2000n,
	lo: 400n,
};
const SSTS_WEIGHT = 1n;
const SSTS_ACTIVATE = 2n;

/** The hi variant's ("<id>/screen") Track Alias. */
export function ownScreenTrackAlias(localId: string): bigint {
	return screenVariantAlias(localId, "hi");
}

/** Either variant's Track Alias: hi in [10, 14), lo in [14, 18). */
export function screenVariantAlias(
	localId: string,
	variant: ScreenVariant,
	kind: VideoTrackKind = SCREEN_TRACK,
): bigint {
	return ownTrackAlias(localId) + variantOffset(kind, variant);
}

/** The "<id>/camera" track's Track Alias, in [18, 22). */
export function ownCameraTrackAlias(localId: string): bigint {
	return screenVariantAlias(localId, "hi", CAMERA_TRACK);
}

/** The participant and variant a Track Alias of `kind` belongs to. */
function screenAliasOwner(
	trackAlias: bigint,
	kind: VideoTrackKind,
): { participant: string; variant: ScreenVariant } | undefined {
	if (!isKindTrackAlias(kind, trackAlias)) return undefined;
	const variant: ScreenVariant =
		kind.loOffset !== undefined && trackAlias >= kind.loOffset ? "lo" : "hi";
	const participant = participantForTrackAlias(
		trackAlias - variantOffset(kind, variant),
	);
	return participant ? { participant, variant } : undefined;
}

// Every alias range of `kind`: [hiOffset, (loOffset ?? hiOffset) + N).
function isKindTrackAlias(kind: VideoTrackKind, trackAlias: bigint): boolean {
	return (
		trackAlias >= kind.hiOffset &&
		trackAlias < (kind.loOffset ?? kind.hiOffset) + POOL
	);
}

/** True when `trackAlias` falls in either screen-share alias range
 * [SCREEN_ALIAS_OFFSET, SCREEN_LO_ALIAS_OFFSET + N). Exported so
 * useMoqtChat.ts's onUnknownUniStream can route on it directly. */
export function isScreenTrackAlias(trackAlias: bigint): boolean {
	return isKindTrackAlias(SCREEN_TRACK, trackAlias);
}

/** True when `trackAlias` is a camera track's: [CAMERA_ALIAS_OFFSET, +N). */
export function isCameraTrackAlias(trackAlias: bigint): boolean {
	return isKindTrackAlias(CAMERA_TRACK, trackAlias);
}

function screenLabel(
	participantId: string,
	variant: ScreenVariant,
	kind: VideoTrackKind,
): string {
	const suffix =
		(variant === "lo" ? kind.loSuffix : undefined) ?? kind.hiSuffix;
	return `${participantId}/${suffix}`;
}

function screenTrackName(
	participantId: string,
	variant: ScreenVariant,
	kind: VideoTrackKind,
): Uint8Array {
	return new TextEncoder().encode(screenLabel(participantId, variant, kind));
}

/** Which (Group, variant) a participant's decoder is following. */
export interface ScreenGroupGate {
	group?: bigint;
	variant?: ScreenVariant;
	/** The binding came from a history fill, not yet confirmed live. */
	byFill?: boolean;
	/** When it last let a chunk through (performance.now()). */
	passedAt?: number;
}

/** Whether a chunk of Group `group` from `variant` may reach the decoder.
 * Every Group opens with a keyframe on both variants (aligned Groups), so the
 * gate follows the first keyframe of each newer Group and drops: the other
 * variant's copy of the current Group (both forwarded, or both fills), any
 * older Group however late it arrives (a Soft switch's old track, a slow
 * stream), and a newer Group not opened by its keyframe. A publisher that
 * restarts its count (a new session) is followed through a fresh gate:
 * subscribeToScreenTrack resets it when the share is announced again, and
 * publisherRestarted finds a restart that was not.
 *
 * `live` false = a history fill. Fills are per subscription and SSTS does
 * not gate them, so a fill may bind a Group to the variant the hub is NOT
 * forwarding live for it (Auto: lo's fill one Group ahead of hi's). A gate
 * a fill bound is therefore only provisional: the live keyframe of that
 * Group from the other variant -- the member the hub actually chose --
 * takes it over (a keyframe needs nothing decoded before it, so the
 * switch mid-Group is safe). Live data of the bound variant confirms it. */
export function screenGroupGateAccept(
	gate: ScreenGroupGate,
	group: bigint,
	variant: ScreenVariant,
	keyframe: boolean,
	live = true,
): boolean {
	const fresh = gate.group === undefined || group > gate.group;
	if (!fresh) {
		if (group !== gate.group) return false;
		if (variant === gate.variant) {
			if (live) gate.byFill = false;
			return true;
		}
		if (!(gate.byFill && live && keyframe)) return false;
	} else if (!keyframe) {
		return false;
	}
	gate.group = group;
	gate.variant = variant;
	gate.byFill = !live;
	return true;
}

/** Whether `item` opens a Group of a publisher whose count went back. A
 * second session of a peer whose first one the hub still holds takes over
 * without an announcement; Groups count from the clock (#groupId), so its
 * are newer -- unless its clock is behind the first one's (another device).
 * Then the bound Groups go silent and lower ones open: past the time after
 * which a tile counts as stalled, the gate steps back to them. A link that
 * stalled as long and then delivers an old Group first looks the same; that
 * costs the wait for the next keyframe. */
function publisherRestarted(
	gate: ScreenGroupGate,
	{ chunk, group, live }: ScreenItem,
): boolean {
	const { group: bound, passedAt } = gate;
	if (bound === undefined || passedAt === undefined || group >= bound)
		return false;
	const opensGroup = live && chunk.keyframe && chunk.idx === 0;
	return opensGroup && performance.now() - passedAt >= SCREEN_STALL_MS;
}

/** One chunk on its way to onScreenChunk. */
interface ScreenItem {
	chunk: ScreenChunk;
	group: bigint;
	variant: ScreenVariant;
	/** false: from a history fill (screenGroupGateAccept's `live`). */
	live: boolean;
}

/** Live chunks held back while `pending` histories are still running. */
interface JoinHold {
	held: ScreenItem[];
	pending: number;
}

/** One variant's send stream: the Group it carries and its writer. */
interface SendLane {
	writer?: WritableStreamDefaultWriter<Uint8Array>;
	group?: bigint;
	// A caller-given Group whose stream died (write timeout/failure): its
	// remaining chunks are dropped -- reopening it would start a second
	// subgroup stream of the same Group with Object IDs from 0 again. The
	// reset's keyframe opens the next Group.
	dead?: bigint;
	// A stream could not be created (no stream credit): no new stream before
	// this time, and then only at a new Group.
	resumeAt?: number;
	// This blocked episode already asked for the keyframe that opens one.
	keyAsked?: boolean;
}

export interface MoqtScreenCallbacks {
	/** `variant`: which of the sender's variants carried the chunk (always
	 * "hi" without track switching). */
	onScreenChunk(
		participantId: string,
		chunk: ScreenChunk,
		variant: ScreenVariant,
	): void;
	/** The send stream was dropped (a write or open that hung past its
	 * timeout, or a write that failed); the next frame opens
	 * a fresh stream, so the caller should make its next frame a keyframe. */
	onStreamReset?(): void;
}

// A stream that has not opened, or a frame not written, in this long is one
// the hub is not draining (flow-control window shut, or no credit): every
// later frame would queue behind it. 1 s is ten frames at the pipeline's
// 10 fps, long past any healthy round trip.
export const SCREEN_WRITE_TIMEOUT_MS = 1000;
// A write returns once its last byte is buffered, so a large keyframe on a
// slow link needs longer without being stuck: a frame gets the time this
// rate (64 kbps, under half the lowest bitrate the encoder adapts to) takes
// to drain it, when that is more than SCREEN_WRITE_TIMEOUT_MS ...
export const SCREEN_SLOW_LINK_BYTES_PER_MS = 8;
// ... up to this, opening the stream included. New frames of both variants
// are dropped meanwhile, so it stays below the 3 s after which viewers show
// the share as stalled (SCREEN_STALL_MS), with 1 s left for the next
// keyframe to arrive.
export const SCREEN_WRITE_TIMEOUT_MAX_MS = 2000;
// Chunks remembered per track for dedup: a few seconds of a share, longer
// than a transport switch's overlap.
const SCREEN_DEDUP_WINDOW = 1024;

// createUnidirectionalStream rejected: the hub's uni-stream credit is used up
// and Chrome rejects at once, queueing one STREAMS_BLOCKED frame per call. A
// retry per chunk (each with a keyframe request opening a new Group) piled up
// >1000 control frames and Chrome closed the connection (quic_error 124,
// rejoin-video-debug-report.md). Credit came back at ~30 streams/s under the
// cap, so a few tries per second find it as soon as one is useful.
export const SCREEN_CREATE_BACKOFF_MS = 300;

class SendTimeoutError extends Error {}
class StreamCreateError extends Error {}
// A frame dropped while its lane waits out a creation failure: rejected (not
// counted, no stream tried) so the send gate still reports the congestion to
// the bitrate control per frame, which holds it to one cut per second.
const LANE_BLOCKED = new Error("video lane blocked: no stream credit");

// The e2e's reset cause: a hung write (timeout), a stream that could not be
// created (blocked), or one that failed.
const sendResetCause = (err: unknown) =>
	err instanceof SendTimeoutError
		? "timeout"
		: err instanceof StreamCreateError
			? "blocked"
			: "error";

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
	let timer: ReturnType<typeof setTimeout> | undefined;
	const timeout = new Promise<never>((_, reject) => {
		timer = setTimeout(
			() =>
				reject(new SendTimeoutError(`screen send timed out after ${ms} ms`)),
			ms,
		);
	});
	return Promise.race([p, timeout]).finally(() => clearTimeout(timer));
}

const frameTimeoutMs = (bytes: number) =>
	Math.min(
		SCREEN_WRITE_TIMEOUT_MAX_MS,
		Math.max(
			SCREEN_WRITE_TIMEOUT_MS,
			Math.ceil(bytes / SCREEN_SLOW_LINK_BYTES_PER_MS),
		),
	);

/** One chunk as an Object. objectIdDelta 0 on every one is correct either
 * way -- FIRST_OBJECT mode makes the first one's delta the absolute id (0),
 * and decodeSubgroupObject's own chaining rule (prevId + delta + 1) turns a
 * delta of 0 into a plain increment for every Object after that (mirrors
 * encodeVoiceObjectMessage's own doc). */
function screenObject(chunk: ScreenChunk): Uint8Array {
	const body = encodeScreenObjectMessage(chunk);
	return concatBytes([
		encodeVarint(0n),
		encodeVarint(BigInt(body.length)),
		body,
	]);
}

/** sendVideoFrame's routing: `group` set = the caller's (aligned) Group, a
 * new stream whenever it changes; unset = the single-variant rule, a new
 * Group at every keyframe. `variant` defaults to hi. */
export interface ScreenSendOptions {
	group?: bigint;
	variant?: ScreenVariant;
}

export class MoqtScreenClient {
	#chat: MoqtChatClient;
	#callbacks: MoqtScreenCallbacks;
	// Group of the NEXT Group opened: shared by both variants (allocateGroup),
	// monotonic across the session's shares. Starts at the clock, so a later
	// session of this peer (a reload, a second tab) opens newer Groups than
	// the one it takes over from, which watchers still follow: Groups open
	// far less often than once per ms.
	#groupId = BigInt(Date.now());
	#lanes: Record<ScreenVariant, SendLane> = { hi: {}, lo: {} };
	#published = false;
	#loPublished = false;
	// The <id>/screen namespace while this client shares (discovery's
	// "a share started" signal); cancelled by close().
	#announcement: { cancel(): void } | undefined;
	// Peers whose history fills are still
	// running: their live chunks wait here so the decoder sees the keyframe
	// Group's start first.
	#joining = new Map<string, JoinHold>();
	// Per-participant Group gates, one per subscribed peer: each Group is its
	// own stream, so an older one's tail can arrive amid the newer keyframe
	// and cost both frames; with two variants, both feed one decoder.
	#gates = new Map<string, ScreenGroupGate>();
	#quality = new Map<string, ScreenQuality>();
	// setScreenQuality calls run one at a time per participant.
	#qualityTurn = new Map<string, Promise<void>>();
	// Bumped by forgetParticipant: a quality change begun before it is stale.
	#generation = new Map<string, number>();
	// When forgetParticipant ran (performance.now()).
	#forgottenAt = new Map<string, number>();

	#kind: VideoTrackKind;
	// Chunks by Group, frame and index: during a transport switch both
	// sessions deliver them.
	#dedup = new ObjectDeduper(SCREEN_DEDUP_WINDOW);

	constructor(
		chat: MoqtChatClient,
		callbacks: MoqtScreenCallbacks,
		kind: VideoTrackKind = SCREEN_TRACK,
	) {
		this.#chat = chat;
		this.#callbacks = callbacks;
		this.#kind = kind;
	}

	/** Whether shares go out as two variants and watchers may switch: the
	 * kind has a lo variant and MoqtChatClient.trackSwitching (the hub
	 * advertised SSTS). */
	get variantsEnabled(): boolean {
		return this.#kind.loSuffix !== undefined && this.#chat.trackSwitching;
	}

	#label(participantId: string, variant: ScreenVariant): string {
		return screenLabel(participantId, variant, this.#kind);
	}

	#trackName(participantId: string, variant: ScreenVariant): Uint8Array {
		return screenTrackName(participantId, variant, this.#kind);
	}

	/** Whether "<id>/screen-lo" is PUBLISHed on this session (the hub may
	 * refuse it, e.g. over its per-peer track limit): only then is the lo
	 * encoder worth running. */
	get loPublished(): boolean {
		return this.#loPublished;
	}

	/** Drops a participant who left: its quality choice, Group gate, and any
	 * held live chunks (its subscriptions are the chat client's to cancel). */
	forgetParticipant(participantId: string): void {
		this.#quality.delete(participantId);
		this.#gates.delete(participantId);
		this.#joining.delete(participantId);
		this.#qualityTurn.delete(participantId);
		this.#generation.set(participantId, this.#generationOf(participantId) + 1);
		this.#forgottenAt.set(participantId, performance.now());
		this.#forgetSeen(participantId);
	}

	#forgetSeen(participantId: string): void {
		for (const v of ["hi", "lo"] as const)
			this.#dedup.forget(this.#label(participantId, v));
	}

	/** A transport switch moved the call to `chat`: the send streams and
	 * the announcement go with the old session, and the tracks are not
	 * PUBLISHed on the new one yet (publishScreenTrack next). The
	 * announcement is dropped, not cancelled: the old session's close
	 * withdraws it once the new one announced, so peers see no
	 * NAMESPACE_DONE. */
	rebind(chat: MoqtChatClient): void {
		this.#announcement = undefined;
		this.close();
		this.#chat = chat;
		this.#published = false;
		this.#loPublished = false;
	}

	#generationOf(participantId: string): number {
		return this.#generation.get(participantId) ?? 0;
	}

	/** The next Group ID, shared by both variants: the screen pipeline takes
	 * one per keyframe decision, so Group g of hi and lo open on the same
	 * captured frame. */
	allocateGroup(): bigint {
		return this.#groupId++;
	}

	/** PUBLISHes this client's "<id>/screen" track -- plus "<id>/screen-lo"
	 * when variantsEnabled -- (once per session: a later share reuses them)
	 * and announces wired/moqt_chat/<room>/<id>/screen so the room's watchers
	 * subscribe. No stream is opened here -- sendVideoFrame opens one per
	 * Group. Rejects when the hub refuses the hi track (REQUEST_ERROR): the
	 * caller must not keep a capture running that nobody can receive. */
	async publishScreenTrack(): Promise<void> {
		const id = this.#chat.localId;
		if (!this.#published) {
			this.#published = await this.#chat.publishTrack(
				this.#trackName(id, "hi"),
				screenVariantAlias(id, "hi", this.#kind),
			);
		}
		if (!this.#published) throw new Error("the hub refused the video track");
		if (!this.#loPublished && this.variantsEnabled) {
			this.#loPublished = await this.#chat.publishTrack(
				this.#trackName(id, "lo"),
				screenVariantAlias(id, "lo", this.#kind),
			);
		}
		this.#announcement = await this.#chat.publishNamespace([
			id,
			this.#kind.hiSuffix,
		]);
	}

	/** The quality chosen for participantId's tile ("auto" until set). */
	screenQuality(participantId: string): ScreenQuality {
		return this.#quality.get(participantId) ?? "auto";
	}

	/** SUBSCRIBEs to participantId's screen share starting at the Next
	 * Object, plus a history of the current Group (joiningStart 0: a fill of
	 * Relative Start 1): every Group opens with a keyframe, so a late joiner decodes
	 * from there instead of waiting for the next one. With track switching and
	 * a negotiated SSTS algorithm, "auto" subscribes both variants into one
	 * switching set; "high"/"low" subscribe that variant alone. */
	async subscribeToScreenTrack(participantId: string): Promise<void> {
		const variants = this.#plan(participantId);
		this.#gates.set(participantId, {});
		const hold: JoinHold = { held: [], pending: variants.length };
		this.#joining.set(participantId, hold);
		await Promise.all(
			variants.map(({ variant, params }) =>
				this.#subscribeVariant(participantId, variant, hold, params),
			),
		);
	}

	// What subscribeToScreenTrack sends: the SSTS pair, one chosen variant,
	// or (no switching) hi alone.
	#plan(
		participantId: string,
	): { variant: ScreenVariant; params: MessageParam[] }[] {
		const quality = this.screenQuality(participantId);
		if (!this.variantsEnabled) return [{ variant: "hi", params: [] }];
		if (quality !== "auto")
			return [{ variant: QUALITY_VARIANT[quality], params: [] }];
		const algorithmId = this.#chat.sstsAlgorithm;
		if (algorithmId === undefined) return [{ variant: "hi", params: [] }];
		const setId = BigInt(CANDIDATE_PARTICIPANT_IDS.indexOf(participantId));
		const ssa = (variant: ScreenVariant) =>
			switchingSetAssignmentParam({
				setId,
				algorithmId,
				thresholdKbps: SCREEN_SSTS_THRESHOLD_KBPS[variant],
				weight: SSTS_WEIGHT,
				activate: SSTS_ACTIVATE,
			});
		return (["hi", "lo"] as const).map((variant) => ({
			variant,
			params: [ssa(variant)],
		}));
	}

	async #subscribeVariant(
		participantId: string,
		variant: ScreenVariant,
		hold: JoinHold,
		params: MessageParam[],
	): Promise<void> {
		let ended = false;
		const done = () => {
			if (ended) return;
			ended = true;
			this.#releaseHold(participantId, hold);
		};
		// A share restarted while still subscribed sends no new SUBSCRIBE, so no
		// fetch will end the hold: release it now.
		const sent = await this.#chat.subscribeTrack(
			this.#trackName(participantId, variant),
			this.#label(participantId, variant),
			{
				joiningStart: 0n,
				onObject: (o) => {
					try {
						const { chunk } = decodeScreenObjectMessage(o.payload);
						this.#deliver(participantId, {
							chunk,
							group: o.group,
							variant,
							live: false,
						});
					} catch {
						// a malformed fetched chunk is skipped, like a live one
					}
				},
				onDone: done,
			},
			{ params },
		);
		if (!sent) done();
	}

	// One history of `hold` ended; the last one releases its held live chunks
	// (unless a newer subscribe replaced the hold meanwhile).
	#releaseHold(participantId: string, hold: JoinHold): void {
		hold.pending -= 1;
		if (hold.pending > 0 || this.#joining.get(participantId) !== hold) return;
		this.#joining.delete(participantId);
		for (const item of hold.held) this.#deliver(participantId, item);
	}

	/** Changes participantId's tile quality. Between "high" and "low" it is
	 * one SUBSCRIBE carrying SWITCH_FROM (Soft, Publish Done) of the current
	 * subscription -- the hub ends the old one at the Group boundary -- and
	 * the quality only changes once that SUBSCRIBE is accepted. To or from
	 * "auto" the current subscriptions are cancelled and the new plan
	 * subscribed; a variant the sender does not have (its SUBSCRIBE refused)
	 * restores the previous choice. Calls for one participant run in order,
	 * each after the previous one settled. A no-op without track switching. */
	setScreenQuality(
		participantId: string,
		quality: ScreenQuality,
	): Promise<void> {
		const generation = this.#generationOf(participantId);
		const turn = (this.#qualityTurn.get(participantId) ?? Promise.resolve())
			.then(() => this.#applyQuality(participantId, quality, generation))
			.catch(() => {});
		this.#qualityTurn.set(participantId, turn);
		return turn;
	}

	async #applyQuality(
		participantId: string,
		quality: ScreenQuality,
		generation: number,
	): Promise<void> {
		const stale = () => this.#generationOf(participantId) !== generation;
		const prev = this.screenQuality(participantId);
		if (stale() || !this.variantsEnabled || prev === quality) return;
		// A stale change (its participant left) just stops: touching state or
		// labels now could hit a rejoined peer's fresh subscriptions under the
		// same id. Nothing of the old one needs cleaning -- the chat client's
		// #dropPeer cancelled every SUBSCRIBE made before the leave, and its
		// stale-answer guard cancels any still in flight.
		if (prev !== "auto" && quality !== "auto") {
			await this.#switchVariant(
				participantId,
				QUALITY_VARIANT[prev],
				QUALITY_VARIANT[quality],
				stale,
			);
			if (stale()) return;
			if (
				this.#chat.isSubscribed(
					this.#label(participantId, QUALITY_VARIANT[quality]),
				)
			) {
				this.#quality.set(participantId, quality);
			}
			return;
		}
		await this.#resubscribe(participantId, quality);
		if (stale()) return;
		if (
			quality === "auto" ||
			this.#chat.isSubscribed(
				this.#label(participantId, QUALITY_VARIANT[quality]),
			)
		)
			return;
		await this.#resubscribe(participantId, prev); // no such variant: back to what played
	}

	async #resubscribe(
		participantId: string,
		quality: ScreenQuality,
	): Promise<void> {
		this.#quality.set(participantId, quality);
		for (const variant of ["hi", "lo"] as const)
			this.#chat.unsubscribe(this.#label(participantId, variant));
		await this.subscribeToScreenTrack(participantId);
	}

	async #switchVariant(
		participantId: string,
		from: ScreenVariant,
		to: ScreenVariant,
		stale: () => boolean,
	): Promise<void> {
		const fromLabel = this.#label(participantId, from);
		const rid = await this.#chat.subscriptionRequestId(fromLabel);
		if (stale()) return; // left while we looked: send nothing
		const params =
			rid === undefined
				? []
				: [
						switchFromParam({
							requestId: rid,
							mode: SWITCH_MODE_SOFT,
							publishDone: true,
						}),
					];
		await this.#chat.subscribeTrack(
			this.#trackName(participantId, to),
			this.#label(participantId, to),
			undefined,
			{
				params,
			},
		);
		if (this.#chat.isSubscribed(this.#label(participantId, to)))
			this.#chat.forgetSubscription(fromLabel);
	}

	// The one way out to onScreenChunk: held while a history runs, then
	// through the participant's Group gate.
	#deliver(participantId: string, item: ScreenItem): void {
		const { chunk, group, variant } = item;
		let gate = this.#gates.get(participantId);
		if (gate && publisherRestarted(gate, item)) {
			gate = {};
			this.#gates.set(participantId, gate);
			this.#forgetSeen(participantId); // its frame numbers restarted too
		}
		const label = this.#label(participantId, variant);
		const at = [group, BigInt(chunk.seq), BigInt(chunk.idx)] as const;
		if (this.#dedup.accept(label, ...at) === "dup") return;
		if (gate) {
			if (
				!screenGroupGateAccept(gate, group, variant, chunk.keyframe, item.live)
			)
				return;
			gate.passedAt = performance.now();
		}
		this.#callbacks.onScreenChunk(participantId, chunk, variant);
	}

	#emitLive(participantId: string, item: ScreenItem): void {
		const hold = this.#joining.get(participantId);
		if (hold) hold.held.push(item);
		else this.#deliver(participantId, item);
	}

	/** Sends one video frame, each chunk an Object, on its variant's current
	 * Group stream (SUBGROUP_HEADER once per stream, bare Objects after it).
	 * The whole frame is one write: a write per Object left the browser
	 * sending a part-empty packet for each. A new Group -- `opts.group`
	 * changing, or without it a keyframe's first chunk -- FINs the previous
	 * stream and opens a fresh one. A frame of a variant
	 * not (yet) published is dropped: no stream on an unpublished alias.
	 * Callers must serialize calls per variant
	 * through sendGate.ts (same contract as sendOpusFrame) -- this method does
	 * not lock the writer itself. */
	async sendVideoFrame(
		chunks: ScreenChunk[],
		opts: ScreenSendOptions = {},
	): Promise<void> {
		const variant = opts.variant ?? "hi";
		if (!(variant === "lo" ? this.#loPublished : this.#published)) return;
		const lane = this.#lanes[variant];
		if (opts.group !== undefined && opts.group === lane.dead) return;
		lane.dead = undefined;
		const newGroup =
			opts.group === undefined
				? chunks[0].keyframe && chunks[0].idx === 0
				: opts.group !== lane.group;
		if (this.#blocked(lane, newGroup, opts.group === undefined))
			throw LANE_BLOCKED;
		if (newGroup && lane.writer) {
			void lane.writer.close().catch(() => {});
			lane.writer = undefined;
		}
		try {
			const objects = concatBytes(chunks.map(screenObject));
			await withTimeout(
				this.#write(lane, variant, opts.group, objects),
				frameTimeoutMs(objects.length),
			);
		} catch (err) {
			videoCount(
				`${this.#kind.hiSuffix}.sendReset.${variant}.${sendResetCause(err)}`,
			);
			// No stream credit: wait, no keyframe request (that would open a new
			// Group, so a new stream, per failure). lane.group keeps the blocked
			// Group so its rest is dropped.
			if (err instanceof StreamCreateError) {
				lane.resumeAt = Date.now() + SCREEN_CREATE_BACKOFF_MS;
				lane.keyAsked = false;
				throw err;
			}
			// A hung or failed write means this stream is dead for good; drop it
			// so the next frame starts over, rather than queueing behind it.
			lane.writer?.abort().catch(() => {});
			// The share stopped meanwhile (close()): a new one starts clean.
			if (lane !== this.#lanes[variant]) throw err;
			lane.writer = undefined;
			lane.group = undefined;
			lane.dead = opts.group;
			this.#callbacks.onStreamReset?.();
			throw err;
		}
	}

	// Whether `lane` still waits out a creation failure: until the backoff
	// passed and a new Group starts. Past the backoff mid-Group, a lane whose
	// Groups follow keyframes (`ownGroups`) asks once for the keyframe that
	// opens one, instead of idling until the periodic one (up to 2 s).
	#blocked(lane: SendLane, newGroup: boolean, ownGroups: boolean): boolean {
		if (lane.resumeAt === undefined) return false;
		if (Date.now() < lane.resumeAt) return true;
		if (newGroup) {
			lane.resumeAt = undefined;
			return false;
		}
		if (ownGroups && !lane.keyAsked) {
			lane.keyAsked = true;
			this.#callbacks.onStreamReset?.();
		}
		return true;
	}

	async #write(
		lane: SendLane,
		variant: ScreenVariant,
		group: bigint | undefined,
		objects: Uint8Array,
	): Promise<void> {
		if (lane.writer) {
			await lane.writer.write(objects);
			return;
		}
		const wt = this.#chat.webTransport;
		if (!wt) return;
		const groupId = group ?? this.#groupId++;
		if (this.#groupId <= groupId) this.#groupId = groupId + 1n;
		lane.group = groupId;
		const opening = wt.createUnidirectionalStream();
		const stream = await withTimeout(
			opening.catch((err) => {
				throw new StreamCreateError(String(err));
			}),
			SCREEN_WRITE_TIMEOUT_MS,
		).catch((err) => {
			// Opened after all, past the timeout: nothing will write to it.
			void opening.then((late) => late.abort()).catch(() => {});
			throw err;
		});
		if (lane !== this.#lanes[variant]) {
			// The share stopped (close()) while its stream was opening.
			void stream.abort().catch(() => {});
			return;
		}
		lane.writer = stream.getWriter();
		const alias = screenVariantAlias(this.#chat.localId, variant, this.#kind);
		await lane.writer.write(
			concatBytes([buildScreenSubgroupHeader(alias, groupId), objects]),
		);
	}

	/** Routes one incoming uni stream to onScreenChunk if its Track Alias
	 * resolves to a known participant's screen track (either variant) --
	 * called from useMoqtChat.ts's onUnknownUniStream. Like voice, decodes
	 * incrementally as chunks arrive rather than reading to EOF first (a
	 * share can run for the whole call). `openedAt`: when the stream opened
	 * (performance.now()), which can be well before its header was whole. */
	handleIncomingStream(
		header: SubgroupHeader,
		firstChunk: Uint8Array,
		reader: ReadableStreamDefaultReader<Uint8Array>,
		openedAt = performance.now(),
	): void {
		const owner = screenAliasOwner(header.trackAlias, this.#kind);
		if (!owner) {
			reader.cancel().catch(() => {});
			return;
		}
		this.#readOneScreenStream(
			owner.participant,
			owner.variant,
			header,
			firstChunk,
			reader,
			openedAt,
		);
	}

	async #readOneScreenStream(
		participant: string,
		variant: ScreenVariant,
		header: SubgroupHeader,
		firstChunk: Uint8Array,
		reader: ReadableStreamDefaultReader<Uint8Array>,
		openedAt: number,
	): Promise<void> {
		const wt = this.#chat.webTransport; // the session this stream belongs to
		const group = header.groupId;
		let buffered = firstChunk;
		const seq: ScreenObjectSeq = {
			prevObjectId: 0n,
			isFirst: true,
			hasProperties: header.flags.properties,
		};
		// A stream opened before forgetParticipant is a left session's: it must
		// not bind the rejoined peer's gate.
		const onChunk = (chunk: ScreenChunk) => {
			if (openedAt >= (this.#forgottenAt.get(participant) ?? 0))
				this.#emitLive(participant, { chunk, group, variant, live: true });
		};
		try {
			for (;;) {
				buffered = drainScreenObjectStream(buffered, seq, onChunk);
				const { value, done } = await reader.read();
				if (done) return this.#chat.dataStreamEnded(wt, buffered);
				buffered = concatBytes([buffered, value]);
			}
		} catch (err) {
			// aborted mid-stream or a bad chunk: whatever wasn't decoded yet is dropped
			videoCount(`${this.#kind.hiSuffix}.recvReset.${resetCode(err)}`);
			this.#chat.dataStreamFailed(this.#label(participant, variant), err);
		}
	}

	/** FINs the send streams, if any were ever opened, and withdraws the
	 * announcement of this kind's namespace (<id>/screen or <id>/camera). */
	close(): void {
		for (const lane of Object.values(this.#lanes))
			lane.writer?.close().catch(() => {});
		// Fresh lanes: a send still running on an old one must not touch the
		// next share's stream (sendVideoFrame, #write).
		this.#lanes = { hi: {}, lo: {} };
		this.#announcement?.cancel();
		this.#announcement = undefined;
	}
}

// Object ID accumulation state threaded across successive
// drainScreenObjectStream calls on the same stream -- mirrors
// moqtVoiceWire.ts's VoiceObjectSeq (moqtScreenWire.ts has no stream-level
// decoder of its own, only decodeScreenObjectMessage for one Object body,
// so the Object framing itself is unwrapped here via decodeSubgroupObject).
interface ScreenObjectSeq {
	prevObjectId: bigint;
	isFirst: boolean;
	/** The SUBGROUP_HEADER's PROPERTIES bit: every Object has Properties. */
	hasProperties: boolean;
}

/** Decodes as many complete Objects as `buffered` holds, calling `onChunk`
 * for each, and returns the undecoded remainder. Mirrors
 * drainVoiceObjectStream's incremental shape; a malformed Object or chunk
 * throws. */
function drainScreenObjectStream(
	buffered: Uint8Array,
	seq: ScreenObjectSeq,
	onChunk: (chunk: ScreenChunk) => void,
): Uint8Array {
	let pos = 0;
	for (;;) {
		let parsed: ReturnType<typeof decodeSubgroupObject>;
		try {
			parsed = decodeSubgroupObject(
				buffered,
				pos,
				seq.hasProperties,
				seq.prevObjectId,
				seq.isFirst,
			);
		} catch (err) {
			if (err instanceof MoqtTruncatedError) break; // wait for more data
			throw err;
		}
		const { chunk } = decodeScreenObjectMessage(parsed.object.payload);
		onChunk(chunk);
		seq.prevObjectId = parsed.object.objectId;
		seq.isFirst = false;
		pos += parsed.len;
	}
	return buffered.slice(pos);
}
