// Per-sender jitter buffer for reassembling voice frames into playback
// order, with a design verified against a formal model of its state
// machine: serial-number comparison (newer), self-echo filtering across
// every own sender ID ever used (usedOwn), and overflow eviction of the
// serial-oldest of buffer+newcomer (a duplicate arriving at a full buffer
// is simply discarded, never routed through overflow). pull()'s pacing
// (prebuffer, gap wait, burst, the post-overflow jump) is not in that model;
// its tests are jitterBufferPull.test.ts and voiceDrainCatchUp.test.ts.

const SEQ_SPACE = 0x10000;
const HALF = SEQ_SPACE / 2;

// Adaptive pull() constants (one call == one 20 ms tick).
const TARGET_START = 2;
const GAP_WAIT_TICKS = 3;
const REPRIME_TICKS = 10;
const EXCESS = 2;
const DECAY_TICKS = 250;
const MAX_PER_TICK = 2;

// A sender that comes back without its old session being withdrawn (a crash,
// an automatic rejoin) restarts its seq at 0. As RFC 3550 A.1 treats a
// restarted source: frames further behind than any late one (2 s), this many in
// a row with consecutive seqs, are a new start and not strays.
const FAR_BEHIND = 100;
const RESTART_RUN = 3;

// Standing-delay constants. Audio standing between arrival and sound never
// shrinks by itself (one frame in, one out), so trim() removes a surplus.
const FRAME_MS = 20;
// 10 s of arrivals: long enough that a 95th percentile rests on 25 frames.
const TRANSIT_WINDOW = 500;
// The surplus must hold this long, so a passing burst is not trimmed. Quiet
// drops then run at one per second (2 % of the frames) until it is gone.
const SURPLUS_HOLD_MS = 1000;
// With no quiet frame by then, drop a loud one: 1 frame in 150 (0.7 %), well
// under the 2-7 % that real calls heard as dropouts.
const LOUD_DROP_MS = 3000;
// Audio scheduled or decoding ahead of a frame that may be dropped: 20 ms
// until the next frame is due, 20 ms of drain timer lateness, 20 ms left.
const MIN_AHEAD_MS = 60;
// The surplus counts only from this long after the last moment without one: a
// spike or a loss every few seconds is too rare for the percentile, and would
// otherwise be trimmed into the same underrun again and again. As long as
// TRANSIT_WINDOW, it also lets the late arrivals of a join burst or a blocked
// page leave the window before they could be judged.
const DIP_HOLD_MS = 10_000;
// An underrun after a trim means the trim took a margin that a slower stall
// needs, so the hold doubles up to this; it returns to DIP_HOLD_MS after
// CLEAN_HOLDS times the current hold without an underrun or a stall.
const MAX_HOLD_MS = 80_000;
const CLEAN_HOLDS = 4;
// An arrival this late would run a trimmed-down delay dry.
const STALL_MS = 40;

export type Pull = { type: "frame" | "lost"; seq: number } | { type: "wait" };

// True when `a` is strictly newer than `b` in u16 serial-number arithmetic.
function newer(a: number, b: number): boolean {
	const d = (a + SEQ_SPACE - b) % SEQ_SPACE;
	return d !== 0 && d < HALF;
}

type SenderState = {
	buf: number[]; // buffered seqs, unsorted arrival order
	hasPlayed: boolean;
	lastSeq: number;
	// pull() state: not modeled by push()/drain() above.
	primed: boolean;
	waitTicks: number; // shared by prebuffer wait and steady-state gap wait
	emptyTicks: number; // consecutive ticks seen with an empty buffer
	target: number;
	late: boolean; // an isOld push landed since the last pull() consumed it
	cleanTicks: number; // consecutive pull() ticks with no late push
	restartRun: number[]; // the last seqs pushed, if far behind and consecutive
	// trim() state.
	transits: number[]; // arrival time minus send time, unknown fixed offset
	sentFrames: number; // seq of the newest arrival, unwrapped
	surplusSince: number; // start of the unbroken surplus; ahead of now = held off
	holdMs: number; // DIP_HOLD_MS, or longer once a trim proved wrong
	trimmed: boolean; // a frame was dropped since the last underrun
	// The last underrun, stall-sized late arrival or return to DIP_HOLD_MS.
	cleanSince: number;
	inFlight: number; // frames handed to the decoder and not yet back
	lossUntil: number; // a loss was reported within DIP_HOLD_MS before this
	starved: boolean; // the last pull() found nothing to play, here or decoding
	soundUntil: number; // end of the last frame trim() was asked about
	hurry: boolean; // the next pull() also emits a frame for trim() to drop
};

function freshSender(): SenderState {
	return {
		buf: [],
		hasPlayed: false,
		lastSeq: 0,
		primed: false,
		waitTicks: 0,
		emptyTicks: 0,
		target: TARGET_START,
		late: false,
		cleanTicks: 0,
		restartRun: [],
		transits: [],
		sentFrames: 0,
		surplusSince: performance.now() + DIP_HOLD_MS,
		holdMs: DIP_HOLD_MS,
		trimmed: false,
		cleanSince: performance.now(),
		inFlight: 0,
		lossUntil: 0,
		starved: false,
		soundUntil: 0,
		hurry: false,
	};
}

function learnTransit(state: SenderState, seq: number): void {
	const ahead = (seq - (state.sentFrames % SEQ_SPACE) + SEQ_SPACE) % SEQ_SPACE;
	const sent = state.sentFrames + (ahead < HALF ? ahead : ahead - SEQ_SPACE);
	state.sentFrames = Math.max(sent, state.sentFrames);
	const now = performance.now();
	const transit = now - sent * FRAME_MS;
	state.transits.push(transit);
	// Stalls still come, even if the longer hold hides them: not a clean run.
	const lateness = transit - Math.min(...state.transits);
	if (lateness > STALL_MS) state.cleanSince = now;
	if (state.transits.length > TRANSIT_WINDOW) state.transits.shift();
}

// 95th percentile of the recent arrivals' lateness over the earliest one.
function arrivalSpread(state: SenderState): number {
	const sorted = [...state.transits].sort((a, b) => a - b);
	return sorted[Math.floor((sorted.length - 1) * 0.95)] - sorted[0];
}

// True when `standing` ms of playable audio cannot spare a frame; the
// surplus then has to prove itself again from the start. What must stay is
// the adaptive target (at least one frame; a late frame raises it at once) or
// the arrival spread, up to the buffer's own capacity. A lossy link needs one
// frame more: a lost frame is noticed only when the next one arrives, and
// playback runs on meanwhile.
function noSurplus(state: SenderState, standing: number, cap: number): boolean {
	const now = performance.now();
	const lossy = now < state.lossUntil ? 1 : 0;
	const spare = standing - FRAME_MS;
	const enough =
		spare >= Math.min(state.target + lossy, cap) * FRAME_MS &&
		spare >= Math.min(arrivalSpread(state), cap * FRAME_MS);
	if (!enough) state.surplusSince = now + state.holdMs;
	return !enough;
}

function noteUnderrun(state: SenderState): void {
	if (state.trimmed) state.holdMs = Math.min(state.holdMs * 2, MAX_HOLD_MS);
	state.trimmed = false;
	state.cleanSince = performance.now();
	state.inFlight = 0; // a decoder may swallow an output: do not count it forever
}

function relaxHold(state: SenderState): void {
	const now = performance.now();
	if (now - state.cleanSince < CLEAN_HOLDS * state.holdMs) return;
	state.holdMs = DIP_HOLD_MS;
	state.cleanSince = now;
}

function oldest(seqs: number[]): number {
	return seqs.reduce((o, s) => (newer(o, s) ? s : o));
}

// Consume the sender's expected seq -- advance the cursor and return it.
// Callers decide whether that means a played frame or a reported loss.
function advanceCursor(state: SenderState, expected: number): void {
	state.hasPlayed = true;
	state.lastSeq = expected;
	state.waitTicks = 0;
}

// The next seq playback is waiting for: send-order successor of the last
// played/lost seq, or the oldest buffered seq before anything has played.
function expectedSeq(state: SenderState): number {
	return state.hasPlayed ? nextSeq(state.lastSeq) : oldest(state.buf);
}

// How many frames past a gap show that it is a loss. One is not enough on a
// link without recent losses: two frames that swapped places look the same, and
// a trimmed buffer often holds only the one that came first.
function gapDepth(state: SenderState): number {
	const lossy = performance.now() < state.lossUntil;
	return lossy ? state.target : Math.max(state.target, 2);
}

// One steady-state emission attempt (primed): play the expected seq if
// buffered, else wait/report-lost per the shared GAP_WAIT_TICKS budget.
function steadyStep(state: SenderState): Pull {
	const expected = expectedSeq(state);
	const idx = state.buf.indexOf(expected);
	if (idx !== -1) {
		state.buf.splice(idx, 1);
		advanceCursor(state, expected);
		return { type: "frame", seq: expected };
	}
	const waited = state.waitTicks >= GAP_WAIT_TICKS;
	if (state.buf.length >= gapDepth(state) || waited) {
		advanceCursor(state, expected);
		return { type: "lost", seq: expected };
	}
	state.waitTicks++;
	return { type: "wait" };
}

// One prebuffer emission attempt (not yet primed): the wait shares
// waitTicks/GAP_WAIT_TICKS with the steady-state gap wait, so a lone
// trailing frame below target still plays after at most 3 wait ticks
// instead of stalling until the target decays down to it.
function primeStep(state: SenderState): Pull {
	if (state.buf.length >= state.target || state.waitTicks >= GAP_WAIT_TICKS) {
		state.primed = true;
		state.waitTicks = 0;
		// Reaching target primes AND emits in the same tick.
		return state.buf.length === 0 ? { type: "wait" } : steadyStep(state);
	}
	state.waitTicks++;
	return { type: "wait" };
}

function emitOne(state: SenderState): Pull {
	return state.primed ? steadyStep(state) : primeStep(state);
}

// An isOld push sets `late`; each pull() tick consumes it at most once
// (raising target by 1, capped at bufCap) and otherwise counts the tick
// toward DECAY_TICKS, lowering target by 1 (floor 1) once reached.
function adapt(state: SenderState, bufCap: number): void {
	if (state.late) {
		state.late = false;
		state.target = Math.min(state.target + 1, bufCap);
		state.cleanTicks = 0;
		return;
	}
	state.cleanTicks++;
	if (state.cleanTicks >= DECAY_TICKS) {
		state.target = Math.max(state.target - 1, 1);
		state.cleanTicks = 0;
	}
}

// Wire sequence counter contract: increments (mod u16 space) per sent frame.
// It stands still while the sender is muted (micPipeline.ts drops the frame
// before it gets a seq) and never resets within a session.
export function nextSeq(seq: number): number {
	return (seq + 1) % SEQ_SPACE;
}

export class JitterBufferManager {
	private usedOwn: Set<string>;
	private senders = new Map<string, SenderState>();

	constructor(
		myId: string,
		private bufCap: number,
	) {
		this.usedOwn = new Set([myId]);
	}

	private stateFor(senderId: string): SenderState {
		let s = this.senders.get(senderId);
		if (!s) {
			s = freshSender();
			this.senders.set(senderId, s);
		}
		return s;
	}

	private isSelf(senderId: string): boolean {
		return this.usedOwn.has(senderId);
	}

	private isOld(state: SenderState, seq: number): boolean {
		return state.hasPlayed && !newer(seq, state.lastSeq);
	}

	// Takes a frame far behind playback. It is neither late nor jitter: it says
	// nothing until RESTART_RUN of them follow each other, and then the sender's
	// state starts over with them.
	private takesFarBehind(
		senderId: string,
		state: SenderState,
		seq: number,
	): boolean {
		const behind = (state.lastSeq + SEQ_SPACE - seq) % SEQ_SPACE;
		const run = state.restartRun;
		if (!this.isOld(state, seq) || behind <= FAR_BEHIND) {
			state.restartRun = [];
			return false;
		}
		const follows = run.length > 0 && nextSeq(run[run.length - 1]) === seq;
		state.restartRun = follows ? [...run, seq] : [seq];
		if (state.restartRun.length === RESTART_RUN) {
			this.forget(senderId);
			for (const s of state.restartRun) this.push(senderId, s);
		}
		return true;
	}

	// Handle one arriving voice frame: buffer it, evict on overflow, or
	// discard it (self-echo, stale, duplicate, or duplicate-at-full-buffer).
	push(senderId: string, seq: number): void {
		if (this.isSelf(senderId)) return;
		const state = this.stateFor(senderId);
		if (this.takesFarBehind(senderId, state, seq)) return;
		learnTransit(state, seq);
		if (this.isOld(state, seq)) {
			// A stale push is always counted late, whether it is a genuine late
			// arrival or a network duplicate of an already-played sequence -- the
			// two are indistinguishable here and the cost of conflating them is
			// bounded by bufCap/DECAY_TICKS, so no extra bookkeeping is worth it.
			state.late = true;
			return;
		}
		if (state.buf.includes(seq)) return; // duplicate: never grows/shrinks the buffer
		if (state.buf.length < this.bufCap) {
			state.buf.push(seq);
			return;
		}
		// Full buffer: evict the serial-oldest of buffer+newcomer.
		const candidate = oldest([...state.buf, seq]);
		if (candidate === seq) return; // newcomer itself is the oldest: drop it
		state.buf = state.buf.filter((s) => s !== candidate);
		state.buf.push(seq);
	}

	// Drain every currently-buffered frame for one sender in serial (send)
	// order, advancing the playback cursor. Gaps are never waited on.
	drain(senderId: string): number[] {
		const state = this.stateFor(senderId);
		const ordered = [...state.buf].sort((a, b) => (newer(a, b) ? 1 : -1));
		state.buf = [];
		for (const seq of ordered) {
			state.hasPlayed = true;
			state.lastSeq = seq;
		}
		return ordered;
	}

	bufferedSeqs(senderId: string): number[] {
		return [...this.stateFor(senderId).buf];
	}

	// One 20 ms tick (pullTick), noting what it says about the standing delay.
	pull(senderId: string): Pull[] {
		const results = this.pullTick(senderId);
		const state = this.stateFor(senderId);
		if (results.some((r) => r.type === "lost")) {
			state.lossUntil = performance.now() + DIP_HOLD_MS;
		}
		// Nothing playable: the scheduled audio is all that is left, and no
		// decoded frame will ask trim() while it runs down.
		if (results[0].type === "wait") {
			const scheduled = state.soundUntil - performance.now();
			noSurplus(state, scheduled + state.inFlight * FRAME_MS, this.bufCap);
			state.starved = state.inFlight === 0;
		}
		return results;
	}

	// One 20 ms tick: adapt the target from any late push seen since the
	// last tick, track REPRIME_TICKS of silence, then emit up to
	// MAX_PER_TICK items (the burst check re-reads depth after the first
	// emission, so it reacts to the buffer as it stands after that frame).
	private pullTick(senderId: string): Pull[] {
		const state = this.stateFor(senderId);
		adapt(state, this.bufCap);
		if (state.buf.length === 0) {
			state.emptyTicks++;
			if (state.emptyTicks >= REPRIME_TICKS) {
				state.primed = false;
				state.waitTicks = 0;
				state.emptyTicks = 0;
				// Most likely a mute: seq stood still, so the old transits say
				// nothing about the next ones, and the gap is not a trim's doing.
				state.transits = [];
				state.trimmed = false;
				state.inFlight = 0;
			}
			return [{ type: "wait" }];
		}
		state.emptyTicks = 0;

		const results: Pull[] = [emitOne(state)];
		const full = state.buf.length >= this.bufCap;
		if (results[0].type === "lost" && full) {
			// A stall overflowed the buffer and evicted the seqs before its
			// oldest: they never arrive, and one lost per tick never catches up
			// with one eviction per push. Jump to just before the oldest.
			state.lastSeq = (oldest(state.buf) + SEQ_SPACE - 1) % SEQ_SPACE;
		}
		// A buffer still full at the cap would make the next push evict its
		// oldest, unplayed frame (the one the jump just aimed at).
		const depth = Math.min(state.target + EXCESS + 1, this.bufCap);
		// A hurried frame must be there already: it never declares a loss early.
		const hurry = state.hurry && state.buf.includes(nextSeq(state.lastSeq));
		if (results[0].type !== "wait" && (state.buf.length >= depth || hurry)) {
			results.push(emitOne(state));
			state.hurry = false; // one frame per request, however many ticks are owed
		}
		return results.slice(0, MAX_PER_TICK);
	}

	// Asked once per decoded frame, with the audio already scheduled ahead of
	// it: true means drop this frame to shorten the standing delay. Dropping
	// needs enough audio left after it, else the skip would be heard as a
	// gap; when the surplus stands in this buffer instead, the next pull()
	// moves a frame over first.
	trim(senderId: string, lagMs: number, quiet: boolean): boolean {
		const state = this.stateFor(senderId);
		const now = performance.now();
		state.hurry = false;
		relaxHold(state);
		// What still plays if this frame is dropped.
		const ahead = lagMs + state.inFlight * FRAME_MS;
		// The frame that ends a gap shows how far the audio had run down: what
		// arrived with it did not help.
		const standing = state.starved
			? lagMs
			: state.buf.length * FRAME_MS + ahead;
		state.starved = false;
		state.soundUntil = now + lagMs + FRAME_MS;
		// No lag at all is an underrun, whatever has arrived since.
		if (lagMs === 0) noteUnderrun(state);
		if (noSurplus(state, lagMs === 0 ? 0 : standing, this.bufCap)) return false;
		const held = now - state.surplusSince;
		if (held < (quiet ? SURPLUS_HOLD_MS : LOUD_DROP_MS)) return false;
		if (ahead < MIN_AHEAD_MS) {
			state.hurry = true;
			return false;
		}
		state.surplusSince = now;
		state.soundUntil = now + lagMs;
		state.trimmed = true;
		return true;
	}

	// Frames enter (+1) and leave (-1) the decoder; -Infinity when it failed
	// and what it held is lost. They are neither buffered here nor scheduled in
	// the sink yet, but they are standing audio.
	noteDecode(senderId: string, delta: number): void {
		const state = this.stateFor(senderId);
		state.inFlight = Math.max(0, state.inFlight + delta);
	}

	// Read-only accessor for tests/tap: current adaptive target depth.
	targetDepth(senderId: string): number {
		return this.stateFor(senderId).target;
	}

	// The peer left: a later session under the same ID starts its seq over,
	// which the old playback cursor would reject as stale.
	forget(senderId: string): void {
		this.senders.delete(senderId);
	}

	// Start a fresh session: new own ID (remembered alongside every prior
	// one), every sender's buffer and playback cursor wiped.
	reconnect(newOwnId: string): void {
		this.usedOwn.add(newOwnId);
		this.senders.clear();
	}
}
