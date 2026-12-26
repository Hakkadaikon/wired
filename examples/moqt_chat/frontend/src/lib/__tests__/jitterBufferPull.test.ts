import fc from "fast-check";
import { afterEach, describe, expect, it, vi } from "vitest";
import { JitterBufferManager } from "../jitterBuffer";

const OWN = "AAAAAAAA";
const SPEAKER_B = "BBBBBBBB";

// Adaptive pull() tests use the full bufCap (8) per the design.
function manager(bufCap = 8) {
	return new JitterBufferManager(OWN, bufCap);
}

describe("jitterBuffer/pull prebuffer", () => {
	it("prebuffer holds playback until the target depth is reached", () => {
		const jb = manager();
		expect(jb.targetDepth(SPEAKER_B)).toBe(2);
		jb.push(SPEAKER_B, 10);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "wait" }]);
		jb.push(SPEAKER_B, 11);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 10 }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 11 }]);
	});

	it("a lone trailing frame below the target depth plays after the prebuffer timeout", () => {
		const jb = manager();
		jb.push(SPEAKER_B, 5);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "wait" }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "wait" }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "wait" }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 5 }]);
	});
});

describe("jitterBuffer/pull steady state", () => {
	function primed11(jb: JitterBufferManager) {
		jb.push(SPEAKER_B, 10);
		jb.push(SPEAKER_B, 11);
		jb.pull(SPEAKER_B); // frame 10
		jb.pull(SPEAKER_B); // frame 11 -> lastSeq=11, primed=true
	}

	it("steady arrival of one frame per tick plays one frame per tick", () => {
		const jb = manager();
		primed11(jb);
		jb.push(SPEAKER_B, 12);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 12 }]);
		jb.push(SPEAKER_B, 13);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 13 }]);
		jb.push(SPEAKER_B, 14);
		const r = jb.pull(SPEAKER_B);
		expect(r).toEqual([{ type: "frame", seq: 14 }]);
		expect(r.length).toBe(1);
	});

	it("a gap is waited for three ticks and reported lost on the fourth", () => {
		const jb = manager();
		primed11(jb);
		jb.push(SPEAKER_B, 13);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "wait" }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "wait" }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "wait" }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "lost", seq: 12 }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 13 }]);
	});

	it("the awaited frame arriving during the gap wait is played with no lost", () => {
		const jb = manager();
		primed11(jb);
		jb.push(SPEAKER_B, 13);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "wait" }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "wait" }]);
		jb.push(SPEAKER_B, 12);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 12 }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 13 }]);
	});

	it("a gap with the buffer at target depth is reported lost immediately", () => {
		const jb = manager();
		primed11(jb);
		jb.push(SPEAKER_B, 13);
		jb.push(SPEAKER_B, 14);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "lost", seq: 12 }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 13 }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 14 }]);
	});

	it("an over-full buffer drains two frames in one tick", () => {
		const jb = manager();
		primed11(jb);
		for (const seq of [12, 13, 14, 15, 16, 17]) jb.push(SPEAKER_B, seq);
		expect(jb.pull(SPEAKER_B)).toEqual([
			{ type: "frame", seq: 12 },
			{ type: "frame", seq: 13 },
		]);
	});

	it("a sequence reported lost is discarded when it finally arrives", () => {
		const jb = manager();
		primed11(jb);
		jb.push(SPEAKER_B, 13);
		jb.push(SPEAKER_B, 14);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "lost", seq: 12 }]); // lost 12
		jb.push(SPEAKER_B, 12);
		expect(jb.bufferedSeqs(SPEAKER_B).sort((a, b) => a - b)).toEqual([13, 14]);
		expect(jb.targetDepth(SPEAKER_B)).toBe(2);
		jb.pull(SPEAKER_B); // consumes the late flag, target -> 3
		expect(jb.targetDepth(SPEAKER_B)).toBe(3);
	});
});

describe("jitterBuffer/pull reprime", () => {
	it("ten consecutive empty ticks unprime the playback", () => {
		const jb = manager();
		jb.push(SPEAKER_B, 19);
		jb.push(SPEAKER_B, 20);
		jb.pull(SPEAKER_B); // frame 19
		jb.pull(SPEAKER_B); // frame 20, primed, lastSeq=20
		for (let i = 0; i < 10; i++) {
			expect(jb.pull(SPEAKER_B)).toEqual([{ type: "wait" }]);
		}
		jb.push(SPEAKER_B, 21);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "wait" }]);
		jb.push(SPEAKER_B, 22);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 21 }]);
	});

	it("a sequence reported lost before a silence is still rejected after reprime", () => {
		const jb = manager();
		jb.push(SPEAKER_B, 10);
		jb.push(SPEAKER_B, 11);
		jb.pull(SPEAKER_B); // frame 10
		jb.pull(SPEAKER_B); // frame 11, primed, lastSeq=11
		jb.push(SPEAKER_B, 13);
		jb.pull(SPEAKER_B); // wait
		jb.pull(SPEAKER_B); // wait
		jb.pull(SPEAKER_B); // wait
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "lost", seq: 12 }]); // lastSeq -> 12
		jb.pull(SPEAKER_B); // frame 13
		for (let i = 0; i < 10; i++) jb.pull(SPEAKER_B); // 10 empty ticks -> unprime
		jb.push(SPEAKER_B, 12);
		expect(jb.bufferedSeqs(SPEAKER_B)).toEqual([]);
		expect(jb.targetDepth(SPEAKER_B)).toBe(2);
		jb.pull(SPEAKER_B); // consumes the late flag -> target 3
		expect(jb.targetDepth(SPEAKER_B)).toBe(3);
	});
});

describe("jitterBuffer/pull adaptation", () => {
	it("a late arrival raises the target depth by one", () => {
		const jb = manager();
		for (let seq = 25; seq <= 30; seq++) jb.push(SPEAKER_B, seq);
		// drain up through 30 via drain() (unaffected by pull's own state machine).
		jb.drain(SPEAKER_B);
		expect(jb.targetDepth(SPEAKER_B)).toBe(2);
		jb.push(SPEAKER_B, 29); // isOld: discarded, counted late
		expect(jb.targetDepth(SPEAKER_B)).toBe(2); // not yet consumed
		jb.pull(SPEAKER_B);
		expect(jb.targetDepth(SPEAKER_B)).toBe(3);
	});

	it("the target depth never exceeds the buffer capacity", () => {
		const jb = manager(8);
		for (let seq = 0; seq < 8; seq++) {
			jb.push(SPEAKER_B, seq);
			jb.pull(SPEAKER_B);
		}
		// Force target to bufCap by repeatedly triggering late+pull.
		for (let i = 0; i < 10; i++) {
			jb.push(SPEAKER_B, 0); // always old once hasPlayed -> counted late
			jb.pull(SPEAKER_B);
		}
		expect(jb.targetDepth(SPEAKER_B)).toBe(8);
		jb.push(SPEAKER_B, 0);
		jb.pull(SPEAKER_B);
		expect(jb.targetDepth(SPEAKER_B)).toBe(8);
	});

	it("two hundred fifty late-free ticks lower the target depth by one down to one", () => {
		const jb = manager();
		for (let i = 0; i < 250; i++) jb.pull(SPEAKER_B);
		expect(jb.targetDepth(SPEAKER_B)).toBe(1);
		for (let i = 0; i < 250; i++) jb.pull(SPEAKER_B);
		expect(jb.targetDepth(SPEAKER_B)).toBe(1);
	});
});

describe("jitterBuffer/pull stall recovery", () => {
	it("after a stall evicts the expected seq, the cursor jumps to the oldest buffered frame", () => {
		const jb = manager(8);
		let seq = 0;
		// Steady flow with a late push each tick raises the target to the cap.
		for (let i = 0; i < 10; i++) {
			jb.push(SPEAKER_B, seq++);
			jb.pull(SPEAKER_B);
			jb.push(SPEAKER_B, 0); // old once played: counted late
		}
		jb.pull(SPEAKER_B);
		expect(jb.targetDepth(SPEAKER_B)).toBe(8);
		// 500 ms stall: 25 frames arrive, no pulls; the cap evicts the oldest.
		for (let i = 0; i < 25; i++) jb.push(SPEAKER_B, seq++);
		// Then one frame arrives and one pull runs per 20 ms tick.
		const ticks: string[][] = [];
		for (let i = 0; i < 100; i++) {
			jb.push(SPEAKER_B, seq++);
			ticks.push(jb.pull(SPEAKER_B).map((r) => r.type));
		}
		expect(
			ticks
				.slice(3)
				.flat()
				.every((t) => t === "frame"),
		).toBe(true);
	});

	it("a lost that leaves the buffer full at the cap plays a frame in the same tick", () => {
		const jb = manager(4);
		jb.push(SPEAKER_B, 10);
		jb.push(SPEAKER_B, 11);
		jb.pull(SPEAKER_B); // frame 10
		jb.pull(SPEAKER_B); // frame 11, primed, lastSeq=11
		for (const s of [13, 14, 15, 16]) jb.push(SPEAKER_B, s); // full, 12 missing
		expect(jb.pull(SPEAKER_B)).toEqual([
			{ type: "lost", seq: 12 },
			{ type: "frame", seq: 13 },
		]);
	});
});

describe("jitterBuffer/pull wrap", () => {
	it("pull plays sequences across the u16 wrap in send order", () => {
		const jb = manager();
		jb.push(SPEAKER_B, 65533);
		jb.push(SPEAKER_B, 65534);
		jb.pull(SPEAKER_B); // frame 65533
		jb.pull(SPEAKER_B); // frame 65534, primed, lastSeq=65534
		jb.push(SPEAKER_B, 65535);
		jb.push(SPEAKER_B, 0);
		jb.push(SPEAKER_B, 1);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 65535 }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 0 }]);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: 1 }]);
	});
});

describe("jitterBuffer/pull property", () => {
	it("interleaved push/pull: emitted seqs increase in serial order, buf never exceeds cap, every emitted frame was pushed", () => {
		fc.assert(
			fc.property(
				fc.array(
					fc.oneof(
						fc.record({
							kind: fc.constant("push"),
							seq: fc.integer({ min: 0, max: 65535 }),
						}),
						fc.record({ kind: fc.constant("pull") }),
					),
					{ minLength: 1, maxLength: 300 },
				),
				(ops) => {
					const cap = 8;
					const jb = new JitterBufferManager(OWN, cap);
					const pushed = new Set<number>();
					let lastEmitted: number | null = null;
					for (const op of ops) {
						if (op.kind === "push") {
							pushed.add(op.seq);
							jb.push(SPEAKER_B, op.seq);
						} else {
							const results = jb.pull(SPEAKER_B);
							for (const r of results) {
								if (r.type === "frame") {
									expect(pushed.has(r.seq)).toBe(true);
									if (lastEmitted !== null) {
										const d = (r.seq - lastEmitted + 0x10000) % 0x10000;
										expect(d).toBeGreaterThan(0);
										expect(d).toBeLessThan(0x8000);
									}
									lastEmitted = r.seq;
								}
							}
							expect(jb.bufferedSeqs(SPEAKER_B).length).toBeLessThanOrEqual(
								cap,
							);
						}
					}
				},
			),
			{ numRuns: 200 },
		);
	});
});

// Three frames stand in the buffer, and the surplus has just held for the
// time after which the next pull() moves one over. `next`: seq to push next.
function hurried() {
	let now = 0;
	vi.spyOn(performance, "now").mockImplementation(() => now);
	const jb = manager();
	let next = 0;
	while (next < 3) jb.push(SPEAKER_B, next++);
	for (; now <= 13_000; now += 20) {
		jb.push(SPEAKER_B, next++);
		jb.pull(SPEAKER_B);
		expect(jb.trim(SPEAKER_B, 5, false)).toBe(false);
	}
	return { jb, next };
}

describe("jitterBuffer/trim", () => {
	afterEach(() => {
		vi.restoreAllMocks();
	});

	// One frame per 20 ms, `late(i)` ms behind its slot, pulled as it arrives;
	// the sink reports the same `lagMs` every time. Returns the drop times.
	function drops(opts: {
		lagMs: number | ((i: number) => number);
		seconds?: number;
		late?: (i: number) => number;
		quiet?: (i: number) => boolean;
		each?: (jb: JitterBufferManager, i: number) => void;
		firstSeq?: number;
	}): number[] {
		let now = 0;
		vi.spyOn(performance, "now").mockImplementation(() => now);
		const jb = manager();
		const out: number[] = [];
		for (let i = 0; i < (opts.seconds ?? 30) * 50; i++) {
			now = i * 20 + (opts.late?.(i) ?? 0);
			jb.push(SPEAKER_B, ((opts.firstSeq ?? 0) + i) % 0x10000);
			opts.each?.(jb, i);
			const played = jb.pull(SPEAKER_B).filter((r) => r.type === "frame");
			for (let n = played.length; n > 0; n--) {
				const lag = typeof opts.lagMs === "number" ? opts.lagMs : opts.lagMs(i);
				if (jb.trim(SPEAKER_B, lag, opts.quiet?.(i) ?? false)) out.push(now);
			}
		}
		return out;
	}

	// Every `period`-th frame is 79 ms late and holds up the ones behind it.
	const burst = (period: number) => (i: number) =>
		Math.max(0, 79 - 20 * (i % period));

	it("drops a loud frame per 3 s of surplus", () => {
		const t = drops({ lagMs: 75 });
		expect(t.length).toBeGreaterThan(2);
		expect(t[0]).toBe(13_000); // a new sender is held off like a dip
		expect(t[1] - t[0]).toBe(3000);
	});

	it("drops a quiet frame per second of surplus", () => {
		const t = drops({ lagMs: 75, quiet: () => true });
		expect(t[1] - t[0]).toBe(1000);
	});

	it("keeps one frame of standing audio at the lowest target", () => {
		// The prebuffer leaves one frame (20 ms) in the buffer.
		expect(drops({ lagMs: 19 })).toEqual([]);
	});

	it("keeps what one frame in ten arriving 79 ms late needs", () => {
		const jitter = (share: number) => drops({ lagMs: 75, late: burst(share) });
		expect(jitter(10)).toEqual([]);
		expect(jitter(50).length).toBeGreaterThan(0);
	});

	it("stops at once when late frames raise the target", () => {
		const from17s = (t: number[]) => t.filter((x) => x > 17_000);
		const noisy = drops({
			lagMs: 75,
			// From 14 s on, every second repeats an already played seq.
			each: (jb, i) => {
				if (i > 700 && i % 50 === 0) jb.push(SPEAKER_B, i - 5);
			},
		});
		expect(from17s(drops({ lagMs: 75 })).length).toBeGreaterThan(0);
		expect(from17s(noisy)).toEqual([]);
	});

	it("holds off for 10 s after an underrun", () => {
		const t = drops({ lagMs: (i) => (i === 100 ? 0 : 75) });
		expect(t[0]).toBe(15_000);
	});

	// First drop after an underrun at second `s`, one frame of lag 0 each.
	const afterUnderruns = (seconds: number[]) => {
		const last = seconds[seconds.length - 1] * 1000;
		const t = drops({
			lagMs: (i) => (seconds.includes(i / 50) ? 0 : 75),
			seconds: last / 1000 + 100,
		});
		return (t.filter((x) => x > last)[0] - last) / 1000;
	};

	it("doubles the hold when an underrun follows a trim, up to 80 s", () => {
		expect(afterUnderruns([15])).toBe(23);
		expect(afterUnderruns([15, 39])).toBe(43);
		expect(afterUnderruns([15, 39, 83])).toBe(83);
		expect(afterUnderruns([15, 39, 83, 167])).toBe(83);
	});

	it("does not double the hold when nothing was trimmed since", () => {
		expect(afterUnderruns([15, 20])).toBe(23);
	});

	it("does not blame a trim for the gap a mute leaves", () => {
		let now = 0;
		vi.spyOn(performance, "now").mockImplementation(() => now);
		const jb = manager();
		let seq = 0;
		const t: number[] = [];
		for (let i = 0; i < 2500; i++) {
			now = i * 20;
			const muted = i >= 700 && i < 750;
			if (!muted) jb.push(SPEAKER_B, seq++);
			const got = jb.pull(SPEAKER_B).filter((r) => r.type === "frame");
			for (const _ of got) {
				if (jb.trim(SPEAKER_B, seq === 702 ? 0 : 75, false)) t.push(now);
			}
		}
		expect(t.filter((x) => x < 14_000)).toHaveLength(1);
		expect(t.filter((x) => x > 15_000)[0]).toBeLessThan(28_200);
	});

	it("keeps the surplus while an owed pull finds only the decoder full", () => {
		const { jb } = hurried();
		while (jb.bufferedSeqs(SPEAKER_B).length > 0) jb.pull(SPEAKER_B);
		jb.noteDecode(SPEAKER_B, 2);
		jb.pull(SPEAKER_B); // empty: 25 ms scheduled and 40 ms in the decoder
		expect(jb.trim(SPEAKER_B, 25, false)).toBe(true);
	});

	it("takes the lag left when a gap ends for the dip, not what came with it", () => {
		const { jb, next } = hurried();
		while (jb.bufferedSeqs(SPEAKER_B).length > 0) jb.pull(SPEAKER_B);
		jb.noteDecode(SPEAKER_B, 3);
		jb.pull(SPEAKER_B); // nothing new, 65 ms still to play
		jb.noteDecode(SPEAKER_B, -3);
		expect(jb.trim(SPEAKER_B, 75, false)).toBe(true);

		const late = hurried();
		late.jb.trim(SPEAKER_B, 200, false); // much scheduled, then a gap
		while (late.jb.bufferedSeqs(SPEAKER_B).length > 0) late.jb.pull(SPEAKER_B);
		late.jb.pull(SPEAKER_B);
		for (let i = 0; i < 4; i++) late.jb.push(SPEAKER_B, next + i);
		late.jb.pull(SPEAKER_B);
		expect(late.jb.trim(SPEAKER_B, 30, false)).toBe(false);
		expect(late.jb.trim(SPEAKER_B, 75, false)).toBe(false);
	});

	it("keeps the longer hold while stalls that need it still come", () => {
		const underruns = [15, 100];
		const t = drops({
			lagMs: (i) => (underruns.includes(i / 50) ? 0 : 75),
			// Second 50: three frames held up by the first one, 59 ms late, absorbed without a gap.
			late: (i) => (i >= 2500 && i < 2503 ? 59 - 20 * (i - 2500) : 0),
			seconds: 160,
		});
		expect(t.filter((x) => x > 100_000)[0]).toBe(143_000);
	});

	it("returns to the 10 s hold after a clean run of four holds", () => {
		// Hold 20 s from second 15: 80 s clean ends at 95.
		expect(afterUnderruns([15, 100])).toBe(23);
		expect(afterUnderruns([15, 90])).toBe(43);
	});

	it("a join burst starts the hold like a dip", () => {
		// Ten frames at once, then one per tick.
		const late = (i: number) => Math.max(0, 180 - i * 20);
		expect(drops({ lagMs: 75, late })[0]).toBeGreaterThanOrEqual(13_000);
	});

	it("does not take a mute, where seq stands still, for jitter", () => {
		let now = 0;
		vi.spyOn(performance, "now").mockImplementation(() => now);
		const jb = manager();
		let seq = 0;
		let first = 0;
		for (let i = 0; i < 2500; i++) {
			now = i * 20;
			const muted = i >= 500 && i < 750;
			if (!muted) jb.push(SPEAKER_B, seq++);
			const got = jb.pull(SPEAKER_B).filter((r) => r.type === "frame");
			if (got.length > 0 && jb.trim(SPEAKER_B, 75, false) && i > 750)
				first ||= now;
		}
		// Unmuted at 15 s: 10 s hold and 3 s of surplus, plus the re-prime.
		expect(first).toBeGreaterThan(0);
		expect(first).toBeLessThan(28_200);
	});

	it("counts frames still in the decoder as standing audio", () => {
		const { jb } = hurried();
		while (jb.bufferedSeqs(SPEAKER_B).length > 0) jb.pull(SPEAKER_B);
		// 25 ms scheduled, two frames being decoded: 65 ms.
		jb.noteDecode(SPEAKER_B, 3);
		jb.noteDecode(SPEAKER_B, -1);
		expect(jb.trim(SPEAKER_B, 25, false)).toBe(true);
	});

	it("never counts a decoder's frames below zero", () => {
		const { jb } = hurried();
		jb.noteDecode(SPEAKER_B, 2);
		jb.noteDecode(SPEAKER_B, Number.NEGATIVE_INFINITY);
		expect(jb.trim(SPEAKER_B, 25, false)).toBe(false);
		jb.noteDecode(SPEAKER_B, 2);
		expect(jb.trim(SPEAKER_B, 25, false)).toBe(true);
	});

	it("moves one frame over per request, however many pulls are owed", () => {
		const { jb, next } = hurried();
		jb.push(SPEAKER_B, next);
		expect(jb.pull(SPEAKER_B)).toHaveLength(2);
		expect(jb.pull(SPEAKER_B)).toHaveLength(1);
	});

	it("knows after a drop that less audio is scheduled", () => {
		let now = 0;
		vi.spyOn(performance, "now").mockImplementation(() => now);
		const jb = manager();
		let seq = 0;
		for (; now <= 13_000; now += 20) {
			jb.push(SPEAKER_B, seq++);
			jb.pull(SPEAKER_B);
			if (now < 13_000) expect(jb.trim(SPEAKER_B, 85, false)).toBe(false);
		}
		now = 13_000;
		expect(jb.trim(SPEAKER_B, 75, false)).toBe(true);
		now += 40;
		while (jb.bufferedSeqs(SPEAKER_B).length > 0) jb.pull(SPEAKER_B);
		jb.pull(SPEAKER_B); // 35 ms left, not 55: too little to spare a frame
		now += 1500;
		expect(jb.trim(SPEAKER_B, 85, true)).toBe(false);
	});

	it("moves a buffered frame over instead of skipping at a short lag", () => {
		let doubled = 0;
		let now = 0;
		vi.spyOn(performance, "now").mockImplementation(() => now);
		const jb = manager();
		for (let i = 0; i < 1500; i++) {
			now = i * 20;
			// Three frames stand in the buffer from the start.
			for (const seq of i === 0 ? [0, 1, 2] : [i + 2]) jb.push(SPEAKER_B, seq);
			const frames = jb.pull(SPEAKER_B);
			if (frames.length > 1) doubled++;
			for (const _ of frames) {
				expect(jb.trim(SPEAKER_B, 25, false)).toBe(false);
			}
		}
		expect(doubled).toBeGreaterThan(0);
	});

	it("never declares a loss early to move a frame over", () => {
		const { jb, next } = hurried();
		// `next` itself is still on its way.
		jb.push(SPEAKER_B, next + 1);
		jb.push(SPEAKER_B, next + 2);
		expect(jb.pull(SPEAKER_B)).toHaveLength(2);
		jb.trim(SPEAKER_B, 25, false);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "frame", seq: next - 1 }]);
	});

	it("moves nothing over once the surplus is gone", () => {
		const { jb, next } = hurried();
		jb.trim(SPEAKER_B, 0, false);
		jb.push(SPEAKER_B, next);
		expect(jb.pull(SPEAKER_B)).toHaveLength(1);
	});

	it("counts an underrun even when more frames have arrived since", () => {
		const { jb } = hurried();
		expect(jb.trim(SPEAKER_B, 75, false)).toBe(true);
		const again = hurried();
		again.jb.trim(SPEAKER_B, 0, false);
		expect(again.jb.trim(SPEAKER_B, 75, false)).toBe(false);
	});

	it("forgets jitter that ended", () => {
		const late = (i: number) => (i < 500 ? burst(5)(i) : 0);
		expect(drops({ lagMs: 75, late, seconds: 36 }).length).toBeGreaterThan(0);
	});

	it("trims one sender without touching another", () => {
		let now = 0;
		vi.spyOn(performance, "now").mockImplementation(() => now);
		const jb = manager();
		const other: boolean[] = [];
		let dropped = 0;
		for (let i = 0; i < 1500; i++) {
			now = i * 20;
			for (const key of [SPEAKER_B, "CCCCCCCC"]) {
				jb.push(key, i);
				jb.pull(key);
			}
			if (jb.trim(SPEAKER_B, 75, false)) dropped++;
			other.push(jb.trim("CCCCCCCC", 5, false));
		}
		expect(dropped).toBeGreaterThan(0);
		expect(other).not.toContain(true);
	});

	it("keeps trimming across the u16 wrap", () => {
		const t = drops({ lagMs: 75, firstSeq: 0x10000 - 800 });
		expect(t).toEqual(drops({ lagMs: 75 }));
	});
});

describe("jitterBuffer/trim beside the decoder and reordering", () => {
	afterEach(() => {
		vi.restoreAllMocks();
	});

	// A decoder that swallows one packet's output leaves its frame counted.
	it.each([
		["an underrun", (jb: JitterBufferManager) => jb.trim(SPEAKER_B, 0, false)],
		[
			"a mute",
			(jb: JitterBufferManager) => {
				for (let i = 0; i < 20; i++) jb.pull(SPEAKER_B);
			},
		],
	])("forgets a frame the decoder swallowed after %s", (_, gap) => {
		let now = 0;
		vi.spyOn(performance, "now").mockImplementation(() => now);
		const jb = manager();
		let seq = 0;
		const run = (ticks: number, lagMs: number) => {
			let drops = 0;
			for (let i = 0; i < ticks; i++) {
				now += 20;
				jb.push(SPEAKER_B, seq++);
				for (const _ of jb.pull(SPEAKER_B)) {
					if (jb.trim(SPEAKER_B, lagMs, false)) drops++;
				}
			}
			return drops;
		};
		run(300, 75); // the target is down to one frame
		jb.noteDecode(SPEAKER_B, 1);
		gap(jb);
		expect(run(1000, 45)).toBe(0); // 45 ms ahead: too little to drop
		expect(run(200, 60)).toBeGreaterThan(0);
	});

	// At the lowest target one buffered frame is enough to call a gap a loss,
	// and moving frames over empties the buffer to that point.
	it.each([0, 1, 2, 3, 4, 5])(
		"loses no frame to a swap %i ticks after it began moving frames over",
		(ticks) => {
			const { jb, next } = hurried();
			expect(jb.targetDepth(SPEAKER_B)).toBe(1);
			const order = Array.from({ length: 12 }, (_, i) => next + i);
			[order[ticks], order[ticks + 1]] = [order[ticks + 1], order[ticks]];
			const items: string[] = [];
			for (const seq of order) {
				jb.push(SPEAKER_B, seq);
				for (const r of jb.pull(SPEAKER_B)) {
					items.push(r.type);
					// 65 ms stand in all: what leaves the buffer is scheduled.
					const depth = jb.bufferedSeqs(SPEAKER_B).length;
					jb.trim(SPEAKER_B, Math.max(5, 65 - depth * 20), false);
				}
			}
			expect(items).not.toContain("lost");
		},
	);

	it("at the lowest target, declares a loss once two frames are past the gap", () => {
		const { jb, next } = hurried();
		while (jb.bufferedSeqs(SPEAKER_B).length > 0) jb.pull(SPEAKER_B);
		jb.push(SPEAKER_B, next + 1);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "wait" }]);
		jb.push(SPEAKER_B, next + 2);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "lost", seq: next }]);
		jb.pull(SPEAKER_B);
		jb.pull(SPEAKER_B);
		// The link loses frames now: the next gap is declared at once.
		jb.push(SPEAKER_B, next + 4);
		expect(jb.pull(SPEAKER_B)).toEqual([{ type: "lost", seq: next + 3 }]);
	});
});

describe("jitterBuffer/restarted sender", () => {
	// One frame per tick from `from`; returns what was played.
	function talk(jb: JitterBufferManager, from: number, count: number) {
		const played: number[] = [];
		for (let i = 0; i < count; i++) {
			jb.push(SPEAKER_B, (from + i) % 0x10000);
			for (const r of jb.pull(SPEAKER_B)) {
				if (r.type === "frame") played.push(r.seq);
			}
		}
		return played;
	}
	// Played up to `last`, nothing buffered.
	function playedTo(last: number) {
		const jb = manager();
		talk(jb, (last - 9 + 0x10000) % 0x10000, 10);
		while (jb.bufferedSeqs(SPEAKER_B).length > 0) jb.pull(SPEAKER_B);
		return jb;
	}

	it.each([
		[5000, 0],
		[103, 0], // all three just far enough
		[20_000, 65_535], // the new numbers wrap during the run
		[30, 65_000], // the old ones did
	])(
		"last played %i: three frames in a row from %i are a restart",
		(last, from) => {
			const jb = playedTo(last);
			const played = talk(jb, from, 50);
			expect(played.slice(0, 3)).toEqual(
				[0, 1, 2].map((i) => (from + i) % 0x10000),
			);
			expect(played.length).toBeGreaterThanOrEqual(45);
			expect(jb.targetDepth(SPEAKER_B)).toBe(2);
		},
	);

	it.each([
		["a single stray frame", [0]],
		["two in a row", [0, 1]],
		["three with a gap", [0, 1, 3]],
		["one frame three times", [7, 7, 7]],
		["three backwards", [9, 8, 7]],
	])("%s far behind changes nothing", (_, strays) => {
		const jb = playedTo(5000);
		for (const seq of strays) jb.push(SPEAKER_B, seq);
		expect(jb.bufferedSeqs(SPEAKER_B)).toEqual([]);
		jb.pull(SPEAKER_B);
		expect(jb.targetDepth(SPEAKER_B)).toBe(2);
		expect(talk(jb, 5001, 20)).toEqual(
			Array.from({ length: 20 }, (_, i) => 5001 + i),
		);
	});

	it("a frame of the running session ends the run", () => {
		const jb = playedTo(5000);
		for (const seq of [0, 1, 5001, 2]) jb.push(SPEAKER_B, seq);
		expect(jb.bufferedSeqs(SPEAKER_B)).toEqual([5001]);
	});

	it("a far frame does not count as arrival jitter", () => {
		let now = 0;
		vi.spyOn(performance, "now").mockImplementation(() => now);
		const drops: number[] = [];
		for (const stray of [false, true]) {
			now = 0;
			const jb = manager();
			let dropped = 0;
			for (let i = 0; i < 1500; i++) {
				now = i * 20;
				jb.push(SPEAKER_B, 1000 + i);
				if (stray && i % 10 === 5) jb.push(SPEAKER_B, i);
				jb.pull(SPEAKER_B);
				if (jb.trim(SPEAKER_B, 75, false)) dropped++;
			}
			drops.push(dropped);
		}
		vi.restoreAllMocks();
		expect(drops[0]).toBeGreaterThan(0);
		expect(drops[1]).toBe(drops[0]);
	});

	it("a burst up to 100 behind stays late, not a restart", () => {
		const jb = playedTo(5000);
		for (let seq = 4900; seq < 5000; seq++) jb.push(SPEAKER_B, seq);
		expect(jb.bufferedSeqs(SPEAKER_B)).toEqual([]);
		expect(talk(jb, 5001, 20)).toHaveLength(20);
	});

	it.each([80, 102])(
		"a restart just behind plays once it passes the old number (%i)",
		(last) => {
			expect(talk(playedTo(last), 0, 120)[0]).toBe(last + 1);
		},
	);

	it("a restart ahead of the old number plays within half a second", () => {
		const played = talk(playedTo(40_000), 0, 50);
		expect(played[0]).toBeLessThan(25);
		expect(played.length).toBeGreaterThanOrEqual(25);
	});
});
