import { afterEach, describe, expect, it, vi } from "vitest";
import { createDrainClock } from "../drainClock";
import { JitterBufferManager } from "../jitterBuffer";
import { createPlaybackSink } from "../playbackSink";
import { createVoiceReceivePipeline } from "../voiceReceivePipeline";
import type { VoiceTapEvent } from "../voiceTap";

const OWN = "AAAAAAAA";
const B = "BBBBBBBB";

// 30 s of one frame per 20 ms into a buffer whose target sits at the cap,
// with the drain timer firing late (every 23 ms). Returns the share of
// pushed frames that came out of pull() as `frame`.
function playedShare(pullsPerFire: (nowMs: number) => number): number {
	const jb = new JitterBufferManager(OWN, 8);
	let seq = 0;
	for (let i = 0; i < 10; i++) {
		jb.push(B, seq++);
		jb.pull(B);
		jb.push(B, 0); // stale: counted late, raises the target
	}
	jb.pull(B);
	expect(jb.targetDepth(B)).toBe(8);
	let pushed = 0;
	let played = 0;
	for (let t = 1; t <= 30_000; t++) {
		if (t % 20 === 0) {
			jb.push(B, seq++);
			pushed++;
		}
		if (t % 23 !== 0) continue;
		for (let n = pullsPerFire(t); n > 0; n--) {
			played += jb.pull(B).filter((r) => r.type === "frame").length;
		}
	}
	return played / pushed;
}

describe("voice drain catch-up", () => {
	it("pulls driven by elapsed time play at least 98 % of the frames", () => {
		const clock = createDrainClock(20, 50);
		expect(playedShare((t) => clock.ticksDue(t))).toBeGreaterThanOrEqual(0.98);
	});

	it("one pull per late timer fire plays below 98 %", () => {
		expect(playedShare(() => 1)).toBeLessThan(0.98);
	});
});

// The whole receive path (jitter buffer, pipeline, sink) on a fake clock.
type Trace = {
	seconds: number;
	// Arrival delay of one frame in ms, or null when the network lost it.
	delay: (seq: number) => number | null;
	// PCM amplitude of one frame; 0.5 is speech, 0 is silence.
	amplitude?: (seq: number) => number;
	// Main thread blocked in [from, to): no arrival is read, no timer fires.
	blocked?: [number, number];
	trim?: boolean; // false: the sink never asks for a trim
};
type Sound = {
	seq: number;
	start: number; // ms
	arrived: number; // ms
	underrun: boolean; // the previous frame had run out before this one began
};

function mulberry(seed: number): () => number {
	let a = seed;
	return () => {
		a = (a + 0x6d2b79f5) | 0;
		let t = Math.imul(a ^ (a >>> 15), 1 | a);
		t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
		return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
	};
}

function simulate(trace: Trace) {
	let now = 0;
	vi.spyOn(performance, "now").mockImplementation(() => now);
	const skips: { t: number; seq: number }[] = [];
	let playing = 0;
	let plc = 0;
	(
		globalThis as { __wiredVoiceTap?: (e: VoiceTapEvent) => void }
	).__wiredVoiceTap = (e) => {
		if (e.plc) plc++;
		if (e.skipped) skips.push({ t: e.t, seq: playing });
	};
	const sounds: Sound[] = [];
	const arrivedAt = new Map<number, number>();
	let end = 0;
	const ctx = {
		get currentTime() {
			return now / 1000;
		},
		createBuffer: () => ({ duration: 0.02, copyToChannel: () => {} }),
		createBufferSource: () => ({
			connect: () => {},
			start: (when: number) => {
				const start = when * 1000;
				sounds.push({
					seq: playing,
					start,
					arrived: arrivedAt.get(playing) ?? 0,
					underrun: end > 0 && start > end + 0.5,
				});
				end = start + 20;
			},
		}),
		createGain: () => ({ gain: { value: 1 }, connect: () => {} }),
		destination: {},
	};
	const jb = new JitterBufferManager(OWN, 8);
	const sink = createPlaybackSink(
		ctx as never,
		trace.trim === false
			? {}
			: { trim: (key, lagMs, quiet) => jb.trim(key, lagMs, quiet) },
	);
	const amplitude = trace.amplitude ?? (() => 0.5);
	// WebCodecs hands decoded audio over in a later task, after the timer
	// callback that ran every owed pull.
	const decoded: (() => void)[] = [];
	class Decoder {
		constructor(private init: { output: (frame: unknown) => void }) {}
		configure() {}
		decode(opus: unknown) {
			const seq = (opus as Uint8Array)[0] * 256 + (opus as Uint8Array)[1];
			decoded.push(() => {
				playing = seq;
				this.init.output({
					numberOfChannels: 1,
					numberOfFrames: 960,
					sampleRate: 48000,
					copyTo: (d: Float32Array) => d.fill(amplitude(seq)),
					close: () => {},
				});
			});
		}
	}
	const pipeline = createVoiceReceivePipeline({
		jitterBuffer: jb,
		AudioDecoderCtor: Decoder as never,
		enqueuePlayback: sink.play,
	});
	const inbox: { at: number; seq: number }[] = [];
	for (let seq = 0; seq < trace.seconds * 50; seq++) {
		const d = trace.delay(seq);
		if (d !== null) inbox.push({ at: seq * 20 + d, seq });
	}
	inbox.sort((a, b) => a.at - b.at);
	const rnd = mulberry(7);
	const clock = createDrainClock(20, 50);
	const [from, to] = trace.blocked ?? [0, 0];
	let nextFire = 0;
	for (now = 0; now < trace.seconds * 1000; now++) {
		if (now >= from && now < to) continue;
		while (inbox.length > 0 && inbox[0].at <= now) {
			const { seq } = inbox.shift() as { seq: number };
			arrivedAt.set(seq, now);
			pipeline.handleObjectPayload(
				{ seq, opus: new Uint8Array([seq >> 8, seq & 255]) },
				B,
			);
		}
		if (now < nextFire) continue;
		for (let n = clock.ticksDue(now); n > 0; n--) pipeline.drainAndDecode(B);
		for (const output of decoded.splice(0)) output();
		nextFire = now + 21 + Math.floor(rnd() * 5); // 21-25 ms, as measured
	}
	// Mean ms between arrival and sound for frames heard in [a, b) seconds.
	const standing = (a = 0, b = trace.seconds) => {
		const w = sounds.filter((s) => s.start >= a * 1000 && s.start < b * 1000);
		return w.reduce((sum, s) => sum + s.start - s.arrived, 0) / w.length;
	};
	const underruns = (a = 0) =>
		sounds.filter((s) => s.underrun && s.start >= a * 1000).length;
	const skipped = (a = 0) => skips.filter((s) => s.t >= a * 1000).length;
	return { sounds, skips, plc, standing, underruns, skipped };
}

afterEach(() => {
	vi.restoreAllMocks();
	delete (globalThis as { __wiredVoiceTap?: unknown }).__wiredVoiceTap;
});

const clean = () => 1;
// Frames due in the 80 ms after t = 5 s all arrive together at its end.
const oneStall = (seq: number) =>
	seq * 20 >= 5000 && seq * 20 < 5080 ? 5081 - seq * 20 : 1;
const jittery = (seed: number) => {
	const r = mulberry(seed);
	return () => r() * 40;
};
const lossy = (seed: number) => {
	const r = mulberry(seed);
	return () => (r() < 0.05 ? null : 1);
};
// A pause of 200 ms in every 1.5 s of speech.
const speech = (seq: number) => (seq % 75 < 10 ? 0 : 0.5);

// Each test simulates minutes of a call, some of them many times.
describe("voice standing delay", { timeout: 30_000 }, () => {
	it("falls back to the low depth within 20 s of one 80 ms stall", () => {
		const before = simulate({ seconds: 40, delay: oneStall, trim: false });
		const after = simulate({ seconds: 40, delay: oneStall });
		expect(before.standing(25)).toBeGreaterThan(80);
		expect(after.standing(25)).toBeLessThan(60);
		expect(after.underruns(5.2)).toBe(0);
	});

	it("does the same after a blocked main thread", () => {
		const blocked: [number, number] = [5000, 5120];
		const after = simulate({ seconds: 50, delay: clean, blocked });
		expect(after.standing(35)).toBeLessThan(60);
		expect(after.underruns(5.2)).toBe(0);
	});

	it("recovers the same way from a page blocked for a second", () => {
		const blocked: [number, number] = [5000, 6000];
		const after = simulate({ seconds: 60, delay: clean, blocked });
		expect(after.standing(45)).toBeLessThan(60);
		expect(after.underruns(6.2)).toBe(0);
	});

	it("does not trim 0-40 ms of arrival jitter into more underruns", () => {
		for (const seed of [1, 2, 3, 4, 5]) {
			const before = simulate({
				seconds: 60,
				delay: jittery(seed),
				trim: false,
			});
			const after = simulate({ seconds: 60, delay: jittery(seed) });
			expect(after.underruns()).toBeLessThanOrEqual(before.underruns());
		}
	});

	it("keeps concealment at 5 % loss no worse on the same trace", () => {
		for (const seed of [1, 2, 3, 4, 5]) {
			const before = simulate({ seconds: 60, delay: lossy(seed), trim: false });
			const after = simulate({ seconds: 60, delay: lossy(seed) });
			expect(after.plc).toBeLessThanOrEqual(before.plc);
			expect(after.underruns()).toBeLessThanOrEqual(before.underruns());
		}
	});

	it("turns one lost frame every 15 s into few, short gaps after a trim", () => {
		let gaps = 0;
		for (const from of [20, 22, 24, 26, 28, 30, 32, 34]) {
			const delay = (seq: number) => {
				const since = seq * 20 - from * 1000;
				return since >= 0 && since % 15_000 === 0 ? null : oneStall(seq);
			};
			const before = simulate({ seconds: 180, delay, trim: false });
			const after = simulate({ seconds: 180, delay });
			expect(after.skips[0].t).toBeLessThan(from * 1000);
			expect(after.plc).toBe(before.plc);
			expect(before.underruns(6)).toBe(0);
			gaps += after.underruns(6);
			const silences = after.sounds
				.slice(1)
				.map((s, i) => s.start - after.sounds[i].start - 20)
				.filter((_, i) => after.sounds[i + 1].start > 6000);
			expect(Math.max(...silences)).toBeLessThan(8);
		}
		// 14 in the 8 calls when written.
		expect(gaps).toBeLessThanOrEqual(24);
	});

	it("drops only quiet frames when the speech has pauses", () => {
		const r = simulate({ seconds: 40, delay: oneStall, amplitude: speech });
		expect(r.skips.length).toBeGreaterThan(0);
		expect(r.skips.map((s) => speech(s.seq))).toEqual(r.skips.map(() => 0));
	});

	it("drops loud frames at least 3 s apart when no quiet one comes", () => {
		const r = simulate({ seconds: 40, delay: oneStall });
		expect(r.skips.length).toBeGreaterThan(1);
		const gaps = r.skips.slice(1).map((s, i) => s.t - r.skips[i].t);
		expect(Math.min(...gaps)).toBeGreaterThanOrEqual(3000);
	});

	it.each([15, 20, 30, 60])(
		"learns to leave the margin when an 80 ms stall recurs every %i s",
		(period) => {
			const delay = (seq: number) => {
				const phase = (seq * 20) % (period * 1000);
				return seq * 20 >= 5000 && phase < 80 ? 81 - phase : 1;
			};
			const before = simulate({ seconds: 480, delay, trim: false });
			const after = simulate({ seconds: 480, delay });
			// Once it has learned: over six minutes, at most two gaps more than
			// without trimming, and at most six frames dropped.
			expect(after.underruns(120) - before.underruns(120)).toBeLessThanOrEqual(
				2,
			);
			expect(after.skipped(120)).toBeLessThanOrEqual(6);
			// The learning itself stays cheap.
			expect(after.underruns(3) - before.underruns(3)).toBeLessThanOrEqual(6);
		},
	);

	it("does not trim again between spikes that recur every 6 s", () => {
		const spike = (seq: number) =>
			seq % 300 >= 296 ? 81 - (seq % 300) * 20 + 296 * 20 : 1;
		const after = simulate({ seconds: 60, delay: spike });
		const before = simulate({ seconds: 60, delay: spike, trim: false });
		expect(after.underruns()).toBeLessThanOrEqual(before.underruns());
	});
});
