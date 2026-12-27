// MoqtScreenClient by whole frames: as few writes as may be on the way out, and
// on the way in a Group gate that judges a frame once all of it is there.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MoqtChatClient } from "../moqtClient";
import {
	CAMERA_TRACK,
	MoqtScreenClient,
	SCREEN_OPEN_FRAMES_MAX,
	SCREEN_TRACK,
	SCREEN_WRITE_TIMEOUT_MS,
	type ScreenVariant,
	screenVariantAlias,
} from "../moqtScreenClient";
import { encodeScreenObjectMessage, type ScreenChunk } from "../moqtScreenWire";
import {
	bytesToHex,
	concatBytes,
	decodeSubgroupHeader,
	encodeVarint,
} from "../moqtWire";
import { SCREEN_STALL_MS } from "../stallDetector";
import { sendVideoOnce } from "./fakeWebTransport";

const delta = (seq: number): ScreenChunk => ({
	seq,
	idx: 0,
	count: 1,
	keyframe: false,
	timestampUs: 0,
	data: Uint8Array.of(seq),
});
/** Piece `idx` of a keyframe of two. */
const key = (seq: number, idx = 0): ScreenChunk => ({
	...delta(seq),
	idx,
	count: 2,
	keyframe: true,
});

/** The pieces as Objects: ID delta, length, body. */
const objectsOf = (pieces: ScreenChunk[]) =>
	concatBytes(
		pieces.flatMap((piece) => {
			const body = encodeScreenObjectMessage(piece);
			return [encodeVarint(0n), encodeVarint(BigInt(body.length)), body];
		}),
	);

type Sent = { written: Uint8Array[]; closed: boolean; aborted: boolean };

/** A session whose streams record what is written; `hang`: a write never
 * returns; `msPerByte`: how long one takes; `opening`: a stream opens only
 * when it resolves. */
function session() {
	const streams: Sent[] = [];
	const state: {
		hang: boolean;
		msPerByte?: number;
		opening?: Promise<void>;
	} = { hang: false };
	const createUnidirectionalStream = vi.fn(async () => {
		await state.opening;
		const rec: Sent = { written: [], closed: false, aborted: false };
		streams.push(rec);
		const abort = async () => {
			rec.aborted = true;
		};
		const writer = {
			write: async (bytes: Uint8Array) => {
				if (rec.closed) throw new TypeError("closed");
				rec.written.push(bytes);
				if (state.hang) await new Promise<void>(() => {});
				const { msPerByte } = state;
				if (msPerByte)
					await new Promise((r) => setTimeout(r, bytes.length * msPerByte));
			},
			close: async () => {
				rec.closed = true;
			},
			abort,
		};
		return { abort, getWriter: () => writer };
	});
	const chat = {
		localId: "user1",
		trackSwitching: false,
		webTransport: { createUnidirectionalStream },
		publishTrack: async () => true,
		publishNamespace: async () => ({ cancel: () => {} }),
		subscribeTrack: async () => false, // no history to wait for
		requestNewGroup: vi.fn(),
		dataStreamEnded: vi.fn(),
		dataStreamFailed: vi.fn(),
	} as unknown as MoqtChatClient;
	return { chat, streams, state };
}

beforeEach(() => void vi.useFakeTimers());
afterEach(() => void vi.useRealTimers());

const rejected = (p: Promise<void>) =>
	p.then(
		() => false,
		() => true,
	);

describe("sending a frame", () => {
	async function sharing() {
		const s = session();
		const onStreamReset = vi.fn();
		const client = new MoqtScreenClient(s.chat, {
			onScreenFrame: vi.fn(),
			onStreamReset,
		});
		await client.publishScreenTrack();
		return { ...s, client, onStreamReset };
	}

	it("is one write: the stream header if it opens a Group, then every piece as its own Object", async () => {
		const { client, streams } = await sharing();
		const meta = { width: 1280, height: 720, codec: "vp8" };
		const opts = { group: 3n };
		await client.sendVideoFrame(
			[
				{ ...key(7), ...meta, data: Uint8Array.of(0xaa, 0xbb) },
				{ ...key(7, 1), data: Uint8Array.of(0xcc) },
			],
			opts,
		);
		await client.sendVideoFrame(
			[{ ...delta(8), data: Uint8Array.of(1) }],
			opts,
		);
		// Written out from the drafts' fields: SUBGROUP_HEADER (type, alias,
		// Group, priority); per Object: ID delta, length, then seq, idx, count,
		// flags, timestamp (, width, height, codec) and the data.
		expect(streams).toHaveLength(1);
		expect(streams[0].written.map(bytesToHex)).toEqual([
			"500a0380" +
				"0015" +
				"0007000000020100000000" +
				"050002d003767038" +
				"aabb" +
				"000c" +
				"0007000100020100000000" +
				"cc",
			"000c" + "0008000000010000000000" + "01",
		]);
	});

	/** A keyframe of `count` full pieces, each of its own bytes. */
	const large = (count: number): ScreenChunk[] =>
		Array.from({ length: count }, (_, idx) => ({
			...key(0, idx),
			count,
			data: new Uint8Array(480).fill(idx),
		}));
	const KBPS250 = 8 / 250; // ms per byte

	// Slow, but not stuck: each part has its own 1 s.
	it.each([250, 100])("150 KB get through at %i kbit/s", async (kbps) => {
		const { client, streams, state, onStreamReset } = await sharing();
		state.msPerByte = 8 / kbps;
		const total = objectsOf(large(312)).length * state.msPerByte;
		let done = false;
		const sending = client
			.sendVideoFrame(large(312), { group: 0n })
			.then(() => {
				done = true;
			});
		await vi.advanceTimersByTimeAsync(total * 0.95);
		expect(streams[0].aborted).toBe(false);
		// Its caller holds the next frame back until the last part is in.
		expect(done).toBe(false);
		await vi.advanceTimersByTimeAsync(1000);
		await sending;
		expect(onStreamReset).not.toHaveBeenCalled();

		// The same bytes as in 480-byte pieces, in 20 writes and not in 312.
		const wire = concatBytes(streams[0].written);
		const { len } = decodeSubgroupHeader(wire);
		expect(streams).toHaveLength(1);
		expect(bytesToHex(wire.slice(len))).toBe(bytesToHex(objectsOf(large(312))));
		expect(streams[0].written).toHaveLength(20);
	});

	it("a frame that hangs half way is aborted 1 s after its last part got through", async () => {
		const { client, streams, state, onStreamReset } = await sharing();
		state.msPerByte = KBPS250;
		const failed = rejected(client.sendVideoFrame(large(312), { group: 0n }));
		await vi.advanceTimersByTimeAsync(600); // the third part is on its way
		state.hang = true;
		const through = streams[0].written.reduce((n, w) => n + w.length, 0);
		const stuckAt = Math.ceil(through * KBPS250);
		await vi.advanceTimersByTimeAsync(stuckAt - 600 + 990);
		expect(streams[0].aborted).toBe(false);
		await vi.advanceTimersByTimeAsync(20);
		expect(streams[0].aborted).toBe(true);
		expect(await failed).toBe(true);
		expect(streams[0].written).toHaveLength(4);
		expect(onStreamReset).toHaveBeenCalledTimes(1);
	});

	it("a share that stops inside a frame ends its stream after a whole Object", async () => {
		const { client, streams, state, onStreamReset } = await sharing();
		state.msPerByte = KBPS250;
		const sending = client.sendVideoFrame(large(312), { group: 0n });
		await vi.advanceTimersByTimeAsync(100);
		client.close();
		await vi.advanceTimersByTimeAsync(1000);
		await sending;
		expect(streams).toHaveLength(1);
		expect(streams[0].closed).toBe(true);
		expect(streams[0].written).toHaveLength(1);
		expect(onStreamReset).not.toHaveBeenCalled();
		// A FIN inside an Object closes the viewer's whole session.
		const [wire] = streams[0].written;
		const { len } = decodeSubgroupHeader(wire);
		expect(wire.slice(len)).toEqual(objectsOf(large(312).slice(0, 16)));
	});

	it("frees the uplink as early as single pieces did: a stuck 100 KB frame is aborted after 1 s", async () => {
		const { client, streams, state, onStreamReset } = await sharing();
		state.hang = true;
		const failed = rejected(client.sendVideoFrame(large(209), { group: 0n }));
		await vi.advanceTimersByTimeAsync(SCREEN_WRITE_TIMEOUT_MS - 1);
		expect(streams[0].aborted).toBe(false);
		await vi.advanceTimersByTimeAsync(1);
		expect(streams[0].aborted).toBe(true);
		expect(await failed).toBe(true);
		expect(onStreamReset).toHaveBeenCalledTimes(1);
	});

	it("a stream that opens after its frame was given up is aborted unused", async () => {
		const { client, streams, state } = await sharing();
		let open = () => {};
		state.opening = new Promise((resolve) => {
			open = resolve;
		});
		const failed = rejected(sendVideoOnce(client, key(0)));
		await vi.advanceTimersByTimeAsync(SCREEN_WRITE_TIMEOUT_MS);
		expect(await failed).toBe(true);
		open();
		await vi.advanceTimersByTimeAsync(0);
		expect(streams).toEqual([{ written: [], closed: false, aborted: true }]);
	});

	it("a stream that opens after its share stopped is aborted unused", async () => {
		const { client, streams, state } = await sharing();
		let open = () => {};
		state.opening = new Promise((resolve) => {
			open = resolve;
		});
		const sending = sendVideoOnce(client, key(0));
		client.close();
		open();
		await sending;
		expect(streams).toEqual([{ written: [], closed: false, aborted: true }]);
	});

	it("a stuck frame of a stopped share is aborted alone: the next share's stream stays", async () => {
		const { client, streams, state, onStreamReset } = await sharing();
		state.hang = true;
		const old = client.sendVideoFrame([key(0), key(0, 1)]);
		await vi.advanceTimersByTimeAsync(500);
		client.close();
		state.hang = false;
		await sendVideoOnce(client, key(1));
		await vi.advanceTimersByTimeAsync(500);
		await old;
		expect(streams.map((s) => s.aborted)).toEqual([true, false]);
		expect(onStreamReset).not.toHaveBeenCalled();
		await sendVideoOnce(client, delta(2));
		expect(streams).toHaveLength(2);
		expect(streams[1].written).toHaveLength(2);
	});
});

/** A viewer of user1. `got`: the frames handed on. */
async function viewer(kind = SCREEN_TRACK, trackSwitching = false) {
	const { chat } = session();
	Object.assign(chat, { trackSwitching, sstsAlgorithm: 0xff01n });
	const got: number[] = [];
	const frames: unknown[] = []; // the callback's arguments
	const client = new MoqtScreenClient(
		chat,
		{
			onScreenFrame: (...args) => {
				got.push(args[1].seq);
				frames.push(args);
			},
		},
		kind,
	);
	await client.subscribeToScreenTrack("user1");
	/** One incoming Group stream; the returned call feeds it pieces. */
	const open = (groupId: bigint, variant: ScreenVariant = "hi") => {
		const queue: Uint8Array[] = [];
		let wake = () => {};
		const read = async () => {
			while (queue.length === 0)
				await new Promise<void>((resolve) => {
					wake = resolve;
				});
			return { value: queue.shift(), done: false };
		};
		client.handleIncomingStream(
			{
				trackAlias: screenVariantAlias("user1", variant, kind),
				groupId,
				flags: { properties: false },
			} as never,
			new Uint8Array(0),
			{ read } as never,
		);
		return async (...pieces: ScreenChunk[]) => {
			queue.push(objectsOf(pieces));
			wake();
			await vi.advanceTimersByTimeAsync(0);
		};
	};
	return { client, got, frames, open, requestNewGroup: chat.requestNewGroup };
}

describe.each([
	["screen, one variant", SCREEN_TRACK, false],
	["screen, two variants", SCREEN_TRACK, true],
	["camera", CAMERA_TRACK, false],
] as const)("the Group gate: %s", (_name, kind, switching) => {
	const watch = () => viewer(kind, switching);

	it("plays the older Group until all of the newer one's keyframe is there, then none of it", async () => {
		const { got, open } = await watch();
		const old = open(4n);
		await old(key(0), key(0, 1), delta(1));
		const next = open(5n);
		await next(key(9)); // the rest is still on its way
		await old(delta(2), delta(3));
		await next(key(9, 1));
		await old(delta(4));
		await next(delta(10));
		expect(got).toEqual([0, 1, 2, 3, 9, 10]);
	});

	it("asks for a Group at once when the keyframe broke off and its deltas come", async () => {
		const { got, open, requestNewGroup } = await watch();
		await open(4n)(key(0)); // a late joiner's history, cut here
		expect(requestNewGroup).not.toHaveBeenCalled();
		await open(4n)(delta(1));
		expect(got).toEqual([]);
		expect(requestNewGroup).toHaveBeenCalledTimes(1);
	});

	it("puts a frame together from two streams of its Group (a transport switch)", async () => {
		const { got, open } = await watch();
		await open(4n)(key(0));
		await open(4n)(key(0), key(0, 1));
		expect(got).toEqual([0]);
	});

	it("hands on one frame: the pieces' data in order, the first one's size and codec", async () => {
		const { frames, open } = await watch();
		const meta = { width: 640, height: 360, codec: "vp8" };
		const first = { ...key(7), ...meta, data: Uint8Array.of(1, 2) };
		await open(4n)(first); // breaks off; the rest comes on a second stream
		await open(4n)({ ...key(7, 1), data: Uint8Array.of(3) }, first);
		await open(5n)({ ...key(8, 1), data: Uint8Array.of(6) });
		await open(5n)({ ...key(8), ...meta, data: Uint8Array.of(4, 5) });
		const whole = { ...meta, keyframe: true };
		expect(frames).toEqual(
			[
				{ ...whole, seq: 7, data: Uint8Array.of(1, 2, 3) },
				{ ...whole, seq: 8, data: Uint8Array.of(4, 5, 6) },
			].map((frame) => ["user1", expect.objectContaining(frame), "hi"]),
		);
	});

	it("counts a piece once, though it comes again after the dedup forgot it", async () => {
		const { frames, open } = await watch();
		const count = 1100; // more than the dedup remembers
		const pieces = Array.from({ length: count }, (_, idx) => ({
			...key(0, idx),
			count,
			data: Uint8Array.of(idx >> 8, idx),
		}));
		await open(4n)(...pieces.slice(0, 1050));
		const second = open(4n); // a transport switch: from the start again
		await second(...pieces.slice(0, 50));
		expect(frames).toEqual([]);
		await second(...pieces.slice(50));
		const data = concatBytes(pieces.map((p) => p.data));
		expect(frames).toEqual([
			["user1", expect.objectContaining({ data }), "hi"],
		]);
	});

	it("drops a piece numbered past its frame's count", async () => {
		const { got, open } = await watch();
		await open(4n)({ ...key(0, 5), count: 1 }, key(1), key(1, 1));
		expect(got).toEqual([1]);
	});

	it("a frame that never ends is given up for the next one of its Group", async () => {
		const { got, open } = await watch();
		await open(4n)(key(0), key(1), key(1, 1));
		expect(got).toEqual([1]);
	});

	it("keeps a bounded number of unfinished frames, the oldest goes first", async () => {
		const { got, open } = await watch();
		const streams = Array.from({ length: SCREEN_OPEN_FRAMES_MAX + 1 }, (_, i) =>
			open(BigInt(i)),
		);
		for (const [i, push] of streams.entries()) await push(key(i));
		await streams[0](key(0, 1));
		expect(got).toEqual([]);
		await streams[2](key(2, 1));
		expect(got).toEqual([2]);
	});

	it("a peer that left takes its unfinished frame along", async () => {
		const { client, got, open } = await watch();
		const old = open(4n);
		await old(key(0));
		client.forgetParticipant("user1");
		await client.subscribeToScreenTrack("user1");
		await old(key(0, 1));
		expect(got).toEqual([]);
	});

	it("follows a publisher that restarts its count without an announcement once the old Groups went silent", async () => {
		const { got, open } = await watch();
		await open(0n)(key(0), key(0, 1));
		await open(9n)(key(90), key(90, 1));
		got.length = 0;
		await vi.advanceTimersByTimeAsync(SCREEN_STALL_MS - 1);
		await open(1n)(key(1), key(1, 1)); // may still be a slow stream of the old run
		expect(got).toEqual([]);
		await vi.advanceTimersByTimeAsync(1);
		const restarted = open(0n);
		await restarted(key(0, 1)); // not a frame's start: no restart
		expect(got).toEqual([]);
		await restarted(key(0), key(0, 1), delta(1));
		await open(1n)(key(2), key(2, 1));
		expect(got).toEqual([0, 1, 2]);
	});
});

describe("a second session of the same publisher", () => {
	/** A session of user1 whose every frame arrives at `client`. */
	async function publisher(client: MoqtScreenClient) {
		const { chat, streams } = session();
		const sender = new MoqtScreenClient(chat, { onScreenFrame: vi.fn() });
		await sender.publishScreenTrack();
		return async (seq: number) => {
			await sender.sendVideoFrame([key(seq), key(seq, 1)]);
			const wire = concatBytes(streams[streams.length - 1].written);
			const { header, len } = decodeSubgroupHeader(wire);
			client.handleIncomingStream(header, wire.slice(len), {
				read: async () => ({ done: true }),
			} as never);
		};
	}

	it.each([1, 2, 10])(
		"is followed at once (the first one at %i Groups)",
		async (count) => {
			const { client, got } = await viewer();
			const first = await publisher(client);
			for (let i = 0; i < count; i++) await first(i * 20);
			got.length = 0;
			await vi.advanceTimersByTimeAsync(500); // well inside the 3 s
			const second = await publisher(client);
			await second(0);
			await second(20);
			expect(got).toEqual([0, 20]);
		},
	);
});
