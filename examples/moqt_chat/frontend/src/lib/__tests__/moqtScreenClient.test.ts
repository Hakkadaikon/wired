import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	BITRATE_HOLD_MS,
	bitrateCongested,
	bitrateInit,
} from "../bitrateControl";
import type { MoqtChatClient } from "../moqtClient";
import {
	CAMERA_TRACK,
	isCameraTrackAlias,
	MoqtScreenClient,
	ownCameraTrackAlias,
	ownScreenTrackAlias,
	SCREEN_CREATE_BACKOFF_MS,
	SCREEN_WRITE_TIMEOUT_MS,
	type ScreenQuality,
	type ScreenVariant,
	screenVariantAlias,
} from "../moqtScreenClient";
import {
	decodeScreenObjectMessage,
	encodeScreenObjectMessage,
} from "../moqtScreenWire";
import {
	concatBytes,
	decodeSubgroupHeader,
	decodeSubgroupObject,
	encodeVarint,
	hexToBytes,
	MoqtMalformedTrackError,
} from "../moqtWire";
import {
	CAMERA_ALIAS_OFFSET,
	CANDIDATE_PARTICIPANT_IDS,
	SCREEN_ALIAS_OFFSET,
} from "../trackAlias";
import { sendVideoOnce } from "./fakeWebTransport";

describe("ownScreenTrackAlias", () => {
	it("SCREEN_ALIAS_OFFSET is CANDIDATE_PARTICIPANT_IDS.length * 2 + 2 (10 for the current 4-id pool)", () => {
		expect(SCREEN_ALIAS_OFFSET).toBe(
			BigInt(CANDIDATE_PARTICIPANT_IDS.length * 2 + 2),
		);
		expect(SCREEN_ALIAS_OFFSET).toBe(10n);
	});

	it("is distinct per participant (no two screen aliases collide)", () => {
		const aliases = CANDIDATE_PARTICIPANT_IDS.map(ownScreenTrackAlias);
		expect(new Set(aliases).size).toBe(aliases.length);
	});

	it("covers exactly [offset, offset+N) for id=0..N-1 (boundary check)", () => {
		const offset = SCREEN_ALIAS_OFFSET;
		const aliases = CANDIDATE_PARTICIPANT_IDS.map(ownScreenTrackAlias).sort(
			(a, b) => (a < b ? -1 : a > b ? 1 : 0),
		);
		expect(aliases[0]).toBe(offset);
		expect(aliases[aliases.length - 1]).toBe(
			offset + BigInt(CANDIDATE_PARTICIPANT_IDS.length) - 1n,
		);
	});
});

// Minimal fake, same shape as moqtVoiceClient.test.ts's fakeWebTransport:
// only createUnidirectionalStream is exercised by sendVideoFrame.
function fakeWebTransport() {
	const writes: Uint8Array[] = [];
	let closed = false;
	const wt = {
		// While set, write() never settles -- a flow-control window that
		// never opens, from the writer's point of view.
		hang: false,
		writer: {
			write: vi.fn((chunk: Uint8Array) => {
				if (wt.hang) return new Promise<void>(() => {});
				writes.push(chunk);
				return Promise.resolve();
			}),
			close: vi.fn(async () => {
				closed = true;
			}),
			abort: vi.fn(async () => {}),
		},
		createUnidirectionalStream: vi.fn(async () => ({
			getWriter: () => wt.writer,
		})),
		webTransport: undefined as unknown as WebTransport,
		writes,
		get closed() {
			return closed;
		},
	};
	wt.webTransport = {
		createUnidirectionalStream: wt.createUnidirectionalStream,
	} as unknown as WebTransport;
	return wt;
}

function fakeChatClient(
	wt: ReturnType<typeof fakeWebTransport>,
): MoqtChatClient {
	return {
		localId: "user1",
		webTransport: wt.webTransport,
		publishTrack: vi.fn(async () => true),
		subscribeTrack: vi.fn(async () => true),
		publishNamespace: vi.fn(async () => ({ cancel: vi.fn() })),
		isSubscribed: () => false,
		dataStreamEnded: vi.fn(),
		dataStreamFailed: vi.fn(),
	} as unknown as MoqtChatClient;
}

describe("MoqtScreenClient.sendVideoFrame", () => {
	it("opens exactly one uni stream on the first call, and reuses its writer after", async () => {
		const wt = fakeWebTransport();
		const client = new MoqtScreenClient(fakeChatClient(wt), {
			onScreenFrame: vi.fn(),
		});
		await client.publishScreenTrack();

		await sendVideoOnce(client, {
			seq: 0,
			idx: 0,
			count: 1,
			keyframe: true,
			timestampUs: 0,
			data: new Uint8Array([1, 2, 3]),
		});
		await sendVideoOnce(client, {
			seq: 1,
			idx: 0,
			count: 1,
			keyframe: false,
			timestampUs: 1,
			data: new Uint8Array([4, 5, 6]),
		});

		expect(wt.createUnidirectionalStream).toHaveBeenCalledTimes(1);
		expect(wt.writer.write).toHaveBeenCalledTimes(2);
	});

	it("close() FINs the writer", async () => {
		const wt = fakeWebTransport();
		const client = new MoqtScreenClient(fakeChatClient(wt), {
			onScreenFrame: vi.fn(),
		});
		await client.publishScreenTrack();
		await sendVideoOnce(client, {
			seq: 0,
			idx: 0,
			count: 1,
			keyframe: true,
			timestampUs: 0,
			data: new Uint8Array([1]),
		});

		client.close();
		await Promise.resolve();

		expect(wt.writer.close).toHaveBeenCalledTimes(1);
	});

	it("close() before any chunk was sent is a no-op (no writer to close)", () => {
		const wt = fakeWebTransport();
		const client = new MoqtScreenClient(fakeChatClient(wt), {
			onScreenFrame: vi.fn(),
		});
		expect(() => client.close()).not.toThrow();
		expect(wt.writer.close).not.toHaveBeenCalled();
	});

	it("round-trips a chunk through the wire so the reassembled Object decodes back", async () => {
		const wt = fakeWebTransport();
		const client = new MoqtScreenClient(fakeChatClient(wt), {
			onScreenFrame: vi.fn(),
		});
		await client.publishScreenTrack();
		await sendVideoOnce(client, {
			seq: 7,
			idx: 0,
			count: 1,
			keyframe: true,
			timestampUs: 123,
			width: 1920,
			height: 1080,
			codec: "vp8",
			data: new Uint8Array([9, 8, 7]),
		});

		const wire = concatBytes(wt.writes);
		const { len: headerLen } = decodeSubgroupHeader(wire);
		const { object } = decodeSubgroupObject(wire, headerLen, false, 0n, true);
		const { chunk } = decodeScreenObjectMessage(object.payload);
		expect(chunk.seq).toBe(7);
		expect(chunk.data).toEqual(new Uint8Array([9, 8, 7]));
	});
});

const chunkAt = (seq: number) => ({
	seq,
	idx: 0,
	count: 1,
	keyframe: false,
	timestampUs: 0,
	data: new Uint8Array([seq]),
});

const g = globalThis as { __wiredVideoCounters?: Record<string, number> };

describe("MoqtScreenClient.sendVideoFrame write timeout", () => {
	afterEach(() => {
		vi.useRealTimers();
		delete g.__wiredVideoCounters;
	});

	it("aborts a write that hangs past the timeout, resets, and reopens on the next chunk", async () => {
		vi.useFakeTimers();
		g.__wiredVideoCounters = {};
		const wt = fakeWebTransport();
		const onStreamReset = vi.fn();
		const client = new MoqtScreenClient(fakeChatClient(wt), {
			onScreenFrame: vi.fn(),
			onStreamReset,
		});
		await client.publishScreenTrack();
		await sendVideoOnce(client, chunkAt(0));

		wt.hang = true;
		// Handler attached up front: the rejection lands mid-advance, before
		// an `await expect(...).rejects` could observe it.
		const rejected = sendVideoOnce(client, chunkAt(1)).then(
			() => false,
			() => true,
		);
		await vi.advanceTimersByTimeAsync(SCREEN_WRITE_TIMEOUT_MS - 1);
		expect(wt.writer.abort).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(1);
		expect(await rejected).toBe(true);
		expect(wt.writer.abort).toHaveBeenCalledTimes(1);
		expect(onStreamReset).toHaveBeenCalledTimes(1);
		expect(g.__wiredVideoCounters).toEqual({
			"screen.sendReset.hi.timeout": 1,
		});

		wt.hang = false;
		await sendVideoOnce(client, chunkAt(2));
		expect(wt.createUnidirectionalStream).toHaveBeenCalledTimes(2);
		// The reopened stream starts over with a SUBGROUP_HEADER, not a bare Object.
		const last = wt.writes[wt.writes.length - 1];
		expect(decodeSubgroupHeader(last).header.trackAlias).toBe(
			ownScreenTrackAlias("user1"),
		);
	});

	it("times out a createUnidirectionalStream that never resolves, without a writer to abort", async () => {
		vi.useFakeTimers();
		const wt = fakeWebTransport();
		wt.createUnidirectionalStream.mockImplementation(
			() => new Promise(() => {}),
		);
		const onStreamReset = vi.fn();
		const client = new MoqtScreenClient(fakeChatClient(wt), {
			onScreenFrame: vi.fn(),
			onStreamReset,
		});
		await client.publishScreenTrack();
		const rejected = sendVideoOnce(client, chunkAt(0)).then(
			() => false,
			() => true,
		);
		await vi.advanceTimersByTimeAsync(SCREEN_WRITE_TIMEOUT_MS);
		expect(await rejected).toBe(true);
		expect(wt.writer.abort).not.toHaveBeenCalled();
		expect(onStreamReset).toHaveBeenCalledTimes(1);
	});
});

describe("MoqtScreenClient.sendVideoFrame write failure", () => {
	it("counts a failed (not hung) write apart from a timeout", async () => {
		g.__wiredVideoCounters = {};
		try {
			const wt = fakeWebTransport();
			const client = new MoqtScreenClient(fakeChatClient(wt), {
				onScreenFrame: vi.fn(),
			});
			await client.publishScreenTrack();
			wt.writer.write.mockImplementationOnce(() =>
				Promise.reject(new Error("stream aborted")),
			);
			await expect(sendVideoOnce(client, chunkAt(0))).rejects.toThrow();
			expect(g.__wiredVideoCounters).toEqual({
				"screen.sendReset.hi.error": 1,
			});
		} finally {
			delete g.__wiredVideoCounters;
		}
	});
});

// The uni-stream credit is used up: Chrome rejects createUnidirectionalStream
// at once and queues a STREAMS_BLOCKED per call (rejoin-video-debug-report.md).
describe("MoqtScreenClient.sendVideoFrame stream-creation backoff", () => {
	afterEach(() => {
		vi.useRealTimers();
		delete g.__wiredVideoCounters;
	});

	const key = (seq: number) => ({ ...chunkAt(seq), keyframe: true });
	// Sends one chunk; resolves to whether it was rejected.
	const rejects = (p: Promise<void>) =>
		p.then(
			() => false,
			() => true,
		);

	function blockedClient() {
		const wt = fakeWebTransport();
		wt.createUnidirectionalStream.mockImplementation(() =>
			Promise.reject(new Error("NetworkError: Failed to create send stream.")),
		);
		const onStreamReset = vi.fn();
		const onNewGroupRequest = vi.fn();
		const client = new MoqtScreenClient(fakeChatClient(wt), {
			onScreenFrame: vi.fn(),
			onStreamReset,
			onNewGroupRequest,
		});
		return { wt, client, onStreamReset, onNewGroupRequest };
	}

	it("N keyframes over T ms try at most ceil(T / backoff) + 1 streams and never reset", async () => {
		vi.useFakeTimers();
		const { wt, client, onStreamReset } = blockedClient();
		await client.publishScreenTrack();
		const T = 2000;
		let failures = 0;
		for (let t = 0; t < T; t += 20) {
			if (await rejects(sendVideoOnce(client, key(t)))) failures++;
			await vi.advanceTimersByTimeAsync(20);
		}
		const bound = Math.ceil(T / SCREEN_CREATE_BACKOFF_MS) + 1;
		expect(wt.createUnidirectionalStream.mock.calls.length).toBeLessThanOrEqual(
			bound,
		);
		expect(wt.createUnidirectionalStream.mock.calls.length).toBeGreaterThan(1);
		// Every blocked chunk rejects (most without a create attempt): the
		// send gate sees congestion per chunk, as before the backoff.
		expect(failures).toBe(T / 20);
		expect(onStreamReset).not.toHaveBeenCalled();
	});

	it("a blocked period cuts the bitrate once per hold window, as per-chunk errors did", async () => {
		vi.useFakeTimers();
		const { client } = blockedClient();
		await client.publishScreenTrack();
		let rate = bitrateInit(1_000_000, 100_000);
		let cuts = 0;
		for (let t = 0; t < 3000; t += 20) {
			if (await rejects(sendVideoOnce(client, key(t)))) {
				const next = bitrateCongested(rate, performance.now());
				if (next.target !== rate.target) cuts++;
				rate = next;
			}
			await vi.advanceTimersByTimeAsync(20);
		}
		expect(cuts).toBe(Math.ceil(3000 / BITRATE_HOLD_MS));
	});

	it("counts a creation failure as 'blocked'; the chunks rejected in the backoff are not counted", async () => {
		vi.useFakeTimers();
		g.__wiredVideoCounters = {};
		const { client } = blockedClient();
		await client.publishScreenTrack();
		expect(await rejects(sendVideoOnce(client, key(0)))).toBe(true);
		expect(await rejects(sendVideoOnce(client, key(1)))).toBe(true);
		expect(g.__wiredVideoCounters).toEqual({
			"screen.sendReset.hi.blocked": 1,
		});
	});

	it("past the backoff mid-Group, asks for the keyframe once per blocked episode", async () => {
		vi.useFakeTimers();
		const { client, onStreamReset } = blockedClient();
		await client.publishScreenTrack();
		await rejects(sendVideoOnce(client, key(0)));
		await vi.advanceTimersByTimeAsync(SCREEN_CREATE_BACKOFF_MS);
		await rejects(sendVideoOnce(client, chunkAt(1)));
		await rejects(sendVideoOnce(client, chunkAt(2)));
		expect(onStreamReset).toHaveBeenCalledTimes(1);
		await rejects(sendVideoOnce(client, key(3))); // tries, blocked again
		await vi.advanceTimersByTimeAsync(SCREEN_CREATE_BACKOFF_MS);
		await rejects(sendVideoOnce(client, chunkAt(4)));
		expect(onStreamReset).toHaveBeenCalledTimes(2);
	});

	it("resumes after the backoff at the next keyframe, not on a delta", async () => {
		vi.useFakeTimers();
		const { wt, client, onStreamReset } = blockedClient();
		await client.publishScreenTrack();
		expect(await rejects(sendVideoOnce(client, key(0)))).toBe(true);
		wt.createUnidirectionalStream.mockImplementation(async () => ({
			getWriter: () => wt.writer,
		}));
		// inside the backoff: dropped
		expect(await rejects(sendVideoOnce(client, key(1)))).toBe(true);
		await vi.advanceTimersByTimeAsync(SCREEN_CREATE_BACKOFF_MS);
		// a delta cannot open a stream; it asks for the keyframe instead
		expect(await rejects(sendVideoOnce(client, chunkAt(2)))).toBe(true);
		expect(onStreamReset).toHaveBeenCalledTimes(1);
		expect(wt.createUnidirectionalStream).toHaveBeenCalledTimes(1);
		expect(wt.writes).toEqual([]);

		await sendVideoOnce(client, key(3));
		await sendVideoOnce(client, chunkAt(4));
		expect(wt.createUnidirectionalStream).toHaveBeenCalledTimes(2);
		const wire = concatBytes(wt.writes);
		const { len } = decodeSubgroupHeader(wire);
		const { object } = decodeSubgroupObject(wire, len, false, 0n, true);
		expect(decodeScreenObjectMessage(object.payload).chunk.seq).toBe(3);
		expect(wt.writer.write).toHaveBeenCalledTimes(2);
		expect(onStreamReset).toHaveBeenCalledTimes(1);
	});

	it("the backoff does not follow a wall clock that is set back", async () => {
		vi.useFakeTimers();
		const { wt, client } = blockedClient();
		await client.publishScreenTrack();
		await rejects(sendVideoOnce(client, key(0)));
		vi.setSystemTime(Date.now() - 3_600_000);
		await vi.advanceTimersByTimeAsync(SCREEN_CREATE_BACKOFF_MS);
		await rejects(sendVideoOnce(client, key(1)));
		expect(wt.createUnidirectionalStream).toHaveBeenCalledTimes(2);
	});

	it("with caller Groups: drops the failed Group's rest and opens the next Group after the backoff", async () => {
		vi.useFakeTimers();
		const { wt, client, onStreamReset, onNewGroupRequest } = blockedClient();
		await client.publishScreenTrack();
		expect(await rejects(sendVideoOnce(client, key(0), { group: 5n }))).toBe(
			true,
		);
		wt.createUnidirectionalStream.mockImplementation(async () => ({
			getWriter: () => wt.writer,
		}));
		expect(onNewGroupRequest).not.toHaveBeenCalled(); // not within the backoff
		await vi.advanceTimersByTimeAsync(SCREEN_CREATE_BACKOFF_MS);
		for (const seq of [1, 2])
			expect(
				await rejects(sendVideoOnce(client, chunkAt(seq), { group: 5n })),
			).toBe(true);
		// The next Group may be 2 s away: one rate-limited request per episode.
		expect(onNewGroupRequest).toHaveBeenCalledTimes(1);
		expect(onStreamReset).not.toHaveBeenCalled();
		expect(wt.createUnidirectionalStream).toHaveBeenCalledTimes(1);
		await sendVideoOnce(client, key(2), { group: 6n });
		expect(wt.createUnidirectionalStream).toHaveBeenCalledTimes(2);
		expect(decodeSubgroupHeader(wt.writes[0]).header.groupId).toBe(6n);
	});

	it("a failed write on an open stream still resets (keyframe request)", async () => {
		const wt = fakeWebTransport();
		const onStreamReset = vi.fn();
		const client = new MoqtScreenClient(fakeChatClient(wt), {
			onScreenFrame: vi.fn(),
			onStreamReset,
		});
		await client.publishScreenTrack();
		await sendVideoOnce(client, key(0));
		wt.writer.write.mockImplementationOnce(() =>
			Promise.reject(new Error("stream aborted")),
		);
		expect(await rejects(sendVideoOnce(client, chunkAt(1)))).toBe(true);
		expect(onStreamReset).toHaveBeenCalledTimes(1);
		// No backoff: the next chunk opens a stream at once.
		await sendVideoOnce(client, key(2));
		expect(wt.createUnidirectionalStream).toHaveBeenCalledTimes(2);
	});
});

describe("MoqtScreenClient publish gate", () => {
	it("sends no hi chunk before its PUBLISH succeeded (no stream budget on an unpublished alias)", async () => {
		const wt = fakeWebTransport();
		const client = new MoqtScreenClient(fakeChatClient(wt), {
			onScreenFrame: vi.fn(),
		});
		await sendVideoOnce(client, { ...chunkAt(0), keyframe: true });
		expect(wt.createUnidirectionalStream).not.toHaveBeenCalled();
		await client.publishScreenTrack();
		await sendVideoOnce(client, { ...chunkAt(1), keyframe: true });
		expect(wt.createUnidirectionalStream).toHaveBeenCalledTimes(1);
	});

	it("hands on a viewer's request past the current Group, on either variant, and no other", async () => {
		const onNewGroupRequest = vi.fn();
		const chat = Object.assign(fakeChatClient(fakeWebTransport()), {
			trackSwitching: true,
		});
		const client = new MoqtScreenClient(chat, {
			onScreenFrame: vi.fn(),
			onNewGroupRequest,
		});
		await client.publishScreenTrack();
		const [hi, lo] = vi.mocked(chat.publishTrack).mock.calls.map((c) => c[2]);
		const current = client.allocateGroup();
		hi?.(current);
		lo?.(current);
		expect(onNewGroupRequest).not.toHaveBeenCalled();
		hi?.(current + 1n);
		lo?.(0n);
		expect(onNewGroupRequest).toHaveBeenCalledTimes(2);
	});

	it("a refused hi PUBLISH rejects publishScreenTrack and announces nothing", async () => {
		const wt = fakeWebTransport();
		const chat = fakeChatClient(wt);
		vi.mocked(chat.publishTrack).mockResolvedValueOnce(false);
		const client = new MoqtScreenClient(chat, { onScreenFrame: vi.fn() });
		await expect(client.publishScreenTrack()).rejects.toThrow();
		expect(chat.publishNamespace).not.toHaveBeenCalled();
		await sendVideoOnce(client, { ...chunkAt(0), keyframe: true });
		expect(wt.createUnidirectionalStream).not.toHaveBeenCalled();
	});
});

describe("MoqtScreenClient.handleIncomingStream", () => {
	it("routes a second stream from the same sender to the same onScreenFrame", () => {
		const wt = fakeWebTransport();
		const onScreenFrame = vi.fn();
		const client = new MoqtScreenClient(fakeChatClient(wt), { onScreenFrame });
		const header = {
			trackAlias: ownScreenTrackAlias("user2"),
			groupId: 0n,
			flags: { properties: false },
		};
		const object = (seq: number) => {
			const body = encodeScreenObjectMessage(chunkAt(seq));
			return concatBytes([
				encodeVarint(0n),
				encodeVarint(BigInt(body.length)),
				body,
			]);
		};
		const doneReader = {
			read: vi.fn(async () => ({ value: undefined, done: true })),
			cancel: vi.fn(),
		};
		client.handleIncomingStream(
			header as never,
			object(0),
			doneReader as never,
		);
		client.handleIncomingStream(
			header as never,
			object(1),
			doneReader as never,
		);
		expect(onScreenFrame.mock.calls.map((c) => [c[0], c[1].seq])).toEqual([
			["user2", 0],
			["user2", 1],
		]);
	});

	// user2's screen stream whose SUBGROUP_HEADER has the PROPERTIES bit:
	// one Object (delta 0) with the given Properties (hex, Length first),
	// read to FIN.
	async function receive(props: string, cut = 0, more = false) {
		const wt = fakeWebTransport();
		const chat = fakeChatClient(wt);
		const onScreenFrame = vi.fn();
		const client = new MoqtScreenClient(chat, { onScreenFrame });
		const body = encodeScreenObjectMessage(chunkAt(3));
		const object = concatBytes([
			hexToBytes(`00${props}`),
			encodeVarint(BigInt(body.length)),
			body,
		]);
		const first = object.slice(0, cut || undefined);
		const reads = more
			? [{ value: object.slice(first.length), done: false }]
			: [];
		client.handleIncomingStream(
			{
				trackAlias: ownScreenTrackAlias("user2"),
				groupId: 0n,
				flags: { properties: true },
			} as never,
			first,
			{
				read: async () => reads.shift() ?? { done: true },
				cancel: vi.fn(),
			} as never,
		);
		await new Promise((r) => setTimeout(r, 0));
		return { wt, chat, onScreenFrame, object: first };
	}

	it("decodes past the Object Properties the header announces", async () => {
		const { onScreenFrame } = await receive("020207");
		expect(onScreenFrame.mock.calls.map((c) => c[1].seq)).toEqual([3]);
	});

	it("a Mandatory Track Property is a Malformed Track of user2/screen (3.7)", async () => {
		const { onScreenFrame, chat } = await receive("04c0400001");
		expect(onScreenFrame).not.toHaveBeenCalled();
		expect(chat.dataStreamFailed).toHaveBeenCalledWith(
			"user2/screen",
			expect.any(MoqtMalformedTrackError),
		);
	});

	it("counts a stream the hub reset by its stream error code", async () => {
		g.__wiredVideoCounters = {};
		try {
			const client = new MoqtScreenClient(
				fakeChatClient(fakeWebTransport()),
				{ onScreenFrame: vi.fn() },
				CAMERA_TRACK,
			);
			client.handleIncomingStream(
				{
					trackAlias: ownCameraTrackAlias("user2"),
					groupId: 0n,
					flags: { properties: false },
				} as never,
				new Uint8Array(0),
				{
					read: async () => {
						throw Object.assign(new Error("reset"), { streamErrorCode: 2 });
					},
					cancel: vi.fn(),
				} as never,
			);
			await new Promise((r) => setTimeout(r, 0));
			expect(g.__wiredVideoCounters).toEqual({ "camera.recvReset.2": 1 });
		} finally {
			delete g.__wiredVideoCounters;
		}
	});

	it("an Object split across reads is decoded once whole", async () => {
		const { onScreenFrame, chat } = await receive("020207", 5, true);
		expect(onScreenFrame).toHaveBeenCalledTimes(1);
		expect(chat.dataStreamEnded).toHaveBeenCalledWith(
			expect.anything(),
			new Uint8Array(0),
		);
	});

	it("a FIN inside an Object hands the rest to dataStreamEnded", async () => {
		const { onScreenFrame, chat, wt, object } = await receive("020207", 5);
		expect(onScreenFrame).not.toHaveBeenCalled();
		expect(chat.dataStreamEnded).toHaveBeenCalledWith(wt.webTransport, object);
	});

	it("cancels the reader for a track alias outside the screen range", () => {
		const wt = fakeWebTransport();
		const client = new MoqtScreenClient(fakeChatClient(wt), {
			onScreenFrame: vi.fn(),
		});
		const cancel = vi.fn(async () => {});
		const reader = {
			cancel,
			read: vi.fn(),
		} as unknown as ReadableStreamDefaultReader<Uint8Array>;
		client.handleIncomingStream(
			{ trackAlias: 0n, groupId: 0n, flags: { properties: false } } as never,
			new Uint8Array(),
			reader,
		);
		expect(cancel).toHaveBeenCalledTimes(1);
	});
});

describe("MoqtScreenClient Groups and discovery", () => {
	it("each keyframe starts a new Group on a fresh stream; the old one is FINed", async () => {
		const wt = fakeWebTransport();
		const client = new MoqtScreenClient(fakeChatClient(wt), {
			onScreenFrame: vi.fn(),
		});
		await client.publishScreenTrack();

		await sendVideoOnce(client, { ...chunkAt(0), keyframe: true });
		await sendVideoOnce(client, chunkAt(1));
		await sendVideoOnce(client, { ...chunkAt(2), keyframe: true });

		expect(wt.createUnidirectionalStream).toHaveBeenCalledTimes(2);
		expect(wt.writer.close).toHaveBeenCalledTimes(1);
		const groups = wt.writes
			.filter((w) => w[0] === 0x50)
			.map((w) => decodeSubgroupHeader(w).header.groupId);
		expect(groups).toEqual([groups[0], groups[0] + 1n]);
	});

	it("publishScreenTrack PUBLISHes once per session but announces <id>/screen on every share; close() withdraws it", async () => {
		const wt = fakeWebTransport();
		const chat = fakeChatClient(wt);
		const cancel = vi.fn();
		(chat as unknown as { publishNamespace: unknown }).publishNamespace = vi.fn(
			async () => ({ cancel }),
		);
		const client = new MoqtScreenClient(chat, { onScreenFrame: vi.fn() });

		await client.publishScreenTrack();
		client.close();
		await client.publishScreenTrack();

		expect(chat.publishTrack).toHaveBeenCalledTimes(1);
		expect(
			(chat as unknown as { publishNamespace: ReturnType<typeof vi.fn> })
				.publishNamespace.mock.calls,
		).toEqual([[["user1", "screen"]], [["user1", "screen"]]]);
		expect(cancel).toHaveBeenCalledTimes(1);
	});

	it("a re-share announced while already subscribed holds nothing back (no fetch will end it)", async () => {
		const wt = fakeWebTransport();
		const chat = fakeChatClient(wt);
		(chat.subscribeTrack as ReturnType<typeof vi.fn>).mockResolvedValue(false); // label already subscribed
		const onScreenFrame = vi.fn();
		const client = new MoqtScreenClient(chat, { onScreenFrame });

		await client.subscribeToScreenTrack("user2");
		const body = encodeScreenObjectMessage({ ...chunkAt(0), keyframe: true });
		const live = concatBytes([
			encodeVarint(0n),
			encodeVarint(BigInt(body.length)),
			body,
		]);
		const doneReader = {
			read: vi.fn(async () => ({ value: undefined, done: true })),
			cancel: vi.fn(),
		};
		const header = {
			trackAlias: ownScreenTrackAlias("user2"),
			groupId: 0n,
			flags: { properties: false },
		};
		client.handleIncomingStream(header as never, live, doneReader as never);
		await Promise.resolve();

		expect(onScreenFrame).toHaveBeenCalledTimes(1);
	});

	it("subscribe joins from the current keyframe Group: fetched chunks first, live ones held until the fetch ends", async () => {
		const wt = fakeWebTransport();
		const chat = fakeChatClient(wt);
		const onScreenFrame = vi.fn();
		const client = new MoqtScreenClient(chat, { onScreenFrame });

		await client.subscribeToScreenTrack("user2");
		const [, label, history] = (chat.subscribeTrack as ReturnType<typeof vi.fn>)
			.mock.calls[0];
		expect(label).toBe("user2/screen");
		expect(history.joiningStart).toBe(0n);

		// A live chunk overtakes the fetch...
		const body = encodeScreenObjectMessage(chunkAt(2));
		const live = concatBytes([
			encodeVarint(0n),
			encodeVarint(BigInt(body.length)),
			body,
		]);
		const doneReader = {
			read: vi.fn(async () => ({ value: undefined, done: true })),
			cancel: vi.fn(),
		};
		const header = {
			trackAlias: ownScreenTrackAlias("user2"),
			groupId: 4n,
			flags: { properties: false },
		};
		client.handleIncomingStream(header as never, live, doneReader as never);
		await Promise.resolve();
		expect(onScreenFrame).not.toHaveBeenCalled();

		// ...but is delivered after the keyframe Group's fetched chunks.
		history.onObject({
			group: 4n,
			object: 0n,
			payload: encodeScreenObjectMessage({ ...chunkAt(0), keyframe: true }),
		});
		history.onObject({
			group: 4n,
			object: 1n,
			payload: encodeScreenObjectMessage(chunkAt(1)),
		});
		history.onDone();
		expect(onScreenFrame.mock.calls.map((c) => [c[0], c[1].seq])).toEqual([
			["user2", 0],
			["user2", 1],
			["user2", 2],
		]);
	});
});

describe("MoqtScreenClient joining in the middle of a Group", () => {
	beforeEach(() => vi.useFakeTimers());
	afterEach(() => vi.useRealTimers());

	// user2's share, watched at `quality`; its histories hold Group 4's
	// keyframe, or nothing without `shared`.
	async function join(quality: ScreenQuality, shared = true) {
		const subscribeTrack = vi.fn<MoqtChatClient["subscribeTrack"]>(
			async () => true,
		);
		const requestNewGroup = vi.fn();
		const chat = {
			...fakeChatClient(fakeWebTransport()),
			trackSwitching: true,
			sstsAlgorithm: 0xff01n,
			isSubscribed: () => true,
			unsubscribe: vi.fn(),
			subscribeTrack,
			requestNewGroup,
		} as unknown as MoqtChatClient;
		const onScreenFrame = vi.fn();
		const client = new MoqtScreenClient(chat, { onScreenFrame });
		await client.setScreenQuality("user2", quality);
		if (quality === "auto") await client.subscribeToScreenTrack("user2");
		const payload = encodeScreenObjectMessage({
			...chunkAt(0),
			keyframe: true,
		});
		for (const [, , history] of subscribeTrack.mock.calls) {
			if (shared) history?.onObject({ group: 4n, object: 0n, payload });
			history?.onDone?.();
		}
		/** A Group stream of one Object that stays open. */
		const live = (
			variant: ScreenVariant,
			groupId: bigint,
			seq: number,
			keyframe = false,
		) => {
			const body = encodeScreenObjectMessage({ ...chunkAt(seq), keyframe });
			client.handleIncomingStream(
				{
					trackAlias: screenVariantAlias("user2", variant),
					groupId,
					flags: { properties: false },
				} as never,
				concatBytes([
					encodeVarint(0n),
					encodeVarint(BigInt(body.length)),
					body,
				]),
				{ read: () => new Promise(() => {}) } as never,
			);
		};
		return { live, requestNewGroup, onScreenFrame };
	}

	it.each([
		["nothing", false],
		["only the other variant's deltas", true],
	])("Auto: both histories, then %s: asks for one Group", async (_, other) => {
		const { live, requestNewGroup, onScreenFrame } = await join("auto");
		if (other) live("lo", 4n, 1);
		expect(onScreenFrame).toHaveBeenCalledTimes(1);
		await vi.advanceTimersByTimeAsync(0);
		live("hi", 5n, 2, true);
		await vi.advanceTimersByTimeAsync(9000);
		expect(requestNewGroup.mock.calls).toEqual([["user2/screen", 5n]]);
		expect(onScreenFrame).toHaveBeenCalledTimes(2);
	});

	it("a pinned variant whose Group goes on, or Auto with nothing shared yet, asks for none", async () => {
		const low = await join("low");
		low.live("lo", 4n, 1);
		const idle = await join("auto", false);
		await vi.advanceTimersByTimeAsync(9000);
		expect(low.onScreenFrame).toHaveBeenCalledTimes(2);
		expect(low.requestNewGroup).not.toHaveBeenCalled();
		expect(idle.requestNewGroup).not.toHaveBeenCalled();
	});
});

describe("isCameraTrackAlias", () => {
	it("is true only for [18, 22)", () => {
		expect(CAMERA_ALIAS_OFFSET).toBe(18n);
		expect(isCameraTrackAlias(17n)).toBe(false);
		expect(isCameraTrackAlias(18n)).toBe(true);
		expect(isCameraTrackAlias(21n)).toBe(true);
		expect(isCameraTrackAlias(22n)).toBe(false);
	});

	it("ownCameraTrackAlias is 18 + the participant's index", () => {
		expect(CANDIDATE_PARTICIPANT_IDS.map(ownCameraTrackAlias)).toEqual([
			18n,
			19n,
			20n,
			21n,
		]);
	});
});

describe("MoqtScreenClient with CAMERA_TRACK", () => {
	const cameraClient = (
		chat: MoqtChatClient,
		onScreenFrame = vi.fn(),
	): MoqtScreenClient =>
		new MoqtScreenClient(chat, { onScreenFrame }, CAMERA_TRACK);
	const liveObject = (seq: number) => {
		const body = encodeScreenObjectMessage({ ...chunkAt(seq), keyframe: true });
		return concatBytes([
			encodeVarint(0n),
			encodeVarint(BigInt(body.length)),
			body,
		]);
	};

	it("publishes <id>/camera at the camera alias, announces [id, camera], and never a lo variant", async () => {
		const wt = fakeWebTransport();
		const chat = fakeChatClient(wt);
		(chat as unknown as { trackSwitching: boolean }).trackSwitching = true;
		const client = cameraClient(chat);

		await client.publishScreenTrack();
		await sendVideoOnce(client, { ...chunkAt(0), keyframe: true });

		expect(client.variantsEnabled).toBe(false);
		expect(
			(chat.publishTrack as ReturnType<typeof vi.fn>).mock.calls.map(
				([name, alias]) => [new TextDecoder().decode(name), alias],
			),
		).toEqual([["user1/camera", ownCameraTrackAlias("user1")]]);
		expect(chat.publishNamespace).toHaveBeenCalledWith(["user1", "camera"]);
		expect(decodeSubgroupHeader(wt.writes[0]).header.trackAlias).toBe(
			ownCameraTrackAlias("user1"),
		);
	});

	it("subscribes <peer>/camera", async () => {
		const wt = fakeWebTransport();
		const chat = fakeChatClient(wt);
		await cameraClient(chat).subscribeToScreenTrack("user2");
		const [name, label] = (chat.subscribeTrack as ReturnType<typeof vi.fn>).mock
			.calls[0];
		expect(new TextDecoder().decode(name)).toBe("user2/camera");
		expect(label).toBe("user2/camera");
	});

	it("subscribe joins <peer>/camera from the current keyframe Group, like the screen", async () => {
		const chat = fakeChatClient(fakeWebTransport());
		const onScreenFrame = vi.fn();
		const client = cameraClient(chat, onScreenFrame);

		await client.subscribeToScreenTrack("user2");
		const [, label, history] = (chat.subscribeTrack as ReturnType<typeof vi.fn>)
			.mock.calls[0];
		expect(label).toBe("user2/camera");
		expect(history.joiningStart).toBe(0n);

		const body = encodeScreenObjectMessage(chunkAt(2));
		const live = concatBytes([
			encodeVarint(0n),
			encodeVarint(BigInt(body.length)),
			body,
		]);
		client.handleIncomingStream(
			{
				trackAlias: ownCameraTrackAlias("user2"),
				groupId: 4n,
				flags: { properties: false },
			} as never,
			live,
			{
				read: vi.fn(async () => ({ value: undefined, done: true })),
				cancel: vi.fn(),
			} as never,
		);
		await Promise.resolve();
		expect(onScreenFrame).not.toHaveBeenCalled();

		history.onObject({
			group: 4n,
			object: 0n,
			payload: encodeScreenObjectMessage({ ...chunkAt(0), keyframe: true }),
		});
		history.onObject({
			group: 4n,
			object: 1n,
			payload: encodeScreenObjectMessage(chunkAt(1)),
		});
		history.onDone();
		expect(onScreenFrame.mock.calls.map((c) => [c[0], c[1].seq])).toEqual([
			["user2", 0],
			["user2", 1],
			["user2", 2],
		]);
	});

	it("routes a camera-alias stream to onScreenFrame and cancels a screen-alias one", () => {
		const onScreenFrame = vi.fn();
		const client = cameraClient(
			fakeChatClient(fakeWebTransport()),
			onScreenFrame,
		);
		const reader = () => ({
			read: vi.fn(async () => ({ value: undefined, done: true })),
			cancel: vi.fn(async () => {}),
		});
		const screen = reader();
		client.handleIncomingStream(
			{
				trackAlias: ownScreenTrackAlias("user2"),
				groupId: 0n,
				flags: { properties: false },
			} as never,
			liveObject(0),
			screen as never,
		);
		client.handleIncomingStream(
			{
				trackAlias: ownCameraTrackAlias("user2"),
				groupId: 0n,
				flags: { properties: false },
			} as never,
			liveObject(1),
			reader() as never,
		);
		expect(screen.cancel).toHaveBeenCalledTimes(1);
		expect(onScreenFrame.mock.calls.map((c) => [c[0], c[1].seq, c[2]])).toEqual(
			[["user2", 1, "hi"]],
		);
	});

	it("a screen client cancels a camera-alias stream", () => {
		const onScreenFrame = vi.fn();
		const client = new MoqtScreenClient(fakeChatClient(fakeWebTransport()), {
			onScreenFrame,
		});
		const cancel = vi.fn(async () => {});
		client.handleIncomingStream(
			{
				trackAlias: ownCameraTrackAlias("user2"),
				groupId: 0n,
				flags: { properties: false },
			} as never,
			liveObject(0),
			{ cancel, read: vi.fn() } as never,
		);
		expect(cancel).toHaveBeenCalledTimes(1);
		expect(onScreenFrame).not.toHaveBeenCalled();
	});
});

// A transport switch (transportSwitch.ts): both sessions deliver the same
// chunks for a while, and the shares move to the new session.
describe("MoqtScreenClient across a transport switch", () => {
	const header = {
		trackAlias: ownScreenTrackAlias("user2"),
		groupId: 4n,
		flags: { properties: false },
	};
	const object = (seq: number) => {
		const body = encodeScreenObjectMessage(chunkAt(seq));
		return concatBytes([
			encodeVarint(0n),
			encodeVarint(BigInt(body.length)),
			body,
		]);
	};
	const receive = (client: MoqtScreenClient, seq: number) =>
		client.handleIncomingStream(header as never, object(seq), {
			read: vi.fn(async () => ({ value: undefined, done: true })),
			cancel: vi.fn(),
		} as never);

	it("a chunk that arrives over both sessions is decoded once", () => {
		const onScreenFrame = vi.fn();
		const client = new MoqtScreenClient(fakeChatClient(fakeWebTransport()), {
			onScreenFrame,
		});
		receive(client, 0);
		receive(client, 0);
		receive(client, 1);
		expect(onScreenFrame.mock.calls.map((c) => c[1].seq)).toEqual([0, 1]);
	});

	it("a participant forgotten (left) starts over: the same chunk is new", () => {
		const onScreenFrame = vi.fn();
		const client = new MoqtScreenClient(fakeChatClient(fakeWebTransport()), {
			onScreenFrame,
		});
		receive(client, 0);
		client.forgetParticipant("user2");
		receive(client, 0);
		expect(onScreenFrame).toHaveBeenCalledTimes(2);
	});

	it("rebind FINs the old streams and PUBLISHes again on the new session", async () => {
		const wt1 = fakeWebTransport();
		const client = new MoqtScreenClient(fakeChatClient(wt1), {
			onScreenFrame: vi.fn(),
		});
		await client.publishScreenTrack();
		await sendVideoOnce(client, { ...chunkAt(0), keyframe: true });
		const wt2 = fakeWebTransport();
		const chat2 = fakeChatClient(wt2);
		client.rebind(chat2);
		await client.publishScreenTrack();
		await sendVideoOnce(client, { ...chunkAt(1), keyframe: true });
		expect(wt1.writer.close).toHaveBeenCalledOnce();
		expect(chat2.publishTrack).toHaveBeenCalledOnce();
		expect(wt2.createUnidirectionalStream).toHaveBeenCalledOnce();
	});

	// The old session's close withdraws it, after the new one announced:
	// a cancel first would end <id>/screen for peers (NAMESPACE_DONE).
	it("rebind leaves the old session's announcement to that session's close", async () => {
		const cancel = vi.fn();
		const chat1 = fakeChatClient(fakeWebTransport());
		(chat1 as { publishNamespace: unknown }).publishNamespace = vi.fn(
			async () => ({ cancel }),
		);
		const client = new MoqtScreenClient(chat1, { onScreenFrame: vi.fn() });
		await client.publishScreenTrack();
		client.rebind(fakeChatClient(fakeWebTransport()));
		await client.publishScreenTrack();
		client.close();
		expect(cancel).not.toHaveBeenCalled();
	});
});
