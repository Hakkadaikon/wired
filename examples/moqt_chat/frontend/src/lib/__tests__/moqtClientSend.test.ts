// sendMessage's progress reporting and stream-failure handling, apart from
// moqtClient.test.ts only because that file sits at the Halstead file cap.

import { afterEach, describe, expect, it, vi } from "vitest";
import {
	decodeTextPartMessage,
	encodeAttachmentChunkMessage,
	MAX_ATTACHMENT_CHUNK_BYTES,
	splitAttachmentIntoChunks,
} from "../moqtAttachmentWire";
import { ATTACHMENT_WRITE_BATCH_CHUNKS, MoqtChatClient } from "../moqtClient";
import {
	concatBytes,
	decodeSubgroupHeader,
	decodeSubgroupObject,
	encodeVarint,
} from "../moqtWire";
import { NOT_CONNECTED, SendFailedError } from "../sendErrors";
import { FakeWebTransport, stubWebTransport } from "./fakeWebTransport";

describe("MoqtChatClient.sendMessage progress and stream failure", () => {
	afterEach(() => {
		vi.unstubAllGlobals();
		vi.useRealTimers();
	});

	async function connectedFake() {
		vi.useFakeTimers();
		const fake = new FakeWebTransport();
		stubWebTransport(() => fake);
		const client = new MoqtChatClient("user1", "room1", {
			onStatusChange: () => {},
			onMessage: () => {},
		});
		const connected = client.connect("https://hub.example/", []);
		fake.resolveReady();
		await connected;
		// fake.uniStreams[0] is the control stream; sends start at [1].
		return { fake, client };
	}

	const CHUNK = MAX_ATTACHMENT_CHUNK_BYTES;
	const BATCH = ATTACHMENT_WRITE_BATCH_CHUNKS;
	const att = (bytes: Uint8Array, mimeType = "image/png") => ({
		bytes,
		mimeType,
	});
	const fillData = (n: number) => new Uint8Array(n).map((_, i) => i % 251);

	// The old single-buffer construction of an attachment stream's bytes
	// after its SUBGROUP_HEADER: every chunk framed as its own Object.
	function singleBufferObjects(
		messageId: number,
		attachmentIdx: number,
		mimeType: string,
		data: Uint8Array,
	): Uint8Array {
		return concatBytes(
			splitAttachmentIntoChunks(messageId, attachmentIdx, mimeType, data).map(
				(chunk) => {
					const body = encodeAttachmentChunkMessage(chunk);
					return concatBytes([
						encodeVarint(0n),
						encodeVarint(BigInt(body.length)),
						body,
					]);
				},
			),
		);
	}

	// The messageId actually sent, decoded off the text-part stream.
	function sentMessageId(fake: FakeWebTransport): number {
		const wire = concatBytes(fake.uniStreams[1].written);
		const { header, len } = decodeSubgroupHeader(wire);
		const { object } = decodeSubgroupObject(
			wire,
			len,
			header.flags.properties,
			0n,
			true,
		);
		return decodeTextPartMessage(object.payload).messageId;
	}

	it("reports monotonic progress after each write, summed across attachments, ending at (total, total)", async () => {
		const { client } = await connectedFake();
		const a = fillData(BATCH * CHUNK + 100); // 5 chunks: a full batch + 1
		const b = fillData(10);
		const total = a.length + b.length;
		const calls: [number, number][] = [];
		await client.sendMessage("hi", [att(a), att(b, "video/mp4")], (s, t) =>
			calls.push([s, t]),
		);
		// One call per attachment-stream write: A header, A batch 1, A batch 2,
		// B header, B batch -- data bytes only, headers add nothing.
		expect(calls).toEqual([
			[0, total],
			[BATCH * CHUNK, total],
			[a.length, total],
			[a.length, total],
			[total, total],
		]);
	});

	it("writes 1 header + ceil(chunks/4) batches per attachment, then FINs", async () => {
		const { fake, client } = await connectedFake();
		await client.sendMessage("hi", [att(fillData(CHUNK * 9))]); // 9 chunks
		const rec = fake.uniStreams[2];
		expect(rec.written).toHaveLength(1 + Math.ceil(9 / BATCH));
		expect(rec.closed).toBe(true);
		expect(rec.abortCalls).toBe(0);
	});

	it.each([
		["one chunk", 100],
		["exactly one batch", CHUNK * BATCH],
		["4n+1 chunks", CHUNK * BATCH + 1],
		["multi-megabyte", 3 * 1024 * 1024],
	])(
		"the stream's bytes equal the single-buffer construction (%s)",
		async (_name, size) => {
			const { fake, client } = await connectedFake();
			const data = fillData(size);
			await client.sendMessage("hi", [att(data)]);
			const rec = fake.uniStreams[2];
			// The first write is exactly the SUBGROUP_HEADER.
			expect(decodeSubgroupHeader(rec.written[0]).len).toBe(
				rec.written[0].length,
			);
			const chunkCount = Math.max(1, Math.ceil(size / CHUNK));
			expect(rec.written).toHaveLength(1 + Math.ceil(chunkCount / BATCH));
			const actual = concatBytes(rec.written.slice(1));
			const expected = singleBufferObjects(
				sentMessageId(fake),
				0,
				"image/png",
				data,
			);
			expect(actual.length).toBe(expected.length);
			expect(actual.findIndex((v, i) => v !== expected[i])).toBe(-1);
		},
	);

	it("a failed write aborts with the original error, never closes, stops the message, and rejects with sent/total", async () => {
		const { fake, client } = await connectedFake();
		const a = fillData(BATCH * CHUNK + 100); // 2 batches
		const b = fillData(10);
		const calls: [number, number][] = [];
		// Writes of this message: text part, A header, A batch 1, A batch 2.
		fake.failUniWriteAt = fake.uniWriteCount + 4; // A batch 2 fails
		const failure = (await client
			.sendMessage("hi", [att(a), att(b)], (s, t) => calls.push([s, t]))
			.then(
				() => null,
				(e) => e,
			)) as SendFailedError;
		expect(failure).toBeInstanceOf(SendFailedError);
		expect(failure.sent).toBe(BATCH * CHUNK);
		expect(failure.total).toBe(a.length + b.length);
		expect(failure.cause).toBe(fake.failUniWriteError);
		const rec = fake.uniStreams[2];
		expect(rec.abortCalls).toBe(1);
		expect(rec.abortReason).toBe(fake.failUniWriteError);
		expect(rec.closed).toBe(false);
		expect(rec.written).toHaveLength(2); // header + first batch, nothing after
		expect(fake.uniStreams).toHaveLength(3); // attachment B never started
		expect(calls.at(-1)).toEqual([BATCH * CHUNK, a.length + b.length]);
	});

	it("a throwing onProgress is swallowed: the send completes and FINs", async () => {
		const { fake, client } = await connectedFake();
		await client.sendMessage("hi", [att(fillData(100))], () => {
			throw new Error("boom");
		});
		const rec = fake.uniStreams[2];
		expect(rec.closed).toBe(true);
		expect(rec.written).toHaveLength(2);
	});

	it("a text-only message never calls onProgress", async () => {
		const { fake, client } = await connectedFake();
		const onProgress = vi.fn();
		await client.sendMessage("just text", [], onProgress);
		expect(onProgress).not.toHaveBeenCalled();
		expect(fake.uniStreams[1].closed).toBe(true);
	});

	it("sendMessage without a transport rejects not connected", async () => {
		const client = new MoqtChatClient("user1", "room1", {
			onStatusChange: () => {},
			onMessage: () => {},
		});
		await expect(client.sendMessage("hi", [])).rejects.toThrow(NOT_CONNECTED);
	});

	it("after the transport closed, the next send rejects instead of returning", async () => {
		const { client } = await connectedFake();
		client.close();
		await expect(client.sendMessage("hi", [att(fillData(10))])).rejects.toThrow(
			NOT_CONNECTED,
		);
	});

	it("sendNickname while disconnected stays a silent no-op", async () => {
		const { fake, client } = await connectedFake();
		client.close();
		const before = fake.uniStreams.length;
		await expect(client.sendNickname("alice")).resolves.toBeUndefined();
		expect(fake.uniStreams).toHaveLength(before);
	});
});
