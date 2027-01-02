// sendMessage's progress reporting and stream-failure handling, and messages
// arriving on a slow link, and when announce() is done, apart from moqtClient.test.ts only because that file sits at the Halstead file cap.

import { afterEach, describe, expect, it, vi } from "vitest";
import {
	buildAttachmentSubgroupHeader,
	decodeTextPartMessage,
	encodeAttachmentChunkMessage,
	encodeTextPartMessage,
	MAX_ATTACHMENT_CHUNK_BYTES,
	splitAttachmentIntoChunks,
} from "../moqtAttachmentWire";
import { ATTACHMENT_WRITE_BATCH_CHUNKS, MoqtChatClient } from "../moqtClient";
import { sendOrderOf } from "../moqtTransport";
import {
	concatBytes,
	decodeSubgroupHeader,
	decodeSubgroupObject,
	encodeControlFrame,
	encodeNamespace,
	encodeVarint,
	utf8ToBytes,
} from "../moqtWire";
import {
	NOT_CONNECTED,
	NotConnectedError,
	SendFailedError,
} from "../sendErrors";
import {
	FakeControlReplies,
	FakeWebTransport,
	MSG_PUBLISH_NAMESPACE,
	MSG_SUBSCRIBE_NAMESPACE,
	stubWebTransport,
	subscribeTo,
} from "./fakeWebTransport";

afterEach(() => {
	vi.unstubAllGlobals();
	vi.useRealTimers();
});

async function connectedFake(onMessage: () => void = () => {}) {
	vi.useFakeTimers();
	const fake = new FakeWebTransport();
	stubWebTransport(() => fake);
	const client = new MoqtChatClient("user1", "room1", {
		onStatusChange: () => {},
		onMessage,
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

describe("MoqtChatClient.sendMessage progress and stream failure", () => {
	// The promise's rejection; a resolution fails the test.
	async function rejection(p: Promise<unknown>): Promise<unknown> {
		return await p.then(
			() => {
				throw new Error("expected a rejection, got a resolution");
			},
			(e) => e,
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

	it("the text part goes before its attachments; the control stream keeps the default order", async () => {
		const { fake, client } = await connectedFake();
		await client.sendMessage("hi", [att(fillData(10))]);
		expect(fake.uniStreams.map((s) => s.sendOrder)).toEqual([
			undefined,
			sendOrderOf("chat").sendOrder,
			sendOrderOf("attachment").sendOrder,
		]);
		// Type, user1's chat alias, Group, Publisher Priority: 16, then 192.
		expect([...fake.uniStreams[1].written[0].slice(0, 4)]).toEqual([
			0x50, 0, 0, 0x10,
		]);
		expect([...fake.uniStreams[2].written[0]]).toEqual([0x50, 0, 1, 0xc0]);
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

	it("sendMessage without a transport rejects NotConnectedError", async () => {
		const client = new MoqtChatClient("user1", "room1", {
			onStatusChange: () => {},
			onMessage: () => {},
		});
		const failure = await rejection(client.sendMessage("hi", []));
		expect(failure).toBeInstanceOf(NotConnectedError);
		expect((failure as Error).message).toBe(NOT_CONNECTED);
	});

	it("after the transport closed, the next send rejects instead of returning", async () => {
		const { client } = await connectedFake();
		client.close();
		const failure = await rejection(
			client.sendMessage("hi", [att(fillData(10))]),
		);
		expect(failure).toBeInstanceOf(NotConnectedError);
	});

	it("sendNostrEvent without a transport rejects NotConnectedError", async () => {
		const client = new MoqtChatClient("user1", "room1", {
			onStatusChange: () => {},
			onMessage: () => {},
		});
		const failure = await rejection(client.sendNostrEvent("{}"));
		expect(failure).toBeInstanceOf(NotConnectedError);
	});

	it("sendNickname while disconnected stays a silent no-op", async () => {
		const { fake, client } = await connectedFake();
		client.close();
		const before = fake.uniStreams.length;
		await expect(client.sendNickname("alice")).resolves.toBeUndefined();
		expect(fake.uniStreams).toHaveLength(before);
	});

	it("full-stream identity per attachment: header bytes + Objects equal the old construction", async () => {
		const { fake, client } = await connectedFake();
		const a = fillData(CHUNK + 5);
		const b = fillData(200);
		await client.sendMessage("hi", [att(a), att(b, "video/mp4")]);
		const text = decodeSubgroupHeader(fake.uniStreams[1].written[0]).header;
		const messageId = sentMessageId(fake);
		const sent: [number, string, Uint8Array][] = [
			[0, "image/png", a],
			[1, "video/mp4", b],
		];
		for (const [i, mime, data] of sent) {
			const expected = concatBytes([
				buildAttachmentSubgroupHeader(
					"attachment",
					text.trackAlias,
					text.groupId + 1n + BigInt(i),
				),
				singleBufferObjects(messageId, i, mime, data),
			]);
			const actual = concatBytes(fake.uniStreams[2 + i].written);
			expect(actual.length).toBe(expected.length);
			expect(actual.findIndex((v, idx) => v !== expected[idx])).toBe(-1);
		}
	});

	it("a failed header write aborts with sent = bytes before the stream", async () => {
		const { fake, client } = await connectedFake();
		fake.failUniWriteAt = fake.uniWriteCount + 2; // the text part, then the header
		const failure = (await rejection(
			client.sendMessage("hi", [att(fillData(100))]),
		)) as SendFailedError;
		expect(failure).toBeInstanceOf(SendFailedError);
		expect(failure.sent).toBe(0);
		expect(failure.total).toBe(100);
		expect(failure.cause).toBe(fake.failUniWriteError);
		const rec = fake.uniStreams[2];
		expect(rec.written).toHaveLength(0);
		expect(rec.abortCalls).toBe(1);
		expect(rec.closed).toBe(false);
	});

	it("a failure on the LAST batch reports the bytes before it", async () => {
		const { fake, client } = await connectedFake();
		const a = fillData(BATCH * CHUNK + 100); // batches: 4 chunks, then 1
		fake.failUniWriteAt = fake.uniWriteCount + 4; // header, batch 1, batch 2
		const failure = (await rejection(
			client.sendMessage("hi", [att(a)]),
		)) as SendFailedError;
		expect(failure.sent).toBe(BATCH * CHUNK);
		expect(failure.total).toBe(a.length);
		expect(fake.uniStreams[2].abortCalls).toBe(1);
		expect(fake.uniStreams[2].closed).toBe(false);
	});

	it("close() rejecting after every write is SendFailedError with sent === total, no abort", async () => {
		const { fake, client } = await connectedFake();
		fake.failUniCloseAt = fake.uniCloseCount + 2; // the text part's, then the attachment's
		const failure = (await rejection(
			client.sendMessage("hi", [att(fillData(100))]),
		)) as SendFailedError;
		expect(failure).toBeInstanceOf(SendFailedError);
		expect(failure.sent).toBe(100);
		expect(failure.total).toBe(100);
		expect(failure.cause).toBe(fake.failUniCloseError);
		expect(fake.uniStreams[2].abortCalls).toBe(0);
		expect(fake.uniStreams[2].closed).toBe(false);
	});

	it("a rejecting abort is swallowed; the original error still surfaces", async () => {
		const { fake, client } = await connectedFake();
		fake.uniAbortMode = "reject";
		fake.failUniWriteAt = fake.uniWriteCount + 2;
		const failure = (await rejection(
			client.sendMessage("hi", [att(fillData(10))]),
		)) as SendFailedError;
		expect(failure.cause).toBe(fake.failUniWriteError);
		expect(fake.uniStreams[2].abortCalls).toBe(1);
	});

	it("an abort that never settles does not hang the rejection", async () => {
		const { fake, client } = await connectedFake();
		vi.useRealTimers(); // a hang must trip the real test timeout
		fake.uniAbortMode = "pending";
		fake.failUniWriteAt = fake.uniWriteCount + 2;
		const failure = (await rejection(
			client.sendMessage("hi", [att(fillData(10))]),
		)) as SendFailedError;
		expect(failure).toBeInstanceOf(SendFailedError);
		expect(failure.cause).toBe(fake.failUniWriteError);
	});

	it("the transport closing between attachments: cause is NotConnectedError, sent is attachment 1", async () => {
		const { fake, client } = await connectedFake();
		const a = fillData(100);
		const b = fillData(50);
		const failure = (await rejection(
			client.sendMessage("hi", [att(a), att(b)], (sent) => {
				if (sent === a.length) client.close();
			}),
		)) as SendFailedError;
		expect(failure).toBeInstanceOf(SendFailedError);
		expect(failure.sent).toBe(a.length);
		expect(failure.total).toBe(150);
		expect(failure.cause).toBeInstanceOf(NotConnectedError);
		expect(fake.uniStreams).toHaveLength(3); // attachment 2's stream never opened
	});

	it("createUnidirectionalStream rejecting for an attachment stream is wrapped", async () => {
		const { fake, client } = await connectedFake();
		const orig = fake.createUnidirectionalStream;
		const openError = new Error("open failed");
		let opens = 0;
		fake.createUnidirectionalStream = (async () => {
			opens += 1;
			if (opens === 2) throw openError; // 1st = the text part, 2nd = the attachment
			return orig();
		}) as typeof fake.createUnidirectionalStream;
		const failure = (await rejection(
			client.sendMessage("hi", [att(fillData(10))]),
		)) as SendFailedError;
		expect(failure).toBeInstanceOf(SendFailedError);
		expect(failure.sent).toBe(0);
		expect(failure.cause).toBe(openError);
	});

	it("a text-part failure rejects with the raw error, not SendFailedError", async () => {
		const { fake, client } = await connectedFake();
		fake.failUniWriteAt = fake.uniWriteCount + 1;
		const failure = await rejection(
			client.sendMessage("hi", [att(fillData(10))]),
		);
		expect(failure).toBe(fake.failUniWriteError);
		expect(fake.uniStreams).toHaveLength(2); // no attachment stream opened
	});
});

describe("MoqtChatClient messages arriving on a slow link", () => {
	// user2's message 7 (text, one 3-chunk attachment) on a slow link: its
	// text, then a third of the attachment stream after each gap. Returns what
	// onMessage got, with another message arriving 1 s before the end.
	async function receiveSlowly(gapMs: number) {
		const onMessage = vi.fn();
		const { fake, client } = await connectedFake(onMessage);
		await subscribeTo(client, fake, "user2");
		const text = (messageId: number, attachments: number, s: string) => {
			const body = encodeTextPartMessage(messageId, attachments, s);
			return concatBytes([
				buildAttachmentSubgroupHeader("chat", 1n, BigInt(messageId)),
				encodeVarint(0n),
				encodeVarint(BigInt(body.length)),
				body,
			]);
		};
		const streams = fake.incomingUnidirectionalStreams;
		streams.push(text(7, 1, "slow"));
		const wire = concatBytes([
			buildAttachmentSubgroupHeader("attachment", 1n, 8n),
			singleBufferObjects(7, 0, "image/png", fillData(CHUNK * 3)),
		]);
		const slow = new FakeControlReplies();
		streams.pushStream(slow);
		const third = Math.ceil(wire.length / 3); // cuts inside an Object
		for (let at = 0; at < wire.length; at += third) {
			slow.push(wire.slice(at, at + third));
			await vi.advanceTimersByTimeAsync(gapMs);
		}
		streams.push(text(9, 0, "other"));
		await vi.advanceTimersByTimeAsync(1000);
		slow.end();
		await vi.advanceTimersByTimeAsync(0);
		return onMessage.mock.calls.map(([, s, atts]) => [s, atts[0]?.bytes]);
	}

	it("an attachment that keeps arriving is shown, however long after its text", async () => {
		expect(await receiveSlowly(20_000)).toEqual([
			["slow", fillData(CHUNK * 3)],
			["other", undefined],
		]);
	});

	it("an attachment that stops for 30s is dropped with its text", async () => {
		expect(await receiveSlowly(31_000)).toEqual([["other", undefined]]);
	});

	// A slow link into user1: text(id, n) is message id's text naming n
	// attachments; image(id) opens a live 3-chunk attachment stream of it, its
	// chunk Objects to push one by one; shown() is what onMessage got.
	async function receiving() {
		const onMessage = vi.fn();
		const { fake, client } = await connectedFake(onMessage);
		await subscribeTo(client, fake, "user2");
		const streams = fake.incomingUnidirectionalStreams;
		const object = (body: Uint8Array) =>
			concatBytes([encodeVarint(0n), encodeVarint(BigInt(body.length)), body]);
		const text = (id: number, attachments: number) =>
			streams.push(
				concatBytes([
					buildAttachmentSubgroupHeader("chat", 1n, BigInt(id)),
					object(encodeTextPartMessage(id, attachments, `m${id}`)),
				]),
			);
		const image = (id: number, idx = 0, mimeType = "image/png") => {
			const stream = new FakeControlReplies();
			const link = { reset: false };
			const reader = stream.getReader();
			const read = async () => {
				const got = await reader.read();
				if (link.reset) throw new Error("reset by the hub");
				return got;
			};
			streams.pushStream({ getReader: () => ({ ...reader, read }) });
			stream.push(buildAttachmentSubgroupHeader("attachment", 1n, 99n));
			const chunks = splitAttachmentIntoChunks(
				id,
				idx,
				mimeType,
				fillData(CHUNK * 3),
			).map((c) => object(encodeAttachmentChunkMessage(c)));
			return { stream, link, chunks };
		};
		const wait = (s: number) => vi.advanceTimersByTimeAsync(s * 1000);
		const shown = () =>
			onMessage.mock.calls.map(([, s, atts]) => `${s}:${atts.length}`);
		return { fake, client, text, image, wait, shown };
	}

	it("a message whose attachment is still arriving survives other messages' sweeps", async () => {
		const { text, image, wait, shown } = await receiving();
		text(7, 1);
		const { stream, chunks } = image(7);
		for (const [i, chunk] of chunks.entries()) {
			stream.push(chunk);
			await wait(14);
			text(20 + i, 0); // sweeps
			await wait(1);
		}
		expect(shown()).toEqual(["m20:0", "m21:0", "m7:1", "m22:0"]);
	});

	// The hub sends one sender's attachments strictly in Group order, but the
	// texts overtake them.
	it("a message whose attachment queues behind the sender's previous one is shown", async () => {
		const { text, image, wait, shown } = await receiving();
		text(7, 1);
		text(9, 1);
		const first = image(7);
		for (const chunk of first.chunks) {
			first.stream.push(chunk);
			await wait(16);
		}
		const second = image(9);
		for (const chunk of second.chunks) second.stream.push(chunk);
		await wait(0);
		expect(shown()).toEqual(["m7:1", "m9:1"]);
	});

	it("two attachments of one message on a slow link are shown together", async () => {
		const { text, image, wait, shown } = await receiving();
		text(7, 2);
		for (const idx of [0, 1]) {
			const { stream, chunks } = image(7, idx);
			for (const chunk of chunks) {
				stream.push(chunk);
				await wait(12);
			}
		}
		expect(shown()).toEqual(["m7:2"]);
	});

	it.each([
		["a repeated chunk 0", "image/png"],
		["a refused MIME type", "application/x-sh"],
	])("%s does not keep a message waiting", async (_, mimeType) => {
		const { text, image, wait, shown } = await receiving();
		text(7, 1);
		const bad = image(7, 0, mimeType);
		for (let i = 0; i < 4; i++) {
			bad.stream.push(bad.chunks[0]);
			await wait(10);
		}
		const good = image(7);
		for (const chunk of good.chunks) good.stream.push(chunk);
		await wait(0);
		expect(shown()).toEqual([]);
	});

	it("a sender's endless other attachments do not hold a message past its cap", async () => {
		const { text, image, wait, shown } = await receiving();
		text(7, 1);
		for (let id = 100; id < 105; id++) {
			const { stream, chunks } = image(id); // their texts never come
			for (const chunk of chunks) stream.push(chunk);
			await wait(10);
		}
		const { stream, chunks } = image(7);
		for (const chunk of chunks) stream.push(chunk);
		await wait(0);
		expect(shown()).toEqual([]);
	});

	it("a stream reset in the middle loses that message only", async () => {
		const { fake, text, image, wait, shown } = await receiving();
		text(7, 1);
		const cut = image(7);
		cut.stream.push(cut.chunks[0]);
		await wait(1);
		cut.link.reset = true;
		cut.stream.push(cut.chunks[1]);
		await wait(1);
		text(9, 1);
		const next = image(9);
		for (const chunk of next.chunks) next.stream.push(chunk);
		await wait(31);
		text(10, 0);
		await wait(0);
		expect(shown()).toEqual(["m9:1", "m10:0"]);
		expect(fake.closeCalls).toBe(0);
	});

	it("a sender that leaves in the middle takes its waiting messages along", async () => {
		const { fake, client, text, image, wait, shown } = await receiving();
		await client.announce();
		await wait(0);
		text(7, 1);
		const { stream, chunks } = image(7);
		stream.push(chunks[0]);
		await wait(1);
		const [watch] = fake.requestsOf(MSG_SUBSCRIBE_NAMESPACE);
		watch.replies.push(
			encodeControlFrame(0xen, encodeNamespace([utf8ToBytes("user2")])),
		);
		await wait(0);
		stream.push(chunks[1]);
		stream.push(chunks[2]);
		await wait(0);
		expect(shown()).toEqual([]);
	});

	it("a malformed text part is dropped; the next message is shown", async () => {
		const { fake, text, wait, shown } = await receiving();
		fake.incomingUnidirectionalStreams.push(
			concatBytes([
				buildAttachmentSubgroupHeader("chat", 1n, 1n),
				Uint8Array.of(0, 1, 0xfe), // one Object: the marker alone
			]),
		);
		text(9, 0);
		await wait(0);
		expect(shown()).toEqual(["m9:0"]);
	});

	it("an Object longer than any chat payload ends its stream, unbuffered", async () => {
		const { fake, wait } = await receiving();
		const stream = new FakeControlReplies();
		fake.incomingUnidirectionalStreams.pushStream(stream);
		stream.push(buildAttachmentSubgroupHeader("attachment", 1n, 99n));
		stream.push(concatBytes([encodeVarint(0n), encodeVarint(1n << 40n)]));
		await wait(0);
		expect(stream.cancelled).toBe(false);
		stream.push(new Uint8Array(128 * 1024));
		await wait(0);
		expect(stream.cancelled).toBe(true);
	});
});

it("announce waits until the hub has taken the namespace", async () => {
	const { fake, client } = await connectedFake();
	const { autoAnswer } = fake;
	fake.autoAnswer = (type) =>
		type === MSG_PUBLISH_NAMESPACE ? undefined : autoAnswer(type);
	const done = vi.fn();
	void client.announce().then(done);
	await vi.advanceTimersByTimeAsync(0);
	expect(done).not.toHaveBeenCalled();
	const answer = autoAnswer(MSG_PUBLISH_NAMESPACE);
	if (!answer) throw new Error("the fake hub has no answer");
	fake.requestsOf(MSG_PUBLISH_NAMESPACE)[0].replies.push(answer);
	await vi.advanceTimersByTimeAsync(0);
	expect(done).toHaveBeenCalledOnce();
});
