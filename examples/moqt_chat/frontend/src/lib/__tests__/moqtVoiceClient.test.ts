import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { JitterBufferManager } from "../jitterBuffer";
import { CANDIDATE_PARTICIPANT_IDS, ownTrackAlias } from "../moqtClient";
import { sendOrderOf } from "../moqtTransport";
import { MoqtVoiceClient, ownAudioTrackAlias } from "../moqtVoiceClient";
import {
	decodeVoiceObjectStream,
	encodeVoiceObjectPayload,
} from "../moqtVoiceWire";
import {
	concatBytes,
	decodeObjectDatagram,
	decodeSubgroupHeader,
	encodeObjectDatagram,
	encodeVarint,
	hexToBytes,
	MoqtMalformedTrackError,
} from "../moqtWire";
import { fakeChatClient, fakeWebTransport } from "./fakeVoiceTransport";

describe("ownAudioTrackAlias", () => {
	it("never collides with a chat Track Alias (0..N-1)", () => {
		for (const id of CANDIDATE_PARTICIPANT_IDS) {
			expect(ownAudioTrackAlias(id)).toBeGreaterThanOrEqual(
				BigInt(CANDIDATE_PARTICIPANT_IDS.length),
			);
		}
	});

	it("is offset from the same participant's chat alias by the candidate pool size", () => {
		for (const id of CANDIDATE_PARTICIPANT_IDS) {
			expect(ownAudioTrackAlias(id) - ownTrackAlias(id)).toBe(
				BigInt(CANDIDATE_PARTICIPANT_IDS.length),
			);
		}
	});

	it("is distinct per participant (no two audio aliases collide)", () => {
		const aliases = CANDIDATE_PARTICIPANT_IDS.map(ownAudioTrackAlias);
		expect(new Set(aliases).size).toBe(aliases.length);
	});
});

// The fakes live in fakeVoiceTransport.ts (shared with moqtVoiceHold.test.ts).

describe("MoqtVoiceClient.sendOpusFrame", () => {
	it("publishAudioTrack rejects when the hub refuses the audio track", async () => {
		const wt = fakeWebTransport();
		const chat = fakeChatClient(wt);
		chat.publishTrack = vi.fn(async () => false);
		const client = new MoqtVoiceClient(chat, { onOpusFrame: vi.fn() });
		await expect(client.publishAudioTrack()).rejects.toThrow("refused");
	});

	it("opens exactly one uni stream on the first call, and reuses its writer after", async () => {
		const wt = fakeWebTransport();
		const client = new MoqtVoiceClient(fakeChatClient(wt), {
			onOpusFrame: vi.fn(),
		});
		await client.publishAudioTrack();

		await client.sendOpusFrame(new Uint8Array([1, 2, 3]));
		await client.sendOpusFrame(new Uint8Array([4, 5, 6]));
		await client.sendOpusFrame(new Uint8Array([7, 8, 9]));

		expect(wt.createUnidirectionalStream).toHaveBeenCalledTimes(1);
		expect(wt.createUnidirectionalStream).toHaveBeenCalledWith(
			sendOrderOf("voice"),
		);
		expect(wt.writer.write).toHaveBeenCalledTimes(3);
	});

	it("close() FINs the writer", async () => {
		const wt = fakeWebTransport();
		const client = new MoqtVoiceClient(fakeChatClient(wt), {
			onOpusFrame: vi.fn(),
		});
		await client.publishAudioTrack();
		await client.sendOpusFrame(new Uint8Array([1]));

		client.close();
		await Promise.resolve(); // let the fire-and-forget writer.close() settle

		expect(wt.writer.close).toHaveBeenCalledTimes(1);
	});

	it("close() before any frame was sent is a no-op (no writer to close)", () => {
		const wt = fakeWebTransport();
		const client = new MoqtVoiceClient(fakeChatClient(wt), {
			onOpusFrame: vi.fn(),
		});
		expect(() => client.close()).not.toThrow();
		expect(wt.writer.close).not.toHaveBeenCalled();
	});

	// The receive side keys its jitter buffer on each Object's seq and drops
	// an already-buffered seq as a duplicate (jitterBuffer.ts) -- a constant
	// seq delivered exactly ONE audible frame per call and silently discarded
	// every later one (the original "voice never gets through" symptom).
	it("increments the wire seq on every frame", async () => {
		const wt = fakeWebTransport();
		const client = new MoqtVoiceClient(fakeChatClient(wt), {
			onOpusFrame: vi.fn(),
		});
		await client.publishAudioTrack();

		await client.sendOpusFrame(new Uint8Array([1]));
		await client.sendOpusFrame(new Uint8Array([2]));
		await client.sendOpusFrame(new Uint8Array([3]));

		const wire = concatBytes(wt.writes);
		const { len: headerLen } = decodeSubgroupHeader(wire);
		const payloads = decodeVoiceObjectStream(wire, headerLen, false);
		expect(payloads.map((p) => p.seq)).toEqual([0, 1, 2]);
	});

	it("sends each frame as one OBJECT_DATAGRAM when it fits maxDatagramSize", async () => {
		const wt = fakeWebTransport({ maxDatagramSize: 1200 });
		const client = new MoqtVoiceClient(fakeChatClient(wt), {
			onOpusFrame: vi.fn(),
		});
		await client.publishAudioTrack();

		await client.sendOpusFrame(new Uint8Array([1, 2, 3]));
		await client.sendOpusFrame(new Uint8Array([4, 5]));

		expect(wt.createUnidirectionalStream).not.toHaveBeenCalled();
		expect(wt.datagramWrites.length).toBe(2);
		const d = decodeObjectDatagram(wt.datagramWrites[1]);
		expect(d.type).toBe(0x09n); // DEFAULT_PRIORITY + PROPERTIES (the copy)
		expect(d.trackAlias).toBe(ownAudioTrackAlias("user1"));
		expect(d.groupId).toBe(0n);
		expect(d.objectId).toBe(1n);
		// payload keeps the stream path's exact shape: seq u16 BE + opus
		expect(Array.from(d.payload)).toEqual([0, 1, 4, 5]);
	});

	// Unset, Chrome expired ~99 % of voice datagrams behind a congested video
	// uplink (s34 at 300 kbps): the age must be set before the first send.
	it("sets the outgoing datagram max age to 100 ms before the first datagram", async () => {
		const wt = fakeWebTransport({ maxDatagramSize: 1200 });
		const client = new MoqtVoiceClient(fakeChatClient(wt), {
			onOpusFrame: vi.fn(),
		});
		await client.publishAudioTrack();

		await client.sendOpusFrame(new Uint8Array([1]));

		expect(wt.webTransport.datagrams.outgoingMaxAge).toBe(100);
	});

	it("falls back to the uni-stream path when the frame exceeds maxDatagramSize", async () => {
		const wt = fakeWebTransport({ maxDatagramSize: 8 });
		const client = new MoqtVoiceClient(fakeChatClient(wt), {
			onOpusFrame: vi.fn(),
		});
		await client.publishAudioTrack();

		await client.sendOpusFrame(new Uint8Array(100));

		expect(wt.datagramWrites.length).toBe(0);
		expect(wt.createUnidirectionalStream).toHaveBeenCalledTimes(1);
		expect(wt.writer.write).toHaveBeenCalledTimes(1);
	});
});

describe("MoqtVoiceClient.handleIncomingDatagram", () => {
	const datagramFrom = (participant: string, seq: number, opus: number[]) =>
		decodeObjectDatagram(
			encodeObjectDatagram({
				type: 0x08n,
				trackAlias: ownAudioTrackAlias(participant),
				groupId: 0n,
				objectId: BigInt(seq),
				payload: new Uint8Array([(seq >> 8) & 0xff, seq & 0xff, ...opus]),
			}),
		);

	it("routes a known audio alias to onOpusFrame with the decoded payload", () => {
		const onOpusFrame = vi.fn();
		const client = new MoqtVoiceClient(fakeChatClient(fakeWebTransport()), {
			onOpusFrame,
		});

		client.handleIncomingDatagram(datagramFrom("user2", 7, [9, 8]));

		expect(onOpusFrame).toHaveBeenCalledTimes(1);
		const [participant, payload] = onOpusFrame.mock.calls[0];
		expect(participant).toBe("user2");
		expect(payload.seq).toBe(7);
		expect(Array.from(payload.opus)).toEqual([9, 8]);
	});

	it("ignores a datagram whose alias is not a known audio track", () => {
		const onOpusFrame = vi.fn();
		const client = new MoqtVoiceClient(fakeChatClient(fakeWebTransport()), {
			onOpusFrame,
		});

		const chatAlias = decodeObjectDatagram(
			encodeObjectDatagram({
				type: 0x08n,
				trackAlias: 0n,
				groupId: 0n,
				objectId: 0n,
			}),
		);
		const beyondPool = decodeObjectDatagram(
			encodeObjectDatagram({
				type: 0x08n,
				trackAlias: 99n,
				groupId: 0n,
				objectId: 0n,
			}),
		);
		expect(() => client.handleIncomingDatagram(chatAlias)).not.toThrow();
		expect(() => client.handleIncomingDatagram(beyondPool)).not.toThrow();
		expect(onOpusFrame).not.toHaveBeenCalled();
	});

	it("ignores a datagram whose payload is too short to carry the seq header", () => {
		const onOpusFrame = vi.fn();
		const client = new MoqtVoiceClient(fakeChatClient(fakeWebTransport()), {
			onOpusFrame,
		});

		const short = decodeObjectDatagram(
			encodeObjectDatagram({
				type: 0x08n,
				trackAlias: ownAudioTrackAlias("user2"),
				groupId: 0n,
				objectId: 0n,
				payload: new Uint8Array([1]),
			}),
		);
		expect(() => client.handleIncomingDatagram(short)).not.toThrow();
		expect(onOpusFrame).not.toHaveBeenCalled();
	});
});

describe("MoqtVoiceClient.handleIncomingStream (Object framing, 11.3)", () => {
	// user2's audio stream whose SUBGROUP_HEADER has the PROPERTIES bit: one
	// Object (delta 0) with the given Properties (hex, Length first) and a
	// seq-7 frame, read to FIN.
	async function receive(props: string, cut = 0, more = false) {
		const wt = fakeWebTransport();
		const chat = fakeChatClient(wt);
		const onOpusFrame = vi.fn();
		const client = new MoqtVoiceClient(chat, { onOpusFrame });
		const body = encodeVoiceObjectPayload({
			seq: 7,
			opus: new Uint8Array([9]),
		});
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
				trackAlias: ownAudioTrackAlias("user2"),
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
		return { wt, chat, onOpusFrame, object: first };
	}

	it("decodes past the Object Properties the header announces", async () => {
		const { onOpusFrame, chat } = await receive("020207");
		expect(onOpusFrame).toHaveBeenCalledTimes(1);
		expect(onOpusFrame.mock.calls[0][1].seq).toBe(7);
		expect(chat.dataStreamFailed).not.toHaveBeenCalled();
	});

	it("a Mandatory Track Property is a Malformed Track of user2/audio (3.7)", async () => {
		const { onOpusFrame, chat } = await receive("04c0400001");
		expect(onOpusFrame).not.toHaveBeenCalled();
		expect(chat.dataStreamFailed).toHaveBeenCalledWith(
			"user2/audio",
			expect.any(MoqtMalformedTrackError),
		);
	});

	it("an Object split across reads is decoded once whole", async () => {
		const { onOpusFrame, chat } = await receive("020207", 5, true);
		expect(onOpusFrame).toHaveBeenCalledTimes(1);
		expect(chat.dataStreamEnded).toHaveBeenCalledWith(
			expect.anything(),
			new Uint8Array(0),
		);
	});

	it("a FIN inside an Object hands the rest to dataStreamEnded", async () => {
		const { onOpusFrame, chat, wt, object } = await receive("020207", 5);
		expect(onOpusFrame).not.toHaveBeenCalled();
		expect(chat.dataStreamEnded).toHaveBeenCalledWith(wt.webTransport, object);
	});
});

// A transport switch (transportSwitch.ts): both sessions deliver the same
// frames for a while, and the sends move to the new session.
describe("MoqtVoiceClient across a transport switch", () => {
	const datagram = (seq: number) =>
		decodeObjectDatagram(
			encodeObjectDatagram({
				type: 0x08n,
				trackAlias: ownAudioTrackAlias("user2"),
				groupId: 0n,
				objectId: BigInt(seq),
				payload: encodeVoiceObjectPayload({ seq, opus: new Uint8Array([1]) }),
			}),
		);

	it("a frame that arrives over both sessions is played once", () => {
		const onOpusFrame = vi.fn();
		const client = new MoqtVoiceClient(fakeChatClient(fakeWebTransport()), {
			onOpusFrame,
		});
		client.handleIncomingDatagram(datagram(7));
		client.handleIncomingDatagram(datagram(7));
		client.handleIncomingDatagram(datagram(8));
		expect(onOpusFrame.mock.calls.map((c) => c[1].seq)).toEqual([7, 8]);
	});

	it("a peer forgotten (left) starts over: its seq 7 again is played", () => {
		const onOpusFrame = vi.fn();
		const client = new MoqtVoiceClient(fakeChatClient(fakeWebTransport()), {
			onOpusFrame,
		});
		client.handleIncomingDatagram(datagram(7));
		client.forgetParticipant("user2");
		client.handleIncomingDatagram(datagram(7));
		expect(onOpusFrame).toHaveBeenCalledTimes(2);
	});

	it("rebind FINs the old stream and sends on the new session, seq going on", async () => {
		const wt1 = fakeWebTransport();
		const wt2 = fakeWebTransport();
		const client = new MoqtVoiceClient(fakeChatClient(wt1), {
			onOpusFrame: vi.fn(),
		});
		await client.publishAudioTrack();
		await client.sendOpusFrame(new Uint8Array([1]));
		const chat2 = fakeChatClient(wt2);
		client.rebind(chat2);
		await client.publishAudioTrack();
		await client.sendOpusFrame(new Uint8Array([2]));
		expect(wt1.writer.close).toHaveBeenCalledOnce();
		expect(chat2.publishTrack).toHaveBeenCalledOnce();
		const wire = concatBytes(wt2.writes);
		const { len } = decodeSubgroupHeader(wire);
		expect(decodeVoiceObjectStream(wire, len, false).map((p) => p.seq)).toEqual(
			[1],
		);
	});

	// No audio gap on a same-key switch: the old session carries the voice
	// until the new one has PUBLISHed it.
	it("after rebind, frames go out on the old session until the new PUBLISH is in", async () => {
		const wt1 = fakeWebTransport();
		const client = new MoqtVoiceClient(fakeChatClient(wt1), {
			onOpusFrame: vi.fn(),
		});
		await client.publishAudioTrack();
		await client.sendOpusFrame(new Uint8Array([1]));
		client.rebind(fakeChatClient(fakeWebTransport()));
		await client.sendOpusFrame(new Uint8Array([2]));
		expect(wt1.writer.close).not.toHaveBeenCalled();
		const wire = concatBytes(wt1.writes);
		const { len } = decodeSubgroupHeader(wire);
		expect(decodeVoiceObjectStream(wire, len, false).map((p) => p.seq)).toEqual(
			[0, 1],
		);
		await client.publishAudioTrack();
		expect(wt1.writer.close).toHaveBeenCalledOnce();
	});

	it("after rebind, an old session already gone drops the frames until the PUBLISH", async () => {
		const chat1 = fakeChatClient(fakeWebTransport());
		const client = new MoqtVoiceClient(chat1, { onOpusFrame: vi.fn() });
		await client.publishAudioTrack();
		const wt2 = fakeWebTransport();
		client.rebind(fakeChatClient(wt2));
		(chat1 as { webTransport?: unknown }).webTransport = undefined;
		await client.sendOpusFrame(new Uint8Array([1]));
		expect(wt2.writes).toEqual([]);
	});
});

// Each voice datagram also carries the frame before it (Object Property
// 0x79), so one lost datagram costs no frame.
describe("MoqtVoiceClient: the copy of the previous frame", () => {
	let now = 0;
	beforeEach(() => {
		now = 1000;
		vi.spyOn(performance, "now").mockImplementation(() => now);
	});
	afterEach(() => vi.restoreAllMocks());

	async function sender(maxDatagramSize = 1200, kind = "webtransport") {
		const wt = fakeWebTransport({ maxDatagramSize });
		const chat = Object.assign(fakeChatClient(wt), { transportKind: kind });
		const client = new MoqtVoiceClient(chat, { onOpusFrame: vi.fn() });
		await client.publishAudioTrack();
		/** `count` frames 20 ms apart, frame n holding the byte n. */
		const talk = async (count: number) => {
			for (let i = 0; i < count; i++) {
				await client.sendOpusFrame(new Uint8Array([n++]));
				now += 20;
			}
		};
		let n = 0;
		/** Per datagram sent: the property bytes as an array. */
		const copies = () =>
			wt.datagramWrites.map((w) => [...decodeObjectDatagram(w).properties]);
		return { wt, client, talk, copies };
	}

	// What user1 sent, relayed as user2's: the hub only changes the alias.
	const relayed = (wire: Uint8Array) => ({
		...decodeObjectDatagram(wire),
		trackAlias: ownAudioTrackAlias("user2"),
	});

	function receiver() {
		const got: [number, number[]][] = [];
		const jitter = new JitterBufferManager("user1", 8);
		const client = new MoqtVoiceClient(fakeChatClient(fakeWebTransport()), {
			onOpusFrame: (id, p) => {
				got.push([p.seq, [...p.opus]]);
				jitter.push(id, p.seq);
			},
		});
		return { client, got, jitter };
	}

	/** Frames 0..n-1 sent, then only the datagrams `arrive` delivered. */
	async function deliver(n: number, arrive: number[]) {
		const s = await sender();
		await s.talk(n);
		const r = receiver();
		for (const i of arrive)
			r.client.handleIncomingDatagram(relayed(s.wt.datagramWrites[i]));
		return r.got;
	}

	it("goes out with every datagram but the first", async () => {
		const { talk, copies } = await sender();
		await talk(3);
		expect(copies()).toEqual([[], [0x79, 1, 0], [0x79, 1, 1]]);
	});

	it("restores a single lost frame under its own seq, before the next one", async () => {
		expect(await deliver(4, [0, 2, 3])).toEqual([
			[0, [0]],
			[1, [1]],
			[2, [2]],
			[3, [3]],
		]);
	});

	it("restores the second of two frames lost in a row", async () => {
		const got = await deliver(4, [0, 3]);
		expect(got.map(([seq]) => seq)).toEqual([0, 2, 3]);
	});

	it("marks a frame that came from a copy, and one whose datagram carried one", async () => {
		const s = await sender();
		await s.talk(3);
		const onOpusFrame = vi.fn();
		const client = new MoqtVoiceClient(fakeChatClient(fakeWebTransport()), {
			onOpusFrame,
		});
		for (const i of [0, 2])
			client.handleIncomingDatagram(relayed(s.wt.datagramWrites[i]));
		expect(
			onOpusFrame.mock.calls.map(([, { seq, restored, copied }]) => ({
				seq,
				restored,
				copied,
			})),
		).toEqual([
			{ seq: 0, restored: undefined, copied: false },
			{ seq: 1, restored: true, copied: undefined },
			{ seq: 2, restored: undefined, copied: true },
		]);
	});

	it("passes no frame on twice when two datagrams swap", async () => {
		const got = await deliver(4, [0, 2, 1, 3]);
		expect(got.map(([seq]) => seq)).toEqual([0, 1, 2, 3]);
	});

	it("passes no frame on twice when a datagram is duplicated", async () => {
		const got = await deliver(3, [0, 1, 1, 2, 2]);
		expect(got.map(([seq]) => seq)).toEqual([0, 1, 2]);
	});

	it("restores the frame before the seq wrap", async () => {
		const s = await sender();
		await s.talk(0x10001);
		const r = receiver();
		for (const i of [0xfffe, 0x10000])
			r.client.handleIncomingDatagram(relayed(s.wt.datagramWrites[i]));
		expect(r.got.map(([seq]) => seq)).toEqual([0xfffd, 0xfffe, 0xffff, 0]);
	});

	it("a new sender's first datagram names no frame before seq 0", async () => {
		const r = receiver();
		const old = await sender();
		await old.talk(3);
		for (const w of old.wt.datagramWrites)
			r.client.handleIncomingDatagram(relayed(w));
		r.client.forgetParticipant("user2");
		const again = await sender();
		await again.talk(2);
		for (const w of again.wt.datagramWrites)
			r.client.handleIncomingDatagram(relayed(w));
		expect(r.got.map(([seq]) => seq)).toEqual([0, 1, 2, 0, 1]);
	});

	it("is left out after a mute: the frame before it is old", async () => {
		const { talk, copies } = await sender();
		await talk(1);
		now += 21; // 41 ms since the last frame
		await talk(1);
		now += 20; // 40 ms: a frame's interval plus one of margin
		await talk(1);
		expect(copies()).toEqual([[], [], [0x79, 1, 1]]);
	});

	it("is left out when the frames between were never sent", async () => {
		const { client, wt, talk, copies } = await sender();
		await talk(1);
		const datagrams = wt.webTransport.datagrams as { maxDatagramSize: number };
		datagrams.maxDatagramSize = 1; // seq 1 goes on the stream
		await client.sendOpusFrame(new Uint8Array([1]));
		datagrams.maxDatagramSize = 1200;
		await talk(1);
		expect(copies()).toEqual([[], []]);
	});

	it("is left out when the datagram would exceed maxDatagramSize", async () => {
		// Type, alias, group, object, seq (2) and one Opus byte: 7 bytes. The
		// copy adds its Properties Length, type, length and one byte: 11.
		const tight = await sender(10);
		await tight.talk(2);
		expect(tight.copies()).toEqual([[], []]);
		const enough = await sender(11);
		await enough.talk(2);
		expect(enough.copies()).toEqual([[], [0x79, 1, 0]]);
	});

	it("is left out over QMux, whose uplink loses nothing", async () => {
		const { talk, copies } = await sender(1200, "qmux-ws");
		await talk(2);
		expect(copies()).toEqual([[], []]);
	});

	it("goes out on a slow uplink too: loss makes the writes wait", async () => {
		const { wt, talk, copies } = await sender();
		await talk(1);
		const write = wt.datagramWrites.push.bind(wt.datagramWrites);
		wt.datagramWrites.push = (...chunk) => {
			now += 30; // the write waits
			return write(...chunk);
		};
		await talk(4);
		expect(copies().slice(1)).toEqual([0, 1, 2, 3].map((i) => [0x79, 1, i]));
	});

	it("a property list that does not decode costs only the copy", () => {
		for (const properties of [
			[0x79, 9, 1], // a copy longer than the list
			[0x79], // no length
			[0x79, 0], // an empty copy
			[0x02, 5], // some other property
			[0x7b, 1, 5], // another application's
		]) {
			const r = receiver();
			r.client.handleIncomingDatagram(
				decodeObjectDatagram(
					encodeObjectDatagram({
						type: 0x09n,
						trackAlias: ownAudioTrackAlias("user2"),
						groupId: 0n,
						objectId: 7n,
						properties: new Uint8Array(properties),
						payload: new Uint8Array([0, 7, 1]),
					}),
				),
			);
			expect(r.got).toEqual([[7, [1]]]);
		}
	});

	// One datagram per 20 ms tick, every tenth lost. The buffer has walked its
	// target down to 1 by the time the losses start.
	it("the jitter buffer reports no loss and keeps its target", async () => {
		const s = await sender();
		await s.talk(1000);
		const r = receiver();
		const pulled = s.wt.datagramWrites.flatMap((w, i) => {
			now += 20;
			if (i < 600 || i % 10 !== 0) r.client.handleIncomingDatagram(relayed(w));
			return r.jitter.pull("user2");
		});
		expect(pulled.filter((p) => p.type === "lost")).toEqual([]);
		expect(pulled.filter((p) => p.type === "frame").length).toBeGreaterThan(
			990,
		);
		expect(r.jitter.targetDepth("user2")).toBe(1);
	});
});
