// A stream's header may arrive in any number of reads: every reader of the
// client gets the same bytes whichever byte the first read ends at.

import { afterEach, describe, expect, it, vi } from "vitest";
import { buildChatObjectMessage, MoqtChatClient } from "../moqtClient";
import {
	CAMERA_TRACK,
	MoqtScreenClient,
	ownCameraTrackAlias,
	ownScreenTrackAlias,
} from "../moqtScreenClient";
import {
	buildScreenSubgroupHeader,
	encodeScreenObjectMessage,
} from "../moqtScreenWire";
import { MoqtVoiceClient, ownAudioTrackAlias } from "../moqtVoiceClient";
import {
	buildVoiceSubgroupHeader,
	encodeVoiceObjectMessage,
} from "../moqtVoiceWire";
import {
	concatBytes,
	decodeControlFrame,
	decodeSubscribe,
	encodeControlFrame,
	encodeSubscribeOk,
	encodeVarint,
	hexToBytes,
	utf8ToBytes,
} from "../moqtWire";
import { nostrTrackAlias, ownTrackAlias } from "../trackAlias";
import { readUniStreamHeader } from "../uniStreamHeader";
import { routeUniStream } from "../uniStreamRoute";
import {
	FakeControlReplies,
	type FakeRequestStream,
	FakeWebTransport,
	hubSetupBody,
	MSG_SUBSCRIBE,
	stubWebTransport,
	subscribeTo,
} from "./fakeWebTransport";

const flush = () => vi.advanceTimersByTimeAsync(0);

afterEach(() => {
	vi.unstubAllGlobals();
	vi.useRealTimers();
});

const TRACKS = ["", "/nostr-react", "/audio", "/screen", "/camera"].map(
	(kind) => `user2${kind}`,
);

/** A connected user1 with every receiver attached; `log` is what they got. */
async function session(control: Uint8Array[] = []) {
	vi.useFakeTimers();
	const fake = new FakeWebTransport();
	stubWebTransport(() => fake);
	const log: string[] = [];
	const to: Parameters<typeof routeUniStream>[3] = {
		camera: null,
		screen: null,
		signal: null,
		voice: null,
	};
	const client = new MoqtChatClient("user1", "room1", {
		onStatusChange: () => {},
		onMessage: (from, text) => log.push(`chat ${from} ${text}`),
		onNostrEvent: (json, _live, from, track) =>
			log.push(`${track} ${from} ${json}`),
		onHubSetup: (algs) => log.push(`setup ${algs}`),
		onUnknownUniStream: (header, tail, reader) =>
			routeUniStream(header, tail, reader, to),
	});
	to.voice = new MoqtVoiceClient(client, {
		onOpusFrame: (from, frame) => log.push(`voice ${from} ${frame.seq}`),
	});
	to.screen = new MoqtScreenClient(client, {
		onScreenFrame: (from, frame) => log.push(`screen ${from} ${frame.seq}`),
	});
	to.camera = new MoqtScreenClient(
		client,
		{ onScreenFrame: (from, frame) => log.push(`camera ${from} ${frame.seq}`) },
		CAMERA_TRACK,
	);
	const ready = client.connect("https://hub.example/", []);
	if (control.length > 0) {
		fake.autoControl = false;
		for (const c of control) fake.serverControl.push(c);
		fake.incomingUnidirectionalStreams.pushStream(fake.serverControl);
	} else fake.startControl();
	fake.resolveReady();
	await ready;
	await flush();
	if (control.length === 0) {
		await subscribeTo(client, fake, ...TRACKS);
		log.length = 0;
	}
	/** One incoming stream, one read per chunk; FINed unless `open`. */
	const deliver = async (chunks: Uint8Array[], open = false) => {
		const s = new FakeControlReplies();
		for (const c of chunks) s.push(c);
		if (!open) s.end();
		fake.incomingUnidirectionalStreams.pushStream(s);
		await flush();
		return s;
	};
	return { fake, client, log, deliver };
}

const videoStream = (kind: "screen" | "camera", alias: bigint) => {
	const body = encodeScreenObjectMessage({
		seq: 3,
		idx: 0,
		count: 1,
		keyframe: true,
		timestampUs: 0,
		data: Uint8Array.of(1),
	});
	return concatBytes([
		buildScreenSubgroupHeader(kind, alias, 300n),
		encodeVarint(0n),
		encodeVarint(BigInt(body.length)),
		body,
	]);
};

// Group 300 takes two bytes, so a cut inside a varint is among the cuts.
const CHAT = buildChatObjectMessage({
	trackAlias: ownTrackAlias("user2"),
	groupId: 300n,
	text: "hi",
});
const VOICE = concatBytes([
	buildVoiceSubgroupHeader(ownAudioTrackAlias("user2"), 300n),
	encodeVoiceObjectMessage(0n, { seq: 7, opus: Uint8Array.of(9) }),
]);
const STREAMS: [string, Uint8Array, string][] = [
	["chat", CHAT, "chat user2 hi"],
	[
		"Nostr",
		buildChatObjectMessage({
			trackAlias: nostrTrackAlias("user2", "nostr-react"),
			groupId: 300n,
			text: '{"kind":7}',
		}),
		'nostr-react user2 {"kind":7}',
	],
	["voice", VOICE, "voice user2 7"],
	[
		"screen",
		videoStream("screen", ownScreenTrackAlias("user2")),
		"screen user2 3",
	],
	[
		"camera",
		videoStream("camera", ownCameraTrackAlias("user2")),
		"camera user2 3",
	],
];

/** Every way to cut wire in two, with and without empty chunks around the
 * parts, and one byte per read. */
const cutsOf = (wire: Uint8Array): Uint8Array[][] => {
	const none = new Uint8Array(0);
	const cuts = Array.from(wire.slice(1), (_, k) => [
		wire.slice(0, k + 1),
		wire.slice(k + 1),
	]);
	return [
		...cuts,
		...cuts.map(([a, b]) => [none, a, none, b]),
		Array.from(wire, (b) => Uint8Array.of(b)),
	];
};

describe("a stream cut at any byte", () => {
	it.each(STREAMS)("%s is delivered once", async (_, wire, want) => {
		const got: string[][] = [];
		for (const chunks of cutsOf(wire)) {
			const { fake, log, deliver } = await session();
			await deliver(chunks);
			got.push([...log, `closed ${fake.closeCalls}`]);
		}
		expect(got).toEqual(cutsOf(wire).map(() => [want, "closed 0"]));
	});

	it("a history fill is delivered once", async () => {
		const fillOf = (rid: bigint) =>
			concatBytes([
				hexToBytes("05"),
				encodeVarint(rid, 2),
				hexToBytes("1c050080026869"),
			]);
		const got: string[][] = [];
		const cuts = cutsOf(fillOf(2n)).length;
		for (let i = 0; i < cuts; i++) {
			const { fake, client, log, deliver } = await session();
			void client.subscribeTrack(utf8ToBytes("user3"), "user3", {
				joiningStart: 16n,
				onObject: (o) => log.push(`fill ${o.group}/${o.object}`),
				onDone: () => log.push("done"),
			});
			await flush();
			const s = fake.requestsOf(MSG_SUBSCRIBE).at(-1) as FakeRequestStream;
			// The answer, cut at every byte as well.
			const ok = encodeControlFrame(
				0x4n,
				encodeSubscribeOk({
					trackAlias: ownTrackAlias("user3"),
					parameters: [{ type: 0x09n, value: { group: 5n, object: 0n } }],
					trackProperties: [],
				}),
			);
			for (const c of cutsOf(ok)[i % ok.length]) s.replies.push(c);
			await flush();
			const { requestId } = decodeSubscribe(s.request.body);
			await deliver(cutsOf(fillOf(requestId))[i]);
			got.push([...log, `closed ${fake.closeCalls}`]);
		}
		expect(got).toEqual(
			Array.from({ length: cuts }, () => ["fill 5/0", "done", "closed 0"]),
		);
	});

	it("the hub's SETUP is read", async () => {
		const wire = encodeControlFrame(0x2f00n, hubSetupBody([0n]));
		const got: string[][] = [];
		for (const chunks of cutsOf(wire)) got.push((await session(chunks)).log);
		expect(got).toEqual(cutsOf(wire).map(() => ["setup 0"]));
	});

	it("a request the hub opens is answered", async () => {
		const wire = encodeControlFrame(0x3n, utf8ToBytes("any"));
		for (const chunks of cutsOf(wire)) {
			const { fake } = await session();
			const s = fake.pushHubRequest(chunks[0]);
			for (const c of chunks.slice(1)) s.readable.push(c);
			await flush();
			expect(decodeControlFrame(concatBytes(s.written)).frame.type).toBe(0x5n);
		}
	});
});

describe("a stream that ends or stops inside its header", () => {
	const headers: [string, Uint8Array][] = [
		["a SUBGROUP_HEADER", CHAT.slice(0, 5)],
		["a FETCH_HEADER", concatBytes([hexToBytes("05"), encodeVarint(300n)])],
		["the SETUP type", encodeVarint(0x2f00n)],
	];
	it.each(headers)("%s: chat and voice go on", async (_, header) => {
		for (const open of [false, true])
			for (let k = 0; k < header.length; k++) {
				const { fake, log, deliver } = await session();
				await deliver([header.slice(0, k)], open);
				await deliver([CHAT]);
				await deliver([VOICE]);
				expect(log).toEqual(["chat user2 hi", "voice user2 7"]);
				expect(fake.closeCalls).toBe(0);
			}
	});

	it("a stream of a type the client does not read is cancelled", async () => {
		const { fake, log, deliver } = await session();
		const padding = await deliver([encodeVarint(0x132b3e28n)], true);
		await deliver([CHAT]);
		expect(padding.cancelled).toBe(true);
		expect(log).toEqual(["chat user2 hi"]);
		expect(fake.closeCalls).toBe(0);
	});
});

describe("readUniStreamHeader", () => {
	const readerOf = (chunks: Uint8Array[]) => {
		const s = new FakeControlReplies();
		for (const c of chunks) s.push(c);
		return s.getReader() as unknown as ReadableStreamDefaultReader<Uint8Array>;
	};

	it("takes a header that is whole in the first chunk without copying the rest", async () => {
		const head = await readUniStreamHeader(readerOf([VOICE]));
		expect(head?.bytes).toBe(VOICE);
	});

	it("swallows the cancel of a stream that is already gone", async () => {
		const reader = readerOf([encodeVarint(0x132b3e28n)]);
		const cancel = vi.fn(() => Promise.reject(new Error("gone")));
		reader.cancel = cancel;
		expect(await readUniStreamHeader(reader)).toBeUndefined();
		expect(cancel).toHaveBeenCalledOnce();
	});

	// Nothing longer than this is ever held: four 9-byte varints and the
	// Publisher Priority are the longest header there is.
	it("decides by the 37th byte", async () => {
		const longest = concatBytes([
			...[0x14n, 1n, 2n, 3n].map((v) => encodeVarint(v, 9)),
			Uint8Array.of(16),
		]);
		expect(longest).toHaveLength(37);
		const head = await readUniStreamHeader(
			readerOf(Array.from(longest, (b) => Uint8Array.of(b))),
		);
		expect(head).toMatchObject({
			kind: "subgroup",
			len: 37,
			header: { trackAlias: 1n, groupId: 2n, subgroupId: 3n },
		});
	});
});
