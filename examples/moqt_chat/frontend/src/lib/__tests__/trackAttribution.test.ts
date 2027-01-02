// An Object belongs to the track whose SUBSCRIBE_OK named its Track Alias
// (draft-ietf-moq-transport-23 3.1.3), and its sender is that track's owner:
// the client checks it, for every kind of media, before anything is shown.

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
import { MoqtSignalClient } from "../moqtSignalClient";
import { MoqtVoiceClient, ownAudioTrackAlias } from "../moqtVoiceClient";
import { encodeVoiceObjectPayload } from "../moqtVoiceWire";
import {
	concatBytes,
	encodeControlFrame,
	encodeObjectDatagram,
	encodeSubscribeOk,
	encodeVarint,
	utf8ToBytes,
} from "../moqtWire";
import { encodeSignal } from "../rtcSignal";
import { signalAlias } from "../trackAlias";
import { routeUniStream } from "../uniStreamRoute";
import {
	FakeWebTransport,
	MSG_SUBSCRIBE,
	stubWebTransport,
} from "./fakeWebTransport";

const flush = () => vi.advanceTimersByTimeAsync(0);
const ok = (trackAlias: bigint) =>
	encodeControlFrame(
		0x4n,
		encodeSubscribeOk({ trackAlias, parameters: [], trackProperties: [] }),
	);

// user1's page with a receiver for every kind of track; `got` lists what
// each of them was given, as "<kind> <sender>".
async function page() {
	vi.useFakeTimers();
	const fake = new FakeWebTransport();
	stubWebTransport(() => fake);
	const got: string[] = [];
	const client = new MoqtChatClient("user1", "room1", {
		onStatusChange: () => {},
		onMessage: (from) => got.push(`chat ${from}`),
		onUnknownDatagram: (d) => voice.handleIncomingDatagram(d),
		onUnknownUniStream: (header, first, reader) =>
			routeUniStream(header, first, reader, { camera, screen, signal, voice }),
	});
	const voice = new MoqtVoiceClient(client, {
		onOpusFrame: (from) => got.push(`voice ${from}`),
	});
	const screen = new MoqtScreenClient(client, {
		onScreenFrame: (from) => got.push(`screen ${from}`),
	});
	const camera = new MoqtScreenClient(
		client,
		{ onScreenFrame: (from) => got.push(`camera ${from}`) },
		CAMERA_TRACK,
	);
	const signal = new MoqtSignalClient(client, {
		onSignal: (from) => got.push(`signal ${from}`),
		onGiveWay: async () => {},
	});
	const ready = client.connect("https://hub.example/", []);
	fake.resolveReady();
	await ready;

	const asked = () => fake.requestsOf(MSG_SUBSCRIBE);
	/** Sends one SUBSCRIBE; the returned function answers it. */
	const ask = async (send: () => unknown) => {
		const n = asked().length;
		void send();
		await flush();
		const req = asked()[n];
		const answer = async (alias: bigint) => {
			req.replies.push(ok(alias));
			await flush();
		};
		return { req, answer };
	};
	return { fake, got, client, voice, screen, camera, signal, ask };
}
type Page = Awaited<ReturnType<typeof page>>;

const CHUNK = encodeScreenObjectMessage({
	seq: 0,
	idx: 0,
	count: 1,
	keyframe: true,
	timestampUs: 1,
	width: 2,
	height: 2,
	codec: "vp8",
	data: Uint8Array.of(1),
});
const videoWire = (kind: "camera" | "screen", alias: bigint) =>
	concatBytes([
		buildScreenSubgroupHeader(kind, alias, 5n),
		encodeVarint(0n), // Object ID
		encodeVarint(BigInt(CHUNK.length)),
		CHUNK,
	]);

const KINDS: {
	kind: string;
	alias(from: string): bigint;
	subscribe(p: Page, to: string): unknown;
	send(p: Page, alias: bigint): void;
}[] = [
	{
		kind: "chat",
		alias: (from) => BigInt(Number(from.slice(4)) - 1),
		subscribe: (p, to) => p.client.subscribeTrack(utf8ToBytes(to), to),
		send: (p, trackAlias) =>
			p.fake.incomingUnidirectionalStreams.push(
				buildChatObjectMessage({ trackAlias, groupId: 1n, text: "hi" }),
			),
	},
	{
		kind: "voice",
		alias: ownAudioTrackAlias,
		subscribe: (p, to) => p.voice.subscribeToAudioTrack(to),
		send: (p, trackAlias) =>
			p.fake.datagrams.push(
				encodeObjectDatagram({
					type: 0x08n,
					trackAlias,
					groupId: 1n,
					objectId: 1n,
					payload: encodeVoiceObjectPayload({
						seq: 1,
						opus: Uint8Array.of(1),
					}),
				}),
			),
	},
	{
		kind: "camera",
		alias: ownCameraTrackAlias,
		subscribe: (p, to) => p.camera.subscribeToScreenTrack(to),
		send: (p, alias) =>
			p.fake.incomingUnidirectionalStreams.push(videoWire("camera", alias)),
	},
	{
		kind: "screen",
		alias: ownScreenTrackAlias,
		subscribe: (p, to) => p.screen.subscribeToScreenTrack(to),
		send: (p, alias) =>
			p.fake.incomingUnidirectionalStreams.push(videoWire("screen", alias)),
	},
	{
		kind: "signal",
		alias: (from) => signalAlias(from, "user1"),
		subscribe: (p, to) => p.signal.subscribe(to),
		send: (p, trackAlias) =>
			p.fake.incomingUnidirectionalStreams.push(
				concatBytes([
					buildChatObjectMessage({
						trackAlias,
						groupId: 1n,
						text: new TextDecoder().decode(
							encodeSignal({
								sid: "0123456789abcdef",
								to: "",
								n: 1,
								ack: 0,
								body: { t: "hello" },
							}),
						),
					}),
				]),
			),
	},
];

afterEach(() => {
	vi.unstubAllGlobals();
	vi.useRealTimers();
});

describe.each(KINDS)("the sender of a $kind Object", (k) => {
	const user2 = k.alias("user2");

	it("is the owner of the track subscribed to under its alias", async () => {
		const p = await page();
		const sub = await p.ask(() => k.subscribe(p, "user2"));
		await sub.answer(user2);
		k.send(p, user2);
		await flush();
		expect(p.got).toEqual([`${k.kind} user2`]);
		expect(sub.req.aborted).toBe(false);
	});

	it("is the owner of the track subscribed to under any other number, too", async () => {
		const p = await page();
		await (await p.ask(() => k.subscribe(p, "user2"))).answer(900n);
		k.send(p, 900n);
		await flush();
		expect(p.got).toEqual([`${k.kind} user2`]);
	});

	it("is not the member whose number in the table it came under", async () => {
		const p = await page();
		// user3's track has user2's number, so the hub gave user2's another.
		const third = await p.ask(() => k.subscribe(p, "user3"));
		await third.answer(user2);
		await (await p.ask(() => k.subscribe(p, "user2"))).answer(900n);
		expect(third.req.aborted).toBe(false);
		k.send(p, user2);
		await flush();
		k.send(p, 900n);
		await flush();
		expect(p.got).toEqual([`${k.kind} user3`, `${k.kind} user2`]);
	});

	it("stays the first track's when a second one names its number", async () => {
		const p = await page();
		const sub = await p.ask(() => k.subscribe(p, "user2"));
		await sub.answer(user2);
		const other = await p.ask(() => k.subscribe(p, "user3"));
		await other.answer(user2);
		expect(other.req.cancelled).toBe(true);
		expect(sub.req.aborted).toBe(false);
		k.send(p, user2);
		await flush();
		expect(p.got).toEqual([`${k.kind} user2`]);
	});

	it("is known once SUBSCRIBE_OK is in: an Object just before it waits", async () => {
		const p = await page();
		const sub = await p.ask(() => k.subscribe(p, "user2"));
		k.send(p, user2);
		await flush();
		expect(p.got).toEqual([]);
		await sub.answer(user2);
		expect(p.got).toEqual([`${k.kind} user2`]);
	});

	it("is nobody without a subscription", async () => {
		const p = await page();
		k.send(p, user2);
		await flush();
		const sub = await p.ask(() => k.subscribe(p, "user2"));
		await sub.answer(user2);
		expect(p.got).toEqual([]);
	});
});
