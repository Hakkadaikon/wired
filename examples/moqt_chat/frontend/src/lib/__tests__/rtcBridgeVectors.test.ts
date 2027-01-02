// The byte vectors the server's WebRTC bridge is pinned to
// (examples/moqt_chat/server/rtc/): what these encoders produce, kept as the
// C header tests/app/webrtc/chatrtc_vectors.h. This fails when either side
// moves; `pnpm vitest run rtcBridgeVectors -u` rewrites the header.

import path from "node:path";
import { expect, it } from "vitest";
import {
	buildAttachmentSubgroupHeader,
	encodeTextPartMessage,
} from "../moqtAttachmentWire";
import { authTokenOption } from "../moqtAuthWire";
import { encodeRequestUpdate } from "../moqtClient";
import { ownCameraTrackAlias, ownScreenTrackAlias } from "../moqtScreenClient";
import {
	buildScreenSubgroupHeader,
	encodeScreenObjectMessage,
	type ScreenChunk,
} from "../moqtScreenWire";
import { ownAudioTrackAlias } from "../moqtVoiceClient";
import { encodePreviousOpus, encodeVoiceObjectPayload } from "../moqtVoiceWire";
import {
	concatBytes,
	encodeControlFrame,
	encodeFillParameters,
	encodeLocationFilter,
	encodeNamespaceRequest,
	encodeObjectDatagram,
	encodePublish,
	encodeRequestOk,
	encodeSetup,
	encodeSubscribe,
	encodeVarint,
	type KeyValuePair,
	type MessageParam,
	PARAM_FILL_PARAMETERS,
	PARAM_LOCATION_FILTER,
	PARAM_NEW_GROUP_REQUEST,
	utf8ToBytes,
} from "../moqtWire";
import { ownTrackAlias } from "../trackAlias";

const ME = "user2";
const ROOM = ["wired", "moqt_chat", "A".repeat(22)];
const GROUP = 1_700_000_000_000n; // Date.now() shaped
const fields = (...names: string[]) => names.map(utf8ToBytes);

// The message Types are private to moqtClient.ts (draft-23 9).
const SETUP = 0x2f00n;
const REQUEST_UPDATE = 0x2n;
const SUBSCRIBE = 0x3n;
const PUBLISH_NAMESPACE = 0x6n;
const REQUEST_OK = 0x7n;
const PUBLISH = 0x1dn;
const SUBSCRIBE_NAMESPACE = 0x50n;
const DYNAMIC_GROUPS: KeyValuePair = { type: 0x30n, num: 1n };

const publish = (
	requestId: bigint,
	name: string,
	trackAlias: bigint,
	trackProperties: KeyValuePair[] = [],
) =>
	encodeControlFrame(
		PUBLISH,
		encodePublish({
			requestId,
			trackNamespace: fields(...ROOM),
			trackName: utf8ToBytes(name),
			trackAlias,
			parameters: [],
			trackProperties,
		}),
	);

const namespace = (type: bigint, requestId: bigint, ...suffix: string[]) =>
	encodeControlFrame(
		type,
		encodeNamespaceRequest({
			requestId,
			namespace: fields(...ROOM, ...suffix),
			parameters: [],
		}),
	);

const subscribe = (
	requestId: bigint,
	name: string,
	parameters: MessageParam[],
) =>
	encodeControlFrame(
		SUBSCRIBE,
		encodeSubscribe({
			requestId,
			trackNamespace: fields(...ROOM),
			trackName: utf8ToBytes(name),
			parameters,
		}),
	);

const filter = (type: bigint, ...args: bigint[]): MessageParam => ({
	type: PARAM_LOCATION_FILTER,
	value: encodeLocationFilter({ type, fields: args }),
});

// A SUBSCRIBE with history (moqtClient.ts fillParam, 64 Groups back).
const HISTORY: MessageParam[] = [
	filter(5n),
	{
		type: PARAM_FILL_PARAMETERS,
		value: encodeFillParameters([filter(1n, 65n)]),
	},
];

// 20 ms of Opus: TOC config 31, one frame (RFC 6716 3.1).
const OPUS = [Uint8Array.of(0xf8, 1, 2, 3), Uint8Array.of(0xf8, 9)];

const voice = (seq: number, opus: Uint8Array, previous?: Uint8Array) =>
	encodeObjectDatagram({
		type: previous ? 0x09n : 0x08n,
		trackAlias: ownAudioTrackAlias(ME),
		groupId: 0n,
		objectId: BigInt(seq),
		payload: encodeVoiceObjectPayload({ seq, opus }),
		...(previous ? { properties: encodePreviousOpus(previous) } : {}),
	});

const object = (body: Uint8Array) =>
	concatBytes([encodeVarint(0n), encodeVarint(BigInt(body.length)), body]);

// A 640x360 key frame of 1000 bytes (RFC 6386 9.1 header) and a delta frame.
const KEY = Uint8Array.from({ length: 1000 }, (_, i) => i & 0xff);
KEY.set([0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a, 0x80, 0x02, 0x68, 0x01]);
const DELTA = Uint8Array.of(0x11, 0x02, 0x00, 7, 7);

const frame = (seq: number, data: Uint8Array, keyframe: boolean) => {
	const count = Math.ceil(data.length / 480);
	const chunk = (idx: number): ScreenChunk => ({
		seq,
		idx,
		count,
		keyframe,
		timestampUs: 0,
		...(keyframe && idx === 0 ? { width: 640, height: 360, codec: "vp8" } : {}),
		data: data.slice(idx * 480, (idx + 1) * 480),
	});
	return concatBytes(
		Array.from({ length: count }, (_, i) =>
			object(encodeScreenObjectMessage(chunk(i))),
		),
	);
};

const VECTORS: Record<string, Uint8Array> = {
	setup: encodeControlFrame(
		SETUP,
		encodeSetup({ setupOptions: [authTokenOption(0n, utf8ToBytes("{tok}"))] }),
	),
	setup_guest: encodeControlFrame(SETUP, encodeSetup({ setupOptions: [] })),
	pub_chat: publish(0n, ME, ownTrackAlias(ME)),
	pub_audio: publish(2n, `${ME}/audio`, ownAudioTrackAlias(ME)),
	pub_camera: publish(4n, `${ME}/camera`, ownCameraTrackAlias(ME), [
		DYNAMIC_GROUPS,
	]),
	pub_screen: publish(6n, `${ME}/screen`, ownScreenTrackAlias(ME), [
		DYNAMIC_GROUPS,
	]),
	pubns: namespace(PUBLISH_NAMESPACE, 8n, ME),
	subns: namespace(SUBSCRIBE_NAMESPACE, 10n),
	pubns_camera: namespace(PUBLISH_NAMESPACE, 12n, ME, "camera"),
	sub_chat: subscribe(12n, "user1", HISTORY),
	sub_audio: subscribe(14n, "user1/audio", []),
	update_ngr0: encodeControlFrame(
		REQUEST_UPDATE,
		encodeRequestUpdate({
			requestId: 18n,
			parameters: [{ type: PARAM_NEW_GROUP_REQUEST, value: 0n }],
		}),
	),
	request_ok: encodeControlFrame(
		REQUEST_OK,
		encodeRequestOk({ parameters: [], trackProperties: [] }),
	),
	voice0: voice(0, OPUS[0]),
	voice1: voice(1, OPUS[1], OPUS[0]),
	voice3: voice(3, OPUS[0]),
	voice_wrap: voice(65536, OPUS[1], OPUS[0]),
	camera_key: concatBytes([
		buildScreenSubgroupHeader("camera", ownCameraTrackAlias(ME), GROUP),
		frame(0, KEY, true),
	]),
	screen_key: concatBytes([
		buildScreenSubgroupHeader("screen", ownScreenTrackAlias(ME), GROUP + 1n),
		frame(2, KEY, true),
	]),
	video_delta: frame(1, DELTA, false),
	vp8_key: KEY,
	vp8_delta: DELTA,
	chat: concatBytes([
		buildAttachmentSubgroupHeader("chat", ownTrackAlias(ME), GROUP),
		object(encodeTextPartMessage(Number(GROUP & 0xffffffffn), 0, "héllo")),
	]),
};

const cArray = ([name, bytes]: [string, Uint8Array]): string => {
	const hex = Array.from(bytes, (b) => `0x${b.toString(16).padStart(2, "0")},`);
	const rows = [];
	for (let i = 0; i < hex.length; i += 12)
		rows.push(`    ${hex.slice(i, i + 12).join(" ")}`);
	return `static const u8 chatrtcv_${name}[${bytes.length}] = {\n${rows.join("\n")}\n};`;
};

it("the C header holds what the encoders produce", async () => {
	const header = [
		"#ifndef CHATRTC_VECTORS_H",
		"#define CHATRTC_VECTORS_H",
		"/* clang-format off */",
		"/* Written by the frontend's own encoders: generated by",
		" * examples/moqt_chat/frontend/src/lib/__tests__/rtcBridgeVectors.test.ts,",
		" * which also checks it. Participant user2 of room A{22}, Group IDs from",
		" * 1700000000000. Do not edit by hand. */",
		...Object.entries(VECTORS).map(cArray),
		"/* clang-format on */",
		"#endif",
		"",
	].join("\n");
	await expect(header).toMatchFileSnapshot(
		path.resolve(
			import.meta.dirname,
			"../../../../../../tests/app/webrtc/chatrtc_vectors.h",
		),
	);
});
