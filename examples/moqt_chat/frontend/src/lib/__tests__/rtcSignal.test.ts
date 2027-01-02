import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { NOSTR_TRACKS } from "../moqNostr";
import { utf8ToBytes } from "../moqtWire";
import {
	decodeSignal,
	encodeSignal,
	MAX_SIGNAL_BYTES,
	type Signal,
	type SignalBody,
} from "../rtcSignal";
import {
	CANDIDATE_PARTICIPANT_IDS,
	nostrTrackAlias,
	ownTrackAlias,
	signalAlias,
	signalOfAlias,
} from "../trackAlias";

const SID = "0123456789abcdef";
const TO = "fedcba9876543210";
const SDP = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\n";
const head = { sid: SID, to: TO, n: 7, ack: 3 };

const BODIES: SignalBody[] = [
	{ t: "hello" },
	{ t: "bye" },
	{ t: "ack" },
	{ t: "offer", gen: 1, sdp: SDP },
	{ t: "answer", gen: 2, sdp: SDP },
	{ t: "path", audio: "direct", camera: "hub", screen: "hub" },
];

// A valid message with `patch` applied, as raw JSON bytes.
const raw = (body: SignalBody, patch: Record<string, unknown> = {}) =>
	utf8ToBytes(JSON.stringify({ v: 1, ...head, ...body, ...patch }));

describe("encodeSignal / decodeSignal", () => {
	it.each(BODIES)("round trips $t", (body) => {
		const m: Signal = { ...head, body };
		expect(decodeSignal(encodeSignal(m))).toEqual(m);
	});

	it("accepts an empty `to`: the peer's sid is not known yet", () => {
		const m: Signal = { ...head, to: "", body: { t: "hello" } };
		expect(decodeSignal(encodeSignal(m))).toEqual(m);
	});

	it("writes the version", () => {
		const text = new TextDecoder().decode(
			encodeSignal({ ...head, body: { t: "hello" } }),
		);
		expect(JSON.parse(text)).toEqual({ v: 1, ...head, t: "hello" });
	});

	it("keeps only the known fields", () => {
		const m = decodeSignal(raw({ t: "hello" }, { sdp: SDP, extra: 1 }));
		expect(m).toEqual({ ...head, body: { t: "hello" } });
	});

	it.each([
		["another version", { v: 2 }],
		["no version", { v: undefined }],
		["a short sid", { sid: "0123" }],
		["an upper-case sid", { sid: SID.toUpperCase() }],
		["a numeric sid", { sid: 1 }],
		["a short to", { to: "ab" }],
		["a negative n", { n: -1 }],
		["a fractional n", { n: 1.5 }],
		["a string n", { n: "1" }],
		["an unsafe n", { n: 2 ** 53 }],
		["a missing ack", { ack: undefined }],
		["an unknown type", { t: "renegotiate" }],
		["a prototype member as the type", { t: "constructor" }],
		["a missing type", { t: undefined }],
	])("drops %s", (_, patch) => {
		expect(decodeSignal(raw({ t: "hello" }, patch))).toBeUndefined();
	});

	it.each([
		["gen 0", { gen: 0 }],
		["a fractional gen", { gen: 1.5 }],
		["a missing gen", { gen: undefined }],
		["a missing sdp", { sdp: undefined }],
		["an sdp object", { sdp: { type: "offer" } }],
		["something that is no SDP", { sdp: "hello" }],
	])("drops an offer and an answer with %s", (_, patch) => {
		for (const t of ["offer", "answer"] as const)
			expect(decodeSignal(raw({ t, gen: 1, sdp: SDP }, patch))).toBeUndefined();
	});

	it.each(["audio", "camera", "screen"])("drops a path with a bad %s", (k) => {
		const body = BODIES[5];
		expect(decodeSignal(raw(body, { [k]: "relay" }))).toBeUndefined();
		expect(decodeSignal(raw(body, { [k]: undefined }))).toBeUndefined();
	});

	it.each(["", "{", "null", "[]", "1", '"hello"'])(
		"drops the payload %j",
		(text) => {
			expect(decodeSignal(utf8ToBytes(text))).toBeUndefined();
		},
	);

	it("drops bytes that are not UTF-8", () => {
		expect(decodeSignal(Uint8Array.of(0xff, 0xfe))).toBeUndefined();
	});

	it("takes the size cap's last byte and drops the next", () => {
		const of = (size: number) => {
			const empty = raw({ t: "offer", gen: 1, sdp: SDP }).length;
			const sdp = SDP + "x".repeat(size - empty);
			return raw({ t: "offer", gen: 1, sdp });
		};
		expect(of(MAX_SIGNAL_BYTES).length).toBe(MAX_SIGNAL_BYTES);
		expect(decodeSignal(of(MAX_SIGNAL_BYTES))).toBeDefined();
		expect(decodeSignal(of(MAX_SIGNAL_BYTES + 1))).toBeUndefined();
	});

	it("never throws on arbitrary JSON or bytes", () => {
		fc.assert(
			fc.property(fc.json(), (j) => {
				decodeSignal(utf8ToBytes(j));
			}),
		);
		fc.assert(
			fc.property(fc.uint8Array(), (b) => {
				decodeSignal(b);
			}),
		);
	});
});

describe("signalAlias", () => {
	const pairs = CANDIDATE_PARTICIPANT_IDS.flatMap((from) =>
		CANDIDATE_PARTICIPANT_IDS.map((to) => ({ from, to })),
	);

	it("names every pair once, in 38..53", () => {
		const all = pairs.map(({ from, to }) => signalAlias(from, to));
		expect(all).toEqual(pairs.map((_, i) => 38n + BigInt(i)));
	});

	it("stays above every other track's alias", () => {
		const others = CANDIDATE_PARTICIPANT_IDS.flatMap((id) => [
			ownTrackAlias(id),
			...NOSTR_TRACKS.map((t) => nostrTrackAlias(id, t.track)),
		]);
		for (const a of others) expect(signalOfAlias(a)).toBeUndefined();
		for (let a = 0n; a < 38n; a++) expect(signalOfAlias(a)).toBeUndefined();
	});

	it("signalOfAlias is its inverse, for two different participants only", () => {
		for (const { from, to } of pairs)
			expect(signalOfAlias(signalAlias(from, to))).toEqual(
				from === to ? undefined : { from, to },
			);
		expect(signalOfAlias(54n)).toBeUndefined();
		expect(signalOfAlias(2n ** 62n)).toBeUndefined();
	});
});
