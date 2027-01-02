import { describe, expect, it } from "vitest";
import { linkRows } from "../linkStats";

const MIDS = { audio: "0", camera: "1", screen: "2" };

// The entries and member names of Chrome 159's getStats().
const VOICE_IN = {
	type: "inbound-rtp",
	id: "IA",
	mid: "0",
	packetsReceived: 1000,
	packetsLost: 20,
	jitterBufferDelay: 60,
	jitterBufferEmittedCount: 1000,
	concealedSamples: 30,
	silentConcealedSamples: 10,
	totalSamplesReceived: 1000,
};
const CAMERA_IN = {
	type: "inbound-rtp",
	id: "IV",
	mid: "1",
	packetsReceived: 500,
	packetsLost: 9,
	nackCount: 8,
	pliCount: 2,
	freezeCount: 3,
	totalFreezesDuration: 1.5,
	jitterBufferDelay: 5,
	jitterBufferEmittedCount: 100,
};
const SCREEN_OUT = {
	type: "outbound-rtp",
	id: "OV",
	mid: "2",
	packetsSent: 300,
	nackCount: 4,
	pliCount: 1,
	bytesSent: 90_000,
	retransmittedBytesSent: 4800,
};
const REPORT = {
	type: "remote-inbound-rtp",
	localId: "OV",
	packetsLost: 6,
	fractionLost: 0.02,
	roundTripTime: 0.08,
};

describe("linkRows", () => {
	it("voice in: loss, buffer and made-up samples without the silence", () => {
		expect(linkRows([VOICE_IN], MIDS)).toEqual([
			{
				kind: "audio",
				dir: "in",
				packets: 1000,
				lost: 20,
				nack: 0,
				pli: 0,
				bufferMs: 60,
				freezes: 0,
				freezeMs: 0,
				concealed: 0.02,
				samples: 1000,
			},
		]);
	});

	it("video in: requests made, freezes and buffer", () => {
		expect(linkRows([CAMERA_IN], MIDS)).toEqual([
			{
				kind: "camera",
				dir: "in",
				packets: 500,
				lost: 9,
				nack: 8,
				pli: 2,
				bufferMs: 50,
				freezes: 3,
				freezeMs: 1500,
				concealed: 0,
				samples: 0,
			},
		]);
	});

	it("out: the peer's requests, and the loss it reported", () => {
		const row = {
			kind: "screen",
			dir: "out",
			packets: 300,
			lost: 6,
			nack: 4,
			pli: 1,
			bytes: 90_000,
			resentBytes: 4800,
			lossNow: 0.02,
			rttMs: 80,
		};
		const other = { ...REPORT, localId: "OA", packetsLost: 99 };
		expect(linkRows([other, REPORT, SCREEN_OUT], MIDS)).toEqual([row]);
		expect(linkRows([other, SCREEN_OUT], MIDS)).toEqual([
			{ ...row, lost: 0, lossNow: 0, rttMs: 0 },
		]);
	});

	it("leaves out a stream that carried nothing, and other m-lines", () => {
		const idle = { ...SCREEN_OUT, packetsSent: 0 };
		const foreign = { ...CAMERA_IN, mid: "7" };
		expect(linkRows([idle, foreign, { type: "codec" }], MIDS)).toEqual([]);
	});
});
