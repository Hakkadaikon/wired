// What a direct link counted, out of RTCPeerConnection.getStats(): one row
// per kind of media and direction. The counts run from the link's start, so
// its last row sums the link up however long it ran, and two rows give any
// stretch in between.

import { KINDS, type Kind } from "./rtcSignal";

/** In both directions the receiving end counts `lost`, before any repair,
 * and it made the requests in `nack` and `pli`. */
export type LinkRow = {
	kind: Kind;
	dir: "in" | "out";
	packets: number;
	lost: number;
	nack: number;
	pli: number;
	/** Out: payload bytes, and those of them sent again. */
	bytes?: number;
	resentBytes?: number;
	/** Out: the share lost in the peer's last report, and the round trip. */
	lossNow?: number;
	rttMs?: number;
	/** In: the mean time in the jitter buffer. */
	bufferMs?: number;
	/** In: how often and how long the video stood still; 0 for voice. */
	freezes?: number;
	freezeMs?: number;
	/** In: the share of voice samples made up, silence aside; 0 for video. */
	concealed?: number;
	/** In: how many voice samples that is a share of. */
	samples?: number;
};

type Entry = Partial<Record<string, string | number>>;

const num = (s: Entry | undefined, key: string) => Number(s?.[key] ?? 0);
const mean = (sum: number, n: number) => (n > 0 ? sum / n : 0);

function rowIn(kind: Kind, s: Entry): LinkRow {
	const madeUp = num(s, "concealedSamples") - num(s, "silentConcealedSamples");
	const waited = num(s, "jitterBufferDelay");
	return {
		kind,
		dir: "in",
		packets: num(s, "packetsReceived"),
		lost: num(s, "packetsLost"),
		nack: num(s, "nackCount"),
		pli: num(s, "pliCount"),
		bufferMs: 1000 * mean(waited, num(s, "jitterBufferEmittedCount")),
		freezes: num(s, "freezeCount"),
		freezeMs: 1000 * num(s, "totalFreezesDuration"),
		concealed: mean(madeUp, num(s, "totalSamplesReceived")),
		samples: num(s, "totalSamplesReceived"),
	};
}

/** `report`: the peer's last receiver report on the stream, if one came. */
const rowOut = (kind: Kind, s: Entry, report?: Entry): LinkRow => ({
	kind,
	dir: "out",
	packets: num(s, "packetsSent"),
	lost: num(report, "packetsLost"),
	nack: num(s, "nackCount"),
	pli: num(s, "pliCount"),
	bytes: num(s, "bytesSent"),
	resentBytes: num(s, "retransmittedBytesSent"),
	lossNow: num(report, "fractionLost"),
	rttMs: 1000 * num(report, "roundTripTime"),
});

/** The rows of every kind that had packets. `mids`: the kinds' m-lines. */
export function linkRows(
	stats: Iterable<unknown>,
	mids: Record<Kind, string | null>,
): LinkRow[] {
	const all = [...stats] as Entry[];
	const rows = (kind: Kind) => {
		const of = (type: string) =>
			all.filter((s) => s.type === type && s.mid === mids[kind]);
		const reportOn = (s: Entry) =>
			all.find((r) => r.type === "remote-inbound-rtp" && r.localId === s.id);
		return [
			...of("inbound-rtp").map((s) => rowIn(kind, s)),
			...of("outbound-rtp").map((s) => rowOut(kind, s, reportOn(s))),
		];
	};
	return KINDS.flatMap(rows).filter((r) => r.packets > 0);
}
