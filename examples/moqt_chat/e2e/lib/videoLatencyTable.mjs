// The s32 evidence table: one Markdown row per profile and track.

/** The hub stats counters a profile reports as deltas. */
export const HUB_FIELDS = [
	"relay_full",
	"rel_capped",
	"dropped",
	"reset",
	"rel_stall",
	"rel_overflow",
];

const fmt = (v) => (v === null || v === undefined ? "-" : String(v));
// "<last key part>:<count> ..." of the counters under prefix (a reset's
// cause or code), "0" for none.
const countsBy = (c, prefix) =>
	Object.entries(c ?? {})
		.filter(([k]) => k.startsWith(prefix))
		.map(([k, v]) => `${k.split(".").pop()}:${v}`)
		.join(" ") || "0";

// The sender's bitrate target after its last change in the window ("-":
// it did not change, so it is still the max).
const bitrateKbps = (bps) => (bps === undefined ? "-" : Math.round(bps / 1000));

function rowsOf(name, r) {
	return Object.entries(r.latency).map(([key, l]) => {
		const [track, variant] = key.split(" ")[1].split("/");
		const f = r.freezes[track];
		const px = r.proxy[0];
		return [
			name,
			key.split(" ")[1],
			`${fmt(l.p50)}/${fmt(l.p95)}/${fmt(l.p99)}/${fmt(l.max)}`,
			`${l.sent}/${l.rendered}`,
			`${f.over500}/${f.over1000}/${f.longestMs}`,
			countsBy(r.senderCounters, `${track}.sendReset.${variant}.`),
			countsBy(r.viewerCounters, `${track}.recvReset.`),
			HUB_FIELDS.map((h) => fmt(r.hub[h])).join("/"),
			`${px.upKbps}/${r.proxy[1].downKbps}`,
			`${fmt(px.upQueueDrops)}/${fmt(px.upMaxQueueMs)}`,
			bitrateKbps(r.senderCounters?.[`${track}.bitrate.${variant}`]),
			`${px.upPackets}/${r.proxy[1].downPackets}`,
			voiceCell(r.voice),
		].join(" | ");
	});
}

const ms1 = (v) => (v === undefined ? "-" : v.toFixed(1));
const voiceCell = (v) =>
	v.loss
		? `${ms1(v.drainLatencyMs?.p50)}/${ms1(v.drainLatencyMs?.p95)} ${(v.loss.lossRate * 100).toFixed(1)}%`
		: "-";

/** results: {profile: one measure() result}. */
export function table(results) {
	const head = [
		"profile",
		"track",
		"latency ms p50/p95/p99/max",
		"frames sent/rendered",
		"freezes >500/>1000 ms / longest ms",
		"sender resets by cause",
		"viewer resets by code",
		`hub ${HUB_FIELDS.join("/")}`,
		"user1 up / user2 down kbps",
		"uplink queue drops / max queue ms",
		"sender last bitrate kbps",
		"user1 up / user2 down packets",
		"voice send-to-drain ms p50/p95, loss",
	];
	const rows = Object.entries(results).flatMap(([n, r]) => rowsOf(n, r));
	return [head, head.map(() => "---")]
		.map((h) => h.join(" | "))
		.concat(rows)
		.map((l) => `| ${l} |`)
		.join("\n");
}
