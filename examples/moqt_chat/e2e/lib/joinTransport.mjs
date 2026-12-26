// Pure summary of repeated joins: which transport each one ended on and how
// long it took (s41).

import { percentileStats } from "./voiceMetrics.mjs";

function stats(joins, total) {
	const ms = joins.map((j) => j.joinMs).filter((v) => v !== null);
	const p = percentileStats(ms);
	return {
		joins: joins.length,
		share: joins.length / total,
		retried: joins.filter((j) => j.wtAttempts > 1).length,
		p50: p?.p50 ?? null,
		p95: p?.p95 ?? null,
		max: p ? Math.max(...ms) : null,
	};
}

/** @param {{transport: string, joinMs: number|null, wtAttempts?: number}[]}
 * joins a join that never connected has joinMs null; on Auto every connect
 * attempt opens one WebTransport */
export function summarizeJoins(joins) {
	const names = [...new Set(joins.map((j) => j.transport))];
	const of = (n) => joins.filter((j) => j.transport === n);
	return Object.fromEntries([
		["all", stats(joins, joins.length)],
		...names.map((n) => [n, stats(of(n), joins.length)]),
	]);
}

const cells = (name, s) => [
	name,
	s.joins,
	`${Math.round(s.share * 100)}%`,
	s.retried,
	[s.p50, s.p95, s.max].map((v) => v ?? "-").join("/"),
];

/** summarizeJoins' result as a Markdown table. */
export function joinTable(summary) {
	const head = [
		...["transport", "joins", "share", "over 1 attempt"],
		"join ms p50/p95/max",
	];
	return [
		head,
		head.map(() => "---"),
		...Object.entries(summary).map(([n, s]) => cells(n, s)),
	]
		.map((r) => `| ${r.join(" | ")} |`)
		.join("\n");
}
