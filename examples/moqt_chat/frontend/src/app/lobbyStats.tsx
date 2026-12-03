"use client";

import { useEffect, useState } from "react";
import {
	fetchLobbyStats,
	lobbyPins,
	type LobbyStats as Stats,
} from "@/lib/lobbyClient";
import { startLobbyPoll } from "@/lib/lobbyPoll";
import { Icon } from "./icons";
import { InfoTip } from "./tooltip";

// A bare origin: fetchLobbyStats builds `/?lobby=1` relative to it.
export const LOBBY_URL =
	process.env.NEXT_PUBLIC_LOBBY_URL || "https://localhost:4434/";

/** One count as text: "<n>/<max>", or a quiet dash while unknown. */
function Count({ n, max }: { n?: number; max?: number }) {
	if (n === undefined) return <span className="lobby__count">—</span>;
	return (
		<span className="lobby__count">
			<span className="lobby__n">{n}</span>/{max}
		</span>
	);
}

/** The hub's two numbers; no live region: a 30 s poll would talk over the
 * form. */
export function LobbyStatsView({ stats }: { stats: Stats | null | undefined }) {
	return (
		<div className="lobby">
			<span className="lobby__stat" data-testid="lobby-rooms">
				<Icon name="chat" />
				Rooms <Count n={stats?.rooms} max={stats?.roomsMax} />
			</span>
			<span className="lobby__stat" data-testid="lobby-talking">
				<Icon name="users" />
				Talking <Count n={stats?.people} max={stats?.peopleMax} />
			</span>
			<InfoTip
				label="About these numbers"
				tip="Open rooms and people talking on this server, out of its limits. Refreshed every 30 seconds."
			/>
		</div>
	);
}

export function LobbyStats({
	formUrl,
	certHash,
}: {
	formUrl: string;
	certHash: string;
}) {
	const [stats, setStats] = useState<Stats | null>();
	useEffect(
		() =>
			startLobbyPoll({
				load: () =>
					fetchLobbyStats(LOBBY_URL, lobbyPins(LOBBY_URL, formUrl, certHash)),
				onStats: setStats,
			}),
		[formUrl, certHash],
	);
	return <LobbyStatsView stats={stats} />;
}
