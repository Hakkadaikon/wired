// Polls the lobby stats while the page is visible: once on start, every
// intervalMs, and once more when the page becomes visible; never two loads
// at a time.

import type { LobbyStats } from "./lobbyClient";

export const LOBBY_POLL_MS = 30_000;

export function startLobbyPoll(o: {
	load: () => Promise<LobbyStats | null>;
	onStats: (s: LobbyStats | null) => void;
	doc?: Document;
	intervalMs?: number;
}): () => void {
	const doc = o.doc ?? document;
	let busy = false;
	let stopped = false;
	const tick = () => {
		if (busy || doc.visibilityState === "hidden") return;
		busy = true;
		o.load()
			.catch(() => null)
			.then((s) => {
				busy = false;
				if (!stopped) o.onStats(s);
			});
	};
	const timer = setInterval(tick, o.intervalMs ?? LOBBY_POLL_MS);
	doc.addEventListener("visibilitychange", tick);
	tick();
	return () => {
		stopped = true;
		clearInterval(timer);
		doc.removeEventListener("visibilitychange", tick);
	};
}
