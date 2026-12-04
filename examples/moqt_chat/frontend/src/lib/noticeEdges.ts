// Which error reports become notifications (moqt-chat-ux-plan.md section 2).
//
// Two kinds of source, on purpose:
// - STATE-like (panel-backed error fields, connectionState): the same value
//   may be re-set every frame (a bad screen chunk), so a notification rises
//   only on a VALUE CHANGE -- the pure edge rules below. The panels keep
//   rendering from the state itself.
// - EVENT-like (a failed send, a rejected file, a failed Nostr action):
//   every occurrence is a new event even with the same text, so the
//   producer calls notify() directly; nothing here watches those.

import type { NotificationLevel } from "@/lib/notifications";
import type { ConnectionState } from "@/stores/moqtChatStore";

export type NoticeSpec = {
	level: NotificationLevel;
	text: string;
	toast: boolean;
};

/** A panel-backed error field changed to a (new) text: one history entry,
 * no toast -- the panel itself stays the visible report. Clearing raises
 * nothing and re-arms the same text. */
export function panelErrorNotice(
	prev: string | null | undefined,
	curr: string | null | undefined,
): NoticeSpec | null {
	if (!curr || curr === prev) return null;
	return { level: "error", text: curr, toast: false };
}

/** Latch over the connection: `down` is set at the one loss report and
 * cleared at the one recovery report, so a reconnect loop's repeated
 * disconnected/connecting states raise nothing in between. */
export type ConnPhase = { down: boolean };

export const CONN_PHASE_START: ConnPhase = { down: false };

/** One step of {joined, connectionState}. `joined` is the page's "the user
 * is in the room" state: without it a deliberate Leave (which also moves
 * connected -> disconnected) would be reported as a loss. */
export function connectionNotice(
	phase: ConnPhase,
	snap: { joined: boolean; connectionState: ConnectionState },
): { phase: ConnPhase; notice: NoticeSpec | null } {
	if (snap.connectionState === "connected")
		return {
			phase: CONN_PHASE_START,
			notice: phase.down
				? { level: "info", text: "Reconnected", toast: true }
				: null,
		};
	// Not joined: a leave, a room end, or a first join still underway.
	if (!snap.joined) return { phase: CONN_PHASE_START, notice: null };
	if (snap.connectionState === "disconnected" && !phase.down)
		return {
			phase: { down: true },
			notice: { level: "error", text: "Connection lost", toast: false },
		};
	return { phase, notice: null };
}
