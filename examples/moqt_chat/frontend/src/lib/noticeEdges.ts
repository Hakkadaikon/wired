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
import { closeMessage } from "@/lib/roomAuth";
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

/** The client's own connect-failure reasons (moqtClient.ts), worded for a
 * reader; a browser's WebTransport message passes through as it is. */
const CONNECT_REASONS: Record<string, string> = {
	closed: "the hub closed the session before it was ready",
	"no hub SETUP in time": "the hub did not answer in time",
};

/** The history entry for a failed connect: the raw error alone ("closed",
 * "no hub SETUP in time") means nothing in a list read later. The panel
 * keeps its own "Could not connect" heading with the raw text. */
export function couldNotConnectText(err: string | null): string | null {
	return err ? `Could not connect: ${CONNECT_REASONS[err] ?? err}` : null;
}

/** The history entry for a final close: the final screen's own message.
 * id-taken has none -- it rejoins as another id and says so in a toast. */
export function roomClosedText(token: string | null): string | null {
	return token && token !== "id-taken"
		? `Room closed: ${closeMessage(token)}`
		: null;
}

/** Latch over the connection: `down` is set at the one loss report and
 * cleared at the one recovery report, so a reconnect loop's repeated
 * disconnected/connecting states raise nothing in between. */
export type ConnPhase = { down: boolean };

export const CONN_PHASE_START: ConnPhase = { down: false };

/** One step of {joined, connectionState, roomClosed}. `joined` is the
 * page's "the user is in the room" state: without it a deliberate Leave
 * (which also moves connected -> disconnected) would be reported as a
 * loss. `roomClosed` guards the room-end teardown explicitly, instead of
 * relying on `joined` having been cleared by the time the disconnect
 * renders. */
export function connectionNotice(
	phase: ConnPhase,
	snap: {
		joined: boolean;
		connectionState: ConnectionState;
		roomClosed?: string | null;
	},
): { phase: ConnPhase; notice: NoticeSpec | null } {
	if (snap.connectionState === "connected")
		return {
			phase: CONN_PHASE_START,
			notice: phase.down
				? { level: "info", text: "Reconnected", toast: true }
				: null,
		};
	// Not in the room: a leave, a room end, or a first join still underway.
	if (!snap.joined || snap.roomClosed)
		return { phase: CONN_PHASE_START, notice: null };
	if (snap.connectionState === "disconnected" && !phase.down)
		return {
			phase: { down: true },
			notice: { level: "error", text: "Connection lost", toast: false },
		};
	return { phase, notice: null };
}
