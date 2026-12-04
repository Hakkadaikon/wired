"use client";

// Feeds lib/noticeEdges' value-change rules with the live state and raises
// the resulting notifications. Event-like failures (a failed send, a
// rejected file, a failed Nostr action) do NOT pass through here -- their
// producers call notify() directly, because each occurrence is a new event
// even when the text repeats (see lib/noticeEdges.ts).

import { useEffect, useRef } from "react";
import {
	CONN_PHASE_START,
	type ConnPhase,
	connectionNotice,
	type NoticeSpec,
	panelErrorNotice,
} from "@/lib/noticeEdges";
import { type ConnectionState, useMoqtChatStore } from "@/stores/moqtChatStore";
import { notify } from "@/stores/notificationsStore";

function raise(n: NoticeSpec | null): void {
	if (n) notify(n.level, n.text, { toast: n.toast });
}

/** Store-backed panel errors (screen share, camera/file video): their
 * panels/inline messages stay; the history gets one entry per value
 * change, even when the producer re-sets the same text every frame. */
export function useStoreNotices(): void {
	useEffect(
		() =>
			useMoqtChatStore.subscribe((s, prev) => {
				raise(panelErrorNotice(prev.screenShareError, s.screenShareError));
				raise(panelErrorNotice(prev.video.error, s.video.error));
			}),
		[],
	);
}

/** A panel error living in hook/page state (connectError, micError): the
 * page passes the rendered value in; edges only, like the store fields. */
export function usePanelErrorNotice(text: string | null): void {
	const prev = useRef<string | null>(null);
	useEffect(() => {
		raise(panelErrorNotice(prev.current, text));
		prev.current = text;
	}, [text]);
}

/** "Connection lost" / "Reconnected". Driven by the page's render (not a
 * store subscription) because `joined` is page state: the store alone
 * cannot tell a loss from a deliberate Leave, and on Leave the store
 * subscriber would fire before React clears `joined`. */
export function useConnectionNotices(
	joined: boolean,
	roomClosed: string | null,
	state: ConnectionState,
): void {
	const phase = useRef<ConnPhase>(CONN_PHASE_START);
	useEffect(() => {
		const r = connectionNotice(phase.current, {
			joined,
			roomClosed,
			connectionState: state,
		});
		phase.current = r.phase;
		raise(r.notice);
	}, [joined, roomClosed, state]);
}
