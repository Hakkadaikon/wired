// Per-message send progress in its OWN store, for the same reason the
// notifications got one: useMoqtChat() subscribes to the whole chat store,
// so a progress sample there would re-render the entire page. Here only the
// pending bubble's <SendProgressBar> subscribes, with a per-id selector.
// Written by lib/sendTracker.ts; an entry exists only while its send is in
// flight and has reported at least one sample.

import { create } from "zustand";

/** bps is null until the tracker has two samples (no real rate yet): the
 * bar renders at once, the speed only when it means something. */
export type SendProgress = { sent: number; total: number; bps: number | null };

type SendProgressState = { entries: Record<number, SendProgress> };

export const useSendProgressStore = create<SendProgressState>(() => ({
	entries: {},
}));

export function setSendProgress(id: number, p: SendProgress): void {
	useSendProgressStore.setState((s) => ({
		entries: { ...s.entries, [id]: p },
	}));
}

export function clearSendProgress(id: number): void {
	useSendProgressStore.setState((s) => {
		if (!(id in s.entries)) return s; // same object: no notify, no re-render
		const entries = { ...s.entries };
		delete entries[id];
		return { entries };
	});
}
