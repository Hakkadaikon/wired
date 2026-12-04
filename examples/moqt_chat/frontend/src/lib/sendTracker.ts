// Wraps one message send with progress tracking (moqt-chat-ux-plan.md task
// 5): receives the client's onProgress(sent, total) samples, publishes
// {sent, total, bps} to the send-progress store under the STORE message id,
// and removes the entry (and its timer) when the send settles either way.
// Uses the global timer and clock so vitest's fake timers drive it.

import { clearSendProgress, setSendProgress } from "@/stores/sendProgressStore";
import { bitsPerSecond, rateWindowInit, rateWindowPush } from "./sendProgress";

/** Publish at most ~5 samples a second; the final (total, total) one always
 * goes through, so the bar is never left short of 100%. */
export const PROGRESS_PUBLISH_MS = 200;

/** While the send is in flight the rate is re-read every second, so a
 * stalled send drops to 0 bps after RATE_STALL_MS instead of freezing. */
export const PROGRESS_TICK_MS = 1000;

export async function trackedSend(
	id: number,
	send: (onProgress: (sent: number, total: number) => void) => Promise<void>,
): Promise<void> {
	const w = rateWindowInit();
	let sent = 0;
	let total = 0;
	let publishedAt = Number.NEGATIVE_INFINITY;
	const publish = (now: number) => {
		publishedAt = now;
		setSendProgress(id, { sent, total, bps: bitsPerSecond(w, now) });
	};
	// No entry until the first sample: a text-only send never shows a bar.
	const tick = setInterval(() => {
		if (w.samples.length > 0) publish(Date.now());
	}, PROGRESS_TICK_MS);
	try {
		await send((s, t) => {
			const now = Date.now();
			sent = s;
			total = t;
			rateWindowPush(w, now, s);
			if (s === t || now - publishedAt >= PROGRESS_PUBLISH_MS) publish(now);
		});
	} finally {
		clearInterval(tick);
		clearSendProgress(id);
	}
}
