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
	let started = false; // an entry exists
	let publishedAt = Number.NEGATIVE_INFINITY;
	const publish = (now: number) => {
		started = true;
		publishedAt = now;
		// A window spanning no time (one sample, or the header and the first
		// write in the same ms) is no rate yet: bps null hides the speed.
		const s = w.samples; // never empty here: publish follows a sample
		const span = s[s.length - 1].t - s[0].t;
		const bps = span > 0 ? bitsPerSecond(w, now) : null;
		setSendProgress(id, { sent, total, bps });
	};
	// The tick only refreshes an existing entry: a text-only send, and a
	// send still on its (0, total) header sample, never show a bar.
	const tick = setInterval(() => {
		if (started) publish(Date.now());
	}, PROGRESS_TICK_MS);
	try {
		await send((s, t) => {
			const now = Date.now();
			sent = s;
			total = t;
			rateWindowPush(w, now, s);
			// Only a real partial starts the bar: the client reports the
			// header write as (0, total), and a one-write attachment jumps
			// straight to (total, total) -- neither should flash a bar.
			// Once started, the final sample always goes through.
			if (s > 0 && s < t) {
				if (!started || now - publishedAt >= PROGRESS_PUBLISH_MS) publish(now);
			} else if (s === t && started) publish(now);
		});
	} finally {
		clearInterval(tick);
		clearSendProgress(id);
	}
}
