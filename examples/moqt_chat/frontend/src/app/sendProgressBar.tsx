"use client";

import { formatBitrate, formatProgress } from "@/lib/sendProgress";
import type { ChatMessage } from "@/stores/moqtChatStore";
import { useSendProgressStore } from "@/stores/sendProgressStore";

type Msg = Pick<ChatMessage, "id" | "own" | "pending" | "attachments">;

/** The in-flight send's bar under a pending own message's attachments: a
 * native <progress> plus one numbers line ("12.3 / 48.0 MB · 26% ·
 * 18.4 Mbps"). Subscribes to the send-progress store with a per-id selector,
 * so only this bar re-renders per sample; the numbers line is deliberately
 * NOT a live region (it would chatter) -- sendState.tsx's sr-only "Sending"
 * and the <progress> value carry the state for screen readers. */
export function SendProgressBar({ m }: { m: Msg }) {
	const p = useSendProgressStore((s) =>
		m.own && m.pending ? s.entries[m.id] : undefined,
	);
	const count = m.attachments?.length ?? 0;
	if (!p || count === 0) return null;
	return (
		<span className="message__progress">
			<progress
				data-testid="send-progress"
				value={p.sent}
				max={p.total}
				aria-label={
					count === 1 ? "Sending attachment" : `Sending ${count} attachments`
				}
			/>
			{/* Two no-wrap segments: at 390 px the speed wraps whole to a
			    second line (led by its separator) instead of tearing a
			    number apart. */}
			<span className="message__progress-text caption">
				<span>{`${formatProgress(p.sent, p.total)} `}</span>
				<span>{`· ${formatBitrate(p.bps)}`}</span>
			</span>
		</span>
	);
}
