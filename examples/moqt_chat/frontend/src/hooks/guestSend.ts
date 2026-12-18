// A guest's (keyless) chat sends and their transport-switch re-sends,
// apart from useMoqtChat.ts, which is at its Halstead cap. A guest's text
// part carries a messageId; receivers drop a repeat by
// "<sender>:<messageId>", so a re-send under the same id is harmless.
import type { ChatAttachment, MoqtChatClient } from "@/lib/moqtClient";

export type GuestSender = Pick<MoqtChatClient, "sendMessage" | "takeMessageId">;

// Own text-only chat for republishGuest; 16 as MoqNostr's SENT_MAX.
const sent: { at: number; messageId: number; text: string }[] = [];

/** Re-sends the text-only chat sent within `withinMs` on `c`, each under
 * its first messageId; a failed re-send is swallowed (best-effort). */
export async function republishGuest(
	c: Pick<MoqtChatClient, "sendMessage">,
	withinMs: number,
): Promise<void> {
	const since = Date.now() - withinMs;
	for (const m of sent)
		if (m.at >= since)
			await c.sendMessage(m.text, [], undefined, m.messageId).catch(() => {});
}

/** Forgets the sent list (the session's teardown). */
export function clearGuestSent(): void {
	sent.length = 0;
}

/** A send without a signed event. Text-only ones are kept for
 * republishGuest; one the switch cut off mid-write (the old session closed
 * or STOP_SENDINGed under it) goes again on `current()` under the same
 * messageId, as openMoqNostr does for signed chat. Attachments do not. */
export async function sendGuest(
	c: GuestSender,
	current: () => GuestSender | null,
	text: string,
	attachments: ChatAttachment[],
	onProgress: (sent: number, total: number) => void,
): Promise<void> {
	if (attachments.length) {
		await c.sendMessage(text, attachments, onProgress);
		return;
	}
	const messageId = c.takeMessageId();
	try {
		await c.sendMessage(text, [], onProgress, messageId);
	} catch (err) {
		const now = current();
		if (!now || now === c) throw err;
		await now.sendMessage(text, [], onProgress, messageId);
	}
	sent.push({ at: Date.now(), messageId, text });
	if (sent.length > 16) sent.shift();
}
