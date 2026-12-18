// sendChatMessage's task-5 half: the failure-text mapping reaches the
// notification, and progress samples live in the send-progress store only
// while the send is in flight. Split from useMoqtChat.test.ts, which is at
// its Halstead file cap.

import { afterEach, describe, expect, it, vi } from "vitest";
import { SendFailedError } from "@/lib/sendErrors";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { useNotificationsStore } from "@/stores/notificationsStore";
import { useSendProgressStore } from "@/stores/sendProgressStore";
import { sendChatMessage } from "../useMoqtChat";

function fakeStore() {
	const s = useMoqtChatStore.getState();
	s.clearMessages();
	return {
		addMessage: s.addMessage,
		updateMessage: s.updateMessage,
		nostrPubkey: null,
	};
}
const msgs = () => useMoqtChatStore.getState().messages;
const notifications = () => useNotificationsStore.getState().notifications;
const progressEntries = () => useSendProgressStore.getState().entries;

describe("sendChatMessage progress and failure text", () => {
	afterEach(() =>
		useNotificationsStore.setState({ notifications: [], toasts: [] }),
	);

	it("a SendFailedError maps to the bytes text; the progress entry is gone", async () => {
		const client = {
			takeMessageId: () => 1,
			sendMessage: vi
				.fn()
				.mockRejectedValue(
					new SendFailedError(12_300_000, 48_000_000, new Error("x")),
				),
		};
		await sendChatMessage(() => client, fakeStore(), "user1", "", [], null);
		expect(notifications()).toHaveLength(1);
		expect(notifications()[0]).toMatchObject({
			level: "error",
			text: "Not sent: connection closed after 12.3 of 48.0 MB",
		});
		expect(msgs()[0]).toMatchObject({ failed: true, pending: false });
		expect(progressEntries()).toEqual({});
	});

	it("progress samples land in the send-progress store during the send and are removed after", async () => {
		let during: unknown;
		const client = {
			takeMessageId: () => 1,
			sendMessage: vi.fn(
				async (
					_t: string,
					_a: unknown[],
					on?: (s: number, t: number) => void,
				) => {
					on?.(50, 100);
					during = Object.values(progressEntries());
					return 1; // the messageId
				},
			),
		};
		await sendChatMessage(() => client, fakeStore(), "user1", "", [], null);
		// One sample: no rate yet, so no speed (bps null).
		expect(during).toEqual([{ sent: 50, total: 100, bps: null }]);
		expect(progressEntries()).toEqual({});
	});
});
