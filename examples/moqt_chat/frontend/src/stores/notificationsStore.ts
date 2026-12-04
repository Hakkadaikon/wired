// The notification slice (moqt-chat-ux-plan.md section 2) in its OWN store:
// useMoqtChat() subscribes to the whole of useMoqtChatStore, so putting
// notify/expiry/dismiss there would re-render the entire page per toast
// tick. Here only <Toast /> (and Task 3's history view) subscribe.

import { create } from "zustand";
import {
	appendNotification,
	MAX_VISIBLE_TOASTS,
	type Notification,
	type NotificationLevel,
} from "@/lib/notifications";

export type NotificationsState = {
	notifications: Notification[]; // this page session's history, newest last, capped (lib/notifications.ts)
	toasts: Notification[]; // the visible toasts, at most MAX_VISIBLE_TOASTS; a subset of notifications
	notificationsSeenId: number; // last notification id seen in the history; unread = ids above it
	notify: (
		level: NotificationLevel,
		text: string,
		opts?: { toast?: boolean },
	) => void;
	dismissToast: (id: number) => void;
	markNotificationsSeen: () => void;
};

let nextNotificationId = 1;

export const useNotificationsStore = create<NotificationsState>((set) => ({
	notifications: [],
	toasts: [],
	notificationsSeenId: 0,
	// Dismissing or expiring a toast removes it from `toasts` only; the
	// entry stays in `notifications` for the history.
	notify: (level, text, opts) =>
		set((s) => {
			const n = { id: nextNotificationId++, at: Date.now(), level, text };
			return {
				notifications: appendNotification(s.notifications, n),
				toasts:
					opts?.toast === false
						? s.toasts
						: [...s.toasts, n].slice(-MAX_VISIBLE_TOASTS),
			};
		}),
	dismissToast: (id) =>
		set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
	markNotificationsSeen: () =>
		set((s) => ({
			notificationsSeenId: s.notifications.at(-1)?.id ?? s.notificationsSeenId,
		})),
}));

/** notify for non-React call sites (store subscribers, timers, effects). */
export function notify(
	level: NotificationLevel,
	text: string,
	opts?: { toast?: boolean },
): void {
	useNotificationsStore.getState().notify(level, text, opts);
}
