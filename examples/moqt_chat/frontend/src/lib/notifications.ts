// In-page notifications (moqt-chat-ux-plan.md section 2): a per-session,
// append-only list the toasts and the history tab both read. Pure list
// operations live here; the state is a slice of moqtChatStore.

export type NotificationLevel = "info" | "warning" | "error";

export type Notification = {
	id: number; // store-assigned, monotonically increasing
	at: number; // epoch ms
	level: NotificationLevel;
	text: string;
};

/** The history keeps this many entries; the oldest leaves first. */
export const NOTIFICATIONS_MAX = 100;

/** At most this many toasts on screen; the oldest visible one leaves. */
export const MAX_VISIBLE_TOASTS = 3;

/** How long a toast stays, by severity: the worse, the longer to read. */
export const TOAST_LIFETIME_MS: Record<NotificationLevel, number> = {
	info: 5000,
	warning: 8000,
	error: 15000,
};

export function toastLifetimeMs(level: NotificationLevel): number {
	return TOAST_LIFETIME_MS[level];
}

/** The list with n appended (newest last), capped at NOTIFICATIONS_MAX. */
export function appendNotification(
	list: Notification[],
	n: Notification,
): Notification[] {
	return [...list, n].slice(-NOTIFICATIONS_MAX);
}

/** Entries added after the last-seen marker (a notification id). */
export function unreadCount(list: Notification[], lastSeenId: number): number {
	return list.filter((n) => n.id > lastSeenId).length;
}
