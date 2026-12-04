"use client";

// The notification history (moqt-chat-ux-plan.md section 2, History): the
// place to READ when which notification happened. The badge and bell live
// here too, each with its own store subscription, so an arrival re-renders
// them and the open list -- never the whole room page.

import { useEffect, useRef } from "react";
import {
	badgeText,
	formatClockTime,
	type Notification,
	unreadCount,
} from "@/lib/notifications";
import { useNotificationsStore } from "@/stores/notificationsStore";
import { Icon } from "./icons";
import { LEVEL_ICONS, LevelWord } from "./toast";
import { Tooltip } from "./tooltip";

/** The unread count: a signage tag (aria-hidden) plus the words a screen
 * reader needs, so the parent button's name carries the count. */
export function NoticesBadge() {
	const unread = useNotificationsStore((s) =>
		unreadCount(s.notifications, s.notificationsSeenId),
	);
	if (!unread) return null;
	return (
		<>
			<span
				className="notices-badge"
				data-testid="notices-badge"
				aria-hidden="true"
			>
				{badgeText(unread)}
			</span>
			<span className="sr-only">, {unread} unread</span>
		</>
	);
}

/** The room header's bell (hidden on phones, where Notices is a tab). */
export function NoticesBell({
	open,
	onToggle,
}: {
	open: boolean;
	onToggle: () => void;
}) {
	return (
		<Tooltip tip="Notification history">
			<button
				type="button"
				id="notices-bell"
				className="sign sign--outline sign--icon notices-bell"
				data-testid="notices-bell"
				aria-expanded={open}
				aria-controls="notices-panel"
				onClick={onToggle}
			>
				<Icon name="bell" />
				<span className="sr-only">Notices</span>
				<NoticesBadge />
			</button>
		</Tooltip>
	);
}

function NoticeRow({ n, isNew }: { n: Notification; isNew: boolean }) {
	return (
		<li
			className="notice-log__row"
			data-level={n.level}
			data-new={isNew || undefined}
		>
			<time dateTime={new Date(n.at).toISOString()}>
				{formatClockTime(n.at)}
			</time>
			<span className="notice-log__icon">
				<Icon name={LEVEL_ICONS[n.level]} />
			</span>
			<p className="notice-log__text">
				<LevelWord level={n.level} />
				{n.text}
			</p>
			{isNew && <span className="notice-log__new">new</span>}
		</li>
	);
}

/** The history list: newest first, the full text (toasts clamp, this view
 * does not). Rows unread at open keep a visible "new" word while it stays
 * open; being open marks everything seen, arrivals included. Not a live
 * region -- the toasts already announce. */
export function NoticesPanel({ onClose }: { onClose: () => void }) {
	const notifications = useNotificationsStore((s) => s.notifications);
	const markSeen = useNotificationsStore((s) => s.markNotificationsSeen);
	// The marker as it was when the panel opened; ids above it are "new".
	const openedAbove = useRef(-1);
	if (openedAbove.current < 0)
		openedAbove.current = useNotificationsStore.getState().notificationsSeenId;
	// Being open marks seen: on mount and again on every arrival.
	useEffect(() => {
		if (notifications.length > 0) markSeen();
	}, [markSeen, notifications]);
	return (
		<section
			id="notices-panel"
			className="notices-panel"
			aria-labelledby="notices-heading"
		>
			<button
				type="button"
				className="sign sign--outline notices-close"
				onClick={onClose}
			>
				<Icon name="x" />
				Close
			</button>
			<h2 id="notices-heading">Notices</h2>
			{notifications.length === 0 ? (
				<p className="caption">No notifications yet</p>
			) : (
				<ol className="notice-log" data-testid="notices-list">
					{[...notifications].reverse().map((n) => (
						<NoticeRow key={n.id} n={n} isNew={n.id > openedAbove.current} />
					))}
				</ol>
			)}
		</section>
	);
}
