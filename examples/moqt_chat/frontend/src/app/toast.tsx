"use client";

import { useCallback, useEffect, useRef } from "react";
import {
	type Notification,
	type NotificationLevel,
	toastLifetimeMs,
} from "@/lib/notifications";
import { useNotificationsStore } from "@/stores/notificationsStore";
import { Icon, type IconName } from "./icons";

/** Level icon mapping, shared with the history view (noticeList.tsx). */
export const LEVEL_ICONS: Record<NotificationLevel, IconName> = {
	info: "info",
	warning: "alert",
	error: "error",
};

/** sr-only severity word, so the level is never told by colour alone. */
export function LevelWord({ level }: { level: NotificationLevel }) {
	if (level === "info") return null;
	return (
		<span className="sr-only">
			{level === "error" ? "Error: " : "Warning: "}
		</span>
	);
}

/** One toast: level icon, the text (with an sr-only severity word, so the
 * level is not colour-alone), a close button. Hovered or focus-within it
 * does not expire; the timer resumes once BOTH are gone. */
function ToastItem({ t }: { t: Notification }) {
	const dismissToast = useNotificationsStore((s) => s.dismissToast);
	const left = useRef(toastLifetimeMs(t.level));
	const since = useRef(0);
	const timer = useRef(0);
	const running = useRef(false);
	const hovered = useRef(false);
	const focused = useRef(false);
	const start = useCallback(() => {
		if (running.current) return;
		running.current = true;
		since.current = Date.now();
		timer.current = window.setTimeout(() => dismissToast(t.id), left.current);
	}, [dismissToast, t.id]);
	const stop = () => {
		if (!running.current) return;
		running.current = false;
		window.clearTimeout(timer.current);
		left.current = Math.max(0, left.current - (Date.now() - since.current));
	};
	const sync = () => {
		if (hovered.current || focused.current) stop();
		else start();
	};
	const enter = () => {
		hovered.current = true;
		sync();
	};
	const leave = () => {
		hovered.current = false;
		sync();
	};
	const focus = () => {
		focused.current = true;
		sync();
	};
	const blur = () => {
		focused.current = false;
		sync();
	};
	useEffect(() => {
		start();
		return () => {
			// running is reset so StrictMode's double-effect re-arms the timer.
			window.clearTimeout(timer.current);
			running.current = false;
		};
	}, [start]);
	return (
		// biome-ignore lint/a11y/noStaticElementInteractions: hover/focus-within only pause the expiry timer; the interactive control is the button below
		<div
			className="toast"
			data-testid="toast"
			data-level={t.level}
			style={{ order: t.id }}
			onMouseEnter={enter}
			onMouseLeave={leave}
			onFocus={focus}
			onBlur={blur}
		>
			<span className="toast__icon">
				<Icon name={LEVEL_ICONS[t.level]} />
			</span>
			<span className="toast__text" title={t.text}>
				<LevelWord level={t.level} />
				{t.text}
			</span>
			<button
				type="button"
				className="toast__close"
				aria-label="Dismiss notification"
				onClick={() => dismissToast(t.id)}
			>
				<Icon name="x" />
			</button>
		</div>
	);
}

/** The page's toasts (at most three, the store's `toasts`), in two
 * ALWAYS-MOUNTED live regions -- polite for info, assertive for warning and
 * error -- so screen readers announce insertions reliably; aria-atomic off
 * so an insertion does not re-read the toasts already shown. The regions
 * are display: contents and each toast carries `order`, so the stack stays
 * one column in arrival order across both regions. */
export function Toast() {
	const toasts = useNotificationsStore((s) => s.toasts);
	return (
		<div className="toasts">
			<div className="toasts__region" role="status" aria-atomic="false">
				{toasts
					.filter((t) => t.level === "info")
					.map((t) => (
						<ToastItem key={t.id} t={t} />
					))}
			</div>
			<div className="toasts__region" role="alert" aria-atomic="false">
				{toasts
					.filter((t) => t.level !== "info")
					.map((t) => (
						<ToastItem key={t.id} t={t} />
					))}
			</div>
		</div>
	);
}
