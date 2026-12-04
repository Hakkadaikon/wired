"use client";

import { useCallback, useEffect, useRef } from "react";
import {
	type Notification,
	type NotificationLevel,
	toastLifetimeMs,
} from "@/lib/notifications";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { Icon, type IconName } from "./icons";

const ICONS: Record<NotificationLevel, IconName> = {
	info: "info",
	warning: "alert",
	error: "error",
};

/** One toast: level icon, the text (with an sr-only severity word, so the
 * level is not colour-alone), a close button. Hover or focus-within pauses
 * its lifetime; leaving restarts the remainder. */
function ToastItem({ t }: { t: Notification }) {
	const dismissToast = useMoqtChatStore((s) => s.dismissToast);
	const left = useRef(toastLifetimeMs(t.level));
	const since = useRef(0);
	const timer = useRef(0);
	const paused = useRef(true);
	const resume = useCallback(() => {
		if (!paused.current) return;
		paused.current = false;
		since.current = Date.now();
		timer.current = window.setTimeout(() => dismissToast(t.id), left.current);
	}, [dismissToast, t.id]);
	const pause = () => {
		if (paused.current) return;
		paused.current = true;
		window.clearTimeout(timer.current);
		left.current = Math.max(0, left.current - (Date.now() - since.current));
	};
	useEffect(() => {
		resume();
		return () => window.clearTimeout(timer.current);
	}, [resume]);
	return (
		// biome-ignore lint/a11y/noStaticElementInteractions: hover/focus-within only pause the expiry timer; the interactive control is the button below
		<div
			className="toast"
			data-testid="toast"
			data-level={t.level}
			onMouseEnter={pause}
			onMouseLeave={resume}
			onFocus={pause}
			onBlur={resume}
		>
			<span className="toast__icon">
				<Icon name={ICONS[t.level]} />
			</span>
			<span className="toast__text">
				{t.level !== "info" && (
					<span className="sr-only">
						{t.level === "error" ? "Error:" : "Warning:"}
					</span>
				)}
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

/** The page's toasts (at most three, the store's `toasts`), stacked in two
 * ALWAYS-MOUNTED live regions -- polite for info, assertive for warning and
 * error -- so screen readers announce insertions reliably. */
export function Toast() {
	const toasts = useMoqtChatStore((s) => s.toasts);
	return (
		<div className="toasts">
			<div className="toasts__region" role="status">
				{toasts
					.filter((t) => t.level === "info")
					.map((t) => (
						<ToastItem key={t.id} t={t} />
					))}
			</div>
			<div className="toasts__region" role="alert">
				{toasts
					.filter((t) => t.level !== "info")
					.map((t) => (
						<ToastItem key={t.id} t={t} />
					))}
			</div>
		</div>
	);
}
