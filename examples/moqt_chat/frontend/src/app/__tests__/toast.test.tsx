import { act, StrictMode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { toastLifetimeMs } from "@/lib/notifications";
import { useNotificationsStore } from "@/stores/notificationsStore";
import { Toast } from "../toast";

beforeAll(() => {
	(
		globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }
	).IS_REACT_ACT_ENVIRONMENT = true;
});

let root: Root | null = null;
afterEach(() => {
	act(() => root?.unmount());
	root = null;
	document.body.innerHTML = "";
	useNotificationsStore.setState({ notifications: [], toasts: [] });
	vi.useRealTimers();
});

function render() {
	const el = document.createElement("div");
	document.body.append(el);
	root = createRoot(el);
	act(() => root?.render(<Toast />));
	return el;
}

const notify = (...args: Parameters<ReturnType<typeof store>["notify"]>) =>
	act(() => useNotificationsStore.getState().notify(...args));
const store = () => useNotificationsStore.getState();
const toasts = (el: HTMLElement) => [
	...el.querySelectorAll<HTMLElement>('[data-testid="toast"]'),
];
const mouse = (target: HTMLElement | undefined, type: string) =>
	act(() => {
		target?.dispatchEvent(new MouseEvent(type, { bubbles: true }));
	});

describe("Toast", () => {
	it("keeps both live regions mounted while empty", () => {
		const el = render();
		const status = el.querySelector('[role="status"]');
		const alert = el.querySelector('[role="alert"]');
		expect(status).not.toBeNull();
		expect(alert).not.toBeNull();
		expect(status?.textContent).toBe("");
		expect(alert?.textContent).toBe("");
		// Implicit aria-atomic=true on status/alert would re-read every
		// already-shown toast when another is inserted.
		expect(status?.getAttribute("aria-atomic")).toBe("false");
		expect(alert?.getAttribute("aria-atomic")).toBe("false");
	});

	it("puts info in the status region, with data-level and no sr word", () => {
		vi.useFakeTimers();
		const el = render();
		notify("info", "Alice raised their hand");
		const t = el.querySelector<HTMLElement>('[role="status"] .toast');
		expect(t?.dataset.testid).toBe("toast");
		expect(t?.dataset.level).toBe("info");
		expect(t?.textContent).toBe("Alice raised their hand");
		expect(t?.querySelector(".sr-only")).toBeNull();
		// The clamped text (globals.css) stays readable via the title.
		expect(t?.querySelector(".toast__text")?.getAttribute("title")).toBe(
			"Alice raised their hand",
		);
	});

	it("puts warning and error in the alert region, each with its sr word", () => {
		vi.useFakeTimers();
		const el = render();
		notify("warning", "5 minutes left");
		notify("error", "send failed");
		const got = [
			...el.querySelectorAll<HTMLElement>('[role="alert"] .toast'),
		].map((t) => [t.dataset.level, t.querySelector(".sr-only")?.textContent]);
		expect(got).toEqual([
			["warning", "Warning: "],
			["error", "Error: "],
		]);
	});

	it("orders the stack by arrival even across the two regions", () => {
		vi.useFakeTimers();
		const el = render();
		notify("info", "first");
		notify("warning", "second");
		notify("info", "third");
		const orders = ["first", "second", "third"].map((text) =>
			Number(
				toasts(el).find((t) => t.textContent?.includes(text))?.style.order,
			),
		);
		expect(orders[0]).toBeLessThan(orders[1]);
		expect(orders[1]).toBeLessThan(orders[2]);
	});

	it.each(["info", "warning", "error"] as const)(
		"a %s toast leaves after its lifetime, not a tick earlier",
		(level) => {
			vi.useFakeTimers();
			const el = render();
			notify(level, "text");
			act(() => vi.advanceTimersByTime(toastLifetimeMs(level) - 1));
			expect(toasts(el).length).toBe(1);
			act(() => vi.advanceTimersByTime(1));
			expect(toasts(el).length).toBe(0);
		},
	);

	it("expiring a toast keeps the notification in the list", () => {
		vi.useFakeTimers();
		render();
		notify("info", "kept");
		act(() => vi.advanceTimersByTime(toastLifetimeMs("info")));
		expect(store().toasts.length).toBe(0);
		expect(store().notifications.map((n) => n.text)).toEqual(["kept"]);
	});

	it("hover pauses the timer; leaving restarts the remainder", () => {
		vi.useFakeTimers();
		const el = render();
		notify("info", "hovered");
		act(() => vi.advanceTimersByTime(1000));
		const over = (type: string) =>
			act(() => {
				toasts(el)[0].dispatchEvent(new MouseEvent(type, { bubbles: true }));
			});
		over("mouseover");
		act(() => vi.advanceTimersByTime(60_000));
		expect(toasts(el).length).toBe(1);
		over("mouseout");
		act(() => vi.advanceTimersByTime(3999));
		expect(toasts(el).length).toBe(1);
		act(() => vi.advanceTimersByTime(1));
		expect(toasts(el).length).toBe(0);
	});

	it("a stray mouseleave without a pause does not re-arm the timer", () => {
		vi.useFakeTimers();
		const el = render();
		notify("info", "left without entering");
		act(() => vi.advanceTimersByTime(1000));
		mouse(toasts(el)[0], "mouseout"); // never paused: start() is a no-op
		act(() => vi.advanceTimersByTime(3999));
		expect(toasts(el).length).toBe(1);
		act(() => vi.advanceTimersByTime(1));
		expect(toasts(el).length).toBe(0);
	});

	it("mouseleave while still focused does not resume; blur after it does", () => {
		vi.useFakeTimers();
		const el = render();
		notify("info", "guarded");
		act(() => vi.advanceTimersByTime(1000));
		mouse(toasts(el)[0], "mouseover");
		act(() => toasts(el)[0].querySelector("button")?.focus());
		mouse(toasts(el)[0], "mouseout"); // focus still within: stay paused
		act(() => vi.advanceTimersByTime(60_000));
		expect(toasts(el).length).toBe(1);
		act(() => toasts(el)[0].querySelector("button")?.blur());
		act(() => vi.advanceTimersByTime(3999)); // the full remainder is left
		expect(toasts(el).length).toBe(1);
		act(() => vi.advanceTimersByTime(1));
		expect(toasts(el).length).toBe(0);
	});

	it("blur while still hovered does not resume; mouseleave after it does", () => {
		vi.useFakeTimers();
		const el = render();
		notify("info", "guarded");
		act(() => vi.advanceTimersByTime(1000));
		act(() => toasts(el)[0].querySelector("button")?.focus());
		mouse(toasts(el)[0], "mouseover");
		act(() => toasts(el)[0].querySelector("button")?.blur()); // hover still on
		act(() => vi.advanceTimersByTime(60_000));
		expect(toasts(el).length).toBe(1);
		mouse(toasts(el)[0], "mouseout");
		act(() => vi.advanceTimersByTime(3999));
		expect(toasts(el).length).toBe(1);
		act(() => vi.advanceTimersByTime(1));
		expect(toasts(el).length).toBe(0);
	});

	it("focus within pauses the timer; blur resumes it", () => {
		vi.useFakeTimers();
		const el = render();
		notify("error", "focused");
		act(() => toasts(el)[0].querySelector("button")?.focus());
		act(() => vi.advanceTimersByTime(60_000));
		expect(toasts(el).length).toBe(1);
		act(() => toasts(el)[0].querySelector("button")?.blur());
		act(() => vi.advanceTimersByTime(toastLifetimeMs("error")));
		expect(toasts(el).length).toBe(0);
	});

	it("does not steal focus when it appears", () => {
		render();
		notify("error", "no focus steal");
		expect(document.activeElement).toBe(document.body);
	});

	it("the close button dismisses the toast, not the notification", () => {
		const el = render();
		notify("warning", "closable");
		const close = el.querySelector<HTMLElement>(
			'[aria-label="Dismiss notification"]',
		);
		act(() => close?.click());
		expect(toasts(el).length).toBe(0);
		expect(store().notifications.map((n) => n.text)).toEqual(["closable"]);
	});

	it("stacks up to three; the fourth pushes the oldest out", () => {
		vi.useFakeTimers();
		const el = render();
		for (const text of ["one", "two", "three"]) notify("info", text);
		expect(toasts(el).map((t) => t.textContent)).toEqual([
			"one",
			"two",
			"three",
		]);
		notify("info", "four");
		expect(toasts(el).map((t) => t.textContent)).toEqual([
			"two",
			"three",
			"four",
		]);
	});

	it("clears every timer on unmount", () => {
		vi.useFakeTimers();
		render();
		notify("info", "bye");
		act(() => root?.unmount());
		root = null;
		expect(vi.getTimerCount()).toBe(0);
	});

	it("expires under StrictMode's dev double-effect too", () => {
		vi.useFakeTimers();
		const el = document.createElement("div");
		document.body.append(el);
		root = createRoot(el);
		act(() =>
			root?.render(
				<StrictMode>
					<Toast />
				</StrictMode>,
			),
		);
		notify("info", "strict");
		expect(toasts(el).length).toBe(1);
		act(() => vi.advanceTimersByTime(toastLifetimeMs("info")));
		expect(toasts(el).length).toBe(0);
	});

	it("dismissing while hovered leaves no timer behind", () => {
		vi.useFakeTimers();
		const el = render();
		notify("info", "closed while paused");
		mouse(toasts(el)[0], "mouseover");
		act(() =>
			el
				.querySelector<HTMLElement>('[aria-label="Dismiss notification"]')
				?.click(),
		);
		expect(toasts(el).length).toBe(0);
		act(() => vi.advanceTimersByTime(60_000)); // nothing fires, nothing throws
		expect(vi.getTimerCount()).toBe(0);
	});

	it("a fourth toast still pushes out the hovered oldest (visibility cap wins)", () => {
		vi.useFakeTimers();
		const el = render();
		notify("info", "one");
		mouse(toasts(el)[0], "mouseover");
		for (const text of ["two", "three", "four"]) notify("info", text);
		expect(toasts(el).map((t) => t.textContent)).toEqual([
			"two",
			"three",
			"four",
		]);
	});

	it("a toast notified before mount gets its full lifetime from mount", () => {
		vi.useFakeTimers();
		notify("info", "early");
		act(() => vi.advanceTimersByTime(10_000)); // no component yet
		const el = render();
		expect(toasts(el).length).toBe(1);
		act(() => vi.advanceTimersByTime(toastLifetimeMs("info") - 1));
		expect(toasts(el).length).toBe(1);
		act(() => vi.advanceTimersByTime(1));
		expect(toasts(el).length).toBe(0);
	});
});
