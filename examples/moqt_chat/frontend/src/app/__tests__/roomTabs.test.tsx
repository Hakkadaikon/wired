import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { useNotificationsStore } from "@/stores/notificationsStore";
import { RoomTabs, useEscToClose } from "../roomTabs";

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
	useNotificationsStore.setState({
		notifications: [],
		toasts: [],
		notificationsSeenId: 0,
	});
});

describe("RoomTabs (D-31)", () => {
	it("Video / Chat / People / Notices, the current one aria-current; a tap picks a view", () => {
		const onView = vi.fn();
		const el = document.createElement("div");
		document.body.append(el);
		root = createRoot(el);
		act(() => root?.render(<RoomTabs view="chat" onView={onView} />));
		const tabs = [...el.querySelectorAll("button")];
		expect(tabs.map((b) => b.textContent)).toEqual([
			"Video",
			"Chat",
			"People",
			"Notices",
		]);
		expect(tabs.map((b) => b.getAttribute("aria-current"))).toEqual([
			null,
			"true",
			null,
			null,
		]);
		expect(tabs.map((b) => b.dataset.testid)).toEqual([
			"tab-video",
			"tab-chat",
			"tab-people",
			"tab-notices",
		]);
		act(() => tabs[2].click());
		expect(onView).toHaveBeenCalledWith("people");
		act(() => tabs[3].click());
		expect(onView).toHaveBeenCalledWith("notices");
	});

	it("the Notices tab carries the unread badge", () => {
		act(() =>
			useNotificationsStore.getState().notify("info", "x", { toast: false }),
		);
		const el = document.createElement("div");
		document.body.append(el);
		root = createRoot(el);
		act(() => root?.render(<RoomTabs view="video" onView={() => {}} />));
		const badge = el.querySelector('[data-testid="notices-badge"]');
		expect(badge?.closest("button")?.dataset.testid).toBe("tab-notices");
		expect(badge?.textContent).toBe("1");
	});
});

function EscProbe({ open, close }: { open: boolean; close: () => void }) {
	useEscToClose(open, close);
	return null;
}

describe("useEscToClose (drawer)", () => {
	const key = (k: string) =>
		act(() => {
			window.dispatchEvent(new KeyboardEvent("keydown", { key: k }));
		});
	it("Esc closes an open drawer; other keys and a closed drawer do nothing", () => {
		const close = vi.fn();
		const el = document.createElement("div");
		document.body.append(el);
		root = createRoot(el);
		act(() => root?.render(<EscProbe open={false} close={close} />));
		key("Escape");
		expect(close).not.toHaveBeenCalled();
		act(() => root?.render(<EscProbe open={true} close={close} />));
		key("a");
		expect(close).not.toHaveBeenCalled();
		key("Escape");
		expect(close).toHaveBeenCalledOnce();
	});

	it("ignores Esc while an IME composition is active", () => {
		const close = vi.fn();
		const el = document.createElement("div");
		document.body.append(el);
		root = createRoot(el);
		act(() => root?.render(<EscProbe open={true} close={close} />));
		act(() => {
			window.dispatchEvent(
				new KeyboardEvent("keydown", { key: "Escape", isComposing: true }),
			);
		});
		expect(close).not.toHaveBeenCalled();
	});
});
