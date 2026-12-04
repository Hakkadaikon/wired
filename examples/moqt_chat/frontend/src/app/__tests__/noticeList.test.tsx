import { readFileSync } from "node:fs";
import { act, useCallback, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { formatClockTime } from "@/lib/notifications";
import { useNotificationsStore } from "@/stores/notificationsStore";
import { NoticesBadge, NoticesBell, NoticesPanel } from "../noticeList";
import { RoomTabs, type RoomView, useEscToClose } from "../roomTabs";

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
	vi.restoreAllMocks();
	vi.useRealTimers();
});

function render(node: React.ReactNode) {
	const el = document.createElement("div");
	document.body.append(el);
	root = createRoot(el);
	act(() => root?.render(node));
	return el;
}

const store = () => useNotificationsStore.getState();
const notify = (...args: Parameters<ReturnType<typeof store>["notify"]>) =>
	act(() => store().notify(...args));
const markSeen = () => act(() => store().markNotificationsSeen());
const click = (b: Element | null | undefined) =>
	act(() => (b as HTMLElement).click());
const badge = (el: HTMLElement) =>
	el.querySelector('[data-testid="notices-badge"]');
const rows = (el: HTMLElement) => [
	...el.querySelectorAll<HTMLElement>(".notice-log__row"),
];

describe("NoticesBadge", () => {
	it("renders nothing at zero unread", () => {
		const el = render(<NoticesBadge />);
		expect(badge(el)).toBeNull();
		expect(el.textContent).toBe("");
	});

	it("shows the count aria-hidden, with the unread words for a screen reader", () => {
		const el = render(<NoticesBadge />);
		notify("info", "a", { toast: false });
		notify("error", "b", { toast: false });
		notify("warning", "c", { toast: false });
		expect(badge(el)?.textContent).toBe("3");
		expect(badge(el)?.getAttribute("aria-hidden")).toBe("true");
		expect(el.querySelector(".sr-only")?.textContent).toBe(", 3 unread");
	});

	it("counts entries recorded before it mounted (a pre-join connect failure)", () => {
		notify("error", "Could not connect: handshake failed", { toast: false });
		const el = render(<NoticesBadge />);
		expect(badge(el)?.textContent).toBe("1");
	});

	it("saturates at 99+", () => {
		for (let i = 0; i < 100; i++) notify("info", `n${i}`, { toast: false });
		const el = render(<NoticesBadge />);
		expect(badge(el)?.textContent).toBe("99+");
	});
});

describe("NoticesPanel", () => {
	it("is a labelled section with an empty state before any notification", () => {
		const el = render(<NoticesPanel onClose={() => {}} />);
		const section = el.querySelector("section.notices-panel");
		const heading = el.querySelector("h2");
		expect(section?.getAttribute("aria-labelledby")).toBe(heading?.id);
		expect(heading?.textContent).toBe("Notices");
		expect(el.textContent).toContain("No notices yet");
		expect(el.querySelector('[data-testid="notices-list"]')).toBeNull();
		// Toasts already announce arrivals; the history must not re-announce.
		expect(
			el.querySelector("[aria-live], [role='status'], [role='alert']"),
		).toBeNull();
	});

	it("lists newest first", () => {
		notify("info", "first", { toast: false });
		notify("info", "second", { toast: false });
		const el = render(<NoticesPanel onClose={() => {}} />);
		expect(
			rows(el).map((r) => r.querySelector(".notice-log__text")?.textContent),
		).toEqual(["second", "first"]);
	});

	it("gives each row a <time> with the ISO instant and the local clock", () => {
		vi.useFakeTimers();
		vi.setSystemTime(new Date(2026, 0, 2, 3, 4, 5));
		notify("info", "tick", { toast: false });
		vi.useRealTimers();
		const el = render(<NoticesPanel onClose={() => {}} />);
		const at = store().notifications[0].at;
		const time = el.querySelector("time");
		expect(time?.getAttribute("datetime")).toBe(new Date(at).toISOString());
		expect(time?.textContent).toBe("03:04:05");
		expect(formatClockTime(at)).toBe("03:04:05");
	});

	it("speaks the severity for warning and error rows, not for info", () => {
		notify("info", "plain", { toast: false });
		notify("warning", "careful", { toast: false });
		notify("error", "broken", { toast: false });
		const el = render(<NoticesPanel onClose={() => {}} />);
		const srWords = rows(el).map(
			(r) => r.querySelector(".notice-log__text .sr-only")?.textContent ?? "",
		);
		expect(srWords).toEqual(["Error: ", "Warning: ", ""]);
		expect(rows(el).map((r) => r.dataset.level)).toEqual([
			"error",
			"warning",
			"info",
		]);
	});

	it("marks the rows that were unread at open, and opening marks them seen", () => {
		notify("info", "old 1", { toast: false });
		notify("info", "old 2", { toast: false });
		markSeen();
		notify("warning", "new 1", { toast: false });
		notify("error", "new 2", { toast: false });
		const el = render(<NoticesPanel onClose={() => {}} />);
		// Marked visibly (the word "new", not colour alone), newest first.
		expect(rows(el).map((r) => r.dataset.new)).toEqual([
			"true",
			"true",
			undefined,
			undefined,
		]);
		expect(rows(el)[0].querySelector(".notice-log__new")?.textContent).toBe(
			"new",
		);
		// Opening cleared the unread count, but the marks stay while open.
		expect(store().notificationsSeenId).toBe(store().notifications.at(-1)?.id);
		expect(rows(el).filter((r) => r.dataset.new).length).toBe(2);
	});

	it("marks and immediately counts as seen a row arriving while open", () => {
		notify("info", "before", { toast: false });
		markSeen();
		const el = render(<NoticesPanel onClose={() => {}} />);
		expect(rows(el).filter((r) => r.dataset.new).length).toBe(0);
		notify("error", "while open", { toast: false });
		expect(rows(el)[0].dataset.new).toBe("true");
		expect(store().notificationsSeenId).toBe(store().notifications.at(-1)?.id);
	});

	it("closing and reopening clears the new marks (seen by the last open)", () => {
		notify("info", "a", { toast: false });
		const el = render(<NoticesPanel onClose={() => {}} />);
		expect(rows(el)[0].dataset.new).toBe("true");
		act(() => root?.unmount());
		const el2 = render(<NoticesPanel onClose={() => {}} />);
		expect(rows(el2).length).toBe(1);
		expect(rows(el2).filter((r) => r.dataset.new).length).toBe(0);
	});

	it("page.tsx keeps it right after the header, before the rail (tab order)", () => {
		// vitest's cwd is the frontend root; import.meta.url is not file: here.
		const src = readFileSync("src/app/page.tsx", "utf8");
		const head = src.indexOf("<RoomHead");
		const panel = src.indexOf("<NoticesPanel");
		const rail = src.indexOf('<aside className="rail"');
		expect(head).toBeGreaterThan(-1);
		expect(panel).toBeGreaterThan(head);
		expect(rail).toBeGreaterThan(panel);
	});

	it("its Close control calls onClose", () => {
		const onClose = vi.fn();
		const el = render(<NoticesPanel onClose={onClose} />);
		click(el.querySelector(".notices-close"));
		expect(onClose).toHaveBeenCalledOnce();
	});
});

describe("NoticesBell", () => {
	it("is a toggle button named Notices, wired to the panel", () => {
		const el = render(<NoticesBell open={false} onToggle={() => {}} />);
		const bell = el.querySelector("button#notices-bell");
		expect(bell?.getAttribute("data-testid")).toBe("notices-bell");
		expect(bell?.getAttribute("aria-expanded")).toBe("false");
		expect(bell?.getAttribute("aria-controls")).toBe("notices-panel");
		expect(bell?.querySelector(".sr-only")?.textContent).toBe("Notices");
		expect(badge(el)).toBeNull();
	});

	it("carries the unread count in its accessible name parts", () => {
		notify("info", "a", { toast: false });
		notify("info", "b", { toast: false });
		const el = render(<NoticesBell open={true} onToggle={() => {}} />);
		const bell = el.querySelector("button#notices-bell") as HTMLElement;
		expect(bell.getAttribute("aria-expanded")).toBe("true");
		const srParts = [...bell.querySelectorAll(".sr-only")].map(
			(s) => s.textContent,
		);
		expect(srParts.join("")).toBe("Notices, 2 unread");
		expect(badge(el)?.textContent).toBe("2");
	});
});

/** The page's wiring for the notices view, mirrored from page.tsx: the one
 * shared view state, the guarded close (phone: hidden bell ignores Esc). */
function RoomProbe() {
	const [view, setView] = useState<RoomView>("video");
	const closeNotices = useCallback(() => {
		const bell = document.getElementById("notices-bell");
		if (!bell?.getClientRects().length) return;
		setView("video");
		bell.focus();
	}, []);
	useEscToClose(view === "notices", closeNotices);
	return (
		<div data-testid="room" data-view={view}>
			<NoticesBell
				open={view === "notices"}
				onToggle={() => setView(view === "notices" ? "video" : "notices")}
			/>
			{view === "notices" && <NoticesPanel onClose={closeNotices} />}
			<RoomTabs view={view} onView={setView} />
		</div>
	);
}

const esc = () =>
	act(() => {
		window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
	});
const view = (el: HTMLElement) =>
	el.querySelector('[data-testid="room"]')?.getAttribute("data-view");
const bellVisible = () =>
	vi
		.spyOn(HTMLElement.prototype, "getClientRects")
		.mockReturnValue([{}] as unknown as DOMRectList);

describe("notices view wiring", () => {
	it("the bell opens the notices view and zeroes unread; pressing again closes", () => {
		notify("error", "pre-join failure", { toast: false });
		const el = render(<RoomProbe />);
		expect(badge(el)?.textContent).toBe("1");
		click(el.querySelector("#notices-bell"));
		expect(view(el)).toBe("notices");
		expect(el.querySelector('[data-testid="notices-list"]')).not.toBeNull();
		expect(badge(el)).toBeNull();
		click(el.querySelector("#notices-bell"));
		expect(view(el)).toBe("video");
		expect(badge(el)).toBeNull();
	});

	it("the phone tab opens it too", () => {
		const el = render(<RoomProbe />);
		click(el.querySelector('[data-testid="tab-notices"]'));
		expect(view(el)).toBe("notices");
		expect(
			el
				.querySelector('[data-testid="tab-notices"]')
				?.getAttribute("aria-current"),
		).toBe("true");
	});

	it("Esc closes it and puts focus back on the bell (drawer widths)", () => {
		bellVisible();
		const el = render(<RoomProbe />);
		click(el.querySelector("#notices-bell"));
		esc();
		expect(view(el)).toBe("video");
		expect(document.activeElement?.id).toBe("notices-bell");
	});

	it("Esc leaves the tab's pane alone while the bell is hidden (phone)", () => {
		const el = render(<RoomProbe />);
		click(el.querySelector('[data-testid="tab-notices"]'));
		esc();
		expect(view(el)).toBe("notices");
	});

	it("the panel's Close control closes it", () => {
		bellVisible();
		const el = render(<RoomProbe />);
		click(el.querySelector("#notices-bell"));
		click(el.querySelector(".notices-close"));
		expect(view(el)).toBe("video");
	});

	it("an arrival while open stays seen after leaving; a later one is unread", () => {
		const el = render(<RoomProbe />);
		click(el.querySelector("#notices-bell"));
		notify("warning", "while open", { toast: false });
		click(el.querySelector("#notices-bell"));
		expect(badge(el)).toBeNull();
		notify("info", "after leaving", { toast: false });
		expect(badge(el)?.textContent).toBe("1");
	});
});
