import { afterEach, describe, expect, it, vi } from "vitest";
import { NOTIFICATIONS_MAX, unreadCount } from "@/lib/notifications";
import { useMoqtChatStore } from "../moqtChatStore";
import { useNotificationsStore } from "../notificationsStore";

const st = () => useNotificationsStore.getState();

afterEach(() => {
	useNotificationsStore.setState({
		notifications: [],
		toasts: [],
		notificationsSeenId: 0,
	});
	vi.useRealTimers();
});

describe("notify", () => {
	it("records level, text and the time, and shows a toast by default", () => {
		vi.useFakeTimers({ now: 1_000 });
		st().notify("warning", "5 minutes left in this room");
		const n = st().notifications.at(-1);
		expect(n?.level).toBe("warning");
		expect(n?.text).toBe("5 minutes left in this room");
		expect(n?.at).toBe(1_000);
		expect(st().toasts).toEqual([n]);
	});

	it("toast: false records without showing", () => {
		st().notify("error", "connection lost", { toast: false });
		expect(st().notifications.at(-1)?.text).toBe("connection lost");
		expect(st().toasts).toEqual([]);
	});

	it("ids are unique and increasing; the list caps at 100", () => {
		for (let i = 0; i < NOTIFICATIONS_MAX + 1; i++)
			st().notify("info", `n${i}`, { toast: false });
		const ids = st().notifications.map((n) => n.id);
		expect(ids.length).toBe(NOTIFICATIONS_MAX);
		expect(new Set(ids).size).toBe(ids.length);
		expect([...ids].sort((a, b) => a - b)).toEqual(ids);
		expect(st().notifications[0].text).toBe("n1"); // n0 left
	});

	it("a fourth toast pushes the oldest visible out; all four stay listed", () => {
		for (const t of ["one", "two", "three", "four"]) st().notify("info", t);
		expect(st().toasts.map((t) => t.text)).toEqual(["two", "three", "four"]);
		expect(st().notifications.map((n) => n.text)).toEqual([
			"one",
			"two",
			"three",
			"four",
		]);
	});
});

describe("dismissToast", () => {
	it("removes only the toast, not the notification", () => {
		st().notify("info", "kept in the history");
		const id = st().toasts[0].id;
		st().dismissToast(id);
		expect(st().toasts).toEqual([]);
		expect(st().notifications.map((n) => n.id)).toContain(id);
	});
});

describe("markNotificationsSeen", () => {
	it("zeroes the unread count until new arrivals", () => {
		st().notify("info", "a", { toast: false });
		st().notify("error", "b", { toast: false });
		expect(unreadCount(st().notifications, st().notificationsSeenId)).toBe(2);
		st().markNotificationsSeen();
		expect(unreadCount(st().notifications, st().notificationsSeenId)).toBe(0);
		st().notify("info", "c", { toast: false });
		expect(unreadCount(st().notifications, st().notificationsSeenId)).toBe(1);
	});

	it("is a no-op on an empty list", () => {
		st().markNotificationsSeen();
		expect(st().notificationsSeenId).toBe(0);
	});
});

describe("isolation from the chat store", () => {
	it("notify neither changes useMoqtChatStore state nor fires its subscribers", () => {
		const before = useMoqtChatStore.getState();
		const spy = vi.fn();
		const unsubscribe = useMoqtChatStore.subscribe(spy);
		st().notify("info", "isolated");
		unsubscribe();
		expect(useMoqtChatStore.getState()).toBe(before);
		expect(spy).not.toHaveBeenCalled();
	});
});
