import { describe, expect, it } from "vitest";
import {
	appendNotification,
	MAX_VISIBLE_TOASTS,
	NOTIFICATIONS_MAX,
	type Notification,
	toastLifetimeMs,
	unreadCount,
} from "../notifications";

const n = (id: number): Notification => ({
	id,
	at: id * 1000,
	level: "info",
	text: `n${id}`,
});

describe("appendNotification", () => {
	it("appends newest last", () => {
		const list = appendNotification(appendNotification([], n(1)), n(2));
		expect(list.map((x) => x.id)).toEqual([1, 2]);
	});

	it("caps at 100: the 101st drops the oldest, order kept", () => {
		let list: Notification[] = [];
		for (let i = 1; i <= NOTIFICATIONS_MAX + 1; i++)
			list = appendNotification(list, n(i));
		expect(list.length).toBe(NOTIFICATIONS_MAX);
		expect(list[0].id).toBe(2);
		expect(list.at(-1)?.id).toBe(NOTIFICATIONS_MAX + 1);
	});
});

describe("unreadCount", () => {
	it("counts entries after the last-seen marker", () => {
		const list = [n(1), n(2), n(3)];
		expect(unreadCount(list, 0)).toBe(3);
		expect(unreadCount(list, 3)).toBe(0);
		expect(unreadCount([...list, n(4), n(5)], 3)).toBe(2);
	});

	it("is 0 on an empty list", () => {
		expect(unreadCount([], 0)).toBe(0);
	});
});

describe("toastLifetimeMs", () => {
	it("info 5 s, warning 8 s, error 15 s", () => {
		expect(toastLifetimeMs("info")).toBe(5000);
		expect(toastLifetimeMs("warning")).toBe(8000);
		expect(toastLifetimeMs("error")).toBe(15000);
	});
});

describe("constants", () => {
	it("cap 100, up to 3 toasts visible", () => {
		expect(NOTIFICATIONS_MAX).toBe(100);
		expect(MAX_VISIBLE_TOASTS).toBe(3);
	});
});
