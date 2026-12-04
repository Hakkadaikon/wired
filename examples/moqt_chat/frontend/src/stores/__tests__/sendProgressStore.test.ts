import { afterEach, describe, expect, it } from "vitest";
import {
	clearSendProgress,
	setSendProgress,
	useSendProgressStore,
} from "../sendProgressStore";

const entries = () => useSendProgressStore.getState().entries;

describe("sendProgressStore", () => {
	afterEach(() => useSendProgressStore.setState({ entries: {} }));

	it("setSendProgress publishes the entry under its message id", () => {
		setSendProgress(7, { sent: 10, total: 40, bps: 800 });
		expect(entries()[7]).toEqual({ sent: 10, total: 40, bps: 800 });
	});

	it("clearSendProgress removes only that id", () => {
		setSendProgress(7, { sent: 10, total: 40, bps: 800 });
		setSendProgress(8, { sent: 1, total: 2, bps: 16 });
		clearSendProgress(7);
		expect(entries()).toEqual({ 8: { sent: 1, total: 2, bps: 16 } });
	});

	it("clearing a missing id leaves the state object untouched (no re-render)", () => {
		setSendProgress(7, { sent: 10, total: 40, bps: 800 });
		const before = entries();
		clearSendProgress(99);
		expect(entries()).toBe(before);
	});
});
