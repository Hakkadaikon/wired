import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import {
	clearSendProgress,
	setSendProgress,
	useSendProgressStore,
} from "@/stores/sendProgressStore";
import { SendProgressBar } from "../sendProgressBar";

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
	useSendProgressStore.setState({ entries: {} });
});

const attachment = {
	url: "blob:a",
	mimeType: "image/png",
	bytes: new Uint8Array([1]),
};
const msg = (over = {}) => ({
	id: 7,
	own: true,
	pending: true,
	attachments: [attachment],
	...over,
});

function render(m = msg()) {
	const el = document.createElement("div");
	document.body.append(el);
	root = createRoot(el);
	act(() => root?.render(<SendProgressBar m={m} />));
	return el;
}

const bar = () =>
	document.querySelector<HTMLProgressElement>('[data-testid="send-progress"]');

const segments = (el: HTMLElement) =>
	[...el.querySelectorAll(".message__progress-text > span")].map(
		(s) => s.textContent,
	);

describe("SendProgressBar", () => {
	it("shows the bar and the numbers line for a pending own message's entry", () => {
		setSendProgress(7, {
			sent: 12_300_000,
			total: 48_000_000,
			bps: 18_400_000,
		});
		const el = render();
		expect(bar()?.value).toBe(12_300_000);
		expect(bar()?.max).toBe(48_000_000);
		expect(bar()?.getAttribute("aria-label")).toBe("Sending attachment");
		// Two segments, no separator between them: progress, then speed.
		expect(segments(el)).toEqual(["12.3 / 48.0 MB · 25%", "18.4 Mbps"]);
	});

	it("before the tracker has a rate (bps null): bar and bytes, no speed", () => {
		setSendProgress(7, { sent: 20_000, total: 48_000_000, bps: null });
		const el = render();
		expect(bar()?.value).toBe(20_000);
		expect(segments(el)).toEqual(["0.02 / 48.0 MB · 0%"]);
		expect(el.textContent).not.toContain("bps");
	});

	it("names the plural", () => {
		setSendProgress(7, { sent: 1, total: 4, bps: 8 });
		render(msg({ attachments: [attachment, attachment, attachment] }));
		expect(bar()?.getAttribute("aria-label")).toBe("Sending 3 attachments");
	});

	it.each([
		["no entry", msg(), false],
		["a delivered (not pending) message", msg({ pending: false }), true],
		["a peer's message", msg({ own: false }), true],
		["a text-only message", msg({ attachments: [] }), true],
		[
			"a message without an attachments field",
			msg({ attachments: undefined }),
			true,
		],
	] as const)("renders nothing for %s", (_n, m, withEntry) => {
		if (withEntry) setSendProgress(7, { sent: 1, total: 4, bps: 8 });
		const el = render(m);
		expect(bar()).toBeNull();
		expect(el.textContent).toBe("");
	});

	it("goes away when the entry is removed (the send settled)", () => {
		setSendProgress(7, { sent: 1, total: 4, bps: 8 });
		render();
		expect(bar()).not.toBeNull();
		act(() => clearSendProgress(7));
		expect(bar()).toBeNull();
	});
});
