import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { notify, useNotificationsStore } from "@/stores/notificationsStore";
import { RoomNotices } from "../notices";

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
	useMoqtChatStore.getState().setScreenShareError(null);
	useNotificationsStore.setState({ notifications: [], toasts: [] });
});

function render(node: React.ReactNode) {
	const el = document.createElement("div");
	document.body.append(el);
	root = createRoot(el);
	act(() => root?.render(node));
	return el;
}

const none = {
	lost: false,
	onRejoin: () => {},
	connectError: null,
	micError: null,
};
const alerts = (el: HTMLElement) => [...el.querySelectorAll('[role="alert"]')];

describe("RoomNotices", () => {
	it("a send failure is a notification, not a panel: nothing renders", () => {
		act(() => notify("error", "Not sent: not connected"));
		const el = render(<RoomNotices {...none} />);
		expect(alerts(el)).toHaveLength(0);
	});

	it("connection lost: the panel stays, with a working Rejoin", () => {
		const onRejoin = vi.fn();
		const el = render(<RoomNotices {...none} lost onRejoin={onRejoin} />);
		expect(el.textContent).toContain("Connection lost");
		expect(el.textContent).toContain("The session to the hub was closed.");
		act(() =>
			[...el.querySelectorAll("button")]
				.find((b) => b.textContent?.includes("Rejoin"))
				?.click(),
		);
		expect(onRejoin).toHaveBeenCalledOnce();
	});

	it("could not connect: the panel stays", () => {
		const el = render(
			<RoomNotices {...none} connectError="hub did not negotiate" />,
		);
		expect(el.textContent).toContain("Could not connect");
		expect(el.textContent).toContain("hub did not negotiate");
	});

	it("mic error: the panel stays", () => {
		const el = render(
			<RoomNotices {...none} micError="Microphone permission was denied" />,
		);
		expect(alerts(el)).toHaveLength(1);
		expect(el.textContent).toContain("Microphone permission was denied");
	});

	it("screen share error (from the store): the panel stays", () => {
		act(() =>
			useMoqtChatStore.getState().setScreenShareError("share went away"),
		);
		const el = render(<RoomNotices {...none} />);
		expect(alerts(el)).toHaveLength(1);
		expect(el.textContent).toContain("share went away");
	});
});
