import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { attachmentRejectionText } from "@/lib/attachmentValidation";
import { type ConnectionState, useMoqtChatStore } from "@/stores/moqtChatStore";
import { notify, useNotificationsStore } from "@/stores/notificationsStore";
import {
	useConnectionNotices,
	usePanelErrorNotice,
	useStoreNotices,
} from "../noticeFeed";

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
	const s = useMoqtChatStore.getState();
	s.setScreenShareError(null);
	s.setVideo({ source: "off", background: "none", error: null });
	s.setConnectionState("disconnected");
});

function render(node: React.ReactNode) {
	const el = document.createElement("div");
	document.body.append(el);
	root = createRoot(el);
	act(() => root?.render(node));
}

const rerender = (node: React.ReactNode) => act(() => root?.render(node));
const entries = () => useNotificationsStore.getState().notifications;
const toasts = () => useNotificationsStore.getState().toasts;

function StoreProbe() {
	useStoreNotices();
	return null;
}

describe("useStoreNotices (screen share / camera-file video errors)", () => {
	it("the same screen share error 10 times is one notification, no toast", () => {
		render(<StoreProbe />);
		for (let i = 0; i < 10; i++)
			act(() =>
				useMoqtChatStore.getState().setScreenShareError("bad screen chunk"),
			);
		expect(entries()).toHaveLength(1);
		expect(entries()[0]).toMatchObject({
			level: "error",
			text: "bad screen chunk",
		});
		expect(toasts()).toHaveLength(0);
	});

	it("a changed text is a new one; cleared then the same text raises again", () => {
		render(<StoreProbe />);
		const set = (e: string | null) =>
			act(() => useMoqtChatStore.getState().setScreenShareError(e));
		set("a");
		set("b");
		expect(entries().map((n) => n.text)).toEqual(["a", "b"]);
		set(null);
		expect(entries()).toHaveLength(2);
		set("b");
		expect(entries().map((n) => n.text)).toEqual(["a", "b", "b"]);
	});

	it("a camera/file video error is one error entry without a toast", () => {
		render(<StoreProbe />);
		const video = (error: string | null) =>
			act(() =>
				useMoqtChatStore
					.getState()
					.setVideo({ source: "camera", background: "none", error }),
			);
		video("camera failed");
		video("camera failed"); // a fresh view object with the same text
		expect(entries()).toHaveLength(1);
		expect(entries()[0]).toMatchObject({
			level: "error",
			text: "camera failed",
		});
		expect(toasts()).toHaveLength(0);
	});
});

function PanelProbe({ text }: { text: string | null }) {
	usePanelErrorNotice(text);
	return null;
}

describe("usePanelErrorNotice (connectError / micError from the page)", () => {
	it("notifies on value changes only, re-arming after a clear, never toasting", () => {
		render(<PanelProbe text={null} />);
		expect(entries()).toHaveLength(0);
		rerender(<PanelProbe text="microphone permission was denied" />);
		rerender(<PanelProbe text="microphone permission was denied" />);
		expect(entries()).toHaveLength(1);
		expect(entries()[0]).toMatchObject({
			level: "error",
			text: "microphone permission was denied",
		});
		rerender(<PanelProbe text={null} />);
		expect(entries()).toHaveLength(1);
		rerender(<PanelProbe text="microphone permission was denied" />);
		expect(entries()).toHaveLength(2);
		expect(toasts()).toHaveLength(0);
	});
});

function ConnProbe({
	joined,
	state,
}: {
	joined: boolean;
	state: ConnectionState;
}) {
	useConnectionNotices(joined, state);
	return null;
}

describe("useConnectionNotices", () => {
	const step = (joined: boolean, state: ConnectionState) =>
		rerender(<ConnProbe joined={joined} state={state} />);

	it("first connect silent; one loss per outage; one Reconnected per recovery", () => {
		render(<ConnProbe joined={false} state="disconnected" />);
		step(false, "connecting");
		step(true, "connected");
		expect(entries()).toHaveLength(0);
		// a 5-attempt reconnect loop
		step(true, "disconnected");
		for (let i = 0; i < 5; i++) {
			step(true, "connecting");
			step(true, "disconnected");
		}
		expect(entries().map((n) => n.text)).toEqual(["Connection lost"]);
		expect(entries()[0].level).toBe("error");
		expect(toasts()).toHaveLength(0); // the loss panel stays the report
		step(true, "connecting");
		step(true, "connected");
		expect(entries().map((n) => n.text)).toEqual([
			"Connection lost",
			"Reconnected",
		]);
		expect(entries()[1].level).toBe("info");
		expect(toasts().map((t) => t.text)).toEqual(["Reconnected"]);
	});

	it("a deliberate leave and the next fresh join raise nothing", () => {
		render(<ConnProbe joined={true} state="connected" />);
		step(false, "disconnected"); // Leave: joined falls with the state
		step(false, "connecting");
		step(true, "connected");
		expect(entries()).toHaveLength(0);
	});
});

describe("a rejected file, routed as the page wires it", () => {
	it("is a warning with today's exact text, with a toast", () => {
		notify("warning", attachmentRejectionText("too-many"));
		expect(entries()[0]).toMatchObject({
			level: "warning",
			text: "too many attachments (max 4)",
		});
		expect(toasts()).toHaveLength(1);
	});
});
