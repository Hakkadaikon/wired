import { act, StrictMode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { couldNotConnectText, roomClosedText } from "@/lib/noticeEdges";
import { closeMessage } from "@/lib/roomAuth";
import { type ConnectionState, useMoqtChatStore } from "@/stores/moqtChatStore";
import { useNotificationsStore } from "@/stores/notificationsStore";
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
		rerender(<PanelProbe text="Microphone permission was denied" />);
		rerender(<PanelProbe text="Microphone permission was denied" />);
		expect(entries()).toHaveLength(1);
		expect(entries()[0]).toMatchObject({
			level: "error",
			text: "Microphone permission was denied",
		});
		rerender(<PanelProbe text={null} />);
		expect(entries()).toHaveLength(1);
		rerender(<PanelProbe text="Microphone permission was denied" />);
		expect(entries()).toHaveLength(2);
		expect(toasts()).toHaveLength(0);
	});
});

function ConnProbe({
	joined,
	state,
	roomClosed = null,
}: {
	joined: boolean;
	state: ConnectionState;
	roomClosed?: string | null;
}) {
	useConnectionNotices(joined, roomClosed, state);
	return null;
}

describe("useConnectionNotices", () => {
	const step = (
		joined: boolean,
		state: ConnectionState,
		roomClosed: string | null = null,
	) =>
		rerender(
			<ConnProbe joined={joined} state={state} roomClosed={roomClosed} />,
		);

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

	it("a room end is not a loss, even while joined still reads true", () => {
		render(<ConnProbe joined={true} state="connected" />);
		step(true, "disconnected", "room-ended");
		expect(entries()).toHaveLength(0);
	});

	it("a manual Rejoin while connected (GOAWAY / id-taken) raises nothing", () => {
		render(<ConnProbe joined={true} state="connected" />);
		step(true, "connecting");
		step(true, "connected");
		expect(entries()).toHaveLength(0);
	});

	it("a manual Rejoin after auto-reconnect gave up is one Reconnected", () => {
		render(<ConnProbe joined={true} state="connected" />);
		step(true, "disconnected"); // the loss; retries give up, state stays
		step(true, "disconnected");
		step(true, "connecting"); // the user's Rejoin
		step(true, "connected");
		expect(entries().map((n) => n.text)).toEqual([
			"Connection lost",
			"Reconnected",
		]);
	});

	it("a StrictMode double effect does not double a loss", () => {
		render(
			<StrictMode>
				<ConnProbe joined={true} state="connected" />
			</StrictMode>,
		);
		rerender(
			<StrictMode>
				<ConnProbe joined={true} state="disconnected" />
			</StrictMode>,
		);
		expect(entries().map((n) => n.text)).toEqual(["Connection lost"]);
	});
});

describe("usePanelErrorNotice: initial values and StrictMode", () => {
	// Pins the pre-join "could not connect" case: it is recorded (without
	// a toast) even though the user never entered the room.
	it("a non-null value at mount is recorded once, without a toast", () => {
		render(<PanelProbe text="Could not connect: closed" />);
		expect(entries()).toHaveLength(1);
		expect(entries()[0]).toMatchObject({
			level: "error",
			text: "Could not connect: closed",
		});
		expect(toasts()).toHaveLength(0);
	});

	it("a StrictMode double effect records it once", () => {
		render(
			<StrictMode>
				<PanelProbe text="Could not connect: closed" />
			</StrictMode>,
		);
		expect(entries()).toHaveLength(1);
	});
});

// The page's wiring of the connection, the close reason and the connect
// error (page.tsx).
function PageProbe({
	joined,
	state,
	roomClosed,
	connectError = null,
}: {
	joined: boolean;
	state: ConnectionState;
	roomClosed: string | null;
	connectError?: string | null;
}) {
	useConnectionNotices(joined, roomClosed, state);
	usePanelErrorNotice(roomClosedText(roomClosed));
	usePanelErrorNotice(couldNotConnectText(roomClosed ? null : connectError));
	return null;
}

describe("Room closed in the history", () => {
	const closedText = `Room closed: ${closeMessage("no-such-room")}`;

	it("a close is recorded once with the final screen's text, without a toast", () => {
		render(<PageProbe joined={true} state="connected" roomClosed={null} />);
		rerender(
			<PageProbe
				joined={true}
				state="disconnected"
				roomClosed="no-such-room"
			/>,
		);
		rerender(
			<PageProbe
				joined={false}
				state="disconnected"
				roomClosed="no-such-room"
			/>,
		);
		expect(entries()).toEqual([
			expect.objectContaining({ level: "error", text: closedText }),
		]);
		expect(toasts()).toHaveLength(0);
	});

	it("id-taken records no Room closed", () => {
		render(<PageProbe joined={true} state="connected" roomClosed={null} />);
		rerender(
			<PageProbe joined={true} state="connecting" roomClosed="id-taken" />,
		);
		expect(entries()).toHaveLength(0);
	});

	it("a StrictMode double effect records the close once", () => {
		render(
			<StrictMode>
				<PageProbe
					joined={false}
					state="disconnected"
					roomClosed="room-ended"
				/>
			</StrictMode>,
		);
		expect(entries().map((n) => n.text)).toEqual([
			"Room closed: The room has ended.",
		]);
	});

	it("connected -> lost -> room closed -> manual rejoin: loss, close, nothing stale", () => {
		render(<PageProbe joined={true} state="connected" roomClosed={null} />);
		rerender(
			<PageProbe joined={true} state="disconnected" roomClosed={null} />,
		);
		rerender(
			<PageProbe
				joined={true}
				state="disconnected"
				roomClosed="no-such-room"
			/>,
		);
		rerender(
			<PageProbe
				joined={false}
				state="disconnected"
				roomClosed="no-such-room"
			/>,
		);
		// Back, then Join: connect() has cleared the old connect error.
		rerender(
			<PageProbe joined={false} state="disconnected" roomClosed={null} />,
		);
		rerender(<PageProbe joined={false} state="connecting" roomClosed={null} />);
		rerender(<PageProbe joined={true} state="connected" roomClosed={null} />);
		expect(entries().map((n) => n.text)).toEqual([
			"Connection lost",
			closedText,
		]);
	});
});
