import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import {
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it,
	vi,
} from "vitest";
import { usePanelErrorNotice } from "@/app/noticeFeed";
import { couldNotConnectText } from "@/lib/noticeEdges";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { useNotificationsStore } from "@/stores/notificationsStore";
import { handleGoaway, useMoqtChat } from "../useMoqtChat";

// Each client.connect() hands its settle functions to the test.
const rec = vi.hoisted(() => ({
	pending: [] as { reject: (e: Error) => void }[],
	urls: [] as string[],
	session: undefined as ((url: string) => Promise<{ url: string }>) | undefined,
}));
vi.mock("@/lib/moqtClient", async (orig) => ({
	...(await orig<object>()),
	MoqtChatClient: vi.fn(function (
		this: object,
		_id: string,
		_room: string,
		_cb: object,
		session: typeof rec.session,
	) {
		rec.session = session;
		Object.assign(this, {
			connect: vi.fn((url: string) => {
				rec.urls.push(url);
				return new Promise((_, reject) => rec.pending.push({ reject }));
			}),
			close: vi.fn(),
		});
	}),
}));

beforeAll(() => {
	(
		globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }
	).IS_REACT_ACT_ENVIRONMENT = true;
});
beforeEach(() => {
	vi.useFakeTimers();
	for (const name of ["VideoDecoder", "EncodedVideoChunk", "VideoEncoder"])
		vi.stubGlobal(name, function ctor() {});
});

let root: Root | null = null;
afterEach(() => {
	act(() => root?.unmount());
	root = null;
	rec.pending = [];
	rec.urls = [];
	vi.unstubAllGlobals();
	vi.useRealTimers();
	useNotificationsStore.setState({ notifications: [], toasts: [] });
	useMoqtChatStore.getState().setRoomClosed(null);
});

type Out = { hook?: ReturnType<typeof useMoqtChat> };

// The page's wiring: the connect error is recorded while no final screen
// replaces it (page.tsx's whileOpen).
function Probe({ out }: { out: Out }) {
	out.hook = useMoqtChat();
	const roomClosed = useMoqtChatStore((s) => s.roomClosed);
	usePanelErrorNotice(
		couldNotConnectText(roomClosed ? null : out.hook.connectError),
	);
	return null;
}

const texts = () =>
	useNotificationsStore.getState().notifications.map((n) => n.text);

function mount() {
	const out: Out = {};
	root = createRoot(document.createElement("div"));
	act(() => root?.render(<Probe out={out} />));
	const connect = (url = "https://hub") =>
		act(async () => {
			void out.hook?.connect(url, "alice", []);
		});
	const fail = (i: number, msg: string) =>
		act(async () => rec.pending[i].reject(new Error(msg)));
	return { out, connect, fail };
}

describe("useMoqtChat connect errors", () => {
	it("a rejoin after a room close records no stale Could not connect", async () => {
		const { out, connect, fail } = mount();
		await connect();
		// The hub's close reason ends the room (page: exit -> leave) before
		// the same session's connect() rejects with "closed".
		await act(async () => {
			useMoqtChatStore.getState().setRoomClosed("no-such-room");
			out.hook?.leave();
		});
		await fail(0, "closed");
		// Back, then Join.
		act(() => useMoqtChatStore.getState().setRoomClosed(null));
		await connect();
		expect(out.hook?.connectError).toBeNull();
		expect(texts()).toEqual([]);
	});

	it("a retry failing with the same text adds no second entry", async () => {
		const { connect, fail } = mount();
		await connect();
		await fail(0, "Opening handshake failed.");
		await connect();
		await fail(1, "Opening handshake failed.");
		expect(texts()).toEqual(["Could not connect: Opening handshake failed."]);
	});
});

describe("useMoqtChat connect: the relay address", () => {
	it("a moqt:// URI connects to its https URL, which the sign-in names", async () => {
		const { connect } = mount();
		await connect("moqt://h:4433/p");
		expect(rec.urls).toEqual(["https://h:4433/p"]);
		const s = await rec.session?.("https://h:4433/p");
		expect(s?.url.startsWith("https://h:4433/p?room=")).toBe(true);
	});

	it("an unmappable URL opens no session and says why", async () => {
		const { out, connect } = mount();
		act(() => useMoqtChatStore.getState().setConnectionState("connected"));
		await connect("ftp://x/");
		expect(useMoqtChatStore.getState().connectionState).toBe("disconnected");
		expect(rec.urls).toEqual([]);
		expect(out.hook?.connectError).toBe(
			"WebTransport needs an https:// or moqt:// URL",
		);
		expect(texts()).toEqual([
			"Could not connect: WebTransport needs an https:// or moqt:// URL",
		]);
	});

	it("a failed connect does not try another host", async () => {
		const { connect, fail } = mount();
		await connect("moqt://h:4433/p");
		await fail(0, "Opening handshake failed.");
		await act(async () => vi.advanceTimersByTime(60_000));
		expect(new Set(rec.urls)).toEqual(new Set(["https://h:4433/p"]));
	});
});

// The hub's New Session URI (the reconnect is the session's connect()).
describe("handleGoaway: the relay address", () => {
	it("maps a moqt:// New Session URI to https", () => {
		const reconnect = vi.fn();
		const moved = vi.fn();
		handleGoaway({ url: "https://h2/" }, "moqt://h2", reconnect, moved);
		expect(reconnect).toHaveBeenCalledExactlyOnceWith("https://h2/");
		expect(moved).not.toHaveBeenCalled();
	});

	it("hands an unmappable New Session URI to the reconnect as is", () => {
		const reconnect = vi.fn();
		handleGoaway({ url: "https://old.example/" }, "ftp://x/", reconnect);
		expect(reconnect).toHaveBeenCalledExactlyOnceWith("ftp://x/");
	});
});
