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
import { useMoqtChat } from "../useMoqtChat";

// Each client.connect() hands its settle functions to the test.
const rec = vi.hoisted(() => ({
	pending: [] as { reject: (e: Error) => void }[],
}));
vi.mock("@/lib/moqtClient", async (orig) => ({
	...(await orig<object>()),
	MoqtChatClient: vi.fn(function (this: object) {
		Object.assign(this, {
			connect: vi.fn(
				() => new Promise((_, reject) => rec.pending.push({ reject })),
			),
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
	const connect = () =>
		act(async () => {
			void out.hook?.connect("https://hub", "alice", []);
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
