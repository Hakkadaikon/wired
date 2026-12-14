// Finding 7: a GOAWAY's wss:// URI names QMux over WebSocket, but when the
// seamless switch fails, the plain rejoin dialed the stored transport and a
// QMux-only target was never reached. The rejoin now dials the transport
// the URI's scheme names -- unless the user's selector pins the other one
// (a notice, and the stored behavior). Mock pattern as
// useMoqtChatRejoin.test.tsx.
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
import { HUB_SETUP_TIMEOUT_MS } from "@/lib/moqtClient";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { useNotificationsStore } from "@/stores/notificationsStore";
import { allowedTransport, handleGoaway, useMoqtChat } from "../useMoqtChat";

const rec = vi.hoisted(() => ({
	urls: [] as string[],
	modes: [] as unknown[],
	callbacks: [] as { onGoaway?: (uri: string) => void }[],
}));
vi.mock("@/lib/moqtClient", async (orig) => ({
	...(await orig<object>()),
	MoqtChatClient: vi.fn(function (
		this: object,
		_id: string,
		_room: string,
		cb: (typeof rec.callbacks)[number],
		_session: unknown,
		mode: unknown,
	) {
		rec.modes.push(mode);
		rec.callbacks.push(cb);
		Object.assign(this, {
			trackSwitching: false,
			transportKind: "webtransport",
			signed: false,
			webTransport: { closed: new Promise(() => {}) },
			subscriptions: [],
			connect: vi.fn((url: string) => {
				rec.urls.push(url);
				return new Promise(() => {});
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
	rec.urls = [];
	rec.modes = [];
	rec.callbacks = [];
	vi.unstubAllGlobals();
	vi.useRealTimers();
	useNotificationsStore.setState({ notifications: [], toasts: [] });
	useMoqtChatStore.setState({
		transportSwitching: false,
		activeTransport: undefined,
		transportMode: "auto",
	});
});

const texts = () =>
	useNotificationsStore.getState().notifications.map((n) => n.text);

function Probe({ out }: { out: { hook?: ReturnType<typeof useMoqtChat> } }) {
	out.hook = useMoqtChat();
	return null;
}

// Join, then a wss:// GOAWAY whose make-before-break switch times out.
async function failedWssGoaway() {
	const out: { hook?: ReturnType<typeof useMoqtChat> } = {};
	root = createRoot(document.createElement("div"));
	act(() => root?.render(<Probe out={out} />));
	await act(async () => {
		void out.hook?.connect("https://hub", "alice", []);
	});
	await act(async () => {
		rec.callbacks[0].onGoaway?.("wss://h2/");
		await vi.advanceTimersByTimeAsync(HUB_SETUP_TIMEOUT_MS);
	});
}

describe("a failed switch to a GOAWAY's wss:// URI", () => {
	it("rejoins the URI over QMux when the selector allows it", async () => {
		await failedWssGoaway();
		expect(rec.urls.at(-1)).toBe("https://h2/");
		expect(rec.modes.at(-1)).toBe("qmux");
	});

	it("keeps the selector's transport, with a notice, when it forbids QMux", async () => {
		useMoqtChatStore.setState({ transportMode: "quic" });
		await failedWssGoaway();
		expect(rec.urls.at(-1)).toBe("https://h2/");
		expect(rec.modes.at(-1)).toBe("quic");
		expect(texts()).toContain(
			"Staying on WebTransport: the server asked for QMux over WebSocket, which the transport setting does not allow",
		);
	});
});

describe("handleGoaway passes the URI's scheme transport to the reconnect", () => {
	it.each([
		["wss://h2/", "qmux"],
		["https://h2/", "quic"],
	])("%s names %s", (uri, mode) => {
		const reconnect = vi.fn();
		// kind undefined: no switch is possible (the client is gone).
		handleGoaway({ url: "https://h/" }, uri, reconnect, () => {}, {
			kind: undefined,
			to: () => {},
		});
		expect(reconnect).toHaveBeenCalledExactlyOnceWith("https://h2/", mode);
	});

	it("an unmappable scheme names no transport", () => {
		const reconnect = vi.fn();
		handleGoaway({ url: "https://h/" }, "ftp://x/", reconnect);
		expect(reconnect).toHaveBeenCalledExactlyOnceWith("ftp://x/", undefined);
	});
});

describe("allowedTransport", () => {
	it("Auto allows either target", () => {
		expect(allowedTransport("qmux")).toBe("qmux");
		expect(allowedTransport("quic")).toBe("quic");
		expect(texts()).toEqual([]);
	});

	it("the matching selector allows its own transport", () => {
		useMoqtChatStore.setState({ transportMode: "qmux" });
		expect(allowedTransport("qmux")).toBe("qmux");
		expect(texts()).toEqual([]);
	});

	it("no requested transport stays no opinion, silently", () => {
		useMoqtChatStore.setState({ transportMode: "quic" });
		expect(allowedTransport(undefined)).toBeUndefined();
		expect(texts()).toEqual([]);
	});

	it("a conflicting selector refuses, with a notice", () => {
		useMoqtChatStore.setState({ transportMode: "qmux" });
		expect(allowedTransport("quic")).toBeUndefined();
		expect(texts()).toEqual([
			"Staying on QMux over WebSocket: the server asked for WebTransport, which the transport setting does not allow",
		]);
	});
});
