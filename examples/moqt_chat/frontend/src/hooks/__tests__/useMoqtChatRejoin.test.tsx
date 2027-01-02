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
import { JitterBufferManager } from "@/lib/jitterBuffer";
import { ownAudioTrackAlias } from "@/lib/moqtVoiceClient";
import {
	encodeVoiceObjectMessage,
	encodeVoiceObjectPayload,
} from "@/lib/moqtVoiceWire";
import type { ObjectDatagram, SubgroupHeader } from "@/lib/moqtWire";
import { couldNotConnectText } from "@/lib/noticeEdges";
import { signalAlias } from "@/lib/trackAlias";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { useNotificationsStore } from "@/stores/notificationsStore";
import { direct } from "../directSession";
import { handleGoaway, useMoqtChat } from "../useMoqtChat";

// Each client.connect() hands its settle functions to the test.
const rec = vi.hoisted(() => ({
	pending: [] as { reject: (e: Error) => void; resolve: () => void }[],
	urls: [] as string[],
	session: undefined as ((url: string) => Promise<{ url: string }>) | undefined,
	// Each client's transport mode and callbacks, in construction order.
	modes: [] as unknown[],
	callbacks: [] as {
		onGoaway?: (uri: string) => void;
		onCloseReason?: (reason: string) => void;
		onHubSetup?: (algs: bigint[]) => void;
		onUnknownDatagram?: (d: ObjectDatagram) => void;
		onUnknownUniStream?: (
			header: SubgroupHeader,
			firstChunk: Uint8Array,
			reader: ReadableStreamDefaultReader<Uint8Array>,
			openedAt: number,
		) => void;
		onNamespace?: (suffix: string[], active: boolean) => void;
		onStatusChange: (s: "connecting" | "connected" | "disconnected") => void;
	}[],
	clients: [] as { close: () => void }[],
	publish: [] as unknown[],
}));
vi.mock("@/lib/moqtClient", async (orig) => ({
	...(await orig<object>()),
	MoqtChatClient: vi.fn(function (
		this: object,
		_id: string,
		_room: string,
		cb: (typeof rec.callbacks)[number],
		session: typeof rec.session,
		mode: unknown,
	) {
		rec.session = session;
		rec.modes.push(mode);
		rec.callbacks.push(cb);
		rec.clients.push(this as { close: () => void });
		Object.assign(this, {
			trackSwitching: true,
			transportKind: "webtransport",
			webTransport: { closed: new Promise(() => {}) },
			subscriptions: [],
			connect: vi.fn((url: string, _c: unknown, publish?: boolean) => {
				rec.urls.push(url);
				rec.publish.push(publish);
				return new Promise<void>((resolve, reject) =>
					rec.pending.push({ reject, resolve }),
				);
			}),
			localId: "user1",
			publishTrack: vi.fn(async () => true),
			publishSpareTrack: vi.fn(async () => true),
			subscribeTrack: vi.fn(async () => true),
			publishNostrTracks: vi.fn(async () => false),
			announce: vi.fn(async () => {}),
			sendNickname: vi.fn(async () => {}),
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
	rec.modes = [];
	rec.callbacks = [];
	rec.clients = [];
	rec.publish = [];
	vi.unstubAllGlobals();
	vi.useRealTimers();
	useNotificationsStore.setState({ notifications: [], toasts: [] });
	useMoqtChatStore.getState().setRoomClosed(null);
	useMoqtChatStore.setState({
		transportSwitching: false,
		activeTransport: undefined,
	});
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

describe("useMoqtChat sendMessage", () => {
	it("is one function for the hook's life, and signs once logged in later", async () => {
		const { out, connect } = mount();
		const signEvent = vi.fn(async () => {
			throw new Error("declined");
		});
		vi.stubGlobal("nostr", { signEvent });
		await connect();
		const send = out.hook?.sendMessage;
		try {
			await act(async () => {
				useMoqtChatStore.getState().setNostrPubkey("ab".repeat(32));
				useMoqtChatStore.getState().setConnectionState("connected");
			});
			expect(out.hook?.sendMessage).toBe(send);
			await act(async () => send?.("hi", []));
			expect(signEvent).toHaveBeenCalledWith(
				expect.objectContaining({ kind: 1311, content: "hi" }),
			);
		} finally {
			act(() => {
				useMoqtChatStore.getState().setNostrPubkey(null);
				useMoqtChatStore.getState().clearMessages();
			});
		}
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

// The transport a reconnect address's scheme names is for THAT rejoin only:
// storing it would pin one https:// GOAWAY under selector Auto to
// WebTransport for every later automatic rejoin.
describe("useMoqtChat GOAWAY rejoin: the scheme-named transport", () => {
	it("a later automatic rejoin dials the selector again, not the pinned scheme", async () => {
		const { connect, fail } = mount();
		await connect();
		// Same transport, so no seamless switch: the plain rejoin dials quic.
		await act(async () => rec.callbacks[0].onGoaway?.("https://hub2/"));
		expect(rec.modes).toEqual(["auto", "quic"]);
		await fail(1, "closed");
		await act(async () => vi.advanceTimersByTime(1500));
		expect(rec.modes).toEqual(["auto", "quic", "auto"]);
	});
});

// The hub's New Session URI (the reconnect is the session's connect()).
describe("handleGoaway: the relay address", () => {
	it("maps a moqt:// New Session URI to https", () => {
		const reconnect = vi.fn();
		const moved = vi.fn();
		handleGoaway({ url: "https://h2/" }, "moqt://h2", reconnect, moved);
		expect(reconnect).toHaveBeenCalledExactlyOnceWith("https://h2/", undefined);
		expect(moved).not.toHaveBeenCalled();
	});

	it("hands an unmappable New Session URI to the reconnect as is", () => {
		const reconnect = vi.fn();
		handleGoaway({ url: "https://old.example/" }, "ftp://x/", reconnect);
		expect(reconnect).toHaveBeenCalledExactlyOnceWith("ftp://x/", undefined);
	});
});

// The make-before-break switch (lib/transportSwitch.ts) through the hook.
describe("useMoqtChat transport switch", () => {
	it("the in-call selector opens a QMux client that connects without publishing", async () => {
		const { out, connect } = mount();
		await connect();
		await act(async () => out.hook?.switchTransport("qmux"));
		expect(rec.modes.at(-1)).toBe("qmux");
		expect(rec.publish).toEqual([undefined, false]);
	});

	it("until it is current, the new client's status and SETUP change nothing", async () => {
		const { out, connect } = mount();
		await connect();
		await act(async () => out.hook?.switchTransport("qmux"));
		act(() => useMoqtChatStore.getState().setConnectionState("connecting"));
		act(() => rec.callbacks[1].onStatusChange("connected"));
		expect(useMoqtChatStore.getState().connectionState).toBe("connecting");
		act(() => rec.callbacks[1].onHubSetup?.([]));
		expect(useMoqtChatStore.getState().screenSwitching).toBe(true); // the current client's
	});

	it("id-taken on a client a switch is still bringing in is the switch's, not useIdTakenRetry's", async () => {
		const { out, connect } = mount();
		await connect();
		await act(async () => out.hook?.switchTransport("qmux"));
		act(() => rec.callbacks[1].onCloseReason?.("id-taken"));
		expect(useMoqtChatStore.getState().roomClosed).toBeNull();
		act(() => rec.callbacks[0].onCloseReason?.("id-taken"));
		expect(useMoqtChatStore.getState().roomClosed).toBe("id-taken");
	});

	it("the current client's connected names the transport in use", async () => {
		const { connect } = mount();
		await connect();
		act(() => rec.callbacks[0].onStatusChange("connecting"));
		expect(useMoqtChatStore.getState().activeTransport).toBeUndefined();
		act(() => rec.callbacks[0].onStatusChange("connected"));
		expect(useMoqtChatStore.getState().connectionState).toBe("connected");
		expect(useMoqtChatStore.getState().activeTransport).toBe("webtransport");
	});

	it("disconnecting or connecting again clears the transport in use", async () => {
		const { connect } = mount();
		await connect();
		act(() => rec.callbacks[0].onStatusChange("connected"));
		act(() => rec.callbacks[0].onStatusChange("disconnected"));
		expect(useMoqtChatStore.getState().activeTransport).toBeUndefined();
		act(() => rec.callbacks[0].onStatusChange("connected"));
		act(() => rec.callbacks[0].onStatusChange("connecting"));
		expect(useMoqtChatStore.getState().activeTransport).toBeUndefined();
	});

	it("replaced on a session a switch moved away from is no end screen; its drop rejoins", async () => {
		const { out, connect } = mount();
		await connect();
		await act(async () => out.hook?.switchTransport("qmux"));
		act(() => rec.callbacks[0].onCloseReason?.("replaced"));
		expect(useMoqtChatStore.getState().roomClosed).toBeNull();
		act(() => rec.callbacks[0].onStatusChange("disconnected"));
		await act(async () => vi.advanceTimersByTime(60_000));
		expect(rec.publish.at(-1)).toBeUndefined(); // a plain connect()
		expect(rec.modes).toHaveLength(3);
	});

	// Kept after a failed switch, its id is its own again: a later replaced
	// (another device of the key took over) is real.
	it("replaced on a session kept after a failed switch is the end screen", async () => {
		const { out, connect, fail } = mount();
		await connect();
		await act(async () => out.hook?.switchTransport("qmux"));
		await fail(1, "room-full");
		act(() => rec.callbacks[0].onCloseReason?.("replaced"));
		expect(useMoqtChatStore.getState().roomClosed).toBe("replaced");
	});

	it("replaced on a session no switch touched is the end screen", async () => {
		const { connect } = mount();
		await connect();
		act(() => rec.callbacks[0].onCloseReason?.("replaced"));
		expect(useMoqtChatStore.getState().roomClosed).toBe("replaced");
	});

	it("leaving the page closes the current client", async () => {
		const { connect } = mount();
		await connect();
		act(() => window.dispatchEvent(new Event("beforeunload")));
		expect(rec.clients[0].close).toHaveBeenCalled();
	});

	it("a GOAWAY to wss:// switches; when that fails it rejoins the new URI", async () => {
		const { connect, fail } = mount();
		await connect();
		await act(async () => rec.callbacks[0].onGoaway?.("wss://hub2/"));
		expect(rec.modes.at(-1)).toBe("qmux");
		expect(rec.urls.at(-1)).toBe("https://hub2/");
		await fail(1, "no WebSocket");
		expect(rec.publish.at(-1)).toBeUndefined(); // a plain connect()
		expect(rec.urls.at(-1)).toBe("https://hub2/");
		expect(rec.modes).toHaveLength(3);
	});
});

// Voice datagrams through the hook's own wiring, down to Web Audio.
describe("useMoqtChat received voice", () => {
	afterEach(() => {
		vi.restoreAllMocks();
	});

	async function inCall() {
		const started: number[] = [];
		const node = () => ({ connect: () => {}, gain: { value: 1 } });
		vi.stubGlobal(
			"AudioContext",
			class {
				state = "running";
				destination = {};
				get currentTime() {
					return performance.now() / 1000;
				}
				resume = async () => {};
				close = async () => {};
				createGain = node;
				createBuffer = () => ({ duration: 0.02, copyToChannel: () => {} });
				createBufferSource = () => ({
					connect: () => {},
					start: (when: number) => started.push(when),
				});
			},
		);
		vi.stubGlobal("EncodedAudioChunk", function ctor() {});
		vi.stubGlobal("AudioEncoder", function ctor() {});
		vi.stubGlobal(
			"AudioDecoder",
			class {
				constructor(private init: { output: (f: unknown) => void }) {}
				configure() {}
				decode() {
					this.init.output({
						numberOfChannels: 1,
						numberOfFrames: 960,
						sampleRate: 48000,
						copyTo: () => {},
						close: () => {},
					});
				}
			},
		);
		const { connect } = mount();
		await connect();
		await act(async () => rec.pending[0].resolve());
		// Seqs [from, to) of user2, one per 20 ms.
		const talk = async (from: number, to: number) => {
			for (let seq = from; seq < to; seq++) {
				rec.callbacks[0].onUnknownDatagram?.({
					trackAlias: ownAudioTrackAlias("user2"),
					payload: encodeVoiceObjectPayload({ seq, opus: new Uint8Array(1) }),
				} as ObjectDatagram);
				await act(async () => vi.advanceTimersByTimeAsync(20));
			}
		};
		// The same on one long-lived uni stream.
		const talkOnStream = async (from: number, to: number) => {
			let out: ReadableStreamDefaultController<Uint8Array> | undefined;
			const stream = new ReadableStream<Uint8Array>({
				start: (c) => {
					out = c;
				},
			});
			rec.callbacks[0].onUnknownUniStream?.(
				{
					trackAlias: ownAudioTrackAlias("user2"),
					groupId: 0n,
					flags: { properties: false },
				} as SubgroupHeader,
				new Uint8Array(),
				stream.getReader(),
				0,
			);
			for (let seq = from; seq < to; seq++) {
				out?.enqueue(
					encodeVoiceObjectMessage(0n, { seq, opus: new Uint8Array(1) }),
				);
				await act(async () => vi.advanceTimersByTimeAsync(20));
			}
		};
		return { started, talk, talkOnStream };
	}

	it("plays a peer's datagrams", async () => {
		const { started, talk } = await inCall();
		await talk(0, 50);
		expect(started.length).toBeGreaterThan(40);
	});

	it("lets the jitter buffer drop a frame of a standing delay", async () => {
		const trim = vi
			.spyOn(JitterBufferManager.prototype, "trim")
			.mockReturnValue(true);
		const { started, talk } = await inCall();
		await talk(0, 50);
		expect(trim).toHaveBeenCalledWith("user2", expect.any(Number), true);
		expect(started).toEqual([]);
	});

	it("plays a peer that left and came back under the same id, its seq at 0 again", async () => {
		const { started, talk } = await inCall();
		await talk(0, 300);
		act(() => rec.callbacks[0].onNamespace?.(["user2"], false));
		act(() => rec.callbacks[0].onNamespace?.(["user2"], true));
		const before = started.length;
		await talk(0, 50);
		expect(started.length - before).toBeGreaterThan(40);
	});

	it("keeps the playback position when a peer's namespace is announced again", async () => {
		const forget = vi.spyOn(JitterBufferManager.prototype, "forget");
		const { started, talk } = await inCall();
		await talk(0, 100);
		// A transport switch: the hub sends no withdrawal, and the seq goes on.
		act(() => rec.callbacks[0].onNamespace?.(["user2"], true));
		const before = started.length;
		await talk(100, 150);
		expect(forget).not.toHaveBeenCalled();
		expect(started.length - before).toBe(50);
	});

	// A crashed peer's rejoin takes its id over while the old session is still
	// seated: the hub sends no withdrawal, and the seq starts over.
	it.each(["talk", "talkOnStream"] as const)(
		"plays a peer that took its own id over without a withdrawal (%s)",
		async (path) => {
			const call = await inCall();
			await call[path](0, 300);
			const before = call.started.length;
			await call[path](0, 100);
			expect(call.started.length - before).toBeGreaterThan(90);
		},
	);

	// Up to 256 frames the dedup still remembers every old seq.
	it("a takeover in a session's first five seconds plays from the old number on", async () => {
		const { started, talk } = await inCall();
		await talk(0, 200);
		const before = started.length;
		await talk(0, 200);
		// At most the old session's last frame.
		expect(started.length - before).toBeLessThanOrEqual(1);
		await talk(200, 250);
		expect(started.length - before).toBeGreaterThan(45);
	});

	it("drops the hub's voice while a direct link plays the peer's", async () => {
		const take = vi.spyOn(direct, "takeHubVoice").mockReturnValue(false);
		const { started, talk } = await inCall();
		await talk(0, 20);
		expect(take).toHaveBeenCalledWith("user2");
		expect(started).toEqual([]);
		take.mockReturnValue(true);
		await talk(20, 60);
		expect(started.length).toBeGreaterThan(30);
		take.mockRestore();
	});

	it("hands the session to the direct links: start, peers, signals, ticks", async () => {
		const start = vi.spyOn(direct, "start").mockResolvedValue();
		const onNamespace = vi.spyOn(direct, "onNamespace").mockReturnValue();
		const tick = vi.spyOn(direct, "tick").mockReturnValue();
		await inCall();
		expect(start).toHaveBeenCalledExactlyOnceWith(
			rec.clients[0],
			expect.objectContaining({
				audio: expect.anything(),
				camera: expect.anything(),
				screen: expect.anything(),
			}),
		);
		act(() => rec.callbacks[0].onNamespace?.(["user2", "camera"], true));
		expect(onNamespace).toHaveBeenCalledWith(["user2", "camera"], true);
		await act(async () => vi.advanceTimersByTimeAsync(20));
		expect(tick).toHaveBeenCalledWith(expect.any(Number));
		const reader = { cancel: vi.fn(async () => {}) };
		rec.callbacks[0].onUnknownUniStream?.(
			{ trackAlias: signalAlias("user2", "user1") } as SubgroupHeader,
			new Uint8Array(),
			reader as never,
			0,
		);
		expect(reader.cancel).toHaveBeenCalled(); // no call: the session's answer
		vi.restoreAllMocks();
	});
});
