// The hook's half of the make-before-break transport switch
// (lib/transportSwitch.ts): a GOAWAY naming the other transport, and the
// session moving onto the new client. Its own file: useMoqtChat.test.ts is
// at its Halstead cap.
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MoqtChatClient } from "@/lib/moqtClient";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { useNotificationsStore } from "@/stores/notificationsStore";
import {
	handleGoaway,
	handleRoomNamespace,
	type SwitchCtx,
	screenChunkSink,
	screenFrameSink,
	switchSession,
} from "../useMoqtChat";

afterEach(() => {
	useNotificationsStore.setState({ notifications: [], toasts: [] });
	useMoqtChatStore.setState({
		transportSwitching: false,
		activeTransport: undefined,
	});
});

const texts = () =>
	useNotificationsStore.getState().notifications.map((n) => n.text);

describe("handleGoaway to the other transport", () => {
	it("a wss:// New Session URI on WebTransport switches, without a rejoin", () => {
		const reconnect = vi.fn();
		const moved = vi.fn();
		const to = vi.fn();
		handleGoaway(
			{ url: "https://h:4433/" },
			"wss://h:4433/?room=r",
			reconnect,
			moved,
			{ kind: "webtransport", to },
		);
		expect(to).toHaveBeenCalledExactlyOnceWith(
			"qmux",
			"https://h:4433/?room=r",
		);
		expect(reconnect).not.toHaveBeenCalled();
		expect(moved).not.toHaveBeenCalled(); // same origin once mapped to https
	});

	it("a same-transport URI keeps the rejoin", () => {
		const reconnect = vi.fn();
		const to = vi.fn();
		handleGoaway({ url: "https://h/" }, "https://h2/", reconnect, () => {}, {
			kind: "webtransport",
			to,
		});
		expect(reconnect).toHaveBeenCalledExactlyOnceWith("https://h2/");
		expect(to).not.toHaveBeenCalled();
	});
});

function fakeClient(
	kind: "webtransport" | "qmux-ws",
	connect = async () => {},
) {
	let end = () => {};
	const closed = new Promise<void>((r) => {
		end = r;
	});
	return {
		transportKind: kind,
		webTransport: { closed },
		subscriptions: [["user2", new Uint8Array([1])]],
		trackSwitching: false,
		localId: "user1",
		connect: vi.fn(connect),
		subscribeTrack: vi.fn(async () => true),
		close: vi.fn(() => end()),
		publishChat: vi.fn(async () => true),
		publishNostrTracks: vi.fn(async () => true),
		announce: vi.fn(async () => {}),
		sendNickname: vi.fn(async () => {}),
	};
}

function ctxWith(old: ReturnType<typeof fakeClient>, next: unknown) {
	const make = vi.fn(() => next as MoqtChatClient);
	const ctx: SwitchCtx = {
		client: { current: old as unknown as MoqtChatClient },
		voice: {
			current: { rebind: vi.fn(), publishAudioTrack: vi.fn(async () => {}) },
		},
		screen: {
			current: { rebind: vi.fn(), publishScreenTrack: vi.fn(async () => {}) },
		},
		camera: { current: { rebind: vi.fn(), reattach: vi.fn(async () => {}) } },
		nickSync: { current: vi.fn() },
		args: {
			current: {
				url: "https://h/",
				localId: "user1",
				certHashesHex: ["ab"],
				nickname: "",
			},
		},
		reconnect: { timer: { current: null }, attempt: { current: 3 } },
		make,
		ownShare: () => null,
		rejoin: vi.fn(),
	};
	return { ctx, make };
}

describe("switchSession", () => {
	it("moves the call onto the new client: rebinds the media, publishes, announces", async () => {
		const old = fakeClient("webtransport");
		const next = fakeClient("qmux-ws");
		const { ctx, make } = ctxWith(old, next);
		expect(await switchSession(ctx, "qmux")).toBe(true);
		expect(make).toHaveBeenCalledWith("qmux");
		expect(next.connect).toHaveBeenCalledWith("https://h/", ["ab"], false);
		expect(next.subscribeTrack).toHaveBeenCalledWith(
			new Uint8Array([1]),
			"user2",
		);
		expect(old.close).toHaveBeenCalledOnce();
		expect(ctx.client.current).toBe(next);
		expect(ctx.voice.current?.rebind).toHaveBeenCalledWith(next);
		expect(ctx.voice.current?.publishAudioTrack).toHaveBeenCalledOnce();
		expect(ctx.screen.current?.rebind).toHaveBeenCalledWith(next);
		expect(ctx.camera.current?.rebind).toHaveBeenCalledWith(next);
		expect(next.publishChat).toHaveBeenCalledOnce();
		expect(next.announce).toHaveBeenCalledOnce();
		expect(ctx.reconnect.attempt.current).toBe(0);
		expect(texts()).toEqual(["Switched to QMux over WebSocket"]);
	});

	it("a GOAWAY's URL becomes the session's", async () => {
		const { ctx } = ctxWith(fakeClient("webtransport"), fakeClient("qmux-ws"));
		await switchSession(ctx, "qmux", "https://h2/?room=r");
		expect(ctx.args.current?.url).toBe("https://h2/?room=r");
	});

	it("Auto, or the transport already in use, keeps the current session", async () => {
		const { ctx, make } = ctxWith(
			fakeClient("webtransport"),
			fakeClient("qmux-ws"),
		);
		expect(await switchSession(ctx, "auto")).toBe(true);
		expect(await switchSession(ctx, "quic")).toBe(true);
		expect(make).not.toHaveBeenCalled();
	});

	it("a failed switch keeps the old session and says why", async () => {
		const old = fakeClient("webtransport");
		const next = fakeClient("qmux-ws", async () => {
			throw new Error("room-full");
		});
		const { ctx } = ctxWith(old, next);
		expect(await switchSession(ctx, "qmux")).toBe(false);
		expect(ctx.client.current).toBe(old);
		expect(ctx.voice.current?.rebind).not.toHaveBeenCalled();
		expect(texts()).toEqual(["Kept WebTransport: room-full"]);
	});

	it("an old session that died first reconnects and says what may be missing", async () => {
		const old = fakeClient("webtransport");
		(old as { webTransport?: unknown }).webTransport = undefined;
		const { ctx, make } = ctxWith(old, fakeClient("webtransport"));
		expect(await switchSession(ctx, "qmux")).toBe(true);
		expect(make.mock.calls).toEqual([["quic"]]);
		expect(texts()).toEqual([
			"Reconnected over WebTransport: what was sent in the gap may be missing",
		]);
	});

	it("a connect() that took over meanwhile wins: the switch is dropped", async () => {
		const old = fakeClient("webtransport");
		const other = fakeClient("webtransport");
		const { ctx } = ctxWith(old, null);
		const next = fakeClient("qmux-ws", async () => {
			ctx.client.current = other as unknown as MoqtChatClient;
		});
		ctx.make = () => next as unknown as MoqtChatClient;
		expect(await switchSession(ctx, "qmux")).toBe(false);
		expect(ctx.client.current).toBe(other);
		expect(next.close).toHaveBeenCalledOnce();
		expect(texts()).toEqual(["Kept WebTransport: superseded"]);
	});

	it("a running share is PUBLISHed on the new session and its tile comes back", async () => {
		const { ctx } = ctxWith(fakeClient("webtransport"), fakeClient("qmux-ws"));
		const share = { requestKeyframe: vi.fn(), stop: vi.fn() };
		ctx.ownShare = () => share;
		await switchSession(ctx, "qmux");
		await vi.waitFor(() => expect(share.requestKeyframe).toHaveBeenCalled());
		expect(ctx.screen.current?.publishScreenTrack).toHaveBeenCalledOnce();
		expect(useMoqtChatStore.getState().screenTiles).toContain("own");
	});

	it("leaving during the switch drops the new session; nothing comes back", async () => {
		const old = fakeClient("webtransport");
		const { ctx } = ctxWith(old, null);
		const next = fakeClient("qmux-ws", async () => {
			ctx.args.current = null; // leave(): the args go first
		});
		ctx.make = () => next as unknown as MoqtChatClient;
		await switchSession(ctx, "qmux");
		expect(next.close).toHaveBeenCalledOnce();
		expect(ctx.client.current).toBe(old);
		expect(ctx.voice.current?.rebind).not.toHaveBeenCalled();
		expect(ctx.rejoin).not.toHaveBeenCalled();
		expect(texts()).toEqual([]);
	});

	// The hub may see the new session's PUBLISH before the old close and
	// refuse it id-taken: once more under the same id, never another id.
	function refusedOnce() {
		const old = fakeClient("webtransport");
		const first = fakeClient("qmux-ws");
		first.publishChat = vi.fn(async () => {
			(first as { webTransport?: unknown }).webTransport = undefined;
			return false;
		});
		const second = fakeClient("qmux-ws");
		const { ctx } = ctxWith(old, null);
		const queue = [first, second];
		ctx.make = vi.fn(() => queue.shift() as unknown as MoqtChatClient);
		return { ctx, first, second };
	}

	it("a refused first PUBLISH reconnects under the same id once and reports the gap", async () => {
		const { ctx, second } = refusedOnce();
		expect(await switchSession(ctx, "qmux")).toBe(true);
		expect(ctx.client.current).toBe(second);
		expect(ctx.make).toHaveBeenCalledTimes(2);
		expect(ctx.args.current?.localId).toBe("user1");
		expect(second.publishChat).toHaveBeenCalledOnce();
		expect(ctx.rejoin).not.toHaveBeenCalled();
		expect(texts()).toEqual([
			"Reconnected over QMux over WebSocket: what was sent in the gap may be missing",
		]);
	});

	it("refused twice, or failing to settle, it gives up and rejoins", async () => {
		const { ctx, second } = refusedOnce();
		second.announce = vi.fn(async () => {
			throw new Error("closed");
		});
		await switchSession(ctx, "qmux");
		expect(ctx.rejoin).toHaveBeenCalledOnce();
		expect(texts()).toEqual(["Lost the session while switching: rejoining"]);
	});

	it("leaving before the same-id retry lands ends quietly", async () => {
		const { ctx, second } = refusedOnce();
		second.connect = vi.fn(async () => {
			ctx.args.current = null;
		});
		await switchSession(ctx, "qmux");
		expect(ctx.rejoin).not.toHaveBeenCalled();
		expect(texts()).toEqual([]);
	});

	it("one switch at a time: a second change while switching is ignored", async () => {
		let up = () => {};
		const next = fakeClient(
			"qmux-ws",
			() => new Promise<void>((r) => (up = r)),
		);
		const { ctx, make } = ctxWith(fakeClient("webtransport"), next);
		const first = switchSession(ctx, "qmux");
		expect(useMoqtChatStore.getState().transportSwitching).toBe(true);
		expect(await switchSession(ctx, "qmux")).toBe(true);
		expect(make).toHaveBeenCalledOnce();
		await vi.waitFor(() => expect(next.connect).toHaveBeenCalled());
		up();
		await first;
		expect(useMoqtChatStore.getState().transportSwitching).toBe(false);
		expect(useMoqtChatStore.getState().activeTransport).toBe("qmux-ws");
	});

	it("without a session there is nothing to switch", async () => {
		const { ctx, make } = ctxWith(fakeClient("webtransport"), null);
		ctx.args.current = null;
		expect(await switchSession(ctx, "qmux")).toBe(true);
		expect(make).not.toHaveBeenCalled();
	});
});

// The screen receive callbacks, moved out of the hook body.
describe("screen receive sinks", () => {
	it("screenFrameSink draws, feeds a stall detector per sender, and closes the frame", () => {
		const stalls = new Map();
		const draw = vi.fn();
		const frame = { close: vi.fn() };
		const sink = screenFrameSink(stalls, draw);
		sink("user2", frame);
		sink("user2", frame);
		expect(draw).toHaveBeenCalledTimes(2);
		expect([...stalls.keys()]).toEqual(["user2"]);
		expect(frame.close).toHaveBeenCalledTimes(2);
	});

	const refs = () => ({
		screenReassemblers: { current: new Map() },
		screenKeyframeMeta: { current: new Map() },
		screen: { current: null },
		screenReceive: { current: { handleFrame: vi.fn() } as never },
	});
	const chunk = {
		seq: 3,
		idx: 0,
		count: 1,
		keyframe: true,
		timestampUs: 0,
		width: 640,
		height: 360,
		codec: "vp8",
		data: new Uint8Array([7]),
	};

	it("screenChunkSink hands a whole frame, with its keyframe size, to the decoder", () => {
		const r = refs();
		screenChunkSink(r)("user2", chunk, "hi");
		expect(
			(r.screenReceive.current as { handleFrame: ReturnType<typeof vi.fn> })
				.handleFrame,
		).toHaveBeenCalledWith("user2", {
			data: new Uint8Array([7]),
			seq: 3,
			variant: "hi",
			keyframe: true,
			width: 640,
			height: 360,
			codec: "vp8",
		});
		expect(useMoqtChatStore.getState().screenTiles).toContain("user2");
	});

	it("screenChunkSink waits for the rest of a frame, keeping its keyframe size", () => {
		const r = refs();
		const sink = screenChunkSink(r);
		const handleFrame = (
			r.screenReceive.current as { handleFrame: ReturnType<typeof vi.fn> }
		).handleFrame;
		sink("user2", { ...chunk, count: 2 }, "hi");
		expect(handleFrame).not.toHaveBeenCalled();
		sink("user2", { ...chunk, count: 2, idx: 1, width: undefined }, "hi");
		expect(handleFrame).toHaveBeenCalledWith(
			"user2",
			expect.objectContaining({ width: 640, height: 360, codec: "vp8" }),
		);
	});

	it("a chunk that throws is reported, never thrown into the stream routing", () => {
		const r = refs();
		r.screenReceive.current = {
			handleFrame: () => {
				throw new Error("configure failed");
			},
		} as never;
		expect(() => screenChunkSink(r)("user2", chunk, "hi")).not.toThrow();
		expect(useMoqtChatStore.getState().screenShareError).toBe(
			"Screen share receive failed",
		);
	});
});

describe("handleRoomNamespace and the voice dedup", () => {
	it("a peer leaving forgets its audio, so its seq restarting at 0 plays", () => {
		const voice = {
			subscribeToAudioTrack: vi.fn(async () => {}),
			forgetParticipant: vi.fn(),
		};
		handleRoomNamespace(["user2"], false, {
			store: { addPeer: vi.fn(), removePeer: vi.fn() },
			voice,
			screen: null,
		});
		expect(voice.forgetParticipant).toHaveBeenCalledWith("user2");
	});
});
