// The hook's half of the make-before-break transport switch
// (lib/transportSwitch.ts): a GOAWAY naming the other transport, and the
// session moving onto the new client. Its own file: useMoqtChat.test.ts is
// at its Halstead cap.
import { finalizeEvent, getPublicKey } from "nostr-tools/pure";
import { afterEach, describe, expect, it, vi } from "vitest";
import { HUB_SETUP_TIMEOUT_MS, type MoqtChatClient } from "@/lib/moqtClient";
import { activeRoom } from "@/lib/roomLink";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { useNotificationsStore } from "@/stores/notificationsStore";
import { direct } from "../directSession";
import {
	screenClientCallbacks,
	screenFrameSink,
	screenReceiveCallbacks,
	screenReceiveSink,
} from "../screenSession";
import {
	chatSender,
	closeMoqNostr,
	deferGoaway,
	handleGoaway,
	handleRoomNamespace,
	openMoqNostr,
	type SwitchCtx,
	sendChatMessage,
	switchSession,
} from "../useMoqtChat";

afterEach(() => {
	closeMoqNostr();
	useNotificationsStore.setState({ notifications: [], toasts: [] });
	useMoqtChatStore.setState({
		transportSwitching: false,
		activeTransport: undefined,
		nostrPubkey: null,
		roomClosed: null,
		messages: [],
		transportMode: "auto",
	});
	vi.useRealTimers();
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
		expect(reconnect).toHaveBeenCalledExactlyOnceWith("https://h2/", "quic");
		expect(to).not.toHaveBeenCalled();
	});

	// The selector governs the seamless switch too: a pinned selector never
	// moves the live call silently -- a notice, and the stored-mode rejoin.
	it.each([
		["quic", "webtransport", "wss://h2/", "WebTransport"],
		["qmux", "qmux-ws", "https://h2/", "QMux over WebSocket"],
	] as const)(
		"a pinned selector %s refuses the %s switch: notice + plain rejoin",
		(selector, kind, uri, keptName) => {
			useMoqtChatStore.setState({ transportMode: selector });
			const reconnect = vi.fn();
			const to = vi.fn();
			handleGoaway({ url: "https://h/" }, uri, reconnect, () => {}, {
				kind,
				to,
			});
			expect(to).not.toHaveBeenCalled();
			expect(reconnect).toHaveBeenCalledExactlyOnceWith(
				"https://h2/",
				undefined, // the rejoin keeps the stored mode
			);
			expect(texts()[0]).toContain(`Staying on ${keptName}`);
		},
	);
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
		signed: false,
		localId: "user1",
		connect: vi.fn(connect),
		subscribeTrack: vi.fn(async () => true),
		close: vi.fn(() => end()),
		publishChat: vi.fn(async () => true),
		publishNostrTracks: vi.fn(async () => true),
		announce: vi.fn(async () => {}),
		sendNickname: vi.fn(async () => {}),
		sendNostrEvent: vi.fn(async () => {}),
		sendMessage: vi.fn(
			async (_t: string, _a: unknown[], _p?: unknown, id = 7) => id,
		),
		takeMessageId: vi.fn(() => 7),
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

	it("takes the direct links' signals along, without waiting for them", async () => {
		const rebind = vi
			.spyOn(direct, "rebind")
			.mockReturnValue(new Promise(() => {}));
		const next = fakeClient("qmux-ws");
		const { ctx } = ctxWith(fakeClient("webtransport"), next);
		expect(await switchSession(ctx, "qmux")).toBe(true);
		expect(rebind).toHaveBeenCalledExactlyOnceWith(next);
		expect(next.announce).toHaveBeenCalledOnce();
		rebind.mockRestore();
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
		expect(texts()).toEqual([]); // the other connection reports itself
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

	it("the same-id retry waits at most 2 s for the old close", async () => {
		vi.useFakeTimers();
		const { ctx, second } = refusedOnce();
		const old = ctx.client.current as unknown as { close: unknown };
		old.close = vi.fn(); // the close never lands
		const done = switchSession(ctx, "qmux");
		await vi.advanceTimersByTimeAsync(1999);
		expect(ctx.make).toHaveBeenCalledOnce();
		await vi.advanceTimersByTimeAsync(1);
		expect(await done).toBe(true);
		expect(ctx.client.current).toBe(second);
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

// Signed in, the hub hands the participant id over to the same key's new
// session on PUBLISH: the own tracks go out there before the old closes.
describe("switchSession with a key", () => {
	// Records old.close and the new client's publishing, in order.
	function logged(signed = true) {
		const order: string[] = [];
		const old = fakeClient("webtransport");
		old.signed = signed;
		const next = fakeClient("qmux-ws");
		old.close = vi.fn(() => {
			order.push("close");
		});
		next.publishChat = vi.fn(async () => order.push("chat") > 0);
		next.publishNostrTracks = vi.fn(async () => order.push("nostr") > 0);
		next.announce = vi.fn(async () => {
			order.push("announce");
		});
		const { ctx } = ctxWith(old, next);
		(
			ctx.voice.current as { publishAudioTrack: () => Promise<void> }
		).publishAudioTrack = vi.fn(async () => {
			order.push("audio");
		});
		ctx.ownShare = () => ({ requestKeyframe: vi.fn(), stop: vi.fn() });
		(
			ctx.screen.current as { publishScreenTrack: () => Promise<void> }
		).publishScreenTrack = vi.fn(async () => {
			order.push("screen");
		});
		(ctx.camera.current as { reattach: () => Promise<void> }).reattach = vi.fn(
			async () => {
				order.push("camera");
			},
		);
		return { order, old, next, ctx };
	}

	it("publishes and announces on the new session, then closes the old", async () => {
		const { order, ctx, next } = logged();
		expect(await switchSession(ctx, "qmux")).toBe(true);
		expect(order).toEqual([
			"chat",
			"audio",
			"screen",
			"camera",
			"nostr",
			"announce",
			"close",
		]);
		expect(ctx.client.current).toBe(next);
		expect(texts()).toEqual(["Switched to QMux over WebSocket"]);
	});

	// Gate B's residual (s40 runs 1/4): a chat write still unacknowledged on
	// the old session dies with its close; the adopt re-sends recent chat on
	// the new session, and every page drops the repeat by event id.
	it("re-sends a chat event published just before the switch on the new session", async () => {
		const { ctx, old, next } = logged();
		openMoqNostr(
			() => ctx.client.current as unknown as MoqtChatClient,
			useMoqtChatStore.getState(),
		);
		const sk = new Uint8Array(32).fill(7);
		const ev = finalizeEvent(
			{
				kind: 1311,
				created_at: Math.floor(Date.now() / 1000),
				tags: [["a", activeRoom.space]],
				content: "last",
			},
			sk,
		);
		useMoqtChatStore.setState({ nostrPubkey: getPublicKey(sk) });
		await sendChatMessage(
			() => ctx.client.current,
			useMoqtChatStore.getState(),
			"user1",
			"last",
			[],
			undefined,
			async () => ev,
		);
		expect(old.sendNostrEvent).toHaveBeenCalledOnce(); // rode the old session
		expect(await switchSession(ctx, "qmux")).toBe(true);
		expect(next.sendNostrEvent).toHaveBeenCalledWith(
			JSON.stringify(ev),
			"chat",
		);
	});

	// A guest's chat has no event id, but its text part carries a messageId:
	// the new session re-sends it under that id, and receivers drop the
	// repeat by "<sender>:<messageId>".
	const guestSend = (ctx: SwitchCtx, text: string, attachments = []) =>
		sendChatMessage(
			() => ctx.client.current,
			useMoqtChatStore.getState(),
			"user1",
			text,
			attachments,
			null,
		);

	it("re-sends a guest's text sent just before the switch under its id", async () => {
		const { ctx, old, next } = logged(false);
		await guestSend(ctx, "plain");
		expect(old.sendMessage).toHaveBeenCalledOnce();
		expect(await switchSession(ctx, "qmux")).toBe(true);
		expect(next.sendMessage).toHaveBeenCalledExactlyOnceWith(
			"plain",
			[],
			undefined,
			7,
		);
	});

	it("re-sends no guest attachment message, nothing older than 5 s, and swallows a failed re-send", async () => {
		vi.useFakeTimers({ toFake: ["Date"] });
		const { ctx, next } = logged(false);
		await guestSend(ctx, "old");
		vi.setSystemTime(Date.now() + 5001);
		await guestSend(ctx, "with file", [
			{ bytes: new Uint8Array([1]), mimeType: "image/png" },
		] as never);
		await guestSend(ctx, "new");
		next.sendMessage = vi.fn(async () => {
			throw new Error("gone");
		});
		expect(await switchSession(ctx, "qmux")).toBe(true);
		expect(next.sendMessage).toHaveBeenCalledExactlyOnceWith(
			"new",
			[],
			undefined,
			7,
		);
		expect(ctx.rejoin).not.toHaveBeenCalled();
		expect(texts()).toEqual(["Switched to QMux over WebSocket"]);
	});

	// The guest twin of the signed rule below: a write the switch cut off
	// (the old session closed under it) goes again on the new session under
	// the same messageId; without a swap it stays "Not sent".
	const ownMsg = (text: string) =>
		useMoqtChatStore.getState().messages.find((m) => m.text === text);

	it("a guest text write the switch cuts off is sent again on the new session under its id", async () => {
		const { ctx, old, next } = logged(false);
		old.takeMessageId = vi.fn(() => 9);
		old.sendMessage = vi.fn(async () => {
			ctx.client.current = next as unknown as MoqtChatClient;
			throw new Error("Received STOP_SENDING.");
		});
		await guestSend(ctx, "cut");
		expect(next.sendMessage).toHaveBeenCalledExactlyOnceWith(
			"cut",
			[],
			expect.any(Function),
			9,
		);
		expect(ownMsg("cut")?.failed).toBeFalsy();
	});

	// The hook's sendMessage (chatSender): it reads the client ref, not a
	// snapshot, so a mid-write swap lands on the new client.
	it("the hook's send follows the client ref through a mid-write swap", async () => {
		const { ctx, old, next } = logged(false);
		old.sendMessage = vi.fn(async () => {
			ctx.client.current = next as unknown as MoqtChatClient;
			throw new Error("Received STOP_SENDING.");
		});
		const send = chatSender(ctx.client, { current: "user1" });
		await send("via hook", []);
		expect(next.sendMessage).toHaveBeenCalledOnce();
		expect(ownMsg("via hook")?.failed).toBeFalsy();
	});

	it("a guest text write that fails without a switch stays failed (Retry)", async () => {
		const { ctx, old, next } = logged(false);
		old.sendMessage = vi.fn(async () => {
			throw new Error("Received STOP_SENDING.");
		});
		await guestSend(ctx, "alone");
		expect(next.sendMessage).not.toHaveBeenCalled();
		expect(ownMsg("alone")?.failed).toBe(true);
	});

	it("a guest text write cut off by leaving stays failed", async () => {
		const { ctx, old } = logged(false);
		old.sendMessage = vi.fn(async () => {
			ctx.client.current = null;
			throw new Error("closed");
		});
		await guestSend(ctx, "left");
		expect(ownMsg("left")?.failed).toBe(true);
		expect(texts()[0]).toContain("closed"); // the write's own error
	});

	it("keeps the newest 16 guest messages for the re-send", async () => {
		const { ctx, next } = logged(false);
		for (let i = 0; i < 17; i++) await guestSend(ctx, `m${i}`);
		await switchSession(ctx, "qmux");
		const sent = next.sendMessage.mock.calls.map((c) => c[0]);
		expect(sent).toHaveLength(16);
		expect(sent[0]).toBe("m1");
	});

	// s40 run 2026-12-15: the hub STOP_SENDINGs a chat write still in flight
	// on the old session once the new PUBLISH took the id; that send failed
	// ("Not sent") and, never published, was not in republishRecent's list.
	it("a chat write the old session loses mid-switch is sent again on the new one", async () => {
		const { ctx, old, next } = logged();
		openMoqNostr(
			() => ctx.client.current as unknown as MoqtChatClient,
			useMoqtChatStore.getState(),
		);
		let stop: (err: Error) => void = () => {};
		old.sendNostrEvent = vi.fn(
			() => new Promise<void>((_, reject) => (stop = reject)),
		);
		const sk = new Uint8Array(32).fill(7);
		const ev = finalizeEvent(
			{
				kind: 1311,
				created_at: Math.floor(Date.now() / 1000),
				tags: [["a", activeRoom.space]],
				content: "mid",
			},
			sk,
		);
		useMoqtChatStore.setState({ nostrPubkey: getPublicKey(sk) });
		const sending = sendChatMessage(
			() => ctx.client.current,
			useMoqtChatStore.getState(),
			"user1",
			"mid",
			[],
			undefined,
			async () => ev,
		);
		await vi.waitFor(() => expect(old.sendNostrEvent).toHaveBeenCalledOnce());
		expect(await switchSession(ctx, "qmux")).toBe(true);
		stop(new Error("Received STOP_SENDING."));
		await sending;
		expect(next.sendNostrEvent).toHaveBeenCalledWith(
			JSON.stringify(ev),
			"chat",
		);
		const msg = useMoqtChatStore
			.getState()
			.messages.find((m) => m.text === "mid");
		expect(msg?.failed).toBeFalsy();
	});

	it("a chat write that fails without a switch stays failed (Retry)", async () => {
		const { ctx, old, next } = logged();
		openMoqNostr(
			() => ctx.client.current as unknown as MoqtChatClient,
			useMoqtChatStore.getState(),
		);
		old.sendNostrEvent = vi.fn(async () => {
			throw new Error("Received STOP_SENDING.");
		});
		const sk = new Uint8Array(32).fill(7);
		const ev = finalizeEvent(
			{
				kind: 1311,
				created_at: Math.floor(Date.now() / 1000),
				tags: [["a", activeRoom.space]],
				content: "alone",
			},
			sk,
		);
		useMoqtChatStore.setState({ nostrPubkey: getPublicKey(sk) });
		await sendChatMessage(
			() => ctx.client.current,
			useMoqtChatStore.getState(),
			"user1",
			"alone",
			[],
			undefined,
			async () => ev,
		);
		expect(next.sendNostrEvent).not.toHaveBeenCalled();
		const msg = useMoqtChatStore
			.getState()
			.messages.find((m) => m.text === "alone");
		expect(msg?.failed).toBe(true);
	});

	// The old session's own join decides, not the sign-in state now.
	it("a session that joined without a key closes the old first, then publishes (Task 20's order)", async () => {
		useMoqtChatStore.setState({ nostrPubkey: "a".repeat(64) });
		const { order, ctx } = logged(false);
		await switchSession(ctx, "qmux");
		expect(order).toEqual([
			"close",
			"chat",
			"audio",
			"screen",
			"camera",
			"nostr",
			"announce",
		]);
	});

	it("a refused chat PUBLISH (the id never moved) swaps back and keeps the old one", async () => {
		const { ctx, next, old } = logged();
		next.publishChat = vi.fn(async () => false);
		expect(await switchSession(ctx, "qmux")).toBe(false);
		expect(old.close).not.toHaveBeenCalled();
		expect(next.close).toHaveBeenCalledOnce();
		expect(ctx.client.current).toBe(old);
		expect(ctx.args.current?.url).toBe("https://h/");
		expect(ctx.voice.current?.rebind).not.toHaveBeenCalled();
		expect(ctx.rejoin).not.toHaveBeenCalled();
		expect(texts()).toEqual([
			"Kept WebTransport: the hub refused the new session",
		]);
	});

	it("refused after the old session died meanwhile: lost, not kept", async () => {
		const { ctx, next, old } = logged();
		next.publishChat = vi.fn(async () => {
			(old as { webTransport?: unknown }).webTransport = undefined;
			return false;
		});
		expect(await switchSession(ctx, "qmux")).toBe(true);
		expect(ctx.client.current).not.toBe(old);
		expect(ctx.rejoin).toHaveBeenCalledOnce();
		expect(texts()).toEqual(["Lost the session while switching: rejoining"]);
	});

	it("refused while the user left: both sessions close, nothing is kept", async () => {
		const { ctx, next, old } = logged();
		next.publishChat = vi.fn(async () => {
			ctx.args.current = null;
			return false;
		});
		await switchSession(ctx, "qmux");
		expect(old.close).toHaveBeenCalledOnce();
		expect(next.close).toHaveBeenCalledOnce();
		expect(texts()).toEqual([]);
	});

	it("lost after the id moved: the old one closes and the call rejoins, with no same-id retry", async () => {
		const { order, ctx, next } = logged();
		next.announce = vi.fn(async () => {
			throw new Error("closed");
		});
		await switchSession(ctx, "qmux");
		expect(order.at(-1)).toBe("close");
		expect(ctx.make).toHaveBeenCalledOnce();
		expect(ctx.rejoin).toHaveBeenCalledOnce();
		expect(texts()).toEqual(["Lost the session while switching: rejoining"]);
	});

	it("a new session that closed during the adopt is lost; a failed voice PUBLISH is not", async () => {
		const { ctx, next } = logged();
		(
			ctx.voice.current as { publishAudioTrack: () => Promise<void> }
		).publishAudioTrack = vi.fn(async () => {
			throw new Error("refused");
		});
		next.announce = vi.fn(async () => {
			(next as { webTransport?: unknown }).webTransport = undefined;
		});
		await switchSession(ctx, "qmux");
		expect(ctx.screen.current?.rebind).toHaveBeenCalled();
		expect(ctx.rejoin).toHaveBeenCalledOnce();
	});

	it("a timed-out adopt stops: nothing more moves to the new session", async () => {
		vi.useFakeTimers();
		const { ctx } = logged();
		let audioIn = () => {};
		(
			ctx.voice.current as { publishAudioTrack: () => Promise<void> }
		).publishAudioTrack = vi.fn(() => new Promise<void>((r) => (audioIn = r)));
		const done = switchSession(ctx, "qmux");
		await vi.advanceTimersByTimeAsync(HUB_SETUP_TIMEOUT_MS);
		await done;
		audioIn();
		await vi.advanceTimersByTimeAsync(0);
		expect(ctx.screen.current?.rebind).not.toHaveBeenCalled();
		expect(ctx.rejoin).toHaveBeenCalledOnce();
	});

	it("an adopt that never settles gives up after HUB_SETUP_TIMEOUT_MS", async () => {
		vi.useFakeTimers();
		const { ctx, next, old } = logged();
		next.publishChat = vi.fn(() => new Promise<boolean>(() => {}));
		const done = switchSession(ctx, "qmux");
		await vi.advanceTimersByTimeAsync(HUB_SETUP_TIMEOUT_MS);
		expect(await done).toBe(true);
		expect(old.close).toHaveBeenCalledOnce();
		expect(ctx.rejoin).toHaveBeenCalledOnce();
	});

	it("a camera that fails to come back does not fail the switch", async () => {
		const { ctx, order } = logged();
		(ctx.camera.current as { reattach: () => Promise<void> }).reattach = vi.fn(
			async () => {
				throw new Error("camera gone");
			},
		);
		expect(await switchSession(ctx, "qmux")).toBe(true);
		expect(order.at(-1)).toBe("close");
		expect(ctx.rejoin).not.toHaveBeenCalled();
	});

	it("the store reads connected only once the new client's PUBLISH is in", async () => {
		const { ctx, next } = logged();
		useMoqtChatStore.getState().setConnectionState("disconnected");
		let during = "";
		next.publishChat = vi.fn(async () => {
			during = useMoqtChatStore.getState().connectionState;
			return true;
		});
		await switchSession(ctx, "qmux");
		expect(during).toBe("disconnected");
		expect(useMoqtChatStore.getState().connectionState).toBe("connected");
	});

	it("room-full on the new session keeps the old one: no rejoin, no end screen", async () => {
		const old = fakeClient("webtransport");
		old.signed = true;
		const next = fakeClient("qmux-ws", async () => {
			throw new Error("room-full");
		});
		const { ctx } = ctxWith(old, next);
		expect(await switchSession(ctx, "qmux")).toBe(false);
		expect(ctx.client.current).toBe(old);
		expect(old.close).not.toHaveBeenCalled();
		expect(ctx.rejoin).not.toHaveBeenCalled();
		expect(useMoqtChatStore.getState().roomClosed).toBeNull();
		expect(texts()).toEqual(["Kept WebTransport: room-full"]);
	});
});

describe("deferGoaway", () => {
	it("acts at once outside a switch", () => {
		const act = vi.fn();
		deferGoaway(act);
		expect(act).toHaveBeenCalledOnce();
	});

	it("a GOAWAY during a switch is acted on once the switch settles", async () => {
		let up = () => {};
		const next = fakeClient(
			"qmux-ws",
			() => new Promise<void>((r) => (up = r)),
		);
		const { ctx } = ctxWith(fakeClient("webtransport"), next);
		const running = switchSession(ctx, "qmux");
		let switchingThen: boolean | undefined;
		const act = vi.fn(() => {
			switchingThen = useMoqtChatStore.getState().transportSwitching;
		});
		deferGoaway(act);
		expect(act).not.toHaveBeenCalled();
		await vi.waitFor(() => expect(next.connect).toHaveBeenCalled());
		up();
		await running;
		expect(act).toHaveBeenCalledOnce();
		expect(switchingThen).toBe(false);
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
		screen: { current: null },
		screenReceive: { current: { handleFrame: vi.fn() } as never },
	});
	const frame = {
		seq: 3,
		keyframe: true,
		timestampUs: 0,
		width: 640,
		height: 360,
		codec: "vp8",
		data: new Uint8Array([7]),
	};

	it("screenReceiveSink hands a frame and its variant to the decoder and shows the tile", () => {
		const r = refs();
		screenReceiveSink(r)("user2", frame, "hi");
		expect(
			(r.screenReceive.current as { handleFrame: ReturnType<typeof vi.fn> })
				.handleFrame,
		).toHaveBeenCalledWith("user2", { ...frame, variant: "hi" });
		expect(useMoqtChatStore.getState().screenTiles).toContain("user2");
	});

	it("a reset stream gets its keyframe at once, a viewer's request a rate-limited one", () => {
		const requestKeyframe = vi.fn();
		const cb = screenClientCallbacks({
			...refs(),
			screenShare: { current: { requestKeyframe } as never },
		});
		cb.onStreamReset?.();
		expect(requestKeyframe).toHaveBeenLastCalledWith();
		cb.onNewGroupRequest?.();
		expect(requestKeyframe).toHaveBeenLastCalledWith(true);
	});

	it("screenReceiveCallbacks draw a frame, tell a decode error, and ask the sender for a keyframe", () => {
		const draw = vi.fn();
		const requestNewGroup = vi.fn();
		const cb = screenReceiveCallbacks(
			{ current: { requestNewGroup } as never },
			new Map(),
			draw,
		);
		cb.onFrame("user2", { close: vi.fn() });
		expect(draw).toHaveBeenCalledTimes(1);
		cb.onDecodeError();
		expect(useMoqtChatStore.getState().screenShareError).toBe(
			"A peer's screen share could not be decoded",
		);
		cb.onNeedKeyframe("user2");
		expect(requestNewGroup.mock.calls).toEqual([["user2"]]);
	});

	it("drops the hub's frame while the direct link's are shown", () => {
		const take = vi.spyOn(direct, "takeHubVideo").mockReturnValue(false);
		const draw = vi.fn();
		const cb = screenReceiveCallbacks({ current: null }, new Map(), draw);
		const late = { close: vi.fn() };
		cb.onFrame("user2", late);
		expect(take).toHaveBeenCalledWith("user2", "screen");
		expect(draw).not.toHaveBeenCalled();
		expect(late.close).toHaveBeenCalledOnce();
		take.mockRestore();
	});

	it("a frame that throws is reported, never thrown into the stream routing", () => {
		const r = refs();
		r.screenReceive.current = {
			handleFrame: () => {
				throw new Error("configure failed");
			},
		} as never;
		expect(() => screenReceiveSink(r)("user2", frame, "hi")).not.toThrow();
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
