import {
	finalizeEvent,
	getPublicKey,
	type Event as NostrEvent,
} from "nostr-tools/pure";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
	FakeWebTransport,
	must,
	stubWebTransport,
} from "@/lib/__tests__/fakeWebTransport";
import { MoqtChatClient } from "@/lib/moqtClient";
import { shortNpub } from "@/lib/nostr";
import { activeRoom } from "@/lib/roomLink";
import { retryMessage } from "@/lib/roomUi";
import { createQualityWindow, qualityLevel } from "@/lib/voiceQuality";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { useNotificationsStore } from "@/stores/notificationsStore";
import { noteScreenTileVariant } from "../screenSession";
import {
	addNostrMessage,
	applyVoiceTapEvent,
	authSession,
	cancelReconnect,
	captureThenPublishScreen,
	chainVoiceTap,
	clearOwnScreenStall,
	closeMoqNostr,
	connectChatThenVoice,
	handleGoaway,
	handleRoomNamespace,
	handleSessionStatus,
	micPipelineIsConfigSupported,
	micTracksFrom,
	moqtChatCallbacks,
	noteCloseReason,
	OWN_SCREEN_KEY,
	openMoqNostr,
	type ReconnectRefs,
	reconnectDelayMs,
	type SessionRefs,
	sampleLocalLevel,
	sendChatMessage,
	settleScreenTileQuality,
	shouldAutoStopOwnScreen,
	syncNickname,
	teardownSession,
} from "../useMoqtChat";

// Builds a SessionRefs where every ref/resource starts populated with a
// spy-able fake, so a single teardownSession() call can assert every
// resource it is responsible for releasing.
function fakeSessionRefs(): SessionRefs {
	return {
		drainTimer: { current: setTimeout(() => {}, 1000) },
		qualityTimer: { current: setInterval(() => {}, 1000) },
		speakingTimer: { current: setInterval(() => {}, 1000) },
		previousVoiceTap: { current: undefined },
		mic: { current: { stop: vi.fn() } },
		voice: { current: { close: vi.fn() } },
		receivePipeline: { current: {} },
		knownSenders: { current: new Set(["peerA"]) },
		screenShare: { current: { stop: vi.fn() } },
		screen: { current: { close: vi.fn() } },
		screenReceive: { current: {} },
		screenReassemblers: { current: new Map([["peerA", {}]]) },
		screenKeyframeMeta: { current: new Map([["peerA", {}]]) },
		screenStall: { current: new Map([["peerA", {}]]) },
		camera: { current: { leave: vi.fn() } },
		client: { current: { close: vi.fn() } },
		unregisterLifecycle: { current: vi.fn() },
		stopNicknameSync: { current: vi.fn() },
		audioCtx: { current: { close: vi.fn().mockResolvedValue(undefined) } },
	};
}

function fakeScreenStore() {
	return {
		setScreenSharing: vi.fn(),
		setScreenShareError: vi.fn(),
		setScreenTileStalled: vi.fn(),
		clearCameraTiles: vi.fn(),
	};
}

// Exercises the pure callback -> store-action translation without
// WebTransport: a MoqtChatClient-shaped fake calls onStatusChange/onMessage
// directly, and we assert the store mock recorded the right actions.
describe("moqtChatCallbacks", () => {
	it("onStatusChange forwards the status to setConnectionState", () => {
		const setConnectionState = vi.fn();
		const callbacks = moqtChatCallbacks({
			setConnectionState,
			addPeer: vi.fn(),
			addMessage: vi.fn(),
			setNickname: vi.fn(),
			setPeerPubkey: vi.fn(),
		});
		callbacks.onStatusChange("connecting");
		callbacks.onStatusChange("connected");
		expect(setConnectionState).toHaveBeenNthCalledWith(1, "connecting");
		expect(setConnectionState).toHaveBeenNthCalledWith(2, "connected");
	});

	it("onMessage adds the sender as a peer and appends a not-own text-only message with attachments: []", () => {
		const addPeer = vi.fn();
		const addMessage = vi.fn();
		const callbacks = moqtChatCallbacks({
			setConnectionState: vi.fn(),
			addPeer,
			addMessage,
			setNickname: vi.fn(),
			setPeerPubkey: vi.fn(),
		});
		callbacks.onMessage("user2", "hello", [], "user2:5");
		expect(addMessage.mock.calls[0][0].key).toBe("user2:5");
		expect(addPeer).toHaveBeenCalledWith("user2");
		expect(addMessage).toHaveBeenCalledTimes(1);
		const arg = addMessage.mock.calls[0][0];
		expect(arg.senderId).toBe("user2");
		expect(arg.text).toBe("hello");
		expect(arg.own).toBe(false);
		expect(arg.attachments).toEqual([]);
		expect(typeof arg.at).toBe("number");
	});

	it("routes multiple onMessage calls from different senders independently", () => {
		const addPeer = vi.fn();
		const addMessage = vi.fn();
		const callbacks = moqtChatCallbacks({
			setConnectionState: vi.fn(),
			addPeer,
			addMessage,
			setNickname: vi.fn(),
			setPeerPubkey: vi.fn(),
		});
		callbacks.onMessage("user2", "hi", []);
		callbacks.onMessage("user3", "yo", []);
		expect(addPeer.mock.calls).toEqual([["user2"], ["user3"]]);
		expect(addMessage.mock.calls.map((c) => c[0].senderId)).toEqual([
			"user2",
			"user3",
		]);
	});

	it("onMessage with attachments builds a Blob URL per attachment and passes them through as-is", () => {
		vi.stubGlobal("URL", { createObjectURL: () => "blob:mock-url" });
		const addPeer = vi.fn();
		const addMessage = vi.fn();
		const callbacks = moqtChatCallbacks({
			setConnectionState: vi.fn(),
			addPeer,
			addMessage,
			setNickname: vi.fn(),
			setPeerPubkey: vi.fn(),
		});
		callbacks.onMessage("user2", "", [
			{ bytes: new Uint8Array([1, 2, 3]), mimeType: "image/png" },
		]);
		expect(addPeer).toHaveBeenCalledWith("user2");
		expect(addMessage).toHaveBeenCalledTimes(1);
		const arg = addMessage.mock.calls[0][0];
		expect(arg.senderId).toBe("user2");
		expect(arg.text).toBe("");
		expect(arg.own).toBe(false);
		expect(arg.attachments).toEqual([
			{
				bytes: new Uint8Array([1, 2, 3]),
				mimeType: "image/png",
				url: "blob:mock-url",
			},
		]);
		expect(typeof arg.at).toBe("number");
		vi.unstubAllGlobals();
	});

	it("onMessage with multiple attachments builds one Blob URL each, in order", () => {
		let n = 0;
		vi.stubGlobal("URL", { createObjectURL: () => `blob:mock-url-${n++}` });
		const addMessage = vi.fn();
		const callbacks = moqtChatCallbacks({
			setConnectionState: vi.fn(),
			addPeer: vi.fn(),
			addMessage,
			setNickname: vi.fn(),
			setPeerPubkey: vi.fn(),
		});
		callbacks.onMessage("user2", "look", [
			{ bytes: new Uint8Array([1]), mimeType: "image/png" },
			{ bytes: new Uint8Array([2]), mimeType: "image/jpeg" },
		]);
		const arg = addMessage.mock.calls[0][0];
		expect(arg.attachments).toEqual([
			{
				bytes: new Uint8Array([1]),
				mimeType: "image/png",
				url: "blob:mock-url-0",
			},
			{
				bytes: new Uint8Array([2]),
				mimeType: "image/jpeg",
				url: "blob:mock-url-1",
			},
		]);
		vi.unstubAllGlobals();
	});

	it("onMessage does not interfere with onNickname handling", () => {
		const addPeer = vi.fn();
		const addMessage = vi.fn();
		const setNickname = vi.fn();
		const callbacks = moqtChatCallbacks({
			setConnectionState: vi.fn(),
			addPeer,
			addMessage,
			setNickname,
			setPeerPubkey: vi.fn(),
		});
		callbacks.onMessage("user2", "hello", []);
		must(callbacks.onNickname)("user2", "Alice");
		expect(addPeer.mock.calls).toEqual([["user2"], ["user2"]]);
		expect(addMessage.mock.calls[0][0]).toMatchObject({
			senderId: "user2",
			text: "hello",
			own: false,
		});
		expect(setNickname).toHaveBeenCalledWith("user2", "Alice");
	});
});

describe("connectChatThenVoice", () => {
	it("never attempts startVoice when connectChat rejects, and reports onChatFailed with the error", async () => {
		const chatErr = new Error('hub did not negotiate moqt-23 (got "")');
		const connectChat = vi.fn().mockRejectedValue(chatErr);
		const startVoice = vi.fn().mockResolvedValue(undefined);
		const onChatFailed = vi.fn();
		const onVoiceFailed = vi.fn();

		await connectChatThenVoice(
			connectChat,
			startVoice,
			onChatFailed,
			onVoiceFailed,
		);

		expect(startVoice).not.toHaveBeenCalled();
		expect(onChatFailed).toHaveBeenCalledExactlyOnceWith(chatErr);
		expect(onVoiceFailed).not.toHaveBeenCalled();
	});

	it("does NOT call onChatFailed when startVoice rejects after connectChat succeeded -- chat stays connected", async () => {
		const connectChat = vi.fn().mockResolvedValue(undefined);
		const voiceErr = new Error("audio track PUBLISH failed");
		const startVoice = vi.fn().mockRejectedValue(voiceErr);
		const onChatFailed = vi.fn();
		const onVoiceFailed = vi.fn();

		await connectChatThenVoice(
			connectChat,
			startVoice,
			onChatFailed,
			onVoiceFailed,
		);

		expect(onChatFailed).not.toHaveBeenCalled();
		expect(onVoiceFailed).toHaveBeenCalledExactlyOnceWith(voiceErr);
	});

	it("calls neither failure callback when both connectChat and startVoice succeed", async () => {
		const connectChat = vi.fn().mockResolvedValue(undefined);
		const startVoice = vi.fn().mockResolvedValue(undefined);
		const onChatFailed = vi.fn();
		const onVoiceFailed = vi.fn();

		await connectChatThenVoice(
			connectChat,
			startVoice,
			onChatFailed,
			onVoiceFailed,
		);

		expect(onChatFailed).not.toHaveBeenCalled();
		expect(onVoiceFailed).not.toHaveBeenCalled();
	});
});

describe("connectChatThenVoice: announcing to the room", () => {
	it("announces after voice setup (its audio track is PUBLISHed by then)", async () => {
		const order: string[] = [];
		const startVoice = vi.fn(async () => {
			order.push("voice");
		});
		const announce = vi.fn(async () => {
			order.push("announce");
		});

		await connectChatThenVoice(
			vi.fn().mockResolvedValue(undefined),
			startVoice,
			vi.fn(),
			vi.fn(),
			announce,
		);

		expect(order).toEqual(["voice", "announce"]);
	});

	it("still announces when voice setup rejects", async () => {
		const announce = vi.fn(async () => {});

		await connectChatThenVoice(
			vi.fn().mockResolvedValue(undefined),
			vi.fn().mockRejectedValue(new Error("no mic")),
			vi.fn(),
			vi.fn(),
			announce,
		);

		expect(announce).toHaveBeenCalledOnce();
	});

	it("does not announce when the chat connection failed", async () => {
		const announce = vi.fn(async () => {});

		await connectChatThenVoice(
			vi.fn().mockRejectedValue(new Error("down")),
			vi.fn(),
			vi.fn(),
			vi.fn(),
			announce,
		);

		expect(announce).not.toHaveBeenCalled();
	});
});

describe("handleGoaway", () => {
	it("reconnects to the New Session URI when the GOAWAY carries one", () => {
		const reconnect = vi.fn();
		handleGoaway(
			{ url: "https://old.example/" },
			"https://new.example/",
			reconnect,
		);
		expect(reconnect).toHaveBeenCalledExactlyOnceWith(
			"https://new.example/",
			"quic",
		);
	});

	it("reconnects to the current URI when the GOAWAY has none", () => {
		const reconnect = vi.fn();
		handleGoaway({ url: "https://old.example/" }, "", reconnect);
		expect(reconnect).toHaveBeenCalledExactlyOnceWith(
			"https://old.example/",
			undefined,
		);
	});

	it("does nothing once the user has left the room", () => {
		const reconnect = vi.fn();
		handleGoaway(null, "https://new.example/", reconnect);
		expect(reconnect).not.toHaveBeenCalled();
	});
});

describe("handleRoomNamespace", () => {
	function deps() {
		return {
			store: { addPeer: vi.fn(), removePeer: vi.fn() },
			voice: { subscribeToAudioTrack: vi.fn(async () => {}) },
			screen: {
				subscribeToScreenTrack: vi.fn(async () => {}),
				forgetParticipant: vi.fn(),
			},
			camera: {
				subscribe: vi.fn(async () => {}),
				forget: vi.fn(),
			},
		};
	}

	it("a <peer>/camera namespace subscribes that peer's camera", () => {
		const d = deps();
		handleRoomNamespace(["user3", "camera"], true, d);
		expect(d.camera.subscribe).toHaveBeenCalledExactlyOnceWith("user3");
		expect(d.screen.subscribeToScreenTrack).not.toHaveBeenCalled();
		expect(d.camera.forget).not.toHaveBeenCalled();
	});

	it("a rejecting camera subscribe is swallowed, not left unhandled", () => {
		// .catch and .then(_, h) both go through then() with a rejection handler.
		let handled = false;
		class Watched<T> extends Promise<T> {
			// biome-ignore lint/suspicious/noThenProperty: overriding Promise#then on purpose
			then<A = T, B = never>(
				ok?: ((v: T) => A | PromiseLike<A>) | null,
				err?: ((e: unknown) => B | PromiseLike<B>) | null,
			): Promise<A | B> {
				if (err) handled = true;
				return super.then(ok, err);
			}
		}
		// a plain function: vi.fn would attach its own then() to record the result
		let subscribed = 0;
		const subscribe = () => {
			subscribed++;
			return Watched.reject(new Error("no camera")) as Promise<void>;
		};
		const d = deps();
		handleRoomNamespace(["user3", "camera"], true, {
			...d,
			camera: { ...d.camera, subscribe },
		});
		expect(subscribed).toBe(1);
		expect(handled).toBe(true);
	});

	it("a withdrawn <peer>/camera namespace removes its tile and forgets it", () => {
		const d = deps();
		handleRoomNamespace(["user3", "camera"], false, d);
		expect(d.camera.forget).toHaveBeenCalledWith("user3");
		expect(d.store.removePeer).not.toHaveBeenCalled();
	});

	it("a leaving peer's camera tile goes with it", () => {
		const d = deps();
		handleRoomNamespace(["user2"], false, d);
		expect(d.camera.forget).toHaveBeenCalledWith("user2");
	});

	it("a withdrawn peer namespace also drops its screen state (quality, gate, hold)", () => {
		const d = deps();
		handleRoomNamespace(["user2"], false, d);
		expect(d.screen.forgetParticipant).toHaveBeenCalledWith("user2");
	});

	it("a peer's namespace adds it and subscribes its audio", () => {
		const d = deps();
		handleRoomNamespace(["user2"], true, d);
		expect(d.store.addPeer).toHaveBeenCalledWith("user2");
		expect(d.voice.subscribeToAudioTrack).toHaveBeenCalledWith("user2");
		expect(d.screen.subscribeToScreenTrack).not.toHaveBeenCalled();
	});

	it("a withdrawn peer namespace removes it", () => {
		const d = deps();
		handleRoomNamespace(["user2"], false, d);
		expect(d.store.removePeer).toHaveBeenCalledWith("user2");
		expect(d.voice.subscribeToAudioTrack).not.toHaveBeenCalled();
	});

	it("a <peer>/screen namespace subscribes that peer's screen; its withdrawal does nothing", () => {
		const d = deps();
		handleRoomNamespace(["user3", "screen"], true, d);
		handleRoomNamespace(["user3", "screen"], false, d);
		expect(d.screen.subscribeToScreenTrack).toHaveBeenCalledExactlyOnceWith(
			"user3",
		);
		expect(d.store.addPeer).not.toHaveBeenCalled();
		expect(d.store.removePeer).not.toHaveBeenCalled();
	});

	it("works before voice is set up (no voice client yet)", () => {
		const d = deps();
		handleRoomNamespace(["user2"], true, { ...d, voice: null });
		expect(d.store.addPeer).toHaveBeenCalledWith("user2");
	});
});

describe("sendChatMessage", () => {
	// The real store's messages, so pending/sent/failed updates are seen.
	function fakeStore(nostrPubkey: string | null = null) {
		const s = useMoqtChatStore.getState();
		s.clearMessages();
		return {
			addMessage: vi.fn(s.addMessage),
			updateMessage: s.updateMessage,
			nostrPubkey,
		};
	}
	const msgs = () => useMoqtChatStore.getState().messages;
	const notifications = () => useNotificationsStore.getState().notifications;
	afterEach(() =>
		useNotificationsStore.setState({ notifications: [], toasts: [] }),
	);

	it("with no client, the message is kept with failed: true and an error notification fires", async () => {
		const store = fakeStore();
		await sendChatMessage(() => null, store, "user1", "hi", [], null);
		expect(store.addMessage).toHaveBeenCalledTimes(1);
		expect(msgs()[0]).toMatchObject({
			text: "hi",
			own: true,
			pending: false,
			failed: true,
		});
		expect(notifications()).toHaveLength(1);
		expect(notifications()[0]).toMatchObject({
			level: "error",
			text: "Not sent: not connected",
		});
	});

	// I-1: not connected with a Nostr login and a text-only message must not
	// fake-succeed through a stale MoqNostr, and must not prompt the NIP-07
	// extension (sign) at all.
	it("no client with a Nostr session: fails before signing, publish never attempted", async () => {
		const store = fakeStore(PK);
		const nostr = { publish: vi.fn() };
		const sign = vi.fn(() => Promise.reject(new Error("should not sign")));
		await sendChatMessage(() => null, store, "user1", "hi", [], nostr, sign);
		expect(sign).not.toHaveBeenCalled();
		expect(nostr.publish).not.toHaveBeenCalled();
		expect(msgs()[0]).toMatchObject({ failed: true, pending: false });
		expect(notifications()).toHaveLength(1);
	});

	it("no client, no Nostr session, pubkey set: failed and exactly one notification", async () => {
		const store = fakeStore(PK);
		await sendChatMessage(() => null, store, "user1", "hi", [], null);
		expect(msgs()[0]).toMatchObject({ failed: true, pending: false });
		expect(notifications()).toHaveLength(1);
	});

	it("on success, adds the message as own with no failed flag", async () => {
		const store = fakeStore();
		const client = {
			sendMessage: vi.fn().mockResolvedValue(1),
			takeMessageId: () => 1,
			sendNostrEvent: vi.fn(),
		};
		await sendChatMessage(() => client, store, "user1", "hi", []);

		expect(client.sendMessage).toHaveBeenCalledWith(
			"hi",
			[],
			expect.any(Function),
			1,
		);
		expect(notifications()).toHaveLength(0);
		expect(store.addMessage).toHaveBeenCalledTimes(1);
		const arg = msgs()[0];
		expect(arg.senderId).toBe("user1");
		expect(arg.text).toBe("hi");
		expect(arg.own).toBe(true);
		expect(arg.failed).toBeUndefined();
	});

	// I4 regression: sendMessage used to only report the error on rejection,
	// dropping the attempted text from the timeline entirely and leaving
	// ChatMessage.failed / page.tsx's "Not sent" rendering dead code. Since
	// task 2b the report is an error notification (toast + history), not the
	// removed messageSendError panel.
	it("I4: on rejection, an error notification with a toast, and the message stays in the timeline with failed: true", async () => {
		const store = fakeStore();
		const client = {
			sendMessage: vi.fn().mockRejectedValue(new Error("transport gone")),
			takeMessageId: () => 1,
			sendNostrEvent: vi.fn(),
		};
		await sendChatMessage(() => client, store, "user1", "hi", []);

		expect(notifications()).toHaveLength(1);
		expect(notifications()[0]).toMatchObject({
			level: "error",
			text: "Not sent: transport gone",
		});
		expect(useNotificationsStore.getState().toasts).toHaveLength(1);
		expect(store.addMessage).toHaveBeenCalledTimes(1);
		const arg = msgs()[0];
		expect(arg.senderId).toBe("user1");
		expect(arg.text).toBe("hi");
		expect(arg.own).toBe(true);
		expect(arg.failed).toBe(true);
	});

	// Event-like, unlike the panel-backed error fields: two messages failing
	// the same way are two events, so the identical text notifies each time.
	it("a second send failing with the same text notifies again", async () => {
		const store = fakeStore();
		const client = {
			sendMessage: vi.fn().mockRejectedValue(new Error("transport gone")),
			takeMessageId: () => 1,
			sendNostrEvent: vi.fn(),
		};
		await sendChatMessage(() => client, store, "user1", "one", []);
		await sendChatMessage(() => client, store, "user1", "two", []);
		expect(notifications().map((n) => n.text)).toEqual([
			"Not sent: transport gone",
			"Not sent: transport gone",
		]);
	});

	// A real signed event, as off the wire from the extension (plain JSON).
	const SK = new Uint8Array(32).fill(7);
	const PK = getPublicKey(SK);
	const signedBy = (sk: Uint8Array, content = "hi"): NostrEvent =>
		JSON.parse(
			JSON.stringify(
				finalizeEvent(
					{
						kind: 1311,
						created_at: 1,
						tags: [["a", activeRoom.space]],
						content,
					},
					sk,
				),
			),
		);
	const ev = signedBy(SK);
	const okClient = () => ({
		sendMessage: vi.fn().mockResolvedValue(1),
		takeMessageId: () => 1,
	});
	const fakeNostr = () => ({ publish: vi.fn().mockResolvedValue(undefined) });

	it("logged in, a text-only message is signed and published via MoqNostr", async () => {
		const store = fakeStore(PK);
		const client = okClient();
		const nostr = fakeNostr();
		const sign = vi.fn().mockResolvedValue(ev);
		await sendChatMessage(() => client, store, "user1", "hi", [], nostr, sign);

		expect(sign).toHaveBeenCalledWith("hi");
		expect(nostr.publish).toHaveBeenCalledWith(ev);
		expect(client.sendMessage).not.toHaveBeenCalled();
		const arg = msgs()[0];
		expect(arg).toMatchObject({
			own: true,
			text: "hi",
			author: PK,
			key: `nostr:${ev.id}`,
			raw: JSON.stringify(ev),
		});
	});

	it.each([
		["another key's event", () => signedBy(new Uint8Array(32).fill(9))],
		["other text than typed", () => signedBy(SK, "not typed")],
		["a broken signature", () => ({ ...ev, sig: "00".repeat(64) })],
	])("refuses to publish %s and shows a send failure", async (_n, make) => {
		const store = fakeStore(PK);
		const nostr = fakeNostr();
		const sign = vi.fn().mockResolvedValue(make());
		await sendChatMessage(
			() => okClient(),
			store,
			"user1",
			"hi",
			[],
			nostr,
			sign,
		);
		expect(nostr.publish).not.toHaveBeenCalled();
		expect(notifications()).toHaveLength(1);
		expect(notifications()[0]).toMatchObject({
			level: "error",
			text: "Not sent: the extension returned a mismatched or invalid event",
		});
		expect(msgs()[0].failed).toBe(true);
	});

	it("logged out, the message keeps the extension-less format", async () => {
		const client = okClient();
		const nostr = fakeNostr();
		await sendChatMessage(() => client, fakeStore(), "user1", "hi", [], nostr);
		expect(nostr.publish).not.toHaveBeenCalled();
		expect(client.sendMessage).toHaveBeenCalledWith(
			"hi",
			[],
			expect.any(Function),
			1,
		);
	});

	// The SendFailedError text mapping and the progress-entry lifecycle live
	// in sendChatProgress.test.ts: this file is at its Halstead cap.

	it("logged in, a message with attachments keeps the extension-less format", async () => {
		const client = okClient();
		const nostr = fakeNostr();
		const att = [{ bytes: new Uint8Array([1]), mimeType: "image/png" }];
		await sendChatMessage(
			() => client,
			fakeStore("p1"),
			"user1",
			"hi",
			att,
			nostr,
		);
		expect(nostr.publish).not.toHaveBeenCalled();
		expect(client.sendMessage).toHaveBeenCalledWith(
			"hi",
			att,
			expect.any(Function),
		);
	});

	it("a rejected publish shows the message as failed", async () => {
		const store = fakeStore(PK);
		const nostr = { publish: vi.fn().mockRejectedValue(new Error("reset")) };
		const sign = vi.fn().mockResolvedValue(ev);
		await sendChatMessage(
			() => okClient(),
			store,
			"user1",
			"hi",
			[],
			nostr,
			sign,
		);
		expect(msgs()[0].failed).toBe(true);
	});

	// D-24: shown at once as pending, sent when publish resolves.
	function held() {
		let release: (e: NostrEvent) => void = () => {};
		const sign = vi.fn(
			() => new Promise<NostrEvent>((r) => (release = (e) => r(e))),
		);
		return { sign, release: (e: NostrEvent) => release(e) };
	}

	it("D-24: pending before signing, sent after publish", async () => {
		const store = fakeStore(PK);
		const { sign, release } = held();
		const sending = sendChatMessage(
			() => okClient(),
			store,
			"user1",
			"hi",
			[],
			fakeNostr(),
			sign,
		);
		expect(msgs()).toMatchObject([{ text: "hi", own: true, pending: true }]);
		release(ev);
		await sending;
		expect(msgs()).toHaveLength(1);
		expect(msgs()[0]).toMatchObject({ pending: false, key: `nostr:${ev.id}` });
		expect(msgs()[0].failed).toBeUndefined();
	});

	it("D-24: pending -> failed, and Retry sends anew", async () => {
		const store = fakeStore(PK);
		const nostr = { publish: vi.fn().mockRejectedValueOnce(new Error("x")) };
		const sign = vi.fn().mockResolvedValue(ev);
		await sendChatMessage(
			() => okClient(),
			store,
			"user1",
			"hi",
			[],
			nostr,
			sign,
		);
		expect(msgs()).toMatchObject([{ pending: false, failed: true }]);
		const { removeMessage } = useMoqtChatStore.getState();
		const again = held();
		const retrying = retryMessage(
			msgs()[0],
			(text, att) =>
				sendChatMessage(
					() => okClient(),
					store,
					"user1",
					text,
					att,
					nostr,
					again.sign,
				),
			{ removeMessage },
		);
		// While NIP-07 signs: one bubble, the new pending one.
		expect(msgs()).toMatchObject([{ pending: true }]);
		again.release(ev);
		await retrying;
		expect(msgs()).toHaveLength(1);
		expect(msgs()[0]).toMatchObject({ pending: false });
		expect(msgs()[0].failed).toBeUndefined();
	});

	it("D-24: its echo confirms the pending entry, no duplicate", async () => {
		const store = fakeStore(PK);
		const { sign, release } = held();
		let echo = () => {};
		const nostr = {
			publish: vi.fn(() => {
				echo(); // arrives while publish is still in flight
				return new Promise<void>(() => {});
			}),
		};
		echo = () => addNostrMessage(store, ev, JSON.stringify(ev));
		void sendChatMessage(
			() => okClient(),
			store,
			"user1",
			"hi",
			[],
			nostr,
			sign,
		);
		release(ev);
		await vi.waitFor(() => expect(nostr.publish).toHaveBeenCalled());
		expect(msgs()).toHaveLength(1);
		expect(msgs()[0]).toMatchObject({ own: true, pending: false });
	});

	it("D-24: an echo of a send whose publish rejected clears failed", async () => {
		const store = fakeStore(PK);
		const nostr = { publish: vi.fn().mockRejectedValue(new Error("reset")) };
		const sign = vi.fn().mockResolvedValue(ev);
		await sendChatMessage(
			() => okClient(),
			store,
			"user1",
			"hi",
			[],
			nostr,
			sign,
		);
		addNostrMessage(store, ev, JSON.stringify(ev)); // the rejoin's history
		expect(msgs()).toHaveLength(1);
		expect(msgs()[0]).toMatchObject({
			own: true,
			pending: false,
			failed: false,
		});
	});
});

describe("openMoqNostr", () => {
	it("routes a verified room event from the chat track into the store", () => {
		const sk = new Uint8Array(32).fill(7);
		const signed = finalizeEvent(
			{
				kind: 1311,
				created_at: 1_700_000_000,
				tags: [["a", activeRoom.space]],
				content: "yo",
			},
			sk,
		);
		const store = { addMessage: vi.fn(), setPeerPubkey: vi.fn() };
		const receive = openMoqNostr(
			() => ({ sendNostrEvent: vi.fn(), localId: "user1" }),
			store,
		);
		const raw = JSON.stringify(signed, null, 1);
		receive(JSON.stringify({ ...signed, content: "forged" }), false);
		receive(raw, false); // a history fill: an old created_at is fine
		expect(store.addMessage).toHaveBeenCalledOnce();
		expect(store.addMessage.mock.calls[0][0]).toMatchObject({
			senderId: signed.pubkey,
			text: "yo",
			own: false,
			author: signed.pubkey,
			key: `nostr:${signed.id}`,
			at: 1_700_000_000_000,
			raw,
		});
		expect(store.setPeerPubkey).not.toHaveBeenCalled(); // history only
		closeMoqNostr();
	});

	// An event signed with our participant tag for `who`.
	const signedFor = (
		kind: number,
		created_at: number,
		n: number,
		who?: string,
	) =>
		finalizeEvent(
			{
				kind,
				created_at,
				tags: [
					["a", activeRoom.space, "", "root"],
					...(who ? [["wired-participant", who]] : []),
				],
				content: "x",
			},
			new Uint8Array(32).fill(n),
		);
	const opened = () => {
		const store = { addMessage: vi.fn(), setPeerPubkey: vi.fn() };
		const receive = openMoqNostr(
			() => ({ sendNostrEvent: vi.fn(), localId: "user1" }),
			store,
		);
		return { store, receive };
	};

	it("maps a participant from a live chat event signed for it, on its track", () => {
		const now = Math.floor(Date.now() / 1000);
		const { store, receive } = opened();
		const ev = signedFor(1311, now, 8, "user2");
		const forged = { ...signedFor(1311, now, 9, "user3"), content: "t" };
		receive(JSON.stringify(forged), true, "user3");
		receive(JSON.stringify(signedFor(1311, now, 7)), true, "user4"); // no tag
		receive(JSON.stringify(ev), true, "user2");
		expect(store.setPeerPubkey.mock.calls).toEqual([["user2", ev.pubkey]]);
		closeMoqNostr();
	});

	it("does not map a participant re-carrying someone else's event", () => {
		const now = Math.floor(Date.now() / 1000);
		const { store, receive } = opened();
		const chat = signedFor(1311, now, 8, "user2");
		const presence = signedFor(10312, now, 8, "user2");
		receive(JSON.stringify(chat), true, "user3");
		receive(JSON.stringify(presence), false, "user3", "nostr-presence");
		expect(store.setPeerPubkey).not.toHaveBeenCalled();
		closeMoqNostr();
	});

	it("maps a participant from a fresh presence on its track, even from a fill", () => {
		const now = Math.floor(Date.now() / 1000);
		const { store, receive } = opened();
		const fresh = signedFor(10312, now, 8, "user2");
		const stale = signedFor(10312, now - 600, 9, "user3");
		receive(JSON.stringify(stale), false, "user3", "nostr-presence");
		receive(JSON.stringify(fresh), false, "user2", "nostr-presence");
		expect(store.setPeerPubkey.mock.calls).toEqual([["user2", fresh.pubkey]]);
		closeMoqNostr();
	});
});

describe("captureThenPublishScreen", () => {
	// Regression coverage for a real bug: startScreenShare used to await a
	// network write (publishScreenTrack) BEFORE calling getDisplayMedia,
	// which can let a click's transient activation expire before the
	// picker ever opens on a real browser -- invisible to the e2e harness,
	// which fakes getDisplayMedia entirely and so cannot exercise ordering
	// against real activation timing. This test pins the ordering contract
	// itself: startCapture must complete before publish is ever called.
	it("calls startCapture before publish, in that order", async () => {
		const calls: string[] = [];
		const startCapture = vi.fn().mockImplementation(async () => {
			calls.push("startCapture");
			return "pipeline";
		});
		const publish = vi.fn().mockImplementation(async () => {
			calls.push("publish");
		});

		const result = await captureThenPublishScreen(startCapture, publish);

		expect(calls).toEqual(["startCapture", "publish"]);
		expect(result).toBe("pipeline");
	});

	it("never calls publish when startCapture rejects (e.g. user cancelled the picker)", async () => {
		const startCapture = vi
			.fn()
			.mockRejectedValue(new Error("permission denied"));
		const publish = vi.fn().mockResolvedValue(undefined);

		await expect(
			captureThenPublishScreen(startCapture, publish),
		).rejects.toThrow("permission denied");
		expect(publish).not.toHaveBeenCalled();
	});

	it("propagates a publish rejection after startCapture already succeeded", async () => {
		const startCapture = vi.fn().mockResolvedValue("pipeline");
		const publish = vi
			.fn()
			.mockRejectedValue(new Error("PUBLISH write failed"));

		await expect(
			captureThenPublishScreen(startCapture, publish),
		).rejects.toThrow("PUBLISH write failed");
		expect(startCapture).toHaveBeenCalledTimes(1);
	});
});

describe("teardownSession", () => {
	it("stops the drain loop, the mic, and unregisters the lifecycle handler", () => {
		const refs = fakeSessionRefs();
		const mic = refs.mic.current as { stop: ReturnType<typeof vi.fn> };
		const unregister = refs.unregisterLifecycle.current as ReturnType<
			typeof vi.fn
		>;
		const stopNicknameSync = refs.stopNicknameSync.current as ReturnType<
			typeof vi.fn
		>;

		teardownSession(refs, fakeScreenStore());

		expect(refs.drainTimer.current).toBeNull();
		expect(refs.qualityTimer.current).toBeNull();
		expect(refs.speakingTimer.current).toBeNull();
		expect(mic.stop).toHaveBeenCalledTimes(1);
		expect(refs.mic.current).toBeNull();
		expect(unregister).toHaveBeenCalledTimes(1);
		expect(refs.unregisterLifecycle.current).toBeNull();
		expect(stopNicknameSync).toHaveBeenCalledTimes(1);
		expect(refs.stopNicknameSync.current).toBeNull();
	});

	it("drops every sender's stall detector and clears its stalled flag", () => {
		const refs = fakeSessionRefs();
		const store = fakeScreenStore();
		teardownSession(refs, store);
		expect(refs.screenStall.current.size).toBe(0);
		expect(store.setScreenTileStalled).toHaveBeenCalledExactlyOnceWith(
			"peerA",
			false,
		);
	});

	it("restores whatever __wiredVoiceTap was before this session installed its own", () => {
		const priorTap = vi.fn();
		const g = globalThis as { __wiredVoiceTap?: unknown };
		g.__wiredVoiceTap = "installed-by-this-session";
		try {
			const refs = fakeSessionRefs();
			refs.previousVoiceTap.current = priorTap;

			teardownSession(refs, fakeScreenStore());

			expect(g.__wiredVoiceTap).toBe(priorTap);
			expect(refs.previousVoiceTap.current).toBeUndefined();
		} finally {
			delete g.__wiredVoiceTap;
		}
	});

	it("does not touch __wiredVoiceTap when this session never reached startVoice (qualityTimer never set)", () => {
		const harnessTap = vi.fn();
		const g = globalThis as { __wiredVoiceTap?: unknown };
		g.__wiredVoiceTap = harnessTap;
		try {
			const refs = fakeSessionRefs();
			refs.qualityTimer.current = null; // chat-only failure: startVoice never ran

			teardownSession(refs, fakeScreenStore());

			expect(g.__wiredVoiceTap).toBe(harnessTap);
		} finally {
			delete g.__wiredVoiceTap;
		}
	});

	it("closes voice/screen/client, clears sender sets and reassembler maps, and resets screen-share store state", () => {
		const refs = fakeSessionRefs();
		const voice = refs.voice.current as { close: ReturnType<typeof vi.fn> };
		const screen = refs.screen.current as { close: ReturnType<typeof vi.fn> };
		const client = refs.client.current as { close: ReturnType<typeof vi.fn> };
		const store = fakeScreenStore();

		teardownSession(refs, store);

		expect(voice.close).toHaveBeenCalledTimes(1);
		expect(screen.close).toHaveBeenCalledTimes(1);
		expect(client.close).toHaveBeenCalledTimes(1);
		expect(refs.knownSenders.current.size).toBe(0);
		expect(refs.screenReassemblers.current.size).toBe(0);
		expect(refs.screenKeyframeMeta.current.size).toBe(0);
		expect(store.setScreenSharing).toHaveBeenCalledWith(false);
		expect(store.setScreenShareError).toHaveBeenCalledWith(null);
	});

	it("ends the camera session once and clears camera tiles", () => {
		const refs = fakeSessionRefs();
		const camera = refs.camera.current as { leave: ReturnType<typeof vi.fn> };
		const store = fakeScreenStore();

		teardownSession(refs, store);
		teardownSession(refs, store);

		expect(camera.leave).toHaveBeenCalledTimes(1);
		expect(refs.camera.current).toBeNull();
		expect(store.clearCameraTiles).toHaveBeenCalled();
	});

	it("is idempotent -- a second call touches nothing already torn down", () => {
		const refs = fakeSessionRefs();
		const mic = refs.mic.current as { stop: ReturnType<typeof vi.fn> };
		const store = fakeScreenStore();

		teardownSession(refs, store);
		teardownSession(refs, store);

		expect(mic.stop).toHaveBeenCalledTimes(1);
	});

	it("closes the AudioContext exactly once, and a second teardown does not close it again", () => {
		const refs = fakeSessionRefs();
		const audioCtx = refs.audioCtx.current as {
			close: ReturnType<typeof vi.fn>;
		};
		const store = fakeScreenStore();

		teardownSession(refs, store);
		teardownSession(refs, store);

		expect(audioCtx.close).toHaveBeenCalledTimes(1);
		expect(refs.audioCtx.current).toBeNull();
	});

	it("survives a screenShare.stop() throw without skipping the rest of teardown", () => {
		const refs = fakeSessionRefs();
		refs.screenShare.current = {
			stop: () => {
				throw new Error("already stopped");
			},
		};
		const client = refs.client.current as { close: ReturnType<typeof vi.fn> };

		expect(() => teardownSession(refs, fakeScreenStore())).not.toThrow();
		expect(client.close).toHaveBeenCalledTimes(1);
	});
});

describe("clearOwnScreenStall", () => {
	it("drops only the own-tile detector, leaving remote senders' alone", () => {
		const screenStall = new Map<string, unknown>([
			[OWN_SCREEN_KEY, {}],
			["peerA", {}],
		]);
		const store = { setScreenTileStalled: vi.fn() };

		clearOwnScreenStall(screenStall, store);

		expect(screenStall.has(OWN_SCREEN_KEY)).toBe(false);
		expect(screenStall.has("peerA")).toBe(true);
		expect(store.setScreenTileStalled).toHaveBeenCalledExactlyOnceWith(
			OWN_SCREEN_KEY,
			false,
		);
	});

	it("is a no-op when there was no own-tile detector (never shared, or already stopped)", () => {
		const screenStall = new Map<string, unknown>([["peerA", {}]]);
		const store = { setScreenTileStalled: vi.fn() };

		clearOwnScreenStall(screenStall, store);

		expect(store.setScreenTileStalled).not.toHaveBeenCalled();
	});
});

describe("shouldAutoStopOwnScreen", () => {
	it("fires on the rising edge: own just became stalled while armed", () => {
		expect(shouldAutoStopOwnScreen(OWN_SCREEN_KEY, true, true)).toBe(true);
	});

	it("does not fire once disarmed, even while still stalled (edge-triggered, once)", () => {
		expect(shouldAutoStopOwnScreen(OWN_SCREEN_KEY, true, false)).toBe(false);
	});

	it("does not fire when own is not stalled", () => {
		expect(shouldAutoStopOwnScreen(OWN_SCREEN_KEY, false, true)).toBe(false);
	});

	it("never fires for a remote sender's key, armed or not", () => {
		expect(shouldAutoStopOwnScreen("peerA", true, true)).toBe(false);
	});
});

describe("reconnectDelayMs", () => {
	it("reconnect delay grows exponentially, capped, then null", () => {
		expect(reconnectDelayMs(0)).toBe(1000);
		expect(reconnectDelayMs(1)).toBe(2000);
		expect(reconnectDelayMs(2)).toBe(4000);
		expect(reconnectDelayMs(3)).toBe(8000);
		expect(reconnectDelayMs(4)).toBe(10000);
		expect(reconnectDelayMs(5)).toBeNull();
	});
});

describe("auto-rejoin back-off", () => {
	afterEach(() => {
		useMoqtChatStore.setState({ roomClosed: null, authFailed: false });
		vi.unstubAllGlobals();
		vi.useRealTimers();
	});

	const freshRefs = (): ReconnectRefs => ({
		timer: { current: null },
		attempt: { current: 0 },
	});

	it("consecutive failures schedule 1000 then 2000 ms delays", () => {
		vi.useFakeTimers();
		const refs = freshRefs();
		const reconnect = vi.fn();

		handleSessionStatus(refs, "disconnected", true, reconnect);
		vi.advanceTimersByTime(999);
		expect(reconnect).not.toHaveBeenCalled();
		vi.advanceTimersByTime(1);
		expect(reconnect).toHaveBeenCalledTimes(1);

		handleSessionStatus(refs, "disconnected", true, reconnect);
		vi.advanceTimersByTime(1999);
		expect(reconnect).toHaveBeenCalledTimes(1);
		vi.advanceTimersByTime(1);
		expect(reconnect).toHaveBeenCalledTimes(2);
	});

	it.each([
		["room-full", 0],
		["stream reset", 1],
		["", 1],
	])("a close reason %j before the timer fires -> %i rejoin", (reason, n) => {
		vi.useFakeTimers();
		const reconnect = vi.fn();
		handleSessionStatus(freshRefs(), "disconnected", true, reconnect);
		noteCloseReason(reason); // the failed connect's close lands later
		vi.advanceTimersByTime(1000);
		expect(reconnect).toHaveBeenCalledTimes(n);
	});

	it("a failed signing stops the auto-rejoin until the next session signs", async () => {
		vi.useFakeTimers();
		const reconnect = vi.fn();
		await expect(
			authSession(() => Promise.reject(new Error("declined"))),
		).rejects.toThrow("declined");
		handleSessionStatus(freshRefs(), "disconnected", true, reconnect);
		vi.advanceTimersByTime(1000);
		expect(reconnect).not.toHaveBeenCalled();
		await expect(authSession(async () => 7)).resolves.toBe(7);
		handleSessionStatus(freshRefs(), "disconnected", true, reconnect);
		vi.advanceTimersByTime(1000);
		expect(reconnect).toHaveBeenCalledOnce();
	});

	it("reaching connected resets the back-off to 1000 ms", () => {
		vi.useFakeTimers();
		const refs = freshRefs();
		refs.attempt.current = 2; // dropped twice already
		const reconnect = vi.fn();

		handleSessionStatus(refs, "connected", true, reconnect);
		handleSessionStatus(refs, "disconnected", true, reconnect);

		vi.advanceTimersByTime(1000);
		expect(reconnect).toHaveBeenCalledTimes(1);
	});

	it("after five failed reconnects no further timer is scheduled", () => {
		vi.useFakeTimers();
		const refs = freshRefs();
		refs.attempt.current = 5;
		const reconnect = vi.fn();

		handleSessionStatus(refs, "disconnected", true, reconnect);

		expect(refs.timer.current).toBeNull();
		vi.advanceTimersByTime(60000);
		expect(reconnect).not.toHaveBeenCalled(); // stays down until the user acts
	});

	it("manual rejoin still works after giving up", () => {
		vi.useFakeTimers();
		const refs = freshRefs();
		refs.attempt.current = 5;
		const connectAttempt = vi.fn();
		handleSessionStatus(refs, "disconnected", true, connectAttempt); // gave up

		// The Rejoin click's path: cancel any pending timer, connect once.
		cancelReconnect(refs);
		connectAttempt();

		vi.advanceTimersByTime(60000);
		expect(connectAttempt).toHaveBeenCalledTimes(1);
	});

	it("leaving during back-off cancels the reconnect timer", () => {
		vi.useFakeTimers();
		const refs = freshRefs();
		const reconnect = vi.fn();
		handleSessionStatus(refs, "disconnected", true, reconnect);
		expect(refs.timer.current).not.toBeNull();

		cancelReconnect(refs);

		expect(refs.timer.current).toBeNull();
		vi.advanceTimersByTime(60000);
		expect(reconnect).not.toHaveBeenCalled();
	});

	it("manual rejoin during back-off cancels the timer and connects once", () => {
		vi.useFakeTimers();
		const refs = freshRefs();
		const connectAttempt = vi.fn();
		handleSessionStatus(refs, "disconnected", true, connectAttempt);

		cancelReconnect(refs);
		connectAttempt(); // the Rejoin click's own connect

		vi.advanceTimersByTime(1000); // the original timer's deadline passes
		expect(connectAttempt).toHaveBeenCalledTimes(1);
	});

	it("never schedules once the user no longer wants the session", () => {
		vi.useFakeTimers();
		const refs = freshRefs();
		const reconnect = vi.fn();

		handleSessionStatus(refs, "disconnected", false, reconnect);

		expect(refs.timer.current).toBeNull();
		vi.advanceTimersByTime(60000);
		expect(reconnect).not.toHaveBeenCalled();
	});
});

// End-to-end over the real MoqtChatClient with fake transports: the failed
// session's single "disconnected" and the timer chain that recovers once the
// hub is back.
describe("session drop and automatic rejoin", () => {
	afterEach(() => {
		vi.unstubAllGlobals();
		vi.useRealTimers();
	});

	const flushAsync = () => vi.advanceTimersByTimeAsync(0);

	// The hook's own glue in miniature: one client, statuses recorded, every
	// "disconnected" (transport-level or a failed connect()) drives the
	// back-off scheduler.
	function makeSession(nextTransport: () => FakeWebTransport) {
		vi.useFakeTimers();
		stubWebTransport(() => nextTransport());
		const refs: ReconnectRefs = {
			timer: { current: null },
			attempt: { current: 0 },
		};
		const statuses: string[] = [];
		const attemptSession = () =>
			connectChatThenVoice(
				() => client.connect("https://hub.example/", []),
				async () => {},
				() => report("disconnected"),
				() => {},
			);
		const report = (status: "connecting" | "connected" | "disconnected") => {
			statuses.push(status);
			handleSessionStatus(refs, status, true, () => void attemptSession());
		};
		const client = new MoqtChatClient("user1", "room1", {
			onStatusChange: report,
			onMessage: () => {},
		});
		const disconnects = () =>
			statuses.filter((s) => s === "disconnected").length;
		return { refs, statuses, attemptSession, disconnects, client };
	}

	it("a failed connect attempt reports exactly one disconnected", async () => {
		const fake = new FakeWebTransport();
		const { attemptSession, disconnects, refs, client } = makeSession(
			() => fake,
		);

		const attempt = attemptSession();
		fake.rejectReady(new Error("transport failed"));
		fake.rejectClosed(new Error("transport failed"));
		await attempt;
		await flushAsync();

		expect(disconnects()).toBe(1);
		expect(refs.attempt.current).toBe(1); // exactly one reconnect scheduled
		expect(refs.timer.current).not.toBeNull();
		cancelReconnect(refs);
		client.close();
	});

	it("a failed connect attempt reports exactly one disconnected even when closed settles before ready", async () => {
		const fake = new FakeWebTransport();
		const { attemptSession, disconnects, refs, client } = makeSession(
			() => fake,
		);

		const attempt = attemptSession();
		// The browser does not promise an order between the two rejections.
		fake.rejectClosed(new Error("transport failed"));
		fake.rejectReady(new Error("transport failed"));
		await attempt;
		await flushAsync();

		expect(disconnects()).toBe(1);
		expect(refs.attempt.current).toBe(1); // exactly one reconnect scheduled
		cancelReconnect(refs);
		client.close();
	});

	it("the session reconnects on its own once the hub returns", async () => {
		const first = new FakeWebTransport();
		const whileDown = new FakeWebTransport();
		const hubBack = new FakeWebTransport();
		const fakes = [first, whileDown, hubBack];
		const { attemptSession, statuses, refs, disconnects, client } = makeSession(
			() => fakes.shift() ?? new FakeWebTransport(),
		);

		const joined = attemptSession();
		first.resolveReady();
		await joined;
		expect(statuses.at(-1)).toBe("connected");

		first.rejectClosed(new Error("hub went down"));
		await flushAsync();
		expect(disconnects()).toBe(1);

		// First back-off attempt (1000 ms) still finds the hub down.
		await vi.advanceTimersByTimeAsync(1000);
		whileDown.rejectReady(new Error("still down"));
		whileDown.rejectClosed(new Error("still down"));
		await flushAsync();
		expect(disconnects()).toBe(2);

		// Second back-off attempt (2000 ms) finds the hub back.
		await vi.advanceTimersByTimeAsync(2000);
		hubBack.resolveReady();
		await flushAsync();

		expect(statuses.at(-1)).toBe("connected"); // without any user action
		expect(refs.attempt.current).toBe(0);
		client.close();
	});
});

describe("micTracksFrom", () => {
	it("returns [] when no mic pipeline has been started (before connect, or after leave)", () => {
		expect(micTracksFrom(null)).toEqual([]);
	});

	it("returns the started mic pipeline's tracks", () => {
		const track = { stop: vi.fn() };
		expect(micTracksFrom({ tracks: [track] })).toEqual([track]);
	});
});

describe("micPipelineIsConfigSupported", () => {
	const original = (globalThis as { AudioEncoder?: unknown }).AudioEncoder;

	afterEach(() => {
		(globalThis as { AudioEncoder?: unknown }).AudioEncoder = original;
	});

	it("is absent when the AudioEncoder global does not exist", () => {
		delete (globalThis as { AudioEncoder?: unknown }).AudioEncoder;
		expect(micPipelineIsConfigSupported()).toBeUndefined();
	});

	it("delegates to AudioEncoder.isConfigSupported when the global exists", async () => {
		const isConfigSupported = vi.fn().mockResolvedValue({ supported: true });
		(globalThis as { AudioEncoder?: unknown }).AudioEncoder = {
			isConfigSupported,
		};

		const dep = micPipelineIsConfigSupported();
		expect(dep).toBeTypeOf("function");
		await expect(dep?.({ codec: "opus" })).resolves.toEqual({
			supported: true,
		});
		expect(isConfigSupported).toHaveBeenCalledWith({ codec: "opus" });
	});
});

describe("applyVoiceTapEvent", () => {
	it("routes a recv event to onFrame", () => {
		const w = createQualityWindow();
		applyVoiceTapEvent(w, { dir: "recv", seq: 1, src: "user1", t: 0 });
		expect(qualityLevel(w.snapshot("user1"))).toBe("good");
	});

	it("routes a drain event with plc to onLost, and with depth to onDepth", () => {
		const w = createQualityWindow();
		for (let i = 0; i < 98; i++)
			applyVoiceTapEvent(w, { dir: "recv", seq: i, src: "user1", t: 0 });
		applyVoiceTapEvent(w, {
			dir: "drain",
			seq: 0,
			src: "user1",
			t: 0,
			depth: 3,
		});
		for (let i = 0; i < 2; i++)
			applyVoiceTapEvent(w, {
				dir: "drain",
				seq: 100 + i,
				src: "user1",
				t: 0,
				plc: true,
			});
		// 98 received, 2 lost == exactly 2% (good boundary); the depth-only
		// drain event above must not itself count as a lost or received frame.
		expect(qualityLevel(w.snapshot("user1"))).toBe("good");
	});

	it("routes a play event's lag to onPlay", () => {
		const w = createQualityWindow();
		applyVoiceTapEvent(w, { dir: "recv", seq: 1, src: "user1", t: 0 });
		applyVoiceTapEvent(w, {
			dir: "play",
			seq: -1,
			src: "user1",
			t: 0,
			lag: 200,
		});
		expect(qualityLevel(w.snapshot("user1"))).toBe("degraded");
	});

	it("ignores send events and events with no sender key", () => {
		const w = createQualityWindow();
		applyVoiceTapEvent(w, { dir: "send", seq: 1, t: 0 });
		applyVoiceTapEvent(w, { dir: "drain", seq: 1, t: 0, plc: true });
		expect(qualityLevel(w.snapshot("user1"))).toBe("none");
	});
});

describe("chainVoiceTap", () => {
	it("feeds the quality window without dropping a pre-existing tap (e2e harness)", () => {
		const w = createQualityWindow();
		const priorCalls: unknown[] = [];
		const prior = (e: unknown) => priorCalls.push(e);
		const combined = chainVoiceTap(w, prior);
		combined({ dir: "recv", seq: 1, src: "user1", t: 0 });
		expect(qualityLevel(w.snapshot("user1"))).toBe("good");
		expect(priorCalls).toEqual([{ dir: "recv", seq: 1, src: "user1", t: 0 }]);
	});

	it("works with no pre-existing tap", () => {
		const w = createQualityWindow();
		const combined = chainVoiceTap(w, undefined);
		expect(() =>
			combined({ dir: "recv", seq: 1, src: "user1", t: 0 }),
		).not.toThrow();
		expect(qualityLevel(w.snapshot("user1"))).toBe("good");
	});
});

describe("sampleLocalLevel", () => {
	it("reads the analyser's buffer into scratch and returns its rms level", () => {
		const scratch = new Float32Array(4);
		const analyser = {
			getFloatTimeDomainData: (buf: Float32Array) => buf.fill(1),
		};
		expect(sampleLocalLevel(analyser, scratch)).toBe(100);
	});

	it("returns 0 for silence", () => {
		const scratch = new Float32Array(4);
		const analyser = {
			getFloatTimeDomainData: (buf: Float32Array) => buf.fill(0),
		};
		expect(sampleLocalLevel(analyser, scratch)).toBe(0);
	});
});

describe("noteScreenTileVariant (N1)", () => {
	const store = () => ({ setScreenTileVariant: vi.fn() });

	it("labels the tile on a keyframe when track switching is on", () => {
		const st = store();
		noteScreenTileVariant(st, true, "user2", true, "lo");
		expect(st.setScreenTileVariant).toHaveBeenCalledWith("user2", "lo");
	});

	it("shows no badge without the extension, and not on deltas", () => {
		const st = store();
		noteScreenTileVariant(st, false, "user2", true, "hi");
		noteScreenTileVariant(st, true, "user2", false, "hi");
		expect(st.setScreenTileVariant).not.toHaveBeenCalled();
	});
});

describe("settleScreenTileQuality (N3)", () => {
	const state = (peers: string[]) => ({ peers, setScreenTileQuality: vi.fn() });

	it("writes the client's settled quality for the latest call of a present peer", () => {
		const st = state(["user2"]);
		settleScreenTileQuality(st, "user2", "low", true);
		expect(st.setScreenTileQuality).toHaveBeenCalledWith("user2", "low");
	});

	it("skips a peer that left meanwhile, and a superseded call", () => {
		const st = state(["user3"]);
		settleScreenTileQuality(st, "user2", "low", true);
		settleScreenTileQuality(state(["user2"]), "user2", "low", false);
		expect(st.setScreenTileQuality).not.toHaveBeenCalled();
	});
});

// connect()'s call site against the REAL zustand store (getState/subscribe
// semantics) with only the client faked -- pins the argument order and the
// late-resolve re-announce end to end.
describe("syncNickname", () => {
	const A = "ab".repeat(32);

	afterEach(() => {
		useMoqtChatStore.setState({
			nostrPubkey: null,
			nostrProfiles: {},
			nicknames: {},
		});
	});

	it("announces via the store and re-announces on a late resolve", () => {
		useMoqtChatStore.setState({ nostrPubkey: A });
		const sendNickname = vi.fn().mockResolvedValue(undefined);
		const stop = syncNickname(
			"",
			"user1",
			{ sendNickname },
			useMoqtChatStore.getState().setNickname,
		);
		expect(sendNickname).toHaveBeenLastCalledWith(shortNpub(A));
		expect(useMoqtChatStore.getState().nicknames.user1).toBe(shortNpub(A));
		useMoqtChatStore.setState({
			nostrProfiles: { [A]: { displayName: "Alice" } },
		});
		expect(sendNickname).toHaveBeenLastCalledWith("Alice");
		expect(useMoqtChatStore.getState().nicknames.user1).toBe("Alice");
		stop();
		useMoqtChatStore.setState({
			nostrProfiles: { [A]: { displayName: "Beth" } },
		});
		expect(sendNickname).toHaveBeenCalledTimes(2);
	});

	it("a nameless logged-out rejoin clears the previous session's entry", () => {
		useMoqtChatStore.setState({ nicknames: { user1: "Alice" } });
		const sendNickname = vi.fn().mockResolvedValue(undefined);
		const stop = syncNickname(
			"",
			"user1",
			{ sendNickname },
			useMoqtChatStore.getState().setNickname,
		);
		expect(useMoqtChatStore.getState().nicknames.user1).toBe("");
		expect(sendNickname).not.toHaveBeenCalled();
		stop();
	});
});
