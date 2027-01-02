import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DirectRoomDeps } from "@/lib/directRoom";
import type { MoqtChatClient } from "@/lib/moqtClient";
import type { MoqtSignalCallbacks } from "@/lib/moqtSignalClient";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import {
	createDirectSession,
	type DirectSession,
	MUTE_TAIL_MS,
} from "../directSession";

// The room and the signal client are recorders with a shared log, so a test
// sees what was told to whom and in which order.
type Fn = ReturnType<typeof vi.fn>;
type Room = Record<string, Fn> & { deps: DirectRoomDeps };
type Signal = Record<string, Fn> & { chat: unknown; cb: MoqtSignalCallbacks };
const rec = vi.hoisted(() => ({
	rooms: [] as unknown[],
	signals: [] as unknown[],
	log: [] as string[],
	publish: async () => {},
	path: "hub",
}));
vi.mock("@/lib/directRoom", () => ({
	createDirectRoom: vi.fn((deps) => {
		const note = (name: string) =>
			vi.fn((...a: unknown[]) => void rec.log.push([name, ...a].join(" ")));
		const room = {
			deps,
			addPeer: note("room.addPeer"),
			removePeer: note("room.removePeer"),
			close: note("room.close"),
			onSignal: vi.fn(),
			setTrack: vi.fn(),
			takeHubVoice: vi.fn(() => rec.path === "hub"),
			pathOf: vi.fn(() => rec.path),
			hubActive: vi.fn(() => false),
			voiceOf: vi.fn(() => "good"),
			onDirectFrame: vi.fn(),
			tick: vi.fn(),
		};
		rec.rooms.push(room);
		return room;
	}),
}));
vi.mock("@/lib/moqtSignalClient", () => ({
	MoqtSignalClient: vi.fn(function (this: object, chat, cb) {
		const note = (name: string) =>
			vi.fn((...a: unknown[]) => void rec.log.push([name, ...a].join(" ")));
		rec.signals.push(
			Object.assign(this, {
				chat,
				cb,
				publish: vi.fn(() => {
					rec.log.push("signal.publish");
					return rec.publish();
				}),
				subscribe: note("signal.subscribe"),
				forget: note("signal.forget"),
				close: note("signal.close"),
				rebind: vi.fn(async () => {}),
				send: vi.fn(),
				tick: vi.fn(),
				handleIncomingStream: vi.fn(),
			}),
		);
	}),
}));

const room = () => rec.rooms.at(-1) as Room;
const signal = () => rec.signals.at(-1) as Signal;
const chat = (name = "chat") =>
	({ name, localId: "user1" }) as unknown as MoqtChatClient;
const frame = () => ({ close: vi.fn() }) as unknown as VideoFrame;
const MIC = {
	id: "mic",
	clone: () => ({ id: "silence", enabled: true, stop: vi.fn() }),
} as unknown as MediaStreamTrack;

const videoSink = () => ({ show: vi.fn(), requestNewGroup: vi.fn() });
const makeSinks = () => ({
	audio: { attachTrack: vi.fn(), forget: vi.fn() },
	camera: videoSink(),
	screen: videoSink(),
});

// Ended after each test: a session follows the page's store for good.
const sessions: DirectSession[] = [];

function setup(supported = true, hubVoice = true) {
	const outs: { track: { id: string }; push: Fn; close: Fn }[] = [];
	const session = createDirectSession({
		supported: () => supported,
		hubVoice: () => hubVoice,
		createPc: vi.fn(),
		codecs: () => undefined,
		makeOut: vi.fn((kind) => {
			const out = {
				track: { id: `${kind}-out-${outs.length}` },
				push: vi.fn(),
				close: vi.fn(),
			};
			outs.push(out);
			return out as never;
		}),
	});
	sessions.push(session);
	return { session, outs, sinks: makeSinks() };
}

async function started() {
	const t = setup();
	await t.session.start(chat(), t.sinks);
	rec.log.length = 0;
	return t;
}

beforeEach(() => {
	vi.useFakeTimers();
	rec.rooms.length = 0;
	rec.signals.length = 0;
	rec.log.length = 0;
	rec.path = "hub";
	rec.publish = async () => {};
	useMoqtChatStore.setState({ muted: false, directEnabled: true });
});
afterEach(() => {
	vi.useRealTimers();
	for (const s of sessions.splice(0)) s.stop();
	useMoqtChatStore.setState({ peerPath: {} });
});

describe("direct session: its life", () => {
	it("publishes the signal tracks first, then greets whoever is there", async () => {
		const { session, sinks } = setup();
		session.onNamespace(["user2"], true);
		await session.start(chat(), sinks);
		session.onNamespace(["user3"], true);
		expect(rec.log).toEqual([
			"signal.publish",
			"room.addPeer user2",
			"signal.subscribe user2",
			"room.addPeer user3",
			"signal.subscribe user3",
		]);
	});

	it("a peer that leaves is gone from both", async () => {
		const { session } = await started();
		session.onNamespace(["user2"], false);
		expect(rec.log).toEqual(["room.removePeer user2", "signal.forget user2"]);
	});

	it("says bye (the room) before the signals end", async () => {
		const { session } = await started();
		session.stop();
		expect(rec.log).toEqual(["room.close", "signal.close"]);
		expect(session.hubActive("camera")).toBe(true);
	});

	it("does nothing in a browser without WebRTC", async () => {
		const { session, sinks } = setup(false);
		await session.start(chat(), sinks);
		expect(rec.signals).toHaveLength(0);
	});

	it("a session that ended while its tracks were PUBLISHed opens nothing", async () => {
		const { session, sinks } = setup();
		let done = () => {};
		rec.publish = () => new Promise<void>((r) => (done = r));
		const start = session.start(chat(), sinks);
		session.stop();
		done();
		await start;
		expect(rec.rooms).toHaveLength(0);
	});

	it("a transport switch moves the signals, not the links", async () => {
		const { session } = await started();
		const next = chat("next");
		await session.rebind(next);
		expect(signal().rebind).toHaveBeenCalledWith(next);
		expect(rec.rooms).toHaveLength(1);
	});

	it("ticks both", async () => {
		const { session } = await started();
		session.tick(7);
		expect(signal().tick).toHaveBeenCalledWith(7);
		expect(room().tick).toHaveBeenCalledWith(7);
	});
});

describe("direct session: the setting", () => {
	it("off: no signal track, no link, and the hub keeps everything", async () => {
		useMoqtChatStore.getState().setDirectEnabled(false);
		const { session, sinks } = setup();
		await session.start(chat(), sinks);
		session.onNamespace(["user2"], true);
		session.pushVideo("camera", frame());
		expect(rec.signals).toHaveLength(0);
		expect(session.hubActive("camera")).toBe(true);
		expect(session.takeHubVoice("user2")).toBe(true);
		expect(session.takeHubVideo("user2", "camera")).toBe(true);
		expect(session.level("user2")).toBeUndefined();
	});

	it("switched off in a call: the links close at once", async () => {
		const { session } = await started();
		useMoqtChatStore.getState().setDirectEnabled(false);
		expect(rec.log).toEqual(["room.close", "signal.close"]);
		expect(session.hubActive("screen")).toBe(true);
	});

	it("switched on again: a new page session, without a second PUBLISH", async () => {
		const { session } = await started();
		session.onNamespace(["user2"], true);
		useMoqtChatStore.getState().setDirectEnabled(false);
		rec.log.length = 0;
		useMoqtChatStore.getState().setDirectEnabled(true);
		await Promise.resolve();
		expect(rec.signals).toHaveLength(2);
		expect(rec.log).toEqual(["room.addPeer user2", "signal.subscribe user2"]);
	});

	it("switched on after a transport switch without links: PUBLISHed there", async () => {
		const { session } = await started();
		useMoqtChatStore.getState().setDirectEnabled(false);
		await session.rebind(chat("next"));
		rec.log.length = 0;
		useMoqtChatStore.getState().setDirectEnabled(true);
		expect(rec.log).toEqual(["signal.publish"]);
		expect(signal().chat).toMatchObject({ name: "next" });
	});
});

describe("direct session: a hub with too little room", () => {
	const again = () => {
		useMoqtChatStore.getState().setDirectEnabled(false);
		useMoqtChatStore.getState().setDirectEnabled(true);
	};

	it("gives the signal tracks back: bye, and the hub has it all", async () => {
		const at = chat();
		const { session, sinks } = setup();
		await session.start(at, sinks);
		rec.log.length = 0;
		await signal().cb.onGiveWay?.(at);
		expect(rec.log).toEqual(["room.close", "signal.close"]);
		expect(session.hubActive("camera")).toBe(true);
		expect(session.takeHubVoice("user2")).toBe(true);
		expect(useMoqtChatStore.getState().directEnabled).toBe(true);
	});

	it("keeps the links where they alone carry our voice", async () => {
		const { session, sinks } = setup(true, false);
		await session.start(chat(), sinks);
		expect(signal().cb.onGiveWay).toBeUndefined();
	});

	it("waits for the bye", async () => {
		const at = chat();
		const { session, sinks } = setup();
		await session.start(at, sinks);
		let said = () => {};
		signal().close.mockReturnValue(new Promise<void>((r) => (said = r)));
		const gone = vi.fn();
		void signal().cb.onGiveWay?.(at).then(gone);
		await vi.advanceTimersByTimeAsync(0);
		expect(gone).not.toHaveBeenCalled();
		said();
		await vi.advanceTimersByTimeAsync(0);
		expect(gone).toHaveBeenCalledOnce();
	});

	it("does without links on that session, not on the next one", async () => {
		const at = chat();
		const { session, sinks } = setup();
		await session.start(at, sinks);
		await signal().cb.onGiveWay?.(at);
		again();
		await vi.advanceTimersByTimeAsync(0);
		expect(rec.rooms).toHaveLength(1);
		session.stop(true);
		await session.start(chat("next"), sinks);
		expect(rec.rooms).toHaveLength(2);
	});

	it("no link opens when the room runs out during the PUBLISHes", async () => {
		const at = chat();
		const { session, sinks } = setup();
		rec.publish = async () => signal().cb.onGiveWay?.(at);
		await session.start(at, sinks);
		expect(rec.rooms).toHaveLength(0);
	});

	it("an earlier session's hub has no say", async () => {
		const at = chat();
		const { session, sinks } = setup();
		await session.start(at, sinks);
		const { cb } = signal();
		session.stop(true);
		await session.start(chat("next"), sinks);
		rec.log.length = 0;
		await cb.onGiveWay?.(at);
		expect(rec.log).toEqual([]);
	});
});

describe("direct session: what goes out", () => {
	it("the microphone, except while muted", async () => {
		const { session } = await started();
		session.setMic(MIC);
		expect(room().setTrack).toHaveBeenLastCalledWith("audio", MIC);
		useMoqtChatStore.getState().setMuted(true);
		await vi.advanceTimersByTimeAsync(MUTE_TAIL_MS);
		expect(room().setTrack).toHaveBeenLastCalledWith("audio", null);
		useMoqtChatStore.getState().setMuted(false);
		expect(room().setTrack).toHaveBeenLastCalledWith("audio", MIC);
	});

	describe("muted: silence until the hub's last words are in", () => {
		const sentTrack = () => room().setTrack.mock.lastCall?.[1];
		async function muted() {
			const t = await started();
			t.session.setMic(MIC);
			useMoqtChatStore.getState().setMuted(true);
			return { ...t, silence: sentTrack() };
		}

		it("sends a silent copy, then nothing, and stops the copy", async () => {
			const { silence } = await muted();
			expect(silence).toMatchObject({ id: "silence", enabled: false });
			await vi.advanceTimersByTimeAsync(MUTE_TAIL_MS - 1);
			expect(sentTrack()).toBe(silence);
			expect(silence.stop).not.toHaveBeenCalled();
			await vi.advanceTimersByTimeAsync(1);
			expect(sentTrack()).toBeNull();
			expect(silence.stop).toHaveBeenCalledOnce();
		});

		it("unmuted meanwhile, the voice goes on", async () => {
			const { silence } = await muted();
			useMoqtChatStore.getState().setMuted(false);
			expect(sentTrack()).toBe(MIC);
			expect(silence.stop).toHaveBeenCalledOnce();
			await vi.advanceTimersByTimeAsync(MUTE_TAIL_MS);
			expect(sentTrack()).toBe(MIC);
		});

		it("muted again at once, the second silence lasts as long", async () => {
			await muted();
			await vi.advanceTimersByTimeAsync(MUTE_TAIL_MS / 2);
			useMoqtChatStore.getState().setMuted(false);
			useMoqtChatStore.getState().setMuted(true);
			const second = sentTrack();
			await vi.advanceTimersByTimeAsync(MUTE_TAIL_MS - 1);
			expect(sentTrack()).toBe(second);
			expect(second.stop).not.toHaveBeenCalled();
			await vi.advanceTimersByTimeAsync(1);
			expect(sentTrack()).toBeNull();
		});

		it("Leave stops the copy at once: the microphone's light goes out", async () => {
			const { session, silence } = await muted();
			session.stop();
			expect(silence.stop).toHaveBeenCalledOnce();
		});
	});

	it("a microphone that was there first", async () => {
		const { session, sinks } = setup();
		session.setMic(MIC);
		await session.start(chat(), sinks);
		expect(room().setTrack).toHaveBeenCalledWith("audio", MIC);
	});

	it("video opens one track with the first frame and ends with the source", async () => {
		const { session, outs } = await started();
		room().setTrack.mockClear();
		const frames = [frame(), frame()];
		for (const f of frames) session.pushVideo("camera", f);
		expect(outs).toHaveLength(1);
		expect(outs[0].push.mock.calls.flat()).toEqual(frames);
		expect(frames[0].close).not.toHaveBeenCalled(); // the caller's to close
		session.endVideo("camera");
		expect(room().setTrack.mock.calls).toEqual([
			["camera", outs[0].track],
			["camera", null],
		]);
		expect(outs[0].close).toHaveBeenCalledOnce();
	});

	it("a video track that cannot be made does not disturb the hub's frames", async () => {
		const { session } = await started();
		room().setTrack.mockImplementation(() => {
			throw new Error("closed");
		});
		expect(() => session.pushVideo("screen", frame())).not.toThrow();
	});

	it("a rejoin keeps the capture's track, Leave ends it", async () => {
		const { session, outs, sinks } = await started();
		session.pushVideo("screen", frame());
		session.stop(true);
		expect(outs[0].close).not.toHaveBeenCalled();
		await session.start(chat("next"), sinks);
		expect(room().setTrack).toHaveBeenCalledWith("screen", outs[0].track);
		session.stop();
		expect(outs[0].close).toHaveBeenCalledOnce();
	});

	it("the room decides what the hub still needs", async () => {
		const { session } = await started();
		expect(session.hubActive("camera")).toBe(false);
	});
});

describe("direct session: what comes in", () => {
	it("frames are drawn only while the peer announces the kind", async () => {
		const { session, sinks } = await started();
		const [early, shown, late] = [frame(), frame(), frame()];
		room().deps.draw("user2", "camera", early);
		session.onNamespace(["user2", "camera"], true);
		room().deps.draw("user2", "camera", shown);
		session.onNamespace(["user2", "camera"], false);
		room().deps.draw("user2", "camera", late);
		expect(sinks.camera.show.mock.calls).toEqual([["user2", shown]]);
		expect(early.close).toHaveBeenCalledOnce();
		expect(late.close).toHaveBeenCalledOnce();
		expect(shown.close).not.toHaveBeenCalled(); // show's to close
	});

	it("a peer that left announces nothing any more", async () => {
		const { session, sinks } = await started();
		session.onNamespace(["user2", "screen"], true);
		session.onNamespace(["user2"], false);
		room().deps.draw("user2", "screen", frame());
		expect(sinks.screen.show).not.toHaveBeenCalled();
	});

	it("other namespaces are nobody's", async () => {
		const { session } = await started();
		session.onNamespace(["user2", "presence"], true);
		expect(rec.log).toEqual([]);
	});

	it("a change of path: the store, no stale hub voice, a keyframe back on the hub", async () => {
		const { session, sinks } = await started();
		session.onNamespace(["user2", "camera"], true);
		const { onPath } = room().deps;
		onPath("user2", "audio", "direct");
		onPath("user2", "camera", "direct");
		expect(useMoqtChatStore.getState().peerPath).toEqual({
			user2: { audio: "direct", camera: "direct" },
		});
		expect(sinks.audio.forget.mock.calls).toEqual([["user2"]]);
		expect(sinks.camera.requestNewGroup).not.toHaveBeenCalled();
		onPath("user2", "camera", "hub");
		onPath("user2", "screen", "hub"); // not announced: nothing to ask for
		expect(sinks.camera.requestNewGroup.mock.calls).toEqual([["user2"]]);
		expect(sinks.screen.requestNewGroup).not.toHaveBeenCalled();
	});

	it("the hub's media is dropped while the direct link's is played", async () => {
		const { session } = await started();
		expect(session.takeHubVoice("user2")).toBe(true);
		expect(session.takeHubVideo("user2", "camera")).toBe(true);
		expect(session.level("user2")).toBeUndefined();
		expect(session.voiceOf("user2")).toBeUndefined();
		rec.path = "direct";
		expect(session.takeHubVoice("user2")).toBe(false);
		expect(session.takeHubVideo("user2", "camera")).toBe(false);
		expect(session.level("user2")).toBe(0);
		expect(session.voiceOf("user2")).toBe("good");
	});

	it("signals reach the room of the same page session only", async () => {
		const { session } = await started();
		const old = signal();
		old.cb.onSignal("user2", { t: "hello" }, true);
		expect(room().onSignal).toHaveBeenCalledWith("user2", { t: "hello" }, true);
		useMoqtChatStore.getState().setDirectEnabled(false);
		useMoqtChatStore.getState().setDirectEnabled(true);
		await Promise.resolve();
		old.cb.onSignal("user2", { t: "bye" }, false);
		expect(room().onSignal).not.toHaveBeenCalled();
		expect(session.hubActive("camera")).toBe(false);
	});

	it("signal streams go to the signal client; without one they are cancelled", async () => {
		const { session } = await started();
		const cancel = vi.fn(async () => {});
		const stream = [{}, new Uint8Array(), { cancel }] as unknown as Parameters<
			DirectSession["handleIncomingStream"]
		>;
		session.handleIncomingStream(...stream);
		expect(signal().handleIncomingStream).toHaveBeenCalledWith(...stream);
		expect(cancel).not.toHaveBeenCalled();
		session.stop();
		session.handleIncomingStream(...stream);
		expect(cancel).toHaveBeenCalledOnce();
	});
});
