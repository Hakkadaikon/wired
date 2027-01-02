// The hook's hand-over to the direct links: what it captures goes there too,
// and the encoder asks them whether the hub still needs its copy.
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { useNotificationsStore } from "@/stores/notificationsStore";
import { direct } from "../directSession";
import { useMoqtChat } from "../useMoqtChat";

type MicDeps = {
	onStream(track: unknown): void;
	makeProcessor(track: unknown): unknown;
};
type ScreenDeps = {
	getDisplayMedia(c: object): Promise<unknown>;
	hubActive(): boolean;
};
const rec = vi.hoisted(() => ({
	mic: undefined as unknown,
	screen: undefined as unknown,
	pushed: [] as unknown[],
}));
vi.mock("@/lib/micPipeline", async (orig) => ({
	...(await orig<object>()),
	startMicPipeline: vi.fn(async (deps: unknown) => {
		rec.mic = deps;
		return { stop: () => {} };
	}),
}));
vi.mock("@/lib/screenSharePipeline", async (orig) => ({
	...(await orig<object>()),
	startScreenSharePipeline: vi.fn(async (deps: ScreenDeps) => {
		rec.screen = deps;
		await deps.getDisplayMedia({});
		return {
			stopped: false,
			pushFrame: (f: unknown) => rec.pushed.push(f),
			requestKeyframe: () => {},
			stop: () => {},
		};
	}),
}));
vi.mock("@/lib/moqtClient", async (orig) => ({
	...(await orig<object>()),
	MoqtChatClient: vi.fn(function (this: object) {
		Object.assign(this, {
			trackSwitching: false,
			transportKind: "webtransport",
			webTransport: { closed: new Promise(() => {}) },
			subscriptions: [],
			connect: async () => {},
			localId: "user1",
			publishTrack: async () => true,
			publishSpareTrack: async () => true,
			subscribeTrack: async () => true,
			publishNostrTracks: async () => false,
			announce: async () => {},
			publishNamespace: async () => {},
			withdrawNamespace: async () => {},
			sendNickname: async () => {},
			close: () => {},
		});
	}),
}));

const FRAME = { close: () => {} };
const mic = () => rec.mic as MicDeps;

beforeAll(() => {
	(
		globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }
	).IS_REACT_ACT_ENVIRONMENT = true;
});
let root: Root | undefined;
let hook: ReturnType<typeof useMoqtChat>;
function Probe() {
	hook = useMoqtChat();
	return null;
}

beforeEach(async () => {
	vi.useFakeTimers();
	rec.pushed.length = 0;
	const node = () => ({
		connect: () => {},
		disconnect: () => {},
		gain: { value: 1 },
	});
	vi.stubGlobal(
		"AudioContext",
		class {
			state = "running";
			destination = {};
			resume = async () => {};
			close = async () => {};
			createGain = node;
			createAnalyser = () => ({
				...node(),
				getFloatTimeDomainData: () => {},
			});
			createMediaStreamSource = node;
		},
	);
	for (const name of [
		"VideoDecoder",
		"EncodedVideoChunk",
		"VideoEncoder",
		"AudioEncoder",
		"AudioDecoder",
		"EncodedAudioChunk",
		"MediaStream",
	])
		vi.stubGlobal(name, function ctor() {});
	vi.spyOn(direct, "start").mockResolvedValue();
	root = createRoot(document.createElement("div"));
	act(() => root?.render(<Probe />));
	await act(async () => hook.connect("https://hub/", "user1", []));
	await act(async () => vi.advanceTimersByTimeAsync(0));
});
afterEach(() => {
	act(() => root?.unmount());
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
	vi.useRealTimers();
	useMoqtChatStore.setState(useMoqtChatStore.getInitialState());
	useNotificationsStore.setState({ notifications: [], toasts: [] });
});

it("hands over the microphone's track as the hub's encoder gets it", () => {
	const setMic = vi.spyOn(direct, "setMic").mockReturnValue();
	const track = { id: "mic" };
	act(() => mic().onStream(track));
	expect(setMic).toHaveBeenCalledExactlyOnceWith(track);
});

it("a share's frames go to the links first, and its end ends them there", async () => {
	const order: unknown[] = [];
	const push = vi.spyOn(direct, "pushVideo").mockImplementation((...a) => {
		order.push(...a, rec.pushed.length);
	});
	const end = vi.spyOn(direct, "endVideo").mockReturnValue();
	const active = vi.spyOn(direct, "hubActive").mockReturnValue(false);
	vi.stubGlobal(
		"MediaStreamTrackProcessor",
		class {
			readable = new ReadableStream({ start: (c) => c.enqueue(FRAME) });
		},
	);
	vi.stubGlobal("navigator", {
		mediaDevices: {
			getDisplayMedia: async () => ({
				getVideoTracks: () => [{ kind: "video" }],
			}),
		},
	});
	await act(async () => hook.startScreenShare());
	expect(push).toHaveBeenCalledOnce();
	expect(order).toEqual(["screen", FRAME, 0]); // the hub's encoder closes it
	expect(rec.pushed).toEqual([FRAME]);

	expect((rec.screen as ScreenDeps).hubActive()).toBe(false);
	expect(active).toHaveBeenCalledWith("screen");

	end.mockClear();
	act(() => hook.stopScreenShare());
	expect(end.mock.calls).toEqual([["screen"]]);
});

it("shows a peer that only its direct link brings: speaking, and how well", async () => {
	vi.spyOn(direct, "level").mockReturnValue(50);
	vi.spyOn(direct, "voiceOf").mockReturnValue("good");
	act(() =>
		useMoqtChatStore.getState().setPeerPath("user2", "audio", "direct"),
	);
	await act(async () => vi.advanceTimersByTimeAsync(1000));
	const { speaking, voiceQuality } = useMoqtChatStore.getState();
	expect(speaking).toEqual({ user2: true });
	expect(voiceQuality).toEqual({ user2: "good" });
});

// Before the next one: from there on the page is such a browser's.
it("direct turned off is no news where the hub has the voice", () => {
	const before = useNotificationsStore.getState().notifications.length;
	const store = useMoqtChatStore.getState();
	act(() => store.setConnectionState("connected"));
	act(() => store.setDirectEnabled(false));
	act(() => store.setDirectEnabled(true));
	expect(useNotificationsStore.getState().notifications).toHaveLength(before);
});

it("says who hears a browser that cannot send the hub its voice", () => {
	const texts = () =>
		useNotificationsStore.getState().notifications.map((n) => n.text);
	const store = useMoqtChatStore.getState();
	act(() => void mic().makeProcessor({ kind: "audio" }));
	expect(texts()).toEqual([
		"This browser can send voice over direct connections only",
	]);
	act(() => store.setConnectionState("connected"));
	act(() => store.setDirectEnabled(false));
	expect(texts().join()).toContain("Nobody can hear you");
	useNotificationsStore.setState({ notifications: [], toasts: [] });
	act(() => void mic().makeProcessor({ kind: "audio" }));
	expect(texts().join()).toContain("Nobody can hear you");
});
