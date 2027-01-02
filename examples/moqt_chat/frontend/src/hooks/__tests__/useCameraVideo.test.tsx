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
import type { MoqtChatClient } from "@/lib/moqtClient";
import { CAMERA_TRACK } from "@/lib/moqtScreenClient";
import { startScreenSharePipeline } from "@/lib/screenSharePipeline";
import { drawFrameInto } from "@/lib/screenTileSize";
import { CANDIDATE_PARTICIPANT_IDS } from "@/lib/trackAlias";
import { CAMERA_LOST_TEXT } from "@/lib/videoHandover";
import { playLoopedVideo } from "@/lib/videoSourceController";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { useNotificationsStore } from "@/stores/notificationsStore";
import { direct } from "../directSession";
import { useCameraVideo } from "../useCameraVideo";

// Every lib the hook wires is replaced by a recorder, so each test checks
// one wire: what the hook hands to which dependency.
const rec = vi.hoisted(() => ({
	source: {} as Record<string, unknown>,
	receiver: {} as Record<string, unknown>,
	client: {} as Record<string, unknown>,
}));

vi.mock("@/lib/videoSourceController", () => ({
	createVideoSourceController: vi.fn((deps) => {
		rec.source = {
			deps,
			toggle: vi.fn(),
			pickFile: vi.fn(),
			setBackground: vi.fn(),
			leave: vi.fn(),
			requestKeyframe: vi.fn(),
			congested: vi.fn(),
		};
		return rec.source;
	}),
	playLoopedVideo: vi.fn(),
}));
vi.mock("@/lib/cameraReceiver", () => ({
	createCameraReceiver: vi.fn((deps) => {
		rec.receiver = {
			deps,
			onFrame: vi.fn(),
			show: vi.fn(),
			tick: vi.fn(),
			forget: vi.fn(),
		};
		return rec.receiver;
	}),
}));
vi.mock("@/lib/moqtScreenClient", async (orig) => ({
	...(await orig<object>()),
	MoqtScreenClient: vi.fn(function (this: object, chat, callbacks, kind) {
		rec.client = Object.assign(this, {
			chat,
			callbacks,
			kind,
			handleIncomingStream: vi.fn(),
			subscribeToScreenTrack: vi.fn(async () => {}),
			forgetParticipant: vi.fn(),
			requestNewGroup: vi.fn(),
			sendVideoFrame: vi.fn(),
			publishScreenTrack: vi.fn(async () => {}),
			close: vi.fn(),
			rebind: vi.fn(),
		});
	}),
}));
vi.mock("@/lib/screenSharePipeline", () => ({
	startScreenSharePipeline: vi.fn(async () => ({})),
}));
vi.mock("@/lib/screenTileSize", async (orig) => ({
	...(await orig<object>()),
	drawFrameInto: vi.fn(),
}));

type Fns = Record<string, (...a: unknown[]) => unknown>;
const sourceDeps = () => rec.source.deps as Fns & { defaultFileUrl: string };
const receiverDeps = () => rec.receiver.deps as Fns;
const client = () => rec.client as Fns & Record<string, unknown>;
const source = () => rec.source as Fns;

beforeAll(() => {
	(
		globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }
	).IS_REACT_ACT_ENVIRONMENT = true;
});
// WebCodecs are not in jsdom; the hook only passes the constructors on.
beforeEach(() => {
	for (const name of ["VideoDecoder", "EncodedVideoChunk", "VideoEncoder"])
		vi.stubGlobal(name, function ctor() {});
});

let root: Root | null = null;
afterEach(() => {
	act(() => root?.unmount());
	root = null;
	vi.clearAllMocks();
	vi.unstubAllGlobals();
});

type ProbeOut = { hook?: ReturnType<typeof useCameraVideo> };

// At module level: a component defined inside renderHook would be a new
// type on every call.
function Probe(props: {
	out: ProbeOut;
	makeProcessor: Parameters<typeof useCameraVideo>[0];
}) {
	props.out.hook = useCameraVideo(props.makeProcessor);
	return null;
}

function renderHook() {
	const out: ProbeOut = {};
	const makeProcessor = vi.fn();
	root = createRoot(document.createElement("div"));
	act(() => root?.render(<Probe out={out} makeProcessor={makeProcessor} />));
	return { hook: out.hook as ReturnType<typeof useCameraVideo>, makeProcessor };
}

const chat = {} as MoqtChatClient;

function started() {
	const r = renderHook();
	r.hook.start(chat);
	const session = r.hook.session.current;
	if (!session) throw new Error("no session");
	return { ...r, session };
}

describe("useCameraVideo", () => {
	it("start on a kept session moves it to the new chat: new client and receiver, same source", () => {
		const { hook, session } = started();
		const oldSource = rec.source;
		const oldReceiver = rec.receiver;
		const chat2 = {} as MoqtChatClient;
		hook.start(chat2);
		expect(hook.session.current).toBe(session);
		expect(rec.source).toBe(oldSource);
		expect(source().leave).not.toHaveBeenCalled();
		expect(client().chat).toBe(chat2);
		expect(rec.receiver).not.toBe(oldReceiver);
		session.handleIncomingStream("h" as never, "c" as never, "r" as never);
		expect(client().handleIncomingStream).toHaveBeenCalledWith("h", "c", "r");
	});

	it("reattach: a published camera is PUBLISHed on the new client, then keyframed", async () => {
		const { hook, session } = started();
		await sourceDeps().publish();
		hook.start({} as MoqtChatClient);
		vi.mocked(source().requestKeyframe).mockClear(); // the first publish's
		await session.reattach();
		expect(client().publishScreenTrack).toHaveBeenCalledTimes(1);
		expect(source().requestKeyframe).toHaveBeenCalledTimes(1);
	});

	it("rejoin closes the old link: every sender's decoder and the old client", () => {
		const { hook } = started();
		const oldReceiver = rec.receiver;
		const oldClient = rec.client;
		hook.start({} as MoqtChatClient);
		for (const id of CANDIDATE_PARTICIPANT_IDS)
			expect(oldReceiver.forget).toHaveBeenCalledWith(id);
		expect(oldClient.close).toHaveBeenCalledTimes(1);
		expect(rec.client.close).not.toHaveBeenCalled();
	});

	it("rebind (a transport switch) keeps the client and receiver, moved to the new chat", () => {
		const { session } = started();
		const oldReceiver = rec.receiver;
		const oldClient = rec.client;
		const chat2 = {} as MoqtChatClient;
		session.rebind(chat2);
		expect(oldClient.rebind).toHaveBeenCalledWith(chat2);
		expect(rec.client).toBe(oldClient);
		expect(rec.receiver).toBe(oldReceiver);
		expect(oldReceiver.forget).not.toHaveBeenCalled();
	});

	it("reattach of a stale session: a failed publish leaves the camera alone", async () => {
		const { session } = started();
		await sourceDeps().publish();
		vi.mocked(client().publishScreenTrack).mockRejectedValueOnce(
			new Error("closed"),
		);
		const before = useNotificationsStore.getState().notifications.length;
		await session.reattach(() => false);
		expect(source().leave).not.toHaveBeenCalled();
		expect(useNotificationsStore.getState().notifications).toHaveLength(before);
	});

	it("the first publish asks for a keyframe (frames before it were dropped)", async () => {
		started();
		await sourceDeps().publish();
		expect(source().requestKeyframe).toHaveBeenCalledTimes(1);
		sourceDeps().unpublish();
		expect(source().requestKeyframe).toHaveBeenCalledTimes(1);
	});

	it("reattach / drop with nothing published do nothing", async () => {
		const { session } = started();
		await session.reattach();
		session.drop();
		expect(client().publishScreenTrack).not.toHaveBeenCalled();
		expect(source().leave).not.toHaveBeenCalled();
	});

	it("drop: a published camera stops with a warning", async () => {
		const { session } = started();
		await sourceDeps().publish();
		session.drop();
		expect(source().leave).toHaveBeenCalledTimes(1);
		expect(useNotificationsStore.getState().notifications.at(-1)?.text).toBe(
			CAMERA_LOST_TEXT,
		);
		sourceDeps().unpublish();
		session.drop(); // unpublished again: nothing left to stop
		expect(source().leave).toHaveBeenCalledTimes(1);
	});

	it("the running pipeline sends to the current client after a rejoin", async () => {
		const { hook } = started();
		await sourceDeps().startPipeline(vi.fn());
		const opts = vi.mocked(startScreenSharePipeline).mock.calls[0][0];
		hook.start({} as MoqtChatClient);
		opts.sendVideoFrame("chunk" as never);
		expect(client().sendVideoFrame).toHaveBeenCalledWith("chunk");
	});

	it("the api is a no-op before start", () => {
		const { hook } = renderHook();
		expect(() => {
			hook.api.toggleVideoSource("camera");
			hook.api.pickVideoFile(new File([], "a.mp4"));
			hook.api.setVideoBackground("blur");
		}).not.toThrow();
	});

	it("start resets the video view and builds a camera-track client", () => {
		useMoqtChatStore
			.getState()
			.setVideo({ source: "camera", background: "blur", error: "x" });
		const { makeProcessor } = started();
		expect(useMoqtChatStore.getState().video).toEqual({
			source: "off",
			background: "none",
			error: null,
		});
		expect(client().chat).toBe(chat);
		expect(client().kind).toBe(CAMERA_TRACK);
		expect(sourceDeps().makeProcessor).toBe(makeProcessor);
		expect(sourceDeps().defaultFileUrl).toBe("/videos/sample.mp4");
	});

	it("the api drives the session's source", () => {
		const { hook } = started();
		vi.stubGlobal("URL", { ...URL, createObjectURL: () => "blob:f" });
		hook.api.toggleVideoSource("file");
		hook.api.pickVideoFile(new File([], "a.mp4"));
		hook.api.setVideoBackground("image");
		vi.unstubAllGlobals();
		expect(source().toggle).toHaveBeenCalledWith("file");
		expect(source().pickFile).toHaveBeenCalledWith("blob:f");
		expect(source().setBackground).toHaveBeenCalledWith("image");
	});

	it("registered canvases are the ones tiles and the preview draw into", () => {
		const { hook } = started();
		const el = document.createElement("canvas");
		hook.api.registerCameraCanvas("own", el);
		sourceDeps().drawPreview("f1");
		const canvases = vi.mocked(drawFrameInto).mock.calls[0][0];
		expect(vi.mocked(drawFrameInto)).toHaveBeenCalledWith(
			canvases,
			"own",
			"f1",
		);
		expect(canvases.get("own")).toBe(el);
		receiverDeps().draw("peer", "f2");
		expect(vi.mocked(drawFrameInto)).toHaveBeenLastCalledWith(
			canvases,
			"peer",
			"f2",
		);
		hook.api.registerCameraCanvas("own", null);
		expect(canvases.has("own")).toBe(false);
	});

	it("the receiver's tiles land in the store and errors only in the console", () => {
		started();
		const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
		useMoqtChatStore.getState().clearCameraTiles();
		receiverDeps().addTile("peer");
		expect(useMoqtChatStore.getState().cameraTiles).toEqual(["peer"]);
		receiverDeps().removeTile("peer");
		expect(useMoqtChatStore.getState().cameraTiles).toEqual([]);
		receiverDeps().onError("bad");
		expect(warn).toHaveBeenCalledWith("bad");
		expect(typeof receiverDeps().now()).toBe("number");
		warn.mockRestore();
	});

	it("the client's callbacks reach the receiver and the source", () => {
		started();
		const cb = client().callbacks as unknown as Fns;
		cb.onScreenFrame("peer", "frame");
		expect(rec.receiver.onFrame).toHaveBeenCalledWith("peer", "frame");
		cb.onStreamReset();
		expect(source().requestKeyframe).toHaveBeenCalledTimes(1);
		cb.onUplinkFull("hi");
		expect(source().congested).toHaveBeenCalledWith("hi");
		cb.onNewGroupRequest();
		expect(source().requestKeyframe).toHaveBeenLastCalledWith(true);
		receiverDeps().onNeedKeyframe?.("peer");
		expect(client().requestNewGroup).toHaveBeenCalledWith("peer");
	});

	it("the session forwards streams, subscriptions, forgets, ticks and leave", async () => {
		const { session } = started();
		session.handleIncomingStream("h" as never, "c" as never, "r" as never);
		expect(client().handleIncomingStream).toHaveBeenCalledWith("h", "c", "r");
		await session.subscribe("peer");
		expect(client().subscribeToScreenTrack).toHaveBeenCalledWith("peer");
		session.forget("peer");
		expect(rec.receiver.forget).toHaveBeenCalledWith("peer");
		expect(client().forgetParticipant).toHaveBeenCalledWith("peer");
		session.tick(5);
		expect(rec.receiver.tick).toHaveBeenCalledWith(5);
		session.leave();
		expect(source().leave).toHaveBeenCalledTimes(1);
	});

	it("the source's camera, file and publish deps go to the browser and the client", async () => {
		started();
		const getUserMedia = vi.fn();
		vi.stubGlobal("navigator", { mediaDevices: { getUserMedia } });
		const c = { video: { frameRate: { ideal: 10 } }, audio: false } as const;
		sourceDeps().getUserMedia(c);
		vi.unstubAllGlobals();
		expect(getUserMedia).toHaveBeenCalledWith(c);

		const revoke = vi
			.spyOn(URL, "revokeObjectURL")
			.mockImplementation(() => {});
		sourceDeps().playFile("blob:x");
		const [video, url, unload] = vi.mocked(playLoopedVideo).mock.calls[0];
		expect((video as unknown as HTMLElement).tagName).toBe("VIDEO");
		expect(url).toBe("blob:x");
		unload("blob:x");
		expect(revoke).toHaveBeenCalledWith("blob:x");
		revoke.mockRestore();

		await sourceDeps().publish();
		expect(client().publishScreenTrack).toHaveBeenCalledTimes(1);
		sourceDeps().unpublish();
		expect(client().close).toHaveBeenCalledTimes(1);
		sourceDeps().onChange({ source: "file", background: "none", error: null });
		expect(useMoqtChatStore.getState().video.source).toBe("file");
	});

	it("the pipeline encodes controller-pushed frames onto the camera client", async () => {
		started();
		const onError = vi.fn();
		await sourceDeps().startPipeline(onError);
		const opts = vi.mocked(startScreenSharePipeline).mock.calls[0][0];
		expect(opts.contentHint).toBe("motion");
		expect(opts.onEncodeError).toBe(onError);
		vi.spyOn(direct, "hubActive").mockReturnValue(false);
		expect(opts.hubActive?.()).toBe(false);
		expect(direct.hubActive).toHaveBeenCalledWith("camera");
		expect((await opts.getDisplayMedia({} as never)).getVideoTracks()).toEqual(
			[],
		);
		opts.sendVideoFrame("chunk" as never);
		expect(client().sendVideoFrame).toHaveBeenCalledWith("chunk");
	});

	it("direct links get the controller's outgoing frames, until the source is off", () => {
		started();
		const push = vi.spyOn(direct, "pushVideo").mockReturnValue();
		const end = vi.spyOn(direct, "endVideo").mockReturnValue();
		const frame = { close: vi.fn() };
		sourceDeps().onFrame(frame);
		expect(push.mock.calls).toEqual([["camera", frame]]);
		expect(end).not.toHaveBeenCalled();
		sourceDeps().unpublish();
		expect(end.mock.calls).toEqual([["camera"]]);
	});

	it("the sink shows a link's frames and asks the hub for a keyframe", () => {
		const { session } = started();
		session.sink.show("peer", "frame" as never);
		expect(rec.receiver.show).toHaveBeenCalledWith("peer", "frame");
		session.sink.requestNewGroup("peer");
		expect(client().requestNewGroup).toHaveBeenCalledWith("peer");
		vi.spyOn(direct, "takeHubVideo").mockReturnValue(false);
		expect(receiverDeps().isShown("peer")).toBe(false);
		expect(direct.takeHubVideo).toHaveBeenCalledWith("peer", "camera");
	});
});
