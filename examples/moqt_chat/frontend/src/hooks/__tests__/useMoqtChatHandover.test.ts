// The session-level half of keeping the local capture across a rejoin
// (lib/videoHandover.ts): teardownSession's keepCapture and the auto-rejoin
// giving up. Its own file: useMoqtChat.test.ts is at its Halstead cap.
import { afterEach, describe, expect, it, vi } from "vitest";
import { direct } from "../directSession";
import {
	authSession,
	captureThenPublishScreen,
	handleGoaway,
	handleSessionStatus,
	OWN_SCREEN_KEY,
	type ReconnectRefs,
	type SessionRefs,
	teardownSession,
} from "../useMoqtChat";

function fakeSessionRefs(): SessionRefs {
	const close = () => ({ close: vi.fn() });
	return {
		drainTimer: { current: null },
		qualityTimer: { current: null },
		speakingTimer: { current: null },
		previousVoiceTap: { current: undefined },
		mic: { current: { stop: vi.fn() } },
		voice: { current: close() },
		receivePipeline: { current: {} },
		knownSenders: { current: new Set() },
		screenShare: { current: { stop: vi.fn() } },
		screen: { current: close() },
		screenReceive: { current: {} },
		screenStall: { current: new Map() },
		camera: { current: { leave: vi.fn() } },
		client: { current: close() },
		unregisterLifecycle: { current: null },
		stopNicknameSync: { current: null },
		audioCtx: { current: null },
	};
}

const fakeStore = () => ({
	setScreenSharing: vi.fn(),
	setScreenShareError: vi.fn(),
	setScreenTileStalled: vi.fn(),
	clearCameraTiles: vi.fn(),
});

describe("teardownSession keepCapture", () => {
	it("every connect() but Leave: the share and the camera outlive the session", () => {
		const refs = fakeSessionRefs();
		const share = refs.screenShare.current;
		const camera = refs.camera.current;
		const store = fakeStore();

		teardownSession(refs, store, true);

		expect(share?.stop).not.toHaveBeenCalled();
		expect(refs.screenShare.current).toBe(share);
		expect(store.setScreenSharing).not.toHaveBeenCalled();
		expect(camera?.leave).not.toHaveBeenCalled();
		expect(refs.camera.current).toBe(camera);
		// The session itself still goes.
		expect(refs.screen.current).toBeNull();
		expect(refs.client.current).toBeNull();
		expect(store.clearCameraTiles).toHaveBeenCalled();
	});

	it("keepCapture keeps the own-share stall detector (a capture ended in the gap still auto-stops)", () => {
		const refs = fakeSessionRefs();
		const own = {};
		refs.screenStall.current = new Map<string, unknown>([
			[OWN_SCREEN_KEY, own],
			["peerA", {}],
		]);
		const store = fakeStore();
		teardownSession(refs, store, true);
		expect([...refs.screenStall.current]).toEqual([[OWN_SCREEN_KEY, own]]);
		expect(store.setScreenTileStalled.mock.calls).toEqual([["peerA", false]]);
	});

	it.each([false, true])(
		"ends the direct links before the session (capture kept: %s)",
		(keep) => {
			const refs = fakeSessionRefs();
			const close = refs.client.current?.close;
			const stop = vi.spyOn(direct, "stop").mockImplementation(() => {
				expect(close).not.toHaveBeenCalled(); // bye needs it
			});
			teardownSession(refs, fakeStore(), keep);
			expect(stop.mock.calls).toEqual([[keep]]);
			stop.mockRestore();
		},
	);

	it("Leave (the default) still stops both", () => {
		const refs = fakeSessionRefs();
		const share = refs.screenShare.current;
		const camera = refs.camera.current;
		const store = fakeStore();
		teardownSession(refs, store);
		expect(share?.stop).toHaveBeenCalledTimes(1);
		expect(camera?.leave).toHaveBeenCalledTimes(1);
		expect(store.setScreenSharing).toHaveBeenCalledWith(false);
	});
});

describe("handleGoaway to another origin", () => {
	const args = { url: "https://hub.example:4433/" };

	it("a New Session URI on another origin stops the share first, then reconnects", () => {
		const order: string[] = [];
		handleGoaway(
			args,
			"https://elsewhere.example:4433/",
			(u) => order.push(`reconnect ${u}`),
			() => order.push("moved"),
		);
		expect(order).toEqual([
			"moved",
			"reconnect https://elsewhere.example:4433/",
		]);
	});

	it.each([
		["the same origin", "https://hub.example:4433/next"],
		["no New Session URI", ""],
	])("%s keeps the share", (_, uri) => {
		const moved = vi.fn();
		const reconnect = vi.fn();
		handleGoaway(args, uri, reconnect, moved);
		expect(moved).not.toHaveBeenCalled();
		expect(reconnect).toHaveBeenCalledTimes(1);
	});
});

describe("captureThenPublishScreen", () => {
	it("hands the started capture to publish (publishCapture stops it on a refusal)", async () => {
		const publish = vi.fn(async () => {});
		await captureThenPublishScreen(async () => "pipeline", publish);
		expect(publish).toHaveBeenCalledWith("pipeline");
	});
});

describe("handleSessionStatus giveUp", () => {
	afterEach(() => vi.useRealTimers());
	const freshRefs = (): ReconnectRefs => ({
		timer: { current: null },
		attempt: { current: 0 },
	});

	it("the back-off exhausted runs giveUp once: the capture has no session to go to", () => {
		vi.useFakeTimers();
		const refs = freshRefs();
		refs.attempt.current = 5;
		const giveUp = vi.fn();
		handleSessionStatus(refs, "disconnected", true, vi.fn(), giveUp);
		expect(giveUp).toHaveBeenCalledTimes(1);
		handleSessionStatus(refs, "connected", true, vi.fn(), giveUp);
		expect(giveUp).toHaveBeenCalledTimes(1);
	});

	it("a timer that finds the rejoin barred (failed signing) gives up instead", async () => {
		vi.useFakeTimers();
		const reconnect = vi.fn();
		const giveUp = vi.fn();
		await expect(
			authSession(() => Promise.reject(new Error("declined"))),
		).rejects.toThrow("declined");
		handleSessionStatus(freshRefs(), "disconnected", true, reconnect, giveUp);
		expect(giveUp).not.toHaveBeenCalled();
		vi.advanceTimersByTime(1000);
		expect(reconnect).not.toHaveBeenCalled();
		expect(giveUp).toHaveBeenCalledTimes(1);
		await authSession(async () => 7); // leave the signing state clean
	});

	it("a rejoin that will come does not give up", () => {
		vi.useFakeTimers();
		const reconnect = vi.fn();
		const giveUp = vi.fn();
		handleSessionStatus(freshRefs(), "disconnected", true, reconnect, giveUp);
		vi.advanceTimersByTime(1000);
		expect(reconnect).toHaveBeenCalledTimes(1);
		expect(giveUp).not.toHaveBeenCalled();
	});
});
