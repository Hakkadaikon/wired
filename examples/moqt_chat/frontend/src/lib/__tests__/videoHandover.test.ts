import { beforeEach, describe, expect, it, vi } from "vitest";
import { useNotificationsStore } from "@/stores/notificationsStore";
import type { MoqtScreenClient } from "../moqtScreenClient";
import type { ScreenChunk } from "../moqtScreenWire";
import {
	CAMERA_LOST_TEXT,
	currentScreenSends,
	dropCapture,
	handOverVideo,
	movedOrigin,
	publishCapture,
	reattachCapture,
	SCREEN_LOST_TEXT,
	shareCapture,
} from "../videoHandover";

const capture = () => ({ requestKeyframe: vi.fn(), stop: vi.fn() });
const texts = () =>
	useNotificationsStore.getState().notifications.map((n) => n.text);

beforeEach(() => {
	useNotificationsStore.setState({ notifications: [] });
});

describe("reattachCapture", () => {
	it("no running capture: nothing to publish", async () => {
		const publish = vi.fn(async () => {});
		expect(await reattachCapture(null, publish, SCREEN_LOST_TEXT)).toBe(false);
		expect(publish).not.toHaveBeenCalled();
	});

	it("keeps the capture, re-publishes on the new session, then forces a keyframe", async () => {
		const c = capture();
		const order: string[] = [];
		const publish = vi.fn(async () => {
			order.push("publish");
		});
		c.requestKeyframe.mockImplementation(() => order.push("keyframe"));
		expect(await reattachCapture(c, publish, SCREEN_LOST_TEXT)).toBe(true);
		expect(order).toEqual(["publish", "keyframe"]);
		expect(c.stop).not.toHaveBeenCalled();
		expect(texts()).toEqual([]);
	});

	it("a publish that fails stops the capture and says so", async () => {
		const c = capture();
		const publish = vi.fn(async () => {
			throw new Error("not connected");
		});
		expect(await reattachCapture(c, publish, CAMERA_LOST_TEXT)).toBe(false);
		expect(c.stop).toHaveBeenCalledTimes(1);
		expect(c.requestKeyframe).not.toHaveBeenCalled();
		expect(useNotificationsStore.getState().notifications).toMatchObject([
			{ level: "warning", text: CAMERA_LOST_TEXT },
		]);
	});
});

describe("reattachCapture on a stale or stopped capture", () => {
	it("a newer session (or Leave) took over meanwhile: a failed publish drops nothing", async () => {
		const c = capture();
		let live = true;
		const publish = vi.fn(async () => {
			live = false; // the newer connect's teardown closed this client
			throw new Error("closed");
		});
		expect(
			await reattachCapture(c, publish, SCREEN_LOST_TEXT, () => live),
		).toBe(false);
		expect(c.stop).not.toHaveBeenCalled();
		expect(texts()).toEqual([]);
	});

	it("a publish that succeeds after the session went stale: no keyframe, not back", async () => {
		const c = capture();
		let live = true;
		const publish = vi.fn(async () => {
			live = false;
		});
		expect(
			await reattachCapture(c, publish, SCREEN_LOST_TEXT, () => live),
		).toBe(false);
		expect(c.requestKeyframe).not.toHaveBeenCalled();
		expect(c.stop).not.toHaveBeenCalled();
	});

	it("the user ended the capture during the gap: the normal stop, no publish, no warning", async () => {
		const c = { ...capture(), stopped: true };
		const publish = vi.fn(async () => {});
		expect(await reattachCapture(c, publish, SCREEN_LOST_TEXT)).toBe(false);
		expect(publish).not.toHaveBeenCalled();
		expect(c.stop).toHaveBeenCalledTimes(1);
		expect(texts()).toEqual([]);
	});
});

describe("publishCapture", () => {
	it("publishes, then forces a keyframe (chunks before the PUBLISH were dropped)", async () => {
		const c = capture();
		await publishCapture(c, async () => {});
		expect(c.requestKeyframe).toHaveBeenCalledTimes(1);
		expect(c.stop).not.toHaveBeenCalled();
	});

	it("a refused PUBLISH stops the fresh capture and rethrows", async () => {
		const c = capture();
		await expect(
			publishCapture(c, async () => {
				throw new Error("the hub refused the video track");
			}),
		).rejects.toThrow("refused");
		expect(c.stop).toHaveBeenCalledTimes(1);
		expect(c.requestKeyframe).not.toHaveBeenCalled();
	});
});

describe("movedOrigin", () => {
	it.each([
		["https://a.example:4433/", "https://a.example:4433/other", false],
		["https://a.example:4433/", "https://b.example:4433/", true],
		["https://a.example:4433/", "https://a.example:4434/", true],
		["https://a.example:4433/", "not a url", true],
	])("%s -> %s moved: %s", (from, to, moved) => {
		expect(movedOrigin(from, to)).toBe(moved);
	});
});

describe("dropCapture", () => {
	it("a capture the user already ended stops quietly", () => {
		const c = { ...capture(), stopped: true };
		dropCapture(c, SCREEN_LOST_TEXT);
		expect(c.stop).toHaveBeenCalledTimes(1);
		expect(texts()).toEqual([]);
	});

	it("stops a running capture with a warning", () => {
		const c = capture();
		dropCapture(c, SCREEN_LOST_TEXT);
		expect(c.stop).toHaveBeenCalledTimes(1);
		expect(useNotificationsStore.getState().notifications).toMatchObject([
			{ level: "warning", text: SCREEN_LOST_TEXT },
		]);
	});

	it("nothing running: no warning", () => {
		dropCapture(null, SCREEN_LOST_TEXT);
		expect(texts()).toEqual([]);
	});
});

describe("shareCapture", () => {
	it("a running pipeline whose stop is the full Stop sharing", () => {
		const pipeline = capture();
		const stop = vi.fn();
		const c = shareCapture(pipeline, stop);
		c?.requestKeyframe();
		c?.stop();
		expect(pipeline.requestKeyframe).toHaveBeenCalledTimes(1);
		expect(stop).toHaveBeenCalledTimes(1);
		expect(pipeline.stop).not.toHaveBeenCalled();
		expect(shareCapture(null, stop)).toBeNull();
	});

	it("reads the pipeline's stopped flag live (its track ended)", () => {
		const pipeline = { ...capture(), stopped: false };
		const c = shareCapture(pipeline, vi.fn());
		expect(c?.stopped).toBe(false);
		pipeline.stopped = true;
		expect(c?.stopped).toBe(true);
	});
});

describe("currentScreenSends", () => {
	const fakeScreen = () =>
		({
			sendVideoFrame: vi.fn(async () => {}),
			allocateGroup: vi.fn(() => 7n),
			loPublished: true,
		}) as unknown as MoqtScreenClient & {
			sendVideoFrame: ReturnType<typeof vi.fn>;
		};
	const chunk = { seq: 0 } as ScreenChunk;

	it("retargets: every send goes to the client current at that moment", () => {
		const a = fakeScreen();
		const b = fakeScreen();
		let current: MoqtScreenClient | null = a;
		const deps = currentScreenSends(() => current, true);
		deps.sendVideoFrame([chunk], 1n);
		current = null; // between sessions: dropped
		expect(deps.sendVideoFrame([chunk])).toBeUndefined();
		expect(deps.allocateGroup?.()).toBe(0n);
		expect(deps.loActive?.()).toBe(false);
		current = b;
		deps.sendLoVideoFrame?.([chunk], 2n);
		expect(a.sendVideoFrame.mock.calls).toEqual([[[chunk], { group: 1n }]]);
		expect(b.sendVideoFrame.mock.calls).toEqual([
			[[chunk], { group: 2n, variant: "lo" }],
		]);
		expect(deps.allocateGroup?.()).toBe(7n);
		expect(deps.loActive?.()).toBe(true);
	});

	it("without variants: hi only, the transport's own Groups", () => {
		const deps = currentScreenSends(() => fakeScreen(), false);
		expect(deps.sendLoVideoFrame).toBeUndefined();
		expect(deps.allocateGroup).toBeUndefined();
		expect(deps.loActive).toBeUndefined();
	});
});

describe("handOverVideo", () => {
	it("screen back on the new session (its own tile again), then the camera", async () => {
		const screen = capture();
		const onScreenBack = vi.fn();
		const camera = { reattach: vi.fn(async () => {}) };
		await handOverVideo({
			screen,
			publishScreen: async () => {},
			onScreenBack,
			camera,
		});
		expect(onScreenBack).toHaveBeenCalledTimes(1);
		expect(screen.requestKeyframe).toHaveBeenCalledTimes(1);
		expect(camera.reattach).toHaveBeenCalledTimes(1);
	});

	it("a screen that could not come back still lets the camera try", async () => {
		const onScreenBack = vi.fn();
		const camera = { reattach: vi.fn(async () => {}) };
		await handOverVideo({
			screen: capture(),
			publishScreen: async () => {
				throw new Error("refused");
			},
			onScreenBack,
			camera,
		});
		expect(onScreenBack).not.toHaveBeenCalled();
		expect(camera.reattach).toHaveBeenCalledTimes(1);
		expect(texts()).toEqual([SCREEN_LOST_TEXT]);
	});

	it("stale (a newer connect, or Leave): no own tile, no camera re-publish", async () => {
		const onScreenBack = vi.fn();
		const camera = { reattach: vi.fn(async () => {}) };
		let live = true;
		await handOverVideo({
			screen: capture(),
			publishScreen: async () => {
				live = false;
			},
			onScreenBack,
			camera,
			live: () => live,
		});
		expect(onScreenBack).not.toHaveBeenCalled();
		expect(camera.reattach).not.toHaveBeenCalled();
	});

	it("passes its liveness to the camera", async () => {
		const camera = { reattach: vi.fn(async () => {}) };
		const live = () => true;
		await handOverVideo({
			screen: null,
			publishScreen: async () => {},
			onScreenBack: vi.fn(),
			camera,
			live,
		});
		expect(camera.reattach).toHaveBeenCalledWith(live);
	});

	it("no screen and no camera session: nothing happens", async () => {
		const publishScreen = vi.fn(async () => {});
		await handOverVideo({
			screen: null,
			publishScreen,
			onScreenBack: vi.fn(),
			camera: null,
		});
		expect(publishScreen).not.toHaveBeenCalled();
	});
});
