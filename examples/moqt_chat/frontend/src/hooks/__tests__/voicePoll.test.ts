import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { createQualityWindow } from "@/lib/voiceQuality";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { direct } from "../directSession";
import { pollQuality, pollSpeaking } from "../voicePoll";

const store = useMoqtChatStore;
beforeEach(() => store.setState(store.getInitialState()));
afterEach(() => vi.restoreAllMocks());

it("a peer the hub never brought is seen speaking over its direct link", () => {
	store.getState().setPeerPath("user2", "audio", "direct");
	const level = vi.spyOn(direct, "level").mockReturnValue(50);
	const w = createQualityWindow();
	pollSpeaking(w, []);
	expect(store.getState().speaking).toEqual({ user2: true });
	// The link is gone, and the hub brings nothing: no light stays on.
	store.getState().setPeerPath("user2", "audio", "hub");
	level.mockReturnValue(undefined);
	pollSpeaking(w, []);
	expect(store.getState().speaking).toEqual({ user2: false });
});

it("a peer with only its video direct is the hub's to report", () => {
	store.getState().setPeerPath("user2", "camera", "direct");
	pollSpeaking(createQualityWindow(), []);
	expect(store.getState().speaking).toEqual({});
});

it("the quality is the direct link's while its voice is played, else the hub's", () => {
	store.getState().setPeerPath("user2", "audio", "direct");
	const voiceOf = vi.spyOn(direct, "voiceOf").mockReturnValue("degraded");
	const w = createQualityWindow();
	w.onFrame("user2");
	pollQuality(w, ["user2"]);
	expect(store.getState().voiceQuality).toEqual({ user2: "degraded" });
	voiceOf.mockReturnValue(undefined);
	w.onFrame("user2");
	pollQuality(w, ["user2"]);
	expect(store.getState().voiceQuality).toEqual({ user2: "good" });
});
