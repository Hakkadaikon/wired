// The participant list's two signs of a peer's voice, polled while in a call:
// how good it is and whether the peer speaks. The hub's voice fills the
// quality window (voiceQuality.ts); while the direct link's is played, its
// level and counts take that one's place.

import { type QualityWindow, qualityLevel } from "@/lib/voiceQuality";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { direct } from "./directSession";

// Whoever was heard from the hub, or has ever been on a direct link: one
// whose browser sends the hub no voice is heard there alone.
function voices(hub: Iterable<string>): Set<string> {
	const { peerPath } = useMoqtChatStore.getState();
	const linked = Object.keys(peerPath).filter((id) => peerPath[id].audio);
	return new Set([...hub, ...linked]);
}

export function pollQuality(w: QualityWindow, hub: Iterable<string>): void {
	const { setVoiceQuality } = useMoqtChatStore.getState();
	for (const id of voices(hub)) {
		const ofHub = qualityLevel(w.snapshot(id));
		setVoiceQuality(id, direct.voiceOf(id) ?? ofHub);
	}
}

export function pollSpeaking(w: QualityWindow, hub: Iterable<string>): void {
	const { setSpeaking } = useMoqtChatStore.getState();
	for (const id of voices(hub)) {
		const level = direct.level(id);
		if (level !== undefined) w.onLevel(id, level);
		setSpeaking(id, w.snapshotSpeaking(id));
	}
}
