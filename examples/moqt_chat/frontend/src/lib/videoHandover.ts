// The local video capture across a session swap the user did not ask for
// (automatic rejoin, GOAWAY, id-taken retry, manual Rejoin -- every
// connect() but Leave). getDisplayMedia needs a user gesture, so a stopped
// share cannot be restarted for the user: the capture and its encoder keep
// running, their sends go to whichever client is current, and once the new
// session is up the track is PUBLISHed there and the next frame is a
// keyframe, so viewers can decode from it. When no session will take the
// capture, it stops and the user is told (rejoin-video-debug-report.md, B).
//
// `live`: whether the session doing the handover is still the current one.
// A newer connect() or Leave makes it stale; a stale handover touches
// nothing -- the newer session (or Leave) owns the capture now.

import { notify } from "@/stores/notificationsStore";
import type { MoqtScreenClient } from "./moqtScreenClient";
import type { ScreenChunk } from "./moqtScreenWire";

/** A running capture: the screen-share pipeline or the camera source.
 * `stopped`: the user already ended it (the browser's own Stop sharing). */
export type Capture = {
	requestKeyframe(): void;
	stop(): void;
	readonly stopped?: boolean;
};

export const SCREEN_LOST_TEXT =
	"Screen sharing stopped: the connection was lost";
export const CAMERA_LOST_TEXT = "Camera stopped: the connection was lost";
export const SCREEN_MOVED_TEXT =
	"Screen sharing stopped: the server moved the session";

const always = () => true;

/** No session will take `capture`: stop it, never silently -- unless the
 * user ended it already (then it is the normal stopped state). */
export function dropCapture(capture: Capture | null, lost: string): void {
	if (!capture) return;
	const quiet = capture.stopped;
	capture.stop();
	if (!quiet) notify("warning", lost);
}

/** Puts a running capture on the new session: PUBLISH, then a keyframe.
 * A refused PUBLISH drops it. True when it is back on the air. */
export async function reattachCapture(
	capture: Capture | null,
	publish: () => Promise<void>,
	lost: string,
	live: () => boolean = always,
): Promise<boolean> {
	if (!capture) return false;
	if (capture.stopped) {
		capture.stop(); // ended during the gap: the normal stopped state
		return false;
	}
	try {
		await publish();
	} catch {
		if (live()) dropCapture(capture, lost);
		return false;
	}
	if (!live()) return false;
	capture.requestKeyframe();
	return true;
}

/** A fresh capture's first PUBLISH: the frames encoded before it were
 * dropped (sendVideoFrame), so the next frame is a keyframe; a refused
 * PUBLISH stops the capture and rethrows. */
export async function publishCapture(
	capture: Capture,
	publish: () => Promise<void>,
): Promise<void> {
	try {
		await publish();
	} catch (err) {
		capture.stop();
		throw err;
	}
	capture.requestKeyframe();
}

/** The running share pipeline as a Capture whose stop is the full Stop
 * sharing (`stop`: store state and the own tile too). */
export function shareCapture(
	pipeline: Capture | null,
	stop: () => void,
): Capture | null {
	return (
		pipeline && {
			requestKeyframe: () => pipeline.requestKeyframe(),
			stop,
			get stopped() {
				return pipeline.stopped;
			},
		}
	);
}

/** Whether a GOAWAY's New Session URI leaves the current origin (an
 * unparsable one counts as leaving): the screen must not follow it. */
export function movedOrigin(from: string, to: string): boolean {
	try {
		return new URL(from).origin !== new URL(to).origin;
	} catch {
		return true;
	}
}

/** The share pipeline's send deps, bound to whichever screen client is
 * current at each call -- none between two sessions: the frame is dropped.
 * With `variants` (track switching) also the lo variant, its Groups drawn
 * from the client's one counter so both align, and only once the lo
 * PUBLISH was accepted. */
export function currentScreenSends(
	current: () => MoqtScreenClient | null,
	variants: boolean,
) {
	return {
		sendVideoFrame: (chunks: ScreenChunk[], group?: bigint) =>
			current()?.sendVideoFrame(chunks, { group }),
		...(variants
			? {
					sendLoVideoFrame: (chunks: ScreenChunk[], group: bigint) =>
						current()?.sendVideoFrame(chunks, { group, variant: "lo" }),
					allocateGroup: () => current()?.allocateGroup() ?? 0n,
					loActive: () => current()?.loPublished ?? false,
				}
			: {}),
	};
}

/** The screen share (`onScreenBack`: its own tile again) and the camera on
 * the new session, each on its own, while `live`. */
export async function handOverVideo(v: {
	screen: Capture | null;
	publishScreen: () => Promise<void>;
	onScreenBack: () => void;
	camera: { reattach(live: () => boolean): Promise<void> } | null;
	live?: () => boolean;
}): Promise<void> {
	const live = v.live ?? always;
	if (await reattachCapture(v.screen, v.publishScreen, SCREEN_LOST_TEXT, live))
		v.onScreenBack();
	if (live()) await v.camera?.reattach(live);
}
