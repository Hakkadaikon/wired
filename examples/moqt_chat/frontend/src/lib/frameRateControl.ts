// Camera frame rate adaptation (videoSourceController.ts), pure and driven
// by injected time, sampled once per window (~1 s). A frame the encoder /
// send path dropped as backed up, or a background round trip over 0.8 of
// the period, means this machine or uplink cannot carry the rate: step
// down at once. Step up only after a quiet stretch whose round trip fits
// half the next step's period. Uplink congestion is bitrateControl's job,
// not this one's (tasks/moqt-chat-camera-fps-plan.md, plan review B1).

const STEPS = [5, 10, 15, 30];
/** The step a source starts at (and asks the camera for). */
export const FPS_START = 10;
/** After a step down: the drops already in flight do not cut again. */
export const FPS_HOLD_MS = 2000;
/** Quiet this long (no drop, processing fits) before a step up. */
export const FPS_UP_AFTER_MS = 5000;

export type FpsState = {
	fps: number;
	/** The last step down (the hold). */
	downAt: number;
	/** Start of the current quiet stretch. */
	quietSince: number;
};

/** One window: mean background round trip (0 with no background) and
 * frames the encoder / send path dropped as backed up. */
export type FpsSample = { busyMs: number; dropped: number };

export const fpsInit = (now: number): FpsState => ({
	fps: FPS_START,
	downAt: -Infinity,
	quietSince: now,
});

export function fpsSample(s: FpsState, x: FpsSample, now: number): FpsState {
	const i = STEPS.indexOf(s.fps);
	if (x.dropped > 0 || x.busyMs > 800 / s.fps) {
		const down = i > 0 && now - s.downAt >= FPS_HOLD_MS;
		return down
			? { fps: STEPS[i - 1], downAt: now, quietSince: now }
			: { ...s, quietSince: now };
	}
	const next = STEPS[i + 1];
	if (next === undefined || x.busyMs >= 500 / next)
		return { ...s, quietSince: now };
	if (now - s.quietSince < FPS_UP_AFTER_MS) return s;
	return { fps: next, downAt: s.downAt, quietSince: now };
}
