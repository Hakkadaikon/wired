// How many 20 ms drain ticks a timer fire owes. Timers fire late (a chained
// 20 ms timeout runs every ~21-25 ms, a hidden window's every 1 s), so one
// pull per fire falls behind the 50 frames/s arrival; pulling once per
// elapsed interval keeps pace. The remainder carries to the next fire.
export function createDrainClock(
	intervalMs: number,
	maxTicks: number,
): { ticksDue(nowMs: number): number } {
	let last: number | null = null;
	return {
		ticksDue(nowMs) {
			if (last === null) {
				last = nowMs;
				return 1;
			}
			const due = Math.floor((nowMs - last) / intervalMs);
			if (due > maxTicks) {
				// A long stall: catch up at most maxTicks, then restart from now.
				last = nowMs;
				return maxTicks;
			}
			last += due * intervalMs;
			return due;
		},
	};
}
