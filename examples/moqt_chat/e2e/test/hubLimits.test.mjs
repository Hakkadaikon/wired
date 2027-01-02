// Reading what the hub used (hubLimits.mjs).

import assert from "node:assert/strict";
import test from "node:test";
import {
	cpuMsOf,
	hubCpuMs,
	hubMemory,
	mibOf,
	writableOf,
} from "../lib/hubLimits.mjs";

test("cpuMsOf: user and system time, whatever the name holds", () => {
	const rest = "S 1 2 3 4 5 6 7 8 9 10 150 50 0 0";
	assert.equal(cpuMsOf(`42 (wired_server) ${rest}`), 2000);
	assert.equal(cpuMsOf(`42 (a) b (c d) ${rest}`), 2000);
});

test("mibOf: one line of the status file", () => {
	const s = "Name:\tx\nVmHWM:\t    4096 kB\nVmRSS:\t    2048 kB\n";
	assert.equal(mibOf(s, "VmRSS"), 2);
	assert.equal(mibOf(s, "VmHWM"), 4);
	assert.ok(Number.isNaN(mibOf(s, "VmSwap")));
});

test("a live process has both", () => {
	assert.ok(hubCpuMs(process.pid) > 0);
	const m = hubMemory(process.pid);
	assert.ok(m.rssMiB > 1 && m.peakMiB >= m.rssMiB);
});

test("writableOf: private writable mappings only", () => {
	const maps = [
		"00400000-00500000 r-xp 00000000 08:01 1 /x/wired_server",
		"00600000-00602000 rw-p 00000000 00:00 0 ",
		"7f0000000000-7f0000001000 rw-s 00000000 00:00 0 ",
		"7ffe00000000-7ffe00003000 rw-p 00000000 00:00 0 [stack]",
	].join("\n");
	assert.deepEqual(writableOf(maps), [
		[0x600000, 0x602000],
		[0x7ffe00000000, 0x7ffe00003000],
	]);
});
