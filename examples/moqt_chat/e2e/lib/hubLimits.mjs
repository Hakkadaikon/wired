// CPU and memory of the hub process: what it used, and limits like those of
// a small hosted machine, set through the cgroup of the process (v1 or v2,
// Linux, root).

import {
	closeSync,
	existsSync,
	mkdirSync,
	openSync,
	readFileSync,
	readSync,
	rmdirSync,
	writeFileSync,
	writeSync,
} from "node:fs";
import path from "node:path";

const ROOT = "/sys/fs/cgroup";
const TICKS_PER_S = 100; // USER_HZ, the same on every Linux

/** CPU time a process used, in milliseconds, from /proc/<pid>/stat. */
export function cpuMsOf(stat) {
	// The command name, in parentheses, may hold spaces; utime and stime are
	// the 12th and 13th field after it.
	const f = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
	return ((Number(f[11]) + Number(f[12])) * 1000) / TICKS_PER_S;
}

/** One value of /proc/<pid>/status in MiB, e.g. VmRSS. */
export const mibOf = (status, name) =>
	Number(new RegExp(`^${name}:\\s+(\\d+) kB`, "m").exec(status)?.[1]) / 1024;

export const hubCpuMs = (pid) =>
	cpuMsOf(readFileSync(`/proc/${pid}/stat`, "utf8"));

/** Resident memory now and at most, in MiB. */
export function hubMemory(pid) {
	const s = readFileSync(`/proc/${pid}/status`, "utf8");
	return { rssMiB: mibOf(s, "VmRSS"), peakMiB: mibOf(s, "VmHWM") };
}

/** [start, end) of the writable private mappings in /proc/<pid>/maps. */
export const writableOf = (maps) =>
	[...maps.matchAll(/^([0-9a-f]+)-([0-9a-f]+) rw-p /gm)].map((m) => [
		Number.parseInt(m[1], 16),
		Number.parseInt(m[2], 16),
	]);

/** Makes every page of the hub's tables resident, as if all were in use:
 * stops the process, writes one byte of each page back as it is, and lets
 * it go on. */
export function touchAll(pid) {
	const ranges = writableOf(readFileSync(`/proc/${pid}/maps`, "utf8"));
	const byte = Buffer.alloc(1);
	process.kill(pid, "SIGSTOP");
	const fd = openSync(`/proc/${pid}/mem`, "r+");
	try {
		for (const [from, to] of ranges)
			for (let at = from; at < to; at += 4096) {
				readSync(fd, byte, 0, 1, at);
				writeSync(fd, byte, 0, 1, at);
			}
	} finally {
		closeSync(fd);
		process.kill(pid, "SIGCONT");
	}
}

// Where each kind of limit is written. Quota and period are in microseconds.
const V1 = {
	dirs: ["cpu", "memory"],
	cpu: (dir, quota, period) => {
		writeFileSync(path.join(dir.cpu, "cpu.cfs_period_us"), String(period));
		writeFileSync(path.join(dir.cpu, "cpu.cfs_quota_us"), String(quota));
	},
	memory: ["memory", "memory.limit_in_bytes"],
};
const V2 = {
	dirs: [""],
	cpu: (dir, quota, period) =>
		writeFileSync(
			path.join(dir[""], "cpu.max"),
			`${quota < 0 ? "max" : quota} ${period}`,
		),
	memory: ["", "memory.max"],
};

/** Puts the process under a memory limit and returns {setCpu}.
 * setCpu(ms, periodMs) lets it run ms of every periodMs; null lifts that. */
export function limitHub(pid, memoryMiB) {
	const v = existsSync(path.join(ROOT, "cgroup.controllers")) ? V2 : V1;
	const dir = Object.fromEntries(
		v.dirs.map((d) => [d, path.join(ROOT, d, `wired-hub-${pid}`)]),
	);
	for (const d of Object.values(dir)) {
		mkdirSync(d);
		writeFileSync(path.join(d, "cgroup.procs"), String(pid));
	}
	// The hub is gone by then, and with it the last process of the group.
	process.on("exit", () => {
		for (const d of Object.values(dir)) rmdirSync(d);
	});
	const [where, file] = v.memory;
	writeFileSync(path.join(dir[where], file), String(memoryMiB * 1048576));
	return {
		setCpu: (ms, periodMs) =>
			v.cpu(dir, ms === null ? -1 : ms * 1000, periodMs * 1000),
	};
}
