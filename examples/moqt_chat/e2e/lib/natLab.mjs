// Homes behind their own NAT, on one machine: per home a network namespace
// for the browser and one for its router, which masquerades to a shared
// "outside" bridge the hub listens on. Needs root and iproute2/iptables.
//
//   client  192.168.7N.2 -- .1 router 198.51.100.1N -- 198.51.100.1 hub
//
// A router drops what it did not ask for, as home routers do, so two homes
// reach each other only through addresses both learned and tried. The names
// carry this process's id: runs do not touch each other's namespaces.

import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { resolveChromeLaunch } from "./chromeLaunch.mjs";

/** The hub's address on the outside (TEST-NET-2, RFC 5737). */
export const OUTSIDE_IP = "198.51.100.1";

const run = (cmd) => execFileSync("sh", ["-ec", cmd], { stdio: "pipe" });

const homeUp = ({ client, router, lan, outside, bridge, id }) => `
ip netns add ${client}
ip netns add ${router}
ip link add w${id} type veth peer name wan netns ${router}
ip link set w${id} master ${bridge} up
ip -n ${router} link add lan type veth peer name eth0 netns ${client}
ip -n ${router} addr add ${outside}/24 dev wan
ip -n ${router} addr add ${lan}.1/24 dev lan
ip -n ${router} link set wan up
ip -n ${router} link set lan up
ip netns exec ${router} sysctl -qw net.ipv4.ip_forward=1
ip netns exec ${router} iptables -t nat -A POSTROUTING -o wan -j MASQUERADE
ip netns exec ${router} iptables -P FORWARD DROP
ip netns exec ${router} iptables -A FORWARD -i lan -j ACCEPT
ip netns exec ${router} iptables -A FORWARD -i wan -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ip netns exec ${router} iptables -A INPUT -i wan -j DROP
ip -n ${client} link set lo up
ip -n ${client} addr add ${lan}.2/24 dev eth0
ip -n ${client} link set eth0 up
ip -n ${client} route add default via ${lan}.1`;

/** Brings up `count` homes. Each has `outside` (its router's address),
 * `launch` (options of puppeteer.launch() for a browser in it) and
 * `pages(dir, port)`, which serves the frontend at the home's own localhost:
 * browsers take that for a secure origin. */
export function startNatLab(count) {
	const tag = String(process.pid % 100000);
	const bridge = `nb${tag}`;
	const scripts = mkdtempSync(path.join(os.tmpdir(), "natlab-"));
	const children = [];
	const homes = Array.from({ length: count }, (_, i) => ({
		id: `${tag}${i}`,
		client: `nc${tag}-${i}`,
		router: `nr${tag}-${i}`,
		lan: `192.168.${71 + i}`,
		outside: `198.51.100.${11 + i}`,
		bridge,
	}));
	const stop = () => {
		for (const c of children) c.kill();
		for (const h of homes)
			for (const ns of [h.client, h.router])
				run(`ip netns del ${ns} 2>/dev/null || true`);
		run(`ip link del ${bridge} 2>/dev/null || true`);
		rmSync(scripts, { recursive: true, force: true });
	};
	const home = (h) => {
		const wrapper = path.join(scripts, h.client);
		const { executablePath } = resolveChromeLaunch();
		writeFileSync(
			wrapper,
			`#!/bin/sh\nexec ip netns exec ${h.client} "${executablePath}" "$@"\n`,
			{ mode: 0o755 },
		);
		return {
			outside: h.outside,
			// A pipe: the debugging port would be in the other namespace.
			launch: { executablePath: wrapper, pipe: true },
			pages: (dir, port) =>
				children.push(
					spawn(
						"ip",
						[
							...["netns", "exec", h.client, "python3", "-m", "http.server"],
							...[String(port), "--bind", "127.0.0.1", "--directory", dir],
						],
						{ stdio: "ignore" },
					),
				),
		};
	};
	try {
		run(
			`ip link add ${bridge} type bridge; ip addr add ${OUTSIDE_IP}/24 dev ${bridge}; ip link set ${bridge} up`,
		);
		for (const h of homes) run(homeUp(h));
	} catch (err) {
		stop();
		throw err;
	}
	return { homes: homes.map(home), stop };
}
