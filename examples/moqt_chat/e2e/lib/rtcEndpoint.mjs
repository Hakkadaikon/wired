// Talks to the WebRTC endpoint under test (examples/webrtc_interop): POST
// /rtc over HTTPS, whose self-signed certificate nobody checks here. The
// fingerprint in the answer is what the browser checks. An endpoint on
// AF_XDP has no TCP port, and is asked over HTTP/3 through guide/probe.

import { execFile } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { request } from "node:https";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";

const execFileP = promisify(execFile);

/** What "probe h3req" prints: a status line, headers, a blank line, the
 * body. */
export function parseProbe(text) {
	const end = text.indexOf("\n\n");
	return {
		status: Number(/^status (\d+)$/m.exec(text)?.[1]),
		body: text.slice(end + 2).replace(/\n$/, ""),
	};
}

async function postH3(probe, url, body) {
	const dir = mkdtempSync(path.join(tmpdir(), "rtc-offer-"));
	const file = path.join(dir, "offer.sdp");
	writeFileSync(file, body);
	try {
		const { stdout } = await execFileP(probe, [
			...["h3req", url.host, "POST", url.pathname + url.search],
			...["--body-file", file],
		]);
		return parseProbe(stdout);
	} finally {
		rmSync(dir, { recursive: true });
	}
}

function post(url, body) {
	return new Promise((resolve, reject) => {
		const req = request(
			url,
			{
				method: "POST",
				rejectUnauthorized: false,
				agent: false,
				headers: { "Content-Length": Buffer.byteLength(body) },
			},
			(res) => {
				const parts = [];
				res.on("data", (d) => parts.push(d));
				res.on("end", () =>
					resolve({ status: res.statusCode, body: Buffer.concat(parts) }),
				);
			},
		);
		req.once("error", reject);
		req.end(body);
	});
}

/** "a=1 b=2" as {a: 1, b: 2}. */
export const parseCounters = (text) =>
	Object.fromEntries(
		text
			.trim()
			.split(" ")
			.map((kv) => kv.split("="))
			.map(([k, v]) => [k, Number(v)]),
	);

/** The endpoint at an https:// URL without a path. probe is the path of
 * guide/probe's binary when it is to be asked over HTTP/3. */
export function rtcEndpoint(url, probe = "") {
	const send = probe ? (u, b) => postH3(probe, u, b) : post;
	const run = async (query, body = "") => {
		const r = await send(new URL(`/rtc${query}`, url), body);
		if (r.status !== 200) throw new Error(`POST /rtc${query}: ${r.status}`);
		return r.body.toString();
	};
	const answer = async (query, offer) => {
		const text = await run(query, offer);
		const nl = text.indexOf("\n");
		return { peer: Number(text.slice(0, nl)), sdp: text.slice(nl + 1) };
	};
	return {
		offer: (sdp) => answer("", sdp),
		reoffer: (peer, sdp) => answer(`?reoffer=${peer}`, sdp),
		close: (peer) => run(`?close=${peer}`),
		counters: async () => parseCounters(await run("?stats")),
	};
}

/** The candidates of an answer: [{address, port}]. */
export const candidatesOf = (sdp) => [
	...new Map(
		[...sdp.matchAll(/^a=candidate:\S+ 1 udp \d+ (\S+) (\d+) typ host/gim)].map(
			(m) => [`${m[1]} ${m[2]}`, { address: m[1], port: Number(m[2]) }],
		),
	).values(),
];

/** The ICE credentials of a description (RFC 8839 5.4): {ufrag, pwd}. */
export const credentialsOf = (sdp) => ({
	ufrag: /^a=ice-ufrag:(\S+)/m.exec(sdp)?.[1],
	pwd: /^a=ice-pwd:(\S+)/m.exec(sdp)?.[1],
});

/** Whether `after` restarts ICE: both credentials are there and new
 * (RFC 8445 9). */
export function restartsIce(before, after) {
	const [a, b] = [credentialsOf(before), credentialsOf(after)];
	return Boolean(b.ufrag && b.pwd && a.ufrag !== b.ufrag && a.pwd !== b.pwd);
}

/** The answer with only the candidates in `to` ({address, port}), the first
 * of which the browser prefers. */
export function withCandidates(sdp, to) {
	const lines = to.map(
		({ address, port }, i) =>
			`a=candidate:${i + 1} 1 udp ${2130706431 - i * 256} ${address} ${port} typ host\r\n`,
	);
	let first = true;
	return sdp
		.replace(/(?:^a=candidate:[^\r\n]*\r\n)+/gim, () => {
			const all = lines.join("");
			first = false;
			return all;
		})
		.concat(first ? lines.join("") : "");
}
