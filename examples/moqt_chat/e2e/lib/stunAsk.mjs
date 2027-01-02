// A STUN client small enough to count answers with (RFC 8489 5, 14.2).

import { randomBytes } from "node:crypto";
import dgram from "node:dgram";

const COOKIE = 0x2112a442;
const SUCCESS = 0x0101;
const XOR_MAPPED_ADDRESS = 0x0020;

/** A Binding request without attributes, 20 octets. */
export function bindingRequest() {
	const b = Buffer.alloc(20);
	b.writeUInt16BE(0x0001, 0);
	b.writeUInt32BE(COOKIE, 4);
	randomBytes(12).copy(b, 8);
	return b;
}

/** "address:port" of a success response whose first attribute is an IPv4
 * XOR-MAPPED-ADDRESS, else null. */
export function mappedAddress(b) {
	if (b.length < 32 || b.readUInt16BE(0) !== SUCCESS) return null;
	if (b.readUInt16BE(20) !== XOR_MAPPED_ADDRESS || b[25] !== 1) return null;
	const ip = (b.readUInt32BE(28) ^ COOKIE) >>> 0;
	const port = b.readUInt16BE(26) ^ (COOKIE >>> 16);
	return `${[24, 16, 8, 0].map((s) => (ip >>> s) & 255).join(".")}:${port}`;
}

/** Sends datagrams to the server evenly over `ms` and listens 500 ms longer.
 * @returns {{sent: number, answers: number, longest: number, from: string[],
 *   mapped: string[], own: number}} */
export async function askStun({ address, port, perSecond, ms, make }) {
	const s = dgram.createSocket("udp4");
	const from = new Set();
	const mapped = new Set();
	const r = { sent: 0, answers: 0, longest: 0 };
	s.on("message", (b, a) => {
		r.answers++;
		r.longest = Math.max(r.longest, b.length);
		from.add(`${a.address}:${a.port}`);
		mapped.add(mappedAddress(b));
	});
	await new Promise((ok) => s.bind(0, ok));
	const t0 = Date.now();
	const want = (perSecond * ms) / 1000;
	while (r.sent < want) {
		const due = Math.min(want, (perSecond * (Date.now() - t0)) / 1000);
		for (; r.sent < due; r.sent++) s.send(make(), port, address);
		await new Promise((ok) => setTimeout(ok, 5));
	}
	await new Promise((ok) => setTimeout(ok, 500));
	const own = s.address().port;
	s.close();
	return { ...r, own, from: [...from], mapped: [...mapped] };
}
