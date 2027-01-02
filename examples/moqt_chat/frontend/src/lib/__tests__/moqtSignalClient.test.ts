import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MoqtChatClient } from "../moqtClient";
import {
	MoqtSignalClient,
	SIGNAL_CACHE_MS,
	SIGNAL_QUIET_MS,
	SIGNAL_RESEND_MS,
	SIGNAL_TRIES,
} from "../moqtSignalClient";
import { sendOrderOf } from "../moqtTransport";
import {
	bytesToUtf8,
	concatBytes,
	decodeSubgroupHeader,
	decodeSubgroupObject,
	encodeVarint,
} from "../moqtWire";
import {
	decodeSignal,
	MAX_SIGNAL_BYTES,
	type Signal,
	type SignalBody,
} from "../rtcSignal";
import { signalAlias } from "../trackAlias";

const SDP = "v=0\r\n";
const offer = (gen: number): SignalBody => ({ t: "offer", gen, sdp: SDP });
const path = (camera: "direct" | "hub"): SignalBody => ({
	t: "path",
	audio: "hub",
	camera,
	screen: "hub",
});
const flush = () => vi.advanceTimersByTimeAsync(0);

type Written = { alias: bigint; group: bigint; bytes: Uint8Array; m: Signal };

const parse = (wire: Uint8Array): Omit<Written, "bytes"> => {
	const { header, len } = decodeSubgroupHeader(wire);
	const { object } = decodeSubgroupObject(wire, len, false, 0n, true);
	const m = decodeSignal(object.payload);
	if (!m) throw new Error("not a signal");
	return { alias: header.trackAlias, group: header.groupId, m };
};

// One participant's hub session. What it writes is recorded; deliver() gives
// a uni stream's bytes to a client the way moqtClient.ts does.
function fakeChat(localId: string) {
	const sent: Written[] = [];
	const refused = new Set<string>();
	const subs = new Set<string>();
	const createUnidirectionalStream = vi.fn(async () => {
		const parts: Uint8Array[] = [];
		return {
			getWriter: () => ({
				write: async (b: Uint8Array) => void parts.push(b),
				close: async () => {
					const bytes = concatBytes(parts);
					sent.push({ bytes, ...parse(bytes) });
				},
			}),
		};
	});
	const chat = {
		localId,
		webTransport: { createUnidirectionalStream },
		publishSpareTrack: vi.fn(async () => true),
		publishTrack: vi.fn(async () => true),
		subscribeTrack: vi.fn(async (_name: Uint8Array, label: string) => {
			if (!refused.has(label)) subs.add(label);
			return true;
		}),
		isSubscribed: (label: string) => subs.has(label),
		unsubscribe: vi.fn((label: string) => subs.delete(label)),
		dataStreamEnded: vi.fn(),
		dataStreamFailed: vi.fn(),
	};
	return {
		chat: chat as unknown as MoqtChatClient,
		mock: chat,
		sent,
		refused,
		createUnidirectionalStream,
	};
}

function streamOf(chunks: Uint8Array[]) {
	const cancel = vi.fn(async () => {});
	const queue = [...chunks];
	const reader = {
		read: async () =>
			queue.length > 0
				? { value: queue.shift(), done: false }
				: { value: undefined, done: true },
		cancel,
	} as unknown as ReadableStreamDefaultReader<Uint8Array>;
	return { reader, cancel };
}

function deliver(to: MoqtSignalClient, wire: Uint8Array, chunk = 1e9) {
	const { header, len } = decodeSubgroupHeader(wire);
	const rest = wire.subarray(len);
	const chunks: Uint8Array[] = [];
	for (let i = 0; i < rest.length; i += chunk)
		chunks.push(rest.subarray(i, i + chunk));
	const s = streamOf(chunks.slice(1));
	to.handleIncomingStream(header, chunks[0] ?? new Uint8Array(0), s.reader);
	return s;
}

function end(localId: string) {
	const hub = fakeChat(localId);
	const onSignal = vi.fn();
	const onGiveWay = vi.fn(async () => {});
	const client = new MoqtSignalClient(hub.chat, { onSignal, onGiveWay });
	return { ...hub, onSignal, onGiveWay, client, localId };
}
type End = ReturnType<typeof end>;

// Relays everything both ends write, until they fall silent. `lose` drops a
// message (true) instead.
async function relay(
	a: End,
	b: End,
	lose: (m: Signal, from: string) => boolean = () => false,
) {
	for (let i = 0; i < 20; i++) {
		await flush();
		const batch = [a, b].flatMap((e) =>
			e.sent
				.splice(0)
				.map((w) => ({ w, from: e.localId, to: e === a ? b : a })),
		);
		if (batch.length === 0) return;
		for (const { w, from, to } of batch)
			if (!lose(w.m, from)) deliver(to.client, w.bytes);
	}
	throw new Error("the two ends never fell silent");
}

async function pair() {
	const a = end("user1");
	const b = end("user2");
	await a.client.subscribe("user2");
	await b.client.subscribe("user1");
	return { a, b };
}

async function joined() {
	const p = await pair();
	await relay(p.a, p.b);
	p.a.onSignal.mockClear();
	p.b.onSignal.mockClear();
	return p;
}

// Ticks every 100 ms for `ms`.
async function run(ms: number, ...ends: End[]) {
	for (let t = 0; t < ms; t += 100) {
		await vi.advanceTimersByTimeAsync(100);
		for (const e of ends) e.client.tick(performance.now());
	}
	await flush();
}

beforeEach(() => void vi.useFakeTimers());
afterEach(() => void vi.useRealTimers());

describe("MoqtSignalClient tracks", () => {
	it("publishes one track per other participant", async () => {
		const a = end("user2");
		await a.client.publish();
		expect(
			a.mock.publishSpareTrack.mock.calls.map((c) => {
				const [name, alias] = c as unknown as [Uint8Array, bigint];
				return [bytesToUtf8(name), alias];
			}),
		).toEqual(
			["user1", "user3", "user4"].map((to) => [
				`user2/signal/${to}`,
				signalAlias("user2", to),
			]),
		);
	});

	it("lets the hub keep a signal for seconds only: ids are used again", async () => {
		const a = end("user1");
		await a.client.publish();
		const cached = a.mock.publishSpareTrack.mock.calls.map(
			(c) => (c as unknown[])[2],
		);
		expect(cached).toEqual([10_000n, 10_000n, 10_000n]);
		expect(SIGNAL_CACHE_MS).toBe(10_000n);
	});

	it("a refused PUBLISH does not fail the join", async () => {
		const a = end("user1");
		a.mock.publishSpareTrack.mockRejectedValue(new Error("gone"));
		await expect(a.client.publish()).resolves.toBeUndefined();
	});

	it("passes on that the hub wants their room back", async () => {
		const a = end("user1");
		await a.client.publish();
		const [giveWay] = a.mock.publishSpareTrack.mock.calls.map(
			(c) => (c as unknown[])[3] as () => Promise<void>,
		);
		await giveWay();
		expect(a.onGiveWay).toHaveBeenCalledExactlyOnceWith(a.chat);
	});

	it("does not offer their room where nobody could give it back", async () => {
		const a = end("user1");
		await new MoqtSignalClient(a.chat, { onSignal: vi.fn() }).publish();
		expect(a.mock.publishSpareTrack).not.toHaveBeenCalled();
		const cached = a.mock.publishTrack.mock.calls.map(
			(c) => (c as unknown[])[3],
		);
		expect(cached).toEqual([SIGNAL_CACHE_MS, SIGNAL_CACHE_MS, SIGNAL_CACHE_MS]);
	});

	it("is closed once its last message is out", async () => {
		const { a } = await joined();
		a.sent.splice(0);
		a.client.send("user2", { t: "bye" });
		const closed = a.client.close();
		expect(a.sent).toEqual([]);
		await closed;
		expect(a.sent.map((w) => w.m.body.t)).toEqual(["bye"]);
	});

	it("subscribes live only: no history, so no stale signal from the cache", async () => {
		const a = end("user1");
		await a.client.subscribe("user2");
		expect(a.mock.subscribeTrack).toHaveBeenCalledTimes(1);
		const [name, ...rest] = a.mock.subscribeTrack.mock.calls[0];
		expect(bytesToUtf8(name)).toBe("user2/signal/user1");
		expect(rest).toEqual(["user2/signal"]);
	});

	it("says hello once subscribed, on a stream of its own", async () => {
		const a = end("user1");
		await a.client.subscribe("user2");
		await flush();
		expect(a.sent).toHaveLength(1);
		const [w] = a.sent;
		expect(w.alias).toBe(signalAlias("user1", "user2"));
		expect(w.m).toMatchObject({ to: "", ack: 0, body: { t: "hello" } });
		expect(a.createUnidirectionalStream).toHaveBeenCalledWith(
			sendOrderOf("chat"),
		);
	});

	it("is silent towards a peer whose track is refused, and asks again later", async () => {
		const a = end("user1");
		a.refused.add("user2/signal");
		await a.client.subscribe("user2");
		await run(SIGNAL_QUIET_MS - 1000, a);
		expect(a.sent).toHaveLength(0);
		expect(a.mock.subscribeTrack).toHaveBeenCalledTimes(1);
		a.refused.clear();
		await run(2000, a);
		expect(a.mock.subscribeTrack).toHaveBeenCalledTimes(2);
		expect(a.sent[0].m.body).toEqual({ t: "hello" });
	});

	it("group ids start at the clock and only grow", async () => {
		const { a } = await pair();
		const before = Date.now();
		await run(SIGNAL_RESEND_MS * 2 + 100, a);
		const groups = a.sent.map((w) => w.group);
		expect(groups.length).toBe(3);
		expect(groups[0]).toBeGreaterThanOrEqual(BigInt(before));
		expect(groups.every((g, i) => i === 0 || g > groups[i - 1])).toBe(true);
	});
});

describe("MoqtSignalClient delivery", () => {
	it("each end hears one fresh hello, whoever subscribes first", async () => {
		const { a, b } = await pair();
		await relay(a, b);
		for (const [e, peer] of [
			[a, "user2"],
			[b, "user1"],
		] as const) {
			const fresh = e.onSignal.mock.calls.filter((c) => c[2]);
			expect(fresh).toEqual([[peer, { t: "hello" }, true]]);
		}
	});

	it("finds the peer even when its first hello went nowhere", async () => {
		const a = end("user1");
		await a.client.subscribe("user2");
		await flush();
		a.sent.splice(0); // user2 had not subscribed yet
		const b = end("user2");
		await b.client.subscribe("user1");
		await relay(a, b);
		expect(a.onSignal).toHaveBeenCalledWith("user2", { t: "hello" }, true);
		expect(b.onSignal).toHaveBeenCalledWith("user1", { t: "hello" }, true);
	});

	it("hands messages over in order, one at a time", async () => {
		const { a, b } = await joined();
		a.client.send("user2", offer(1));
		a.client.send("user2", path("direct"));
		await flush();
		expect(a.sent.map((w) => w.m.body.t)).toEqual(["offer"]);
		await relay(a, b);
		expect(b.onSignal.mock.calls).toEqual([
			["user1", offer(1), false],
			["user1", path("direct"), false],
		]);
	});

	it("sends nothing but hello to a peer that has not been heard yet", async () => {
		const { a, b } = await pair();
		a.client.send("user2", offer(1));
		await relay(a, b);
		for (const [, body] of b.onSignal.mock.calls)
			expect(body).toEqual({ t: "hello" });
	});

	it("a newer message of a type replaces the one still waiting", async () => {
		const { a, b } = await joined();
		a.client.send("user2", offer(1)); // in flight
		a.client.send("user2", path("direct"));
		a.client.send("user2", path("hub"));
		await relay(a, b);
		expect(b.onSignal.mock.calls.map((c) => c[1])).toEqual([
			offer(1),
			path("hub"),
		]);
	});

	it("sends again until acknowledged, and delivers once", async () => {
		const { a, b } = await joined();
		a.client.send("user2", offer(1));
		// The offer arrives, its ack is lost twice.
		let lost = 0;
		const lose = (m: Signal, from: string) =>
			from === "user2" && m.body.t === "ack" && lost++ < 2;
		await relay(a, b, lose);
		await run(SIGNAL_RESEND_MS, a);
		await relay(a, b, lose);
		await run(SIGNAL_RESEND_MS, a);
		await relay(a, b, lose);
		expect(lost).toBe(3);
		expect(b.onSignal).toHaveBeenCalledTimes(1);
		await run(SIGNAL_RESEND_MS * 3, a);
		expect(a.sent).toHaveLength(0);
	});

	it("stops after the last try, rests, then says hello again", async () => {
		const { a } = await joined();
		a.client.send("user2", offer(1));
		await run(SIGNAL_RESEND_MS * (SIGNAL_TRIES + 5), a);
		expect(a.sent.map((w) => w.m.body.t)).toEqual(
			Array(SIGNAL_TRIES).fill("offer"),
		);
		a.sent.splice(0);
		await run(SIGNAL_QUIET_MS, a);
		expect(a.sent[0].m.body.t).toBe("hello");
	});

	it("a path message outlives the rest; a message from the peer ends it", async () => {
		const { a, b } = await joined();
		a.client.send("user2", path("hub"));
		await run(SIGNAL_RESEND_MS * (SIGNAL_TRIES + 1), a);
		a.sent.splice(0);
		b.client.send("user1", path("hub"));
		await relay(a, b);
		expect(b.onSignal).toHaveBeenCalledWith("user1", path("hub"), false);
	});

	it("a peer that rejoined is a fresh one, and nothing old reaches it", async () => {
		const { a } = await joined();
		a.client.send("user2", offer(1));
		await flush();
		a.sent.splice(0);
		const b2 = end("user2");
		await b2.client.subscribe("user1");
		await relay(a, b2);
		expect(a.onSignal.mock.calls).toEqual([["user2", { t: "hello" }, true]]);
		expect(b2.onSignal.mock.calls).toEqual([["user1", { t: "hello" }, true]]);
		a.client.send("user2", offer(1));
		await relay(a, b2);
		expect(b2.onSignal).toHaveBeenLastCalledWith("user1", offer(1), false);
	});

	it("an end that dropped the other starts over with the same page session", async () => {
		// A handover that the hub let one end see as leaving and coming back:
		// its link is gone, so the other's is void too.
		const { a, b } = await joined();
		b.client.forget("user1");
		await b.client.subscribe("user1");
		await relay(a, b);
		for (const [e, peer] of [
			[a, "user2"],
			[b, "user1"],
		] as const)
			expect(e.onSignal.mock.calls).toEqual([[peer, { t: "hello" }, true]]);
		a.client.send("user2", offer(1));
		await relay(a, b);
		expect(b.onSignal).toHaveBeenLastCalledWith("user1", offer(1), false);
	});

	it("a repeat of a first hello starts nothing over", async () => {
		const [a, b] = [end("user1"), end("user2")];
		await Promise.all([
			a.client.subscribe("user2"),
			b.client.subscribe("user1"),
		]);
		await flush();
		const first = a.sent[0];
		expect(first.m.to).toBe("");
		await relay(a, b);
		b.onSignal.mockClear();
		deliver(b.client, first.bytes);
		await relay(a, b);
		expect(b.onSignal).not.toHaveBeenCalled();
	});

	it("what was sent before our own join is ignored, were the hub to replay it", async () => {
		const { a } = await joined();
		a.client.send("user2", offer(1));
		await flush();
		const old = a.sent.map((s) => s.bytes);
		expect(a.sent.some((s) => s.m.body.t === "offer")).toBe(true);
		// The next page to hold the id, already on terms with user1.
		const b2 = end("user2");
		await b2.client.subscribe("user1");
		await relay(a, b2);
		b2.onSignal.mockClear();
		for (const wire of old) deliver(b2.client, wire);
		await flush();
		expect(b2.onSignal).not.toHaveBeenCalled();
	});

	it("bye goes out at once, in place of everything waiting", async () => {
		const { a } = await joined();
		a.client.send("user2", offer(1));
		a.client.send("user2", path("hub"));
		a.client.send("user2", { t: "bye" });
		await flush();
		expect(a.sent.map((w) => w.m.body.t)).toEqual(["offer", "bye"]);
	});

	it("a rebind keeps the queue and goes on over the new session", async () => {
		const { a, b } = await joined();
		a.client.send("user2", offer(1)); // in flight on the dying session
		a.client.send("user2", path("direct"));
		await flush();
		a.sent.splice(0);
		const next = fakeChat("user1");
		await a.client.rebind(next.chat);
		expect(next.mock.publishSpareTrack).toHaveBeenCalledTimes(3);
		expect(next.mock.subscribeTrack).toHaveBeenCalledTimes(1);
		await relay({ ...a, ...next }, b);
		expect(b.onSignal.mock.calls.map((c) => c[1])).toEqual([
			offer(1),
			path("direct"),
		]);
	});

	it("a send that fails is made up for by the next one", async () => {
		const { a, b } = await joined();
		a.createUnidirectionalStream.mockRejectedValueOnce(new Error("no credit"));
		a.client.send("user2", offer(1));
		await relay(a, b);
		expect(b.onSignal).not.toHaveBeenCalled();
		await run(SIGNAL_RESEND_MS, a);
		await relay(a, b);
		expect(b.onSignal).toHaveBeenCalledWith("user1", offer(1), false);
	});

	it("forget and close end it", async () => {
		const { a } = await joined();
		a.client.forget("user2");
		expect(a.mock.unsubscribe).toHaveBeenCalledWith("user2/signal");
		a.client.send("user2", offer(1));
		await run(SIGNAL_QUIET_MS * 2, a);
		expect(a.sent).toHaveLength(0);
		const { b } = await joined();
		b.client.close();
		b.client.send("user1", offer(1));
		await run(SIGNAL_QUIET_MS * 2, b);
		expect(b.sent).toHaveLength(0);
	});

	it("a peer forgotten while its SUBSCRIBE is in flight stays forgotten", async () => {
		const a = end("user1");
		const sub = a.client.subscribe("user2");
		a.client.forget("user2");
		await sub;
		await run(SIGNAL_QUIET_MS * 2, a);
		expect(a.sent).toHaveLength(0);
	});
});

describe("MoqtSignalClient refuses", () => {
	// A message of user2's on the wire, with its fields changed.
	async function forged(patch: Partial<Signal>, alias?: bigint) {
		const { a, b } = await joined();
		b.client.send("user1", offer(1));
		await flush();
		const { m, alias: own, group } = b.sent[0];
		const { body, ...head } = { ...m, ...patch };
		const json = new TextEncoder().encode(
			JSON.stringify({ v: 1, ...head, ...body }),
		);
		const wire = concatBytes([
			encodeVarint(0x50n),
			encodeVarint(alias ?? own),
			encodeVarint(group),
			Uint8Array.of(16),
			encodeVarint(0n),
			encodeVarint(BigInt(json.length)),
			json,
		]);
		a.sent.splice(0);
		const s = deliver(a.client, wire);
		await flush();
		return { a, ...s };
	}

	it("nothing when nothing is changed (the harness itself)", async () => {
		const { a } = await forged({});
		expect(a.onSignal).toHaveBeenCalledWith("user2", offer(1), false);
	});

	it.each([
		["a message for another page session", { to: "0".repeat(16) }],
		["a message for nobody", { to: "" }],
		["an offer from an unknown page session", { sid: "0".repeat(16) }],
		["a repeated n", { n: 1 }],
	])("%s", async (_, patch) => {
		const { a } = await forged(patch);
		expect(a.onSignal).not.toHaveBeenCalled();
	});

	it.each([
		["addressed to another participant", signalAlias("user2", "user3")],
		["from a participant nobody subscribed", signalAlias("user3", "user1")],
		["of our own", signalAlias("user1", "user2")],
		["outside the range", 54n],
	])("a stream %s, cancelling it", async (_, alias) => {
		const { a, cancel } = await forged({}, alias);
		expect(a.onSignal).not.toHaveBeenCalled();
		expect(cancel).toHaveBeenCalled();
	});

	it("a stream that goes on past the cap, cancelling it", async () => {
		const { a } = await joined();
		const wire = concatBytes([
			encodeVarint(0x50n),
			encodeVarint(signalAlias("user2", "user1")),
			encodeVarint(1n),
			Uint8Array.of(16),
			encodeVarint(0n),
			encodeVarint(1n << 20n),
			new Uint8Array(1 << 20),
		]);
		const { cancel, reader } = deliver(a.client, wire, 4096);
		await flush();
		expect(cancel).toHaveBeenCalled();
		// Nothing is read beyond it.
		const left = await reader.read();
		expect(left.done).toBe(false);
		expect(a.onSignal).not.toHaveBeenCalled();
		expect(MAX_SIGNAL_BYTES).toBeLessThan(1 << 20);
	});

	it("nothing in a message that arrives byte by byte", async () => {
		const { a, b } = await joined();
		b.client.send("user1", offer(1));
		await flush();
		deliver(a.client, b.sent[0].bytes, 1);
		await flush();
		expect(a.onSignal).toHaveBeenCalledWith("user2", offer(1), false);
		expect(a.mock.dataStreamEnded).toHaveBeenLastCalledWith(
			a.chat.webTransport,
			new Uint8Array(0),
		);
	});
});
