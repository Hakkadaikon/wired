// The signal tracks (rtcSignal.ts's messages) over the MOQT session
// moqtClient.ts manages. Each participant PUBLISHes one track per other
// participant, "<from>/signal/<to>"; the hub lets only <to> read it, since
// an SDP carries the sender's IP addresses.
//
// One message is one Object in a Group and uni stream of its own. The hub
// may drop it, and a peer that has not subscribed yet never sees it, so each
// message goes out again until the peer's `ack` covers it. One message per
// peer is in flight at a time: that alone keeps them in order, and a
// receiver drops a repeat by its `n`.
//
// A page session has a random `sid`. "hello" introduces it; everything else
// counts only between two sids that know each other, so nothing meant for an
// earlier session of either page is ever acted on. A new hello that names
// no sid comes from an end that (again) knows nothing of us: both start over.
//
// A peer that answers nothing (or whose track the hub refuses: direct
// connections switched off, or a hub without them) is left alone for
// SIGNAL_QUIET_MS; its media stays on the hub meanwhile.

import { type MoqtChatClient, SUBGROUP_HEADER_TYPE } from "./moqtClient";
import { sendOrderOf, TRACK_PRIORITY } from "./moqtTransport";
import {
	concatBytes,
	decodeSubgroupObject,
	encodeVarint,
	MoqtTruncatedError,
	type SubgroupHeader,
	utf8ToBytes,
} from "./moqtWire";
import {
	decodeSignal,
	encodeSignal,
	MAX_SIGNAL_BYTES,
	type Signal,
	type SignalBody,
} from "./rtcSignal";
import {
	candidateParticipantIds,
	signalAlias,
	signalOfAlias,
} from "./trackAlias";

export const SIGNAL_RESEND_MS = 1000;
export const SIGNAL_TRIES = 5;
export const SIGNAL_QUIET_MS = 30_000;
/** The hub forgets a signal after this long. Participant ids are used again,
 * and the next holder of one may read the tracks addressed to it. */
export const SIGNAL_CACHE_MS = 10_000n;

// An Object's own fields before its payload: two varints, properties aside.
const MAX_STREAM_BYTES = MAX_SIGNAL_BYTES + 64;

const HELLO: SignalBody = { t: "hello" };

type Peer = {
	/** The peer's page session; undefined until its hello. */
	sid?: string;
	/** The highest n received from that session, and the last one acked. */
	received: number;
	acked: number;
	queue: SignalBody[];
	flying?: { n: number; body: SignalBody; tries: number; at: number };
	/** Left alone until then. */
	quietUntil?: number;
};

const newPeer = (): Peer => ({ received: 0, acked: 0, queue: [] });

function randomSid(): string {
	const bytes = crypto.getRandomValues(new Uint8Array(8));
	return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

const label = (peer: string) => `${peer}/signal`;
const trackName = (from: string, to: string) =>
	utf8ToBytes(`${label(from)}/${to}`);

// A newer message of a type makes the waiting one pointless.
function enqueue(p: Peer, body: SignalBody): void {
	p.queue = [...p.queue.filter((q) => q.t !== body.t), body];
}

function acknowledge(p: Peer, ack: number): void {
	if (p.flying && ack >= p.flying.n) p.flying = undefined;
}

// Anything written since `m` came in has carried the ack along.
const owesAck = (p: Peer, m: Signal) => m.body.t !== "ack" && m.n > p.acked;

// From a new page session; or a new hello from an end that does not know us
// (any more): it saw us leave and come back, or gave up before it heard
// anything.
const isFresh = (p: Peer, m: Signal, knowsUs: boolean) =>
	m.sid !== p.sid || (!knowsUs && m.body.t === "hello" && m.n > p.received);

export type MoqtSignalCallbacks = {
	/** `fresh`: the peer's page session is a new one or starts over (body is
	 * its hello): whatever was set up before is void. */
	onSignal(peer: string, body: SignalBody, fresh: boolean): void;
	/** The hub has no room for another track of `chat` beside ours: the
	 * signal tracks end as soon as this resolves. Absent: they stay, and the
	 * other track is refused. */
	onGiveWay?(chat: MoqtChatClient): Promise<void>;
};

export class MoqtSignalClient {
	#chat: MoqtChatClient;
	#callbacks: MoqtSignalCallbacks;
	#sid = randomSid();
	#n = 0;
	#group = 0;
	#peers = new Map<string, Peer>();
	// Settles when the messages so far are out.
	#sending: Promise<void> = Promise.resolve();

	constructor(chat: MoqtChatClient, callbacks: MoqtSignalCallbacks) {
		this.#chat = chat;
		this.#callbacks = callbacks;
	}

	/** PUBLISHes the signal tracks. Call before announce(), so a peer that
	 * hears of us can subscribe. Never rejects: a pair without signals stays
	 * on the hub. */
	async publish(): Promise<void> {
		const chat = this.#chat;
		const { localId } = chat;
		const giveWay = this.#callbacks.onGiveWay;
		const put = (name: Uint8Array, alias: bigint) =>
			giveWay
				? chat.publishSpareTrack(name, alias, SIGNAL_CACHE_MS, () =>
						giveWay(chat),
					)
				: chat.publishTrack(name, alias, undefined, SIGNAL_CACHE_MS);
		await Promise.allSettled(
			candidateParticipantIds(localId).map((to) =>
				put(trackName(localId, to), signalAlias(localId, to)),
			),
		);
	}

	/** A peer announced itself: reads its signal track, and says hello. */
	async subscribe(peer: string): Promise<void> {
		if (!this.#peers.has(peer)) this.#peers.set(peer, newPeer());
		await this.#greet(peer);
	}

	/** A transport switch moved the call to `chat`, whose chat track is
	 * claimed: the same tracks and the unacknowledged messages go there. */
	async rebind(chat: MoqtChatClient): Promise<void> {
		this.#chat = chat;
		await this.publish();
		await Promise.all(
			[...this.#peers].map(async ([peer, p]) => {
				const { flying } = p;
				p.quietUntil = undefined;
				p.flying = undefined;
				if (flying) p.queue.unshift(flying.body);
				await this.#greet(peer);
			}),
		);
	}

	// No FILL: a cached signal belongs to the past.
	async #greet(peer: string): Promise<void> {
		await this.#chat
			.subscribeTrack(trackName(peer, this.#chat.localId), label(peer))
			.catch(() => {});
		const p = this.#peers.get(peer);
		if (!p) return; // left meanwhile
		if (!this.#chat.isSubscribed(label(peer))) return this.#rest(p);
		if (!p.sid && p.flying?.body.t !== "hello") enqueue(p, HELLO);
		this.#pump(peer, p);
	}

	#rest(p: Peer): void {
		p.quietUntil = performance.now() + SIGNAL_QUIET_MS;
	}

	/** Queues a message for a peer, sent until it is acknowledged; "bye" goes
	 * out once, right now, and drops the queue. Nothing goes to a peer that
	 * has not said hello (onSignal) yet. */
	send(peer: string, body: SignalBody): void {
		const p = this.#peers.get(peer);
		if (!p?.sid) return;
		if (body.t === "bye") {
			p.queue = [];
			p.flying = undefined;
			this.#write(peer, p, ++this.#n, body);
			return;
		}
		enqueue(p, body);
		this.#pump(peer, p);
	}

	/** The peer left. */
	forget(peer: string): void {
		this.#peers.delete(peer);
		this.#chat.unsubscribe(label(peer));
	}

	/** Resolves once every message is out. */
	close(): Promise<void> {
		this.#peers.clear();
		return this.#sending;
	}

	/** Drives the resends; `now` is performance.now(). */
	tick(now: number): void {
		for (const [peer, p] of this.#peers) {
			if (p.quietUntil !== undefined && now >= p.quietUntil) {
				p.quietUntil = undefined;
				enqueue(p, HELLO);
				void this.#greet(peer);
			} else if (p.flying && now - p.flying.at >= SIGNAL_RESEND_MS) {
				this.#again(peer, p, p.flying);
			}
		}
	}

	#again(peer: string, p: Peer, f: NonNullable<Peer["flying"]>): void {
		if (f.tries < SIGNAL_TRIES) {
			f.tries++;
			f.at = performance.now();
			this.#write(peer, p, f.n, f.body);
			return;
		}
		// The peer needs the last word on its paths whenever it is back; an
		// offer or answer would be too late by then.
		p.flying = undefined;
		p.queue = [f.body, ...p.queue].filter((b) => b.t === "path").slice(-1);
		this.#rest(p);
	}

	// Sends the next message, if it is its turn.
	#pump(peer: string, p: Peer): void {
		if (p.flying || p.quietUntil !== undefined) return;
		const body = p.queue.shift();
		if (!body) return;
		p.flying = { n: ++this.#n, body, tries: 1, at: performance.now() };
		this.#write(peer, p, p.flying.n, body);
	}

	#write(peer: string, p: Peer, n: number, body: SignalBody): void {
		p.acked = p.received;
		const payload = encodeSignal({
			sid: this.#sid,
			to: p.sid ?? "",
			n,
			ack: p.received,
			body,
		});
		// From the clock on, so a rejoin under the same id goes on above the
		// Groups the hub already has.
		this.#group = Math.max(this.#group + 1, Date.now());
		const wire = concatBytes([
			encodeVarint(SUBGROUP_HEADER_TYPE),
			encodeVarint(signalAlias(this.#chat.localId, peer)),
			encodeVarint(BigInt(this.#group)),
			Uint8Array.of(TRACK_PRIORITY.chat),
			encodeVarint(0n),
			encodeVarint(BigInt(payload.length)),
			payload,
		]);
		// A failed send is a lost message: the resend covers it.
		const sent = this.#sendStream(wire).catch(() => {});
		this.#sending = Promise.all([this.#sending, sent]).then(() => {});
	}

	async #sendStream(wire: Uint8Array): Promise<void> {
		const wt = this.#chat.webTransport;
		if (!wt) return;
		const stream = await wt.createUnidirectionalStream(sendOrderOf("chat"));
		const writer = stream.getWriter();
		await writer.write(wire);
		await writer.close();
	}

	/** Reads one incoming signal stream (uniStreamRoute.ts). One that is not
	 * from a subscribed peer to us is cancelled unread. */
	handleIncomingStream(
		header: SubgroupHeader,
		firstChunk: Uint8Array,
		reader: ReadableStreamDefaultReader<Uint8Array>,
	): void {
		const pair = signalOfAlias(header.trackAlias);
		if (pair?.to !== this.#chat.localId || !this.#peers.has(pair.from))
			return void reader.cancel().catch(() => {});
		void this.#read(pair.from, header.flags.properties, firstChunk, reader);
	}

	async #read(
		peer: string,
		hasProperties: boolean,
		firstChunk: Uint8Array,
		reader: ReadableStreamDefaultReader<Uint8Array>,
	): Promise<void> {
		const wt = this.#chat.webTransport; // the session this stream belongs to
		const drain = objectDrain(hasProperties, (payload) =>
			this.#receive(peer, payload),
		);
		try {
			let rest = drain(firstChunk);
			while (rest.length <= MAX_STREAM_BYTES) {
				const { value, done } = await reader.read();
				if (done) return this.#chat.dataStreamEnded(wt, rest);
				rest = drain(concatBytes([rest, value]));
			}
			await reader.cancel();
		} catch (err) {
			this.#chat.dataStreamFailed(label(peer), err);
		}
	}

	#receive(peer: string, payload: Uint8Array): void {
		const known = this.#peers.get(peer);
		const m = decodeSignal(payload);
		if (!known || !m) return;
		const knowsUs = m.to === this.#sid;
		const fresh = isFresh(known, m, knowsUs);
		// Only a hello may come from a page session that is new to either end.
		if (m.body.t !== "hello" && (fresh || !knowsUs)) return;
		const p = fresh ? { ...newPeer(), sid: m.sid } : known;
		this.#peers.set(peer, p);
		p.quietUntil = undefined; // it is there
		if (knowsUs) acknowledge(p, m.ack);
		else if (p.flying?.body.t !== "hello") enqueue(p, HELLO);
		this.#accept(peer, p, m, fresh);
		this.#pump(peer, p);
		if (owesAck(p, m)) this.#write(peer, p, 0, { t: "ack" });
	}

	#accept(peer: string, p: Peer, m: Signal, fresh: boolean): void {
		if (m.body.t === "ack") return;
		if (m.n <= p.received) {
			p.acked = 0; // a repeat: our ack got lost
			return;
		}
		p.received = m.n;
		this.#callbacks.onSignal(peer, m.body, fresh);
	}
}

/** Takes a stream's bytes so far, hands over the payload of every whole
 * Object and returns what is left. */
function objectDrain(
	hasProperties: boolean,
	onPayload: (payload: Uint8Array) => void,
): (bytes: Uint8Array) => Uint8Array {
	let prevId = 0n;
	let isFirst = true;
	const next = (bytes: Uint8Array) => {
		try {
			return decodeSubgroupObject(bytes, 0, hasProperties, prevId, isFirst);
		} catch (err) {
			if (err instanceof MoqtTruncatedError) return undefined;
			throw err;
		}
	};
	return (bytes) => {
		let rest = bytes;
		for (;;) {
			const d = rest.length > 0 ? next(rest) : undefined;
			if (!d) return rest;
			prevId = d.object.objectId;
			isFirst = false;
			rest = rest.slice(d.len);
			onPayload(d.object.payload);
		}
	};
}
