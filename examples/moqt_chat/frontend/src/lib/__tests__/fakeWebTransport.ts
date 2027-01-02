// A WebTransport stand-in for driving MoqtChatClient's connection lifecycle
// from tests: `ready` and `closed` are deferred promises the test settles
// (resolveReady/rejectClosed/...), every client-opened bidi stream is a
// FakeRequestStream recorded in `requests`, every client-opened uni
// stream's writes land in `uniStreams`, and the incoming-bidi reader only
// serves request streams the hub opens (pushHubRequest). `protocol` is the
// negotiated WebTransport subprotocol, "moqt-23" unless a test changes it;
// startControl pushes `serverControl` as the hub's uni control stream.
// Not a .test file, so vitest does not collect it.

import { vi } from "vitest";
import type { MoqtChatClient } from "../moqtClient";
import type { MoqtScreenClient, ScreenSendOptions } from "../moqtScreenClient";
import type { ScreenChunk } from "../moqtScreenWire";
import {
	bytesToHex,
	bytesToUtf8,
	concatBytes,
	decodeControlFrame,
	decodeNamespace,
	decodeSubscribeOk,
	decodeVarint,
	encodeControlFrame,
	encodeRequestOk,
	encodeSetup,
	encodeSstsAlgorithms,
	encodeSubscribeOk,
	SETUP_OPTION_SSTS_ALGORITHMS,
	type SubscribeOkMessage,
	utf8ToBytes,
} from "../moqtWire";
import { trackAliasOf } from "../trackAlias";

/** Sends a frame of one piece. */
export const sendVideoOnce = (
	client: MoqtScreenClient,
	piece: ScreenChunk,
	opts?: ScreenSendOptions,
): Promise<void> => client.sendVideoFrame([piece], opts);

/** A hub SETUP body (startControl's setupBody) advertising the
 * SSTS_ALGORITHMS `algs`; undefined: no such option (an extension-less hub). */
export function hubSetupBody(algs?: bigint[]): Uint8Array {
	return encodeSetup({
		setupOptions: algs
			? [
					{
						type: SETUP_OPTION_SSTS_ALGORITHMS,
						raw: encodeSstsAlgorithms(algs),
					},
				]
			: [],
	});
}

/** One stream's hub-to-client half: yields whatever a test push()es (the
 * hub's replies), parking between pushes; end() / a cancel finish it. */
export class FakeControlReplies {
	#queue: Uint8Array[] = [];
	#wake: (() => void) | undefined;
	#ended = false;
	cancelled = false;

	getReader() {
		return {
			read: async (): Promise<{ value?: Uint8Array; done: boolean }> => {
				for (;;) {
					const value = this.#queue.shift();
					if (value) return { value, done: false };
					if (this.#ended) return { value: undefined, done: true };
					await new Promise<void>((resolve) => {
						this.#wake = resolve;
					});
				}
			},
			cancel: async () => {
				this.cancelled = true;
				this.end();
			},
			releaseLock: () => {},
		};
	}

	push(frame: Uint8Array): void {
		this.#queue.push(frame);
		this.#wake?.();
		this.#wake = undefined;
	}

	end(): void {
		this.#ended = true;
		this.#wake?.();
		this.#wake = undefined;
	}
}

export const MSG_PUBLISH = 0x1dn;
export const MSG_SUBSCRIBE = 0x3n;
export const MSG_FETCH = 0x16n;
export const MSG_PUBLISH_NAMESPACE = 0x6n;
export const MSG_SUBSCRIBE_NAMESPACE = 0x50n;

export const requestOk = () =>
	encodeControlFrame(
		0x7n,
		encodeRequestOk({ parameters: [], trackProperties: [] }),
	);

const MSG_SUBSCRIBE_OK = 0x4n;
/** In a SUBSCRIBE_OK a test answers with: the alias of the track asked for,
 * which the FakeRequestStream fills in, as the hub does. */
export const OWN_ALIAS = 0xffffn;

const trackNameOf = (subscribe: Uint8Array): string => {
	const rid = decodeVarint(subscribe, 0);
	const at = rid.len + decodeNamespace(subscribe, rid.len).len;
	const n = decodeVarint(subscribe, at);
	const from = at + n.len;
	return bytesToUtf8(subscribe.subarray(from, from + Number(n.value)));
};

// The one SUBSCRIBE_OK `bytes` holds with OWN_ALIAS filled in; anything else,
// bad or partial frames included, as it is.
function withOwnAlias(bytes: Uint8Array, name: () => string): Uint8Array {
	if (bytes[0] !== Number(MSG_SUBSCRIBE_OK)) return bytes;
	let ok: SubscribeOkMessage;
	try {
		ok = decodeSubscribeOk(decodeControlFrame(bytes).frame.body);
	} catch {
		return bytes;
	}
	const trackAlias = trackAliasOf(name());
	if (ok.trackAlias !== OWN_ALIAS || trackAlias === undefined) return bytes;
	return encodeControlFrame(
		MSG_SUBSCRIBE_OK,
		encodeSubscribeOk({ ...ok, trackAlias }),
	);
}

// The hub's half of a request stream; `name` is the track a SUBSCRIBE names.
class FakeAnswers extends FakeControlReplies {
	#name: () => string;

	constructor(name: () => string) {
		super();
		this.#name = name;
	}

	override push(bytes: Uint8Array): void {
		super.push(withOwnAlias(bytes, this.#name));
	}
}

/** A client-opened bidi request stream (draft-ietf-moq-transport-23 6.4.2):
 * records what the client wrote and whether it FINed or reset its side;
 * `replies` is the hub's half. */
export class FakeRequestStream {
	written: Uint8Array[] = [];
	closed = false;
	aborted = false;
	readonly replies = new FakeAnswers(() => trackNameOf(this.request.body));
	readonly readable = this.replies;
	readonly writable = {
		getWriter: () => ({
			write: async (chunk: Uint8Array) => {
				this.written.push(chunk);
				this.#onWrite(this);
			},
			close: async () => {
				this.closed = true;
			},
			abort: async () => {
				this.aborted = true;
			},
			releaseLock: () => {},
		}),
	};
	#onWrite: (s: FakeRequestStream) => void;

	constructor(onWrite: (s: FakeRequestStream) => void) {
		this.#onWrite = onWrite;
	}

	/** The request message: Type and body of the first control message. */
	get request() {
		return decodeControlFrame(concatBytes(this.written)).frame;
	}

	get cancelled(): boolean {
		return this.aborted && this.replies.cancelled;
	}
}

/** A request stream the hub opened (draft-23 6.4.2): `readable` serves the
 * hub's request, `written` records the client's answer. */
export class FakeHubRequest {
	written: Uint8Array[] = [];
	closed = false;
	readonly readable = new FakeControlReplies();
	readonly writable = {
		getWriter: () => ({
			write: async (chunk: Uint8Array) => {
				this.written.push(chunk);
			},
			close: async () => {
				this.closed = true;
			},
			abort: async () => {},
			releaseLock: () => {},
		}),
	};

	constructor(frame: Uint8Array) {
		this.readable.push(frame);
	}

	/** The client's answer: Type and body of its first control message. */
	get answer() {
		return decodeControlFrame(concatBytes(this.written)).frame;
	}
}

/** Fake wt.datagrams: the writable records what was written, the readable
 * serves whatever a test push()es (parking between pushes). Like Chrome, a
 * push beyond incomingHighWaterMark (Chrome's default: 1) queued datagrams
 * not yet read drops the oldest; a parked read takes one off the queue. */
export class FakeDatagrams {
	maxDatagramSize = 1200;
	incomingHighWaterMark = 1;
	written: Uint8Array[] = [];
	#queue: Uint8Array[] = [];
	#wake: (() => void) | undefined;

	writable = {
		getWriter: () => ({
			write: async (chunk: Uint8Array) => {
				this.written.push(chunk);
			},
			releaseLock: () => {},
		}),
	};

	readable = {
		getReader: () => ({
			read: async (): Promise<{ value?: Uint8Array; done: boolean }> => {
				for (;;) {
					const value = this.#queue.shift();
					if (value) return { value, done: false };
					await new Promise<void>((resolve) => {
						this.#wake = resolve;
					});
				}
			},
		}),
	};

	push(datagram: Uint8Array): void {
		this.#queue.push(datagram);
		const room = this.incomingHighWaterMark + (this.#wake ? 1 : 0);
		while (this.#queue.length > room) this.#queue.shift();
		this.#wake?.();
		this.#wake = undefined;
	}
}

/** One incoming uni stream whose entire wire payload is delivered in a
 * single reader.read() chunk (real streams may fragment, but every writer
 * in this codebase writes a whole message in one write() call, and
 * #readOneUniStream/readToEof only need done:false once then done:true). */
function fakeUniStream(wire: Uint8Array) {
	let delivered = false;
	return {
		getReader: () => ({
			read: async () => {
				if (delivered) return { value: undefined, done: true };
				delivered = true;
				return { value: wire, done: false };
			},
			cancel: async () => {},
			releaseLock: () => {},
		}),
	};
}

type UniStreamLike = { getReader: FakeControlReplies["getReader"] };

/** Incoming uni streams: readable.getReader().read() yields whatever a test
 * push()es, one fake stream per push, parking between pushes; pushStream()
 * hands over a long-lived stream (the hub's control stream) as is. */
class FakeIncomingUniStreams {
	#queue: UniStreamLike[] = [];
	#wake: (() => void) | undefined;

	getReader() {
		return {
			read: async () => {
				for (;;) {
					const stream = this.#queue.shift();
					if (stream) return { value: stream, done: false };
					await new Promise<void>((resolve) => {
						this.#wake = resolve;
					});
				}
			},
		};
	}

	push(wire: Uint8Array): void {
		this.pushStream(fakeUniStream(wire) as UniStreamLike);
	}

	pushStream(stream: UniStreamLike): void {
		this.#queue.push(stream);
		this.#wake?.();
		this.#wake = undefined;
	}
}

/** A client-opened uni stream: the sendOrder it was opened with, what the
 * client wrote, whether it FINed, and whether the client reset it
 * (writer.abort) and with what reason. */
export interface FakeUniWrite {
	sendOrder?: number;
	written: Uint8Array[];
	closed: boolean;
	abortCalls: number;
	abortReason?: unknown;
}

export class FakeWebTransport {
	readonly ready: Promise<void>;
	readonly datagrams = new FakeDatagrams();
	/** Incoming uni streams (chat/attachment Objects): push() one wire message. */
	readonly incomingUnidirectionalStreams = new FakeIncomingUniStreams();
	readonly closed: Promise<unknown>;
	/** WebTransport.draining: the test settles it (resolveDraining). */
	readonly draining = new Promise<void>((resolve, reject) => {
		this.resolveDraining = resolve;
		this.rejectDraining = reject;
	});
	resolveDraining!: () => void;
	rejectDraining!: (err: unknown) => void;
	closeCalls = 0;
	resolveReady!: () => void;
	rejectReady!: (err: unknown) => void;
	resolveClosed!: (info?: unknown) => void;
	rejectClosed!: (err: unknown) => void;

	/** WebTransport.protocol: the negotiated subprotocol. */
	protocol: string | undefined = "moqt-23";
	/** The options the client passed to the WebTransport constructor (set by
	 * a test's stub). */
	options: { protocols?: string[] } | undefined;
	/** The hub's uni control stream (SETUP, then GOAWAY ...): push() an
	 * encoded control frame. */
	readonly serverControl = new FakeControlReplies();

	/** Set once the client cancels its incomingBidirectionalStreams reader
	 * (a parked read then ends with done). */
	bidiCancelled = false;
	#unparkBidi: (() => void) | undefined;
	/** Request streams the hub opened (6.4.2), queued by pushHubRequest. */
	#hubBidi: FakeHubRequest[] = [];

	/** The hub opens a request stream to the client carrying `frame`. */
	pushHubRequest(frame: Uint8Array): FakeHubRequest {
		const s = new FakeHubRequest(frame);
		this.#hubBidi.push(s);
		this.#unparkBidi?.();
		return s;
	}

	incomingBidirectionalStreams = {
		getReader: () => ({
			read: async () => {
				while (this.#hubBidi.length === 0 && !this.bidiCancelled)
					await new Promise<void>((res) => {
						this.#unparkBidi = res;
					});
				const s = this.#hubBidi.shift();
				return s ? { value: s, done: false } : { value: undefined, done: true };
			},
			cancel: async () => {
				this.bidiCancelled = true;
				this.#unparkBidi?.();
			},
			releaseLock: () => {},
		}),
	};

	/** Opens the hub's uni control stream, whose first bytes are its SETUP
	 * (Type 0x2F00, empty options unless `setupBody` gives the encoded Setup
	 * Options). */
	startControl(setupBody: Uint8Array = new Uint8Array(0)): void {
		this.#controlStarted = true;
		this.serverControl.push(encodeControlFrame(0x2f00n, setupBody));
		this.incomingUnidirectionalStreams.pushStream(this.serverControl);
	}

	constructor() {
		this.ready = new Promise<void>((res, rej) => {
			this.resolveReady = res;
			this.rejectReady = rej;
		});
		this.closed = new Promise((res, rej) => {
			this.resolveClosed = res;
			this.rejectClosed = rej;
		});
		// No self-attached rejection handlers here, deliberately: a real
		// browser's WebTransport does not swallow its own closed rejection
		// either, so an attempt the production code leaves unhandled must
		// surface through vitest's unhandled-rejection reporting.
	}

	/** The WebTransportCloseInfo of the last close() call. */
	closeInfo: { closeCode?: number; reason?: string } | undefined;

	close(info?: { closeCode?: number; reason?: string }): void {
		this.closeCalls += 1;
		this.closeInfo = info;
	}

	/** Every uni stream the client opened, in order, with its writes. */
	readonly uniStreams: FakeUniWrite[] = [];

	/** The hub admits: its SETUP (startControl's default) answers the
	 * client's, unless the test started the control stream itself. false:
	 * a hub that has not admitted (yet) -- it sends no SETUP. */
	autoControl = true;
	#controlStarted = false;

	/** writer.write() calls so far across every client uni stream. */
	uniWriteCount = 0;
	/** When set, the Nth write (1-based, counted by uniWriteCount across all
	 * uni streams) rejects with failUniWriteError, recording nothing; the
	 * stream stays errored, so every later write/close on it rejects too
	 * (as on a real errored stream). */
	failUniWriteAt?: number;
	failUniWriteError: Error = new Error("write failed");
	/** true: writer.close() never settles (bytes that never get out). */
	uniCloseHangs = false;
	/** writer.close() calls so far across every client uni stream. */
	uniCloseCount = 0;
	/** When set, the Nth close (1-based, by uniCloseCount) rejects with
	 * failUniCloseError and does not FIN the stream. */
	failUniCloseAt?: number;
	failUniCloseError: Error = new Error("close failed");
	/** How writer.abort() settles: resolve (default), reject, or never. While a
	 * close() hangs, abortCalls shows only that the client asked for the reset,
	 * not that a browser sends one then. */
	uniAbortMode: "resolve" | "reject" | "pending" = "resolve";

	#uniAbort(rec: FakeUniWrite, reason?: unknown): Promise<void> {
		rec.abortCalls += 1;
		rec.abortReason = reason;
		if (this.uniAbortMode === "reject")
			return Promise.reject(new Error("abort failed"));
		if (this.uniAbortMode === "pending") return new Promise(() => {});
		return Promise.resolve();
	}

	createUnidirectionalStream = async (opts?: { sendOrder?: number }) => {
		const rec: FakeUniWrite = {
			sendOrder: opts?.sendOrder,
			written: [],
			closed: false,
			abortCalls: 0,
		};
		this.uniStreams.push(rec);
		let errored = false;
		return {
			getWriter: () => ({
				write: async (chunk: Uint8Array) => {
					this.uniWriteCount += 1;
					if (errored || this.uniWriteCount === this.failUniWriteAt) {
						errored = true;
						throw this.failUniWriteError;
					}
					rec.written.push(chunk);
					if (this.autoControl && !this.#controlStarted) this.startControl();
				},
				close: async () => {
					this.uniCloseCount += 1;
					if (errored) throw this.failUniWriteError;
					if (this.uniCloseCount === this.failUniCloseAt)
						throw this.failUniCloseError;
					if (this.uniCloseHangs) await new Promise(() => {});
					rec.closed = true;
				},
				abort: (reason?: unknown) => this.#uniAbort(rec, reason),
				releaseLock: () => {},
			}),
		};
	};

	/** Every bidi request stream the client opened, in order. */
	readonly requests: FakeRequestStream[] = [];

	/** The hub's automatic first answer to a request of this Type, or
	 * undefined to leave it for the test. Default: REQUEST_OK to a PUBLISH /
	 * PUBLISH_NAMESPACE / SUBSCRIBE_NAMESPACE, the requests a connect makes. */
	autoAnswer = (type: bigint): Uint8Array | undefined =>
		type === MSG_PUBLISH ||
		type === MSG_PUBLISH_NAMESPACE ||
		type === MSG_SUBSCRIBE_NAMESPACE
			? requestOk()
			: undefined;

	createBidirectionalStream = async () => {
		const stream = new FakeRequestStream((s) => {
			if (s.written.length !== 1) return;
			const answer = this.autoAnswer(s.request.type);
			if (answer) s.replies.push(answer);
		});
		this.requests.push(stream);
		return stream;
	};

	/** The request streams whose request has Type type. */
	requestsOf(type: bigint): FakeRequestStream[] {
		return this.requests.filter((s) => s.request.type === type);
	}
}

// Install `make` as the global WebTransport constructor: each
// `new WebTransport(url, options)` returns whatever `make(url, options)`
// returns.
export function stubWebTransport(
	make: (url: string, options: { protocols?: string[] }) => unknown,
): void {
	// A function declaration, not an arrow: the client calls it with `new`.
	function WebTransport(url: string, options: { protocols?: string[] }) {
		return make(url, options);
	}
	vi.stubGlobal("WebTransport", WebTransport);
}

// Non-null assertion that fails the test loudly instead of the `!` operator.
export function must<T>(v: T | null | undefined): T {
	if (v == null) throw new Error("must: value is null or undefined");
	return v;
}

/** A SUBSCRIBE body's parameters as hex: everything after the track name. */
export function subscribeParamsHex(body: Uint8Array): string {
	const rid = decodeVarint(body, 0);
	const ns = decodeNamespace(body, rid.len);
	const nameLen = decodeVarint(body, rid.len + ns.len);
	return bytesToHex(
		body.slice(rid.len + ns.len + nameLen.len + Number(nameLen.value)),
	);
}

/** Subscribes `client` to the named tracks, the hub accepting each. */
export async function subscribeTo(
	client: MoqtChatClient,
	fake: FakeWebTransport,
	...names: string[]
): Promise<void> {
	const all = names.map((n) => client.subscribeTrack(utf8ToBytes(n), n));
	await vi.advanceTimersByTimeAsync(0);
	const ok = encodeSubscribeOk({
		trackAlias: OWN_ALIAS,
		parameters: [],
		trackProperties: [],
	});
	for (const req of fake.requestsOf(MSG_SUBSCRIBE))
		if (names.includes(trackNameOf(req.request.body)))
			req.replies.push(encodeControlFrame(MSG_SUBSCRIBE_OK, ok));
	await Promise.all(all);
}
