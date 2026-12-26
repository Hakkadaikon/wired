// The session's transport: native WebTransport over QUIC, or QMux
// (draft-ietf-quic-qmux-02) over a WebSocket (draft-lcurley-qmux-websocket-01)
// through @moq/qmux. Both hand MoqtChatClient the same WebTransport subset,
// so the MOQT code does not know which one it runs on. @moq/qmux is adapted
// here only.

import { Session, type SessionOptions } from "@moq/qmux";
import { relayHttps } from "./moqtUri";

// The WebTransport subprotocol that selects draft-23 (6.2.1); the hub
// (wired_moqt_wt_protocols) also accepts older drafts, this client none.
export const MOQT_WT_PROTOCOL = "moqt-23";
// draft-lcurley-qmux-websocket-01 3: "qmux-02." + the native ALPN.
export const QMUX_SUBPROTOCOL = `qmux-02.${MOQT_WT_PROTOCOL}`;
// Auto: how long WebTransport runs alone before QMux races it.
export const QMUX_FALLBACK_DELAY_MS = 2000;

export type TransportMode = "auto" | "quic" | "qmux";

/** The WebTransport subset moqtClient and moqtVoiceClient use. */
export interface MoqtTransport
	extends Pick<
		WebTransport,
		| "ready"
		| "closed"
		| "close"
		| "createBidirectionalStream"
		| "createUnidirectionalStream"
		| "incomingBidirectionalStreams"
		| "incomingUnidirectionalStreams"
		| "datagrams"
	> {}

/** Who goes first on a full link: the Publisher Priority byte of every
 * SUBGROUP_HEADER we write (draft-ietf-moq-transport-23 11.3.1), lower first
 * (5.1.2). Our SUBSCRIBEs name no Subscriber Priority, so this number alone
 * orders what the hub sends; sendOrderOf gives the way up the same order.
 * Equal numbers share the link. The order is strict: a kind that fills the
 * link stops every one after it. */
export const TRACK_PRIORITY = {
	chat: 16,
	voice: 32,
	camera: 64,
	screen: 128,
	attachment: 192,
};
export type TrackKind = keyof typeof TRACK_PRIORITY;

/** The createUnidirectionalStream option for a stream of `kind`. W3C
 * WebTransport sends the HIGHER sendOrder first, so the priority is negated;
 * inside a kind the newer Group goes first. Every value stays below 0, the
 * default of the control stream, the requests and the datagrams, which
 * therefore keep going first. 2^44 Groups per kind keep the number exact.
 * A browser that does not know the option ignores it. */
export const sendOrderOf = (kind: TrackKind, group = 0n) => ({
	sendOrder: Number(group) - TRACK_PRIORITY[kind] * 2 ** 44,
});

type Opened = { t: MoqtTransport; kind: "webtransport" | "qmux-ws" };

/** A transport kind's name as the UI shows it. */
export const TRANSPORT_NAME = {
	webtransport: "WebTransport",
	"qmux-ws": "QMux over WebSocket",
} as const;

export type TransportDeps = {
	makeWebTransport: (url: string, opts: WebTransportOptions) => MoqtTransport;
	makeQmux: (url: string, opts: SessionOptions) => Session;
};

export const TRANSPORT_DEPS: TransportDeps = {
	makeWebTransport: (url, opts) => new WebTransport(url, opts),
	makeQmux: (url, opts) => new Session(url, opts),
};

/** The QMux WebSocket URL for a server URL: https and moqt:// map to wss on
 * the same host, port and path; wss stays as is. */
export const wssUrlFor = (url: string) =>
	(relayHttps(url) ?? url).replace(/^https:/, "wss:");

/** @moq/qmux throws NotSupportedError for any non-null outgoingMaxAge, and a
 * written QMux datagram is reliable, so there is no age to enforce: the
 * setter becomes a no-op. Its uni streams are opened without the app's
 * sendOrder, which @moq/qmux would act on: they share the link as equals.
 * The rest of Session already is a WebTransport. */
function adaptQmux(s: Session): MoqtTransport {
	const openUni = s.createUnidirectionalStream.bind(s);
	s.createUnidirectionalStream = () => openUni();
	Object.defineProperty(s.datagrams, "outgoingMaxAge", {
		get: () => null,
		set: () => {},
	});
	return s as unknown as MoqtTransport;
}

const closeQuietly = (t: MoqtTransport) => {
	try {
		t.close();
	} catch {
		// already closed
	}
};

/** Auto: QMux joins after QMUX_FALLBACK_DELAY_MS, or at once when
 * WebTransport fails; the first ready wins. Both failing rejects with
 * QMux's error. */
async function race(
	first: Promise<Opened>,
	qx: () => Promise<Opened>,
	signal: AbortSignal,
): Promise<Opened> {
	let timer: ReturnType<typeof setTimeout> | undefined;
	const cancel = () => clearTimeout(timer);
	signal.addEventListener("abort", cancel);
	const second = new Promise<void>((start) => {
		timer = setTimeout(start, QMUX_FALLBACK_DELAY_MS);
		first.catch(() => start());
	}).then(qx);
	try {
		return await Promise.any([first, second]);
	} catch (e) {
		throw (e as AggregateError).errors[1];
	} finally {
		cancel();
		signal.removeEventListener("abort", cancel);
	}
}

/** Opens a session in `mode`, resolving once it is ready; every other
 * attempt started is closed. An abort (the caller left) closes every
 * attempt in flight and starts no new one. */
export async function openTransport(
	mode: TransportMode,
	url: string,
	opts: WebTransportOptions,
	deps: TransportDeps = TRANSPORT_DEPS,
	signal: AbortSignal = new AbortController().signal,
): Promise<Opened> {
	const made: MoqtTransport[] = [];
	const closeAll = () => {
		for (const t of made) closeQuietly(t);
	};
	const dial = async (kind: Opened["kind"], make: () => MoqtTransport) => {
		signal.throwIfAborted();
		const t = make();
		made.push(t);
		t.closed.catch(() => {}); // a loser's or failed attempt's rejection
		await t.ready;
		return { t, kind };
	};
	const wt = () => dial("webtransport", () => deps.makeWebTransport(url, opts));
	// A WebSocket cannot pin certificates (@moq/qmux throws on hashes).
	const qx = () =>
		dial("qmux-ws", () =>
			adaptQmux(
				deps.makeQmux(wssUrlFor(url), {
					protocols: [QMUX_SUBPROTOCOL],
					requireProtocol: true,
				}),
			),
		);
	const pick = { quic: wt, qmux: qx, auto: () => race(wt(), qx, signal) };
	signal.addEventListener("abort", closeAll);
	try {
		const won = await pick[mode]();
		made.splice(made.indexOf(won.t), 1);
		closeAll();
		return won;
	} finally {
		signal.removeEventListener("abort", closeAll);
	}
}
