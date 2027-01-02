// One direct WebRTC connection to one peer: an RTCPeerConnection with three
// m-lines, audio, camera and screen, both ways. They exist from the first
// offer on, and media only ever comes and goes with replaceTrack, so a
// connection is negotiated once and never again.
//
// The same end always offers (directRoom.ts picks it). A connection that
// does not come up, or is lost for good, is replaced by a new one under a
// higher `gen`, never repaired: the hub carries the media meanwhile. Every
// await is followed by a look whether the connection is still the current
// one.

import { type LinkRow, linkRows } from "./linkStats";
import { KINDS, type Kind, type SignalBody } from "./rtcSignal";

/** Chrome may never end its gathering (with a proxy configured it did not
 * within 25 s), but has its host candidates after 5 ms; the rest of the time
 * is the STUN server's. */
export const GATHER_CAP_MS = 1000;
/** For the peer's answer and the handshakes, and for a lost link to heal
 * itself. */
export const CONNECT_TIMEOUT_MS = 8000;
/** The pause after an attempt that did not connect; it doubles each time. */
export const RETRY_MS = 30_000;
export const RETRY_MAX_MS = 300_000;
/** The pause after a link that had been up. */
export const RETRY_LOST_MS = 1000;

const MAX_CANDIDATES = 64;
const OPUS_FRAME_MS = 20;
const OPUS_FRAME_TICKS = 960;

type MediaKind = "audio" | "video";

export type DirectLinkDeps = {
	/** This end offers; the other one answers. */
	offerer: boolean;
	createPc(): RTCPeerConnection;
	/** The codecs to offer or accept; undefined keeps the browser's own. */
	codecs?(kind: MediaKind): RTCRtpCodec[] | undefined;
	send(m: SignalBody): void;
	/** A new connection is being set up, with these remote tracks; whatever
	 * came from the one before is over. */
	onOpen(tracks: Record<Kind, MediaStreamTrack>): void;
	/** The connection is up, or no longer. */
	onState(connected: boolean): void;
};

export type DirectLink = {
	/** Starts offering (nothing to do on the answering end). */
	start(): void;
	onSignal(m: SignalBody): void;
	/** What this end sends; null sends nothing. The track stays the
	 * caller's. */
	setTrack(kind: Kind, track: MediaStreamTrack | null): void;
	setMaxBitrate(kind: Kind, bps: number): void;
	/** How many audio packets were played since the last call. They only
	 * count while something plays the audio track. */
	audioPackets(now: number): number;
	/** What the current connection counted so far. */
	stats(): Promise<LinkRow[]>;
	close(): void;
};

// Only what createDirectLink itself would offer: three m-lines, and no more
// candidates than a machine has.
function isOurShape(sdp: string): boolean {
	const media = Array.from(sdp.matchAll(/^m=(\S+)/gm), (m) => m[1]);
	const candidates = sdp.match(/^a=candidate:/gm)?.length ?? 0;
	return media.join() === "audio,video,video" && candidates <= MAX_CANDIDATES;
}

// After setCodecPreferences Firefox (152) still lists the rtcp-fb lines of
// the codecs it left out, and Chrome refuses a description with feedback for
// a payload type its m-line does not have.
function withoutStrayFeedback(sdp: string): string {
	let payloadTypes: string[] = [];
	const keeps = (line: string) => {
		if (line.startsWith("m=")) payloadTypes = line.split(" ").slice(3);
		const pt = /^a=rtcp-fb:(\d+) /.exec(line)?.[1];
		return pt === undefined || payloadTypes.includes(pt);
	};
	return sdp.split("\r\n").filter(keeps).join("\r\n");
}

function gathered(pc: RTCPeerConnection): Promise<void> {
	return new Promise((resolve) => {
		const timer = setTimeout(resolve, GATHER_CAP_MS);
		const check = () => {
			if (pc.iceGatheringState !== "complete") return;
			clearTimeout(timer);
			resolve();
		};
		pc.addEventListener("icegatheringstatechange", check);
		check();
	});
}

const byKind = <T>(of: (kind: Kind, i: number) => T) =>
	Object.fromEntries(KINDS.map((k, i) => [k, of(k, i)])) as Record<Kind, T>;

/** What a sender short of bandwidth or CPU keeps: a face has to move. The
 * screen's size is not fixed here, though its text needs it: Firefox (152)
 * then sends far more than a slow link carries, where it otherwise shrinks
 * the picture and gets through. */
const KEEPS: Partial<Record<Kind, RTCDegradationPreference>> = {
	camera: "maintain-framerate",
};

type Wanted = { active: boolean; maxBitrate?: number };

async function applyTo(s: RTCRtpSender, kind: Kind, want: Wanted) {
	const p = s.getParameters();
	const [encoding] = p.encodings;
	if (!encoding) return;
	if (KEEPS[kind]) p.degradationPreference = KEEPS[kind];
	encoding.active = want.active;
	if (want.maxBitrate) encoding.maxBitrate = want.maxBitrate;
	await s.setParameters(p);
}

// Brings a sender to what `wanted` says at each call. One change at a time:
// Chrome refuses a second setParameters while the first is on its way, so
// what was asked for meanwhile follows once it has settled.
function createTuner(s: RTCRtpSender, kind: Kind, wanted: () => Wanted) {
	let isBusy = false;
	let isStale = false;
	return async () => {
		isStale = true;
		if (isBusy) return;
		isBusy = true;
		while (isStale) {
			isStale = false;
			await applyTo(s, kind, wanted()).catch(() => {}); // closed meanwhile
		}
		isBusy = false;
	};
}

// Counts the packets whose audio has been played by the RTP timestamp of
// the latest one. The timestamp also runs on through a pause, hence the
// limit by the time passed.
function createPacketCounter() {
	let last: number | undefined;
	let lookedAt = 0;
	return (timestamp: number | undefined, now: number): number => {
		const most = 1 + Math.round((now - lookedAt) / OPUS_FRAME_MS);
		lookedAt = now;
		const prev = last;
		last = timestamp ?? last;
		if (last === undefined || last === prev) return 0;
		if (prev === undefined) return 1;
		const frames = ((last - prev) >>> 0) / OPUS_FRAME_TICKS;
		return Math.min(most, Math.max(1, Math.round(frames)));
	};
}

type Conn = {
	pc: RTCPeerConnection;
	transceivers?: Record<Kind, RTCRtpTransceiver>;
	tune?: Record<Kind, () => void>;
	up: boolean;
	countPackets: ReturnType<typeof createPacketCounter>;
};

export function createDirectLink(deps: DirectLinkDeps): DirectLink {
	const tracks = byKind<MediaStreamTrack | null>(() => null);
	const bitrates: Partial<Record<Kind, number>> = {};
	let conn: Conn | undefined;
	let gen = 0;
	let closed = false;
	let retryMs = RETRY_MS;
	// Either the current connection's deadline or the next attempt.
	let timer: ReturnType<typeof setTimeout> | undefined;
	const after = (ms: number, run: () => void) => {
		clearTimeout(timer);
		timer = setTimeout(run, ms);
	};

	// Only on a link that is up: before, there may be no encoding to tune.
	const tune = (kind: Kind) => {
		if (conn?.up) conn.tune?.[kind]();
	};

	// A sender without a track is switched off too: Firefox (152) goes on
	// sending pictures after replaceTrack(null).
	const wantedOf = (kind: Kind) => () => ({
		active: tracks[kind] !== null,
		maxBitrate: bitrates[kind],
	});

	const drop = () => {
		clearTimeout(timer);
		const was = conn;
		conn = undefined;
		was?.pc.close();
		if (was?.up) deps.onState(false);
	};

	// The attempt is over. The offering end makes the next one.
	const fail = (lost = false) => {
		drop();
		if (!deps.offerer || closed) return;
		after(lost ? RETRY_LOST_MS : retryMs, offer);
		if (!lost) retryMs = Math.min(retryMs * 2, RETRY_MAX_MS);
	};

	const onConnected = (c: Conn) => {
		clearTimeout(timer);
		retryMs = RETRY_MS;
		c.up = true;
		KINDS.forEach(tune);
		deps.onState(true);
	};

	const onLost = (c: Conn, final: boolean) => {
		const wasUp = c.up;
		c.up = false;
		if (wasUp) deps.onState(false);
		if (final) fail(wasUp);
		else if (wasUp) after(CONNECT_TIMEOUT_MS, () => fail(true));
	};

	const onStateChange = (c: Conn) => {
		if (conn !== c) return;
		const { connectionState } = c.pc;
		if (connectionState === "connected") onConnected(c);
		if (connectionState === "disconnected") onLost(c, false);
		if (connectionState === "failed") onLost(c, true);
	};

	// The transceivers exist: our tracks and codecs go onto them.
	const equip = async (c: Conn) => {
		const all = c.pc.getTransceivers();
		const transceivers = byKind((_, i) => all[i]);
		c.transceivers = transceivers;
		c.tune = byKind((k) => createTuner(transceivers[k].sender, k, wantedOf(k)));
		deps.onOpen(byKind((k) => transceivers[k].receiver.track));
		for (const k of KINDS) {
			const t = transceivers[k];
			t.direction = "sendrecv";
			const codecs = deps.codecs?.(mediaKind(k));
			if (codecs) t.setCodecPreferences(codecs);
			if (tracks[k]) await t.sender.replaceTrack(tracks[k]);
		}
	};

	// One attempt, from a new connection to our description on its way.
	const attempt = async (t: "offer" | "answer", remote?: string) => {
		const c: Conn = {
			pc: deps.createPc(),
			up: false,
			countPackets: createPacketCounter(),
		};
		conn = c;
		const mine = gen;
		c.pc.addEventListener("connectionstatechange", () => onStateChange(c));
		try {
			if (remote !== undefined)
				await c.pc.setRemoteDescription({ type: "offer", sdp: remote });
			else for (const k of KINDS) c.pc.addTransceiver(mediaKind(k));
			if (conn !== c) return;
			await equip(c);
			await c.pc.setLocalDescription();
			await gathered(c.pc);
			if (conn !== c) return;
			const { sdp } = c.pc.localDescription as RTCSessionDescription;
			deps.send({ t, gen: mine, sdp: withoutStrayFeedback(sdp) });
			after(CONNECT_TIMEOUT_MS, () => fail());
		} catch {
			if (conn === c) fail();
		}
	};

	const begin = (t: "offer" | "answer", remote?: string) => {
		drop();
		// createPc may throw (WebRTC switched off): stay on the hub.
		attempt(t, remote).catch(() => fail());
	};

	const offer = () => {
		// From the clock on: above the gens of a link this one replaces.
		gen = Math.max(gen + 1, Math.floor(Date.now() / 1000));
		begin("offer");
	};

	const onAnswer = (m: SignalBody & { t: "offer" | "answer" }) => {
		const c = conn;
		if (m.gen !== gen || c?.pc.signalingState !== "have-local-offer") return;
		c.pc.setRemoteDescription({ type: "answer", sdp: m.sdp }).catch(() => {
			if (conn === c) fail();
		});
	};

	const onOffer = (m: SignalBody & { t: "offer" | "answer" }) => {
		if (m.gen <= gen) return;
		gen = m.gen;
		begin("answer", m.sdp);
	};

	return {
		start: () => {
			if (deps.offerer && !closed && !conn) offer();
		},
		onSignal: (m) => {
			if (closed || (m.t !== "offer" && m.t !== "answer")) return;
			const expected = deps.offerer ? "answer" : "offer";
			if (m.t !== expected || !isOurShape(m.sdp)) return;
			if (deps.offerer) onAnswer(m);
			else onOffer(m);
		},
		setTrack: (kind, track) => {
			tracks[kind] = track;
			conn?.transceivers?.[kind].sender.replaceTrack(track).catch(() => {});
			tune(kind);
		},
		setMaxBitrate: (kind, bps) => {
			bitrates[kind] = bps;
			tune(kind);
		},
		audioPackets: (now) => {
			const sources =
				conn?.transceivers?.audio.receiver.getSynchronizationSources();
			return conn?.countPackets(sources?.[0]?.rtpTimestamp, now) ?? 0;
		},
		stats: async () => {
			const transceivers = conn?.transceivers;
			if (!conn?.up || !transceivers) return [];
			const report = await conn.pc.getStats();
			return linkRows(
				report.values(),
				byKind((k) => transceivers[k].mid),
			);
		},
		close: () => {
			closed = true;
			drop();
		},
	};
}

const mediaKind = (kind: Kind): MediaKind =>
	kind === "audio" ? "audio" : "video";

// In the order of preference. RED carries each Opus frame again in the next
// packet (RFC 2198), so one lost packet costs nothing, for another 33 kbit/s.
// Opus' own FEC stays on; it stands in where there is no RED (Firefox 152).
const WANTED: Record<MediaKind, string[]> = {
	audio: ["audio/red", "audio/opus"],
	video: ["video/VP8", "video/rtx"],
};

/** Opus, and VP8 with its retransmissions: what every browser has, and an
 * offer a third of the size of the one with every codec. */
export function directCodecs(kind: MediaKind): RTCRtpCodec[] | undefined {
	const all = RTCRtpReceiver.getCapabilities(kind)?.codecs ?? [];
	const codecs = WANTED[kind].flatMap((mime) =>
		all.filter((c) => c.mimeType === mime),
	);
	return codecs.length ? codecs : undefined;
}

/** A browser's connection for createDirectLink; `stunUrl` empty: host
 * candidates only. */
export function createDirectPc(stunUrl: string): RTCPeerConnection {
	return new RTCPeerConnection({
		iceServers: stunUrl ? [{ urls: stunUrl }] : [],
		bundlePolicy: "max-bundle",
	});
}
