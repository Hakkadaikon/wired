// The direct links of one joined page: one per peer that wants one
// (directLink.ts), what is played from each (mediaPath.ts) and what the hub
// still has to carry. An overlay on the hub's session: everything works
// without it, and a peer without a link just stays on the hub.
//
// Two decisions, made at different ends. The receiver picks the source it
// plays and tells the sender ("path"); the sender stops encoding a kind of
// video for the hub only while every peer has said that it plays that kind
// from a direct link that is up.

import {
	createDirectLink,
	type DirectLink,
	type DirectLinkDeps,
} from "./directLink";
import type { DirectPlayback, VideoKind } from "./directPlayback";
import type { LinkRow } from "./linkStats";
import { linkVoice } from "./linkVoice";
import { newRelief, type Relief, relieve, relievedBps } from "./lossRelief";
import {
	hubNeeded,
	newPathState,
	type PathInput,
	type PathState,
	pathStep,
	startOverPath,
} from "./mediaPath";
import { KINDS, type Kind, type Path, type SignalBody } from "./rtcSignal";
import { linkTap } from "./screenTap";
import { newTrial, resumeTrial, type Trial, tryOn } from "./videoTrial";
import type { QualityLevel } from "./voiceQuality";

/** The uplink for each kind of video, shared by the links that carry it:
 * each link encodes on its own. */
const UPLINK_BPS: Record<VideoKind, number> = {
	camera: 1_500_000,
	screen: 2_500_000,
};

/** Connections made for one member: this many at once, then one per
 * LINK_EVERY_MS. Each hello or offer of a member asks for one, which checks
 * the addresses in the member's SDP; without a limit, a member could make
 * this page open connections, and send to those addresses, endlessly. */
export const LINK_BURST = 10;
export const LINK_EVERY_MS = 5000;

/** How often a link's counts are read. */
const COUNT_EVERY_MS = 2000;

export type DirectRoomDeps = Pick<DirectLinkDeps, "createPc" | "codecs"> & {
	localId: string;
	/** To one member (MoqtSignalClient.send). */
	send(peer: string, m: SignalBody): void;
	playback: DirectPlayback;
	/** A direct frame that is to be shown; the callee closes it. */
	draw(peer: string, kind: VideoKind, frame: VideoFrame): void;
	/** `kind` of `peer` is played from `path` now. */
	onPath(peer: string, kind: Kind, path: Path): void;
};

export type DirectRoom = {
	/** A member joined. Its link starts with its hello. */
	addPeer(peer: string): void;
	/** A member left: its link closes at once. */
	removePeer(peer: string): void;
	/** MoqtSignalClient's onSignal. */
	onSignal(peer: string, m: SignalBody, fresh: boolean): void;
	/** What we send on every link, now and later; null sends nothing. */
	setTrack(kind: Kind, track: MediaStreamTrack | null): void;
	/** Every voice frame the hub delivers is reported here; false: the direct
	 * link plays, drop it. */
	takeHubVoice(peer: string): boolean;
	/** DirectPlaybackDeps' onFrame. */
	onDirectFrame(peer: string, kind: VideoKind, frame: VideoFrame): void;
	pathOf(peer: string, kind: Kind): Path;
	/** How the peer's direct voice was over the last reading of the counts. */
	voiceOf(peer: string): QualityLevel;
	/** Whether the hub needs our copy of `kind`. */
	hubActive(kind: VideoKind): boolean;
	/** Once per tick of the drain loop; `now` is performance.now(). */
	tick(now: number): void;
	close(): void;
};

type Record3<T> = Record<Kind, T>;
const each = <T>(of: () => T) =>
	({ audio: of(), camera: of(), screen: of() }) as Record3<T>;

type Link = {
	link: DirectLink;
	connected: boolean;
	input: Record3<Omit<PathInput, "connected">>;
	state: Record3<PathState>;
	/** What the peer says it plays from us. */
	reported: Record3<Path>;
	/** Its latest connection, numbered over the room, and when the counts
	 * were last read. */
	serial: number;
	countedAt: number;
	/** The last reading of the peer's voice, and what it came to. */
	heard?: LinkRow;
	voice: QualityLevel;
	/** What the camera may use of its share. */
	relief: Relief;
	/** Whether our video goes out on this link, or has stopped for a while. */
	trial: Record<VideoKind, Trial>;
};

const newLink = (link: DirectLink): Link => ({
	link,
	connected: false,
	input: each(() => ({ directN: 0, hubN: 0 })),
	state: each(newPathState),
	reported: onHub(),
	serial: 0,
	countedAt: Number.NEGATIVE_INFINITY,
	voice: "none",
	relief: newRelief(),
	trial: { camera: newTrial(), screen: newTrial() },
});

const VIDEO = ["camera", "screen"] as const;

const onHub = () => each<Path>(() => "hub");

type Tracks = Record3<MediaStreamTrack | null>;

// Stops a video that gets nowhere on this link: the peer has the hub's.
function judge(l: Link, tracks: Tracks, rows: LinkRow[]): void {
	for (const kind of VIDEO) {
		const row = rows.find((r) => r.kind === kind && r.dir === "out");
		const { pausedUntil } = l.trial[kind];
		if (!row || !tracks[kind] || pausedUntil !== undefined) continue;
		const { bytes = 0, resentBytes = 0 } = row;
		const shown = l.reported[kind] === "direct";
		const reading = { link: l.serial, bytes, resentBytes, shown };
		l.trial[kind] = tryOn(l.trial[kind], reading, performance.now());
		if (l.trial[kind].pausedUntil !== undefined) l.link.setTrack(kind, null);
	}
}

function resumeDue(l: Link, tracks: Tracks, now: number): void {
	for (const kind of VIDEO) {
		if (now < (l.trial[kind].pausedUntil ?? Number.POSITIVE_INFINITY)) continue;
		l.trial[kind] = resumeTrial(l.trial[kind]);
		l.link.setTrack(kind, tracks[kind]);
	}
}

function heedVoice(l: Link, rows: LinkRow[]): void {
	const row = rows.find((r) => r.kind === "audio" && r.dir === "in");
	l.voice = row ? linkVoice(l.heard, row) : "none";
	l.heard = row;
}

// Keyed by member and never cleared: leaving and joining again gives no new
// burst.
function createLinkBudget() {
	const spent = new Map<string, { n: number; at: number }>();
	return (peer: string): boolean => {
		const now = performance.now();
		const was = spent.get(peer) ?? { n: 0, at: now };
		const n = Math.max(0, was.n - (now - was.at) / LINK_EVERY_MS);
		const ok = n + 1 <= LINK_BURST;
		spent.set(peer, { n: ok ? n + 1 : n, at: now });
		return ok;
	};
}

export function createDirectRoom(deps: DirectRoomDeps): DirectRoom {
	const { localId, playback } = deps;
	// Every member; undefined: no link (yet).
	const peers = new Map<string, Link | undefined>();
	const tracks = each<MediaStreamTrack | null>(() => null);
	const mayConnect = createLinkBudget();
	let opened = 0;

	const shareUplink = () => {
		const up = [...peers.values()].filter(
			(l): l is Link => l?.connected === true,
		);
		for (const { link, relief } of up) {
			const camera = relievedBps(relief, UPLINK_BPS.camera / up.length);
			link.setMaxBitrate("camera", camera);
			link.setMaxBitrate("screen", Math.floor(UPLINK_BPS.screen / up.length));
		}
	};

	// Lowers the camera's rate while packets get lost on a long path. Not the
	// screen's: its text has to stay sharp.
	const heedLoss = (l: Link, rows: LinkRow[]) => {
		const row = rows.find((r) => r.kind === "camera" && r.dir === "out");
		if (!row) return;
		const was = l.relief;
		l.relief = relieve(was, row, performance.now());
		if (l.relief.target !== was.target) shareUplink();
	};

	const readCounts = (peer: string, l: Link, now: number) => {
		if (!l.connected || now - l.countedAt < COUNT_EVERY_MS) return;
		l.countedAt = now;
		const { serial } = l;
		l.link
			.stats()
			.then((rows) => {
				linkTap({ peer, link: serial, t: Date.now(), rows });
				if (!l.connected || l.serial !== serial) return;
				heedVoice(l, rows);
				heedLoss(l, rows);
				judge(l, tracks, rows);
			})
			.catch(() => {}); // the connection closed meanwhile
	};

	// Tells both ends' pages where the kinds that moved are played from now.
	const announce = (peer: string, l: Link, moved: Kind[]) => {
		if (moved.length === 0) return;
		for (const kind of moved) {
			const { src } = l.state[kind];
			if (kind === "audio") playback.setAudioOpen(peer, src === "direct");
			deps.onPath(peer, kind, src);
		}
		const { audio: a, camera: c, screen: s } = l.state;
		deps.send(peer, { t: "path", audio: a.src, camera: c.src, screen: s.src });
	};

	// A new connection has proven nothing yet, even when it replaces the one
	// before within a tick.
	const startOver = (peer: string, l: Link) => {
		const moved = KINDS.filter((k) => l.state[k].src === "direct");
		const now = performance.now();
		for (const k of KINDS) l.state[k] = startOverPath(l.state[k], now);
		l.reported = onHub();
		l.heard = undefined;
		l.serial = ++opened;
		announce(peer, l, moved);
	};

	const open = (peer: string) => {
		const link = createDirectLink({
			offerer: peer > localId, // ids compare as text, alike at both ends
			createPc: () => {
				// The attempt fails like any other: the member stays on the hub.
				if (!mayConnect(peer)) throw new Error("too many connections");
				return deps.createPc();
			},
			codecs: deps.codecs,
			send: (m) => deps.send(peer, m),
			onOpen: (remote) => {
				startOver(peer, l);
				playback.attach(peer, remote);
			},
			onState: (connected) => {
				l.connected = connected;
				shareUplink();
			},
		});
		const l = newLink(link);
		for (const k of KINDS) link.setTrack(k, tracks[k]);
		peers.set(peer, l);
		link.start();
	};

	// The member stays, on the hub.
	const shut = (peer: string) => {
		const l = peers.get(peer);
		if (!l) return;
		peers.set(peer, undefined);
		l.link.close();
		playback.detach(peer);
		for (const kind of KINDS)
			if (l.state[kind].src === "direct") deps.onPath(peer, kind, "hub");
		shareUplink();
	};

	const onHello = (peer: string, fresh: boolean) => {
		if (fresh) shut(peer);
		if (!peers.get(peer)) open(peer);
	};

	const tickPeer = (peer: string, l: Link, now: number) => {
		const { audio } = l.input;
		const packets = l.link.audioPackets(now);
		if (packets > 0) audio.directAt = now;
		audio.directN += packets;
		const moved = KINDS.filter((kind) => {
			const { src } = l.state[kind];
			const input = { ...l.input[kind], connected: l.connected };
			l.state[kind] = pathStep(l.state[kind], kind, input, now);
			return l.state[kind].src !== src;
		});
		announce(peer, l, moved);
	};

	const pathOf = (peer: string, kind: Kind): Path =>
		peers.get(peer)?.state[kind].src ?? "hub";

	return {
		addPeer: (peer) => {
			if (!peers.has(peer)) peers.set(peer, undefined);
		},
		removePeer: (peer) => {
			shut(peer);
			peers.delete(peer);
		},
		onSignal: (peer, m, fresh) => {
			if (!peers.has(peer)) return;
			if (m.t === "hello") return onHello(peer, fresh);
			if (m.t === "bye") return shut(peer);
			const l = peers.get(peer);
			if (l && m.t === "path") l.reported = m;
			l?.link.onSignal(m);
		},
		setTrack: (kind, track) => {
			tracks[kind] = track;
			for (const l of peers.values()) {
				if (l && kind !== "audio") l.trial[kind] = newTrial();
				l?.link.setTrack(kind, track);
			}
		},
		takeHubVoice: (peer) => {
			const l = peers.get(peer);
			if (l) l.input.audio.hubN++;
			return pathOf(peer, "audio") === "hub";
		},
		onDirectFrame: (peer, kind, frame) => {
			const input = peers.get(peer)?.input[kind];
			if (input) {
				input.directN++;
				input.directAt = performance.now();
			}
			if (pathOf(peer, kind) === "direct") deps.draw(peer, kind, frame);
			else frame.close();
		},
		pathOf,
		voiceOf: (peer) => peers.get(peer)?.voice ?? "none",
		hubActive: (kind) =>
			hubNeeded([...peers.keys()], (peer) => {
				const l = peers.get(peer);
				return (
					l?.connected === true &&
					l.reported[kind] === "direct" &&
					l.trial[kind].pausedUntil === undefined
				);
			}),
		tick: (now) => {
			for (const [peer, l] of peers) {
				if (!l) continue;
				tickPeer(peer, l, now);
				resumeDue(l, tracks, now);
				readCounts(peer, l, now);
			}
		},
		close: () => {
			for (const [peer, l] of [...peers]) {
				if (l) deps.send(peer, { t: "bye" });
				shut(peer);
			}
			peers.clear();
			playback.close();
		},
	};
}
