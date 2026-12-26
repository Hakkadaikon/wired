// Make-before-break between WebTransport and QMux over WebSocket mid-call:
// the new session subscribes everything the old one has, and only then does
// the old one close. While both are subscribed every object arrives twice;
// ObjectDeduper drops the second copy where the two sessions' objects meet.

import { HUB_SETUP_TIMEOUT_MS, type MoqtChatClient } from "./moqtClient";
import type { TransportMode } from "./moqtTransport";

/** The pause after a failed switch, and the longest wait for an old
 * session's close to land before a retry under the same id. */
export const SWITCH_RETRY_DELAY_MS = 2000;

type Position = [bigint, bigint, bigint];

/** Drops an object already seen on a track (by Group, Subgroup and Object
 * ID, within the track's last `window` objects) and reports a gap when an
 * object does not follow the previous one, "late" when it comes before it
 * (reordered: the caller may still place it). Memory is `window` keys per
 * track until forget(track). */
export class ObjectDeduper {
	#window: number;
	#seen = new Map<string, Set<string>>();
	#last = new Map<string, Position>();

	constructor(window: number) {
		if (!(window >= 1)) throw new RangeError("window must be at least 1");
		this.#window = window;
	}

	accept(
		track: string,
		group: bigint,
		subgroup: bigint,
		object: bigint,
	): "new" | "dup" | "gap" | "late" {
		const seen = this.#seen.get(track) ?? new Set<string>();
		const key = `${group}/${subgroup}/${object}`;
		if (seen.has(key)) return "dup";
		seen.add(key);
		if (seen.size > this.#window) {
			const [oldest] = seen;
			seen.delete(oldest);
		}
		this.#seen.set(track, seen);
		const at: Position = [group, subgroup, object];
		const prev = this.#last.get(track);
		if (prev && before(at, prev)) return "late"; // the position stays
		this.#last.set(track, at);
		return !prev || follows(prev, at) ? "new" : "gap";
	}

	/** The track ended (its publisher left): a restart from 0 is new. */
	forget(track: string): void {
		this.#seen.delete(track);
		this.#last.delete(track);
	}
}

// The next Object of the same Subgroup, or the first of another one.
const follows = ([g, s, o]: Position, [group, subgroup, object]: Position) =>
	g === group && s === subgroup ? object === o + 1n : object === 0n;

// Whether `a` comes before `b` (Group, then Subgroup, then Object).
function before(a: Position, b: Position): boolean {
	const i = a.findIndex((v, k) => v !== b[k]);
	return i >= 0 && a[i] < b[i];
}

export type SwitchClient = Pick<
	MoqtChatClient,
	| "close"
	| "subscriptions"
	| "subscribeTrack"
	| "webTransport"
	| "transportKind"
>;

export type SwitchDeps<C> = {
	/** A client that dials `mode` (not connected yet). */
	make(mode: TransportMode): C;
	/** Connects `c` without publishing: the hub lets one session hold a
	 * participant id, and a PUBLISH claims it. */
	connect(c: C): Promise<void>;
	/** Makes `c` the current client; false when another connect took over. */
	swap(c: C): boolean;
	/** Settles the swapped-in `c` before the old one closes (the hub hands a
	 * same-key participant's id over on PUBLISH); false keeps the old one
	 * open (the caller takes over). Absent, the old one closes right after
	 * the swap. */
	adopt?(c: C): Promise<boolean>;
};

export type SwitchResult<C> =
	| { ok: true; client: C; gap?: true }
	| { ok: false; reason: string };

// When a switch away from a client last failed.
const failedAt = new WeakMap<object, number>();

const modeOf = (kind: SwitchClient["transportKind"]): TransportMode =>
	kind === "qmux-ws" ? "qmux" : "quic";

/** Connects `c` and subscribes every track in `subs` on it, resolving once
 * the hub answered each SUBSCRIBE. A track the hub refuses now (its
 * publisher stopped) is left out, as a fresh join would. */
async function establish<C extends SwitchClient>(
	c: C,
	subs: [string, Uint8Array][],
	deps: SwitchDeps<C>,
): Promise<C> {
	let timer: ReturnType<typeof setTimeout> | undefined;
	const late = new Promise<never>((_, reject) => {
		timer = setTimeout(
			() => reject(new Error("the new session did not come up in time")),
			HUB_SETUP_TIMEOUT_MS,
		);
	});
	const up = async () => {
		await deps.connect(c);
		await Promise.all(
			subs.map(([label, name]) => c.subscribeTrack(name, label)),
		);
	};
	try {
		await Promise.race([up(), late]);
		return c;
	} catch (err) {
		c.close();
		throw err;
	} finally {
		clearTimeout(timer);
	}
}

/** Moves the call from `old` to a session over `target`: the old session
 * is closed (NO_ERROR) only after the new one has every subscription
 * established (and adopted, when deps.adopt is given). On failure the old
 * one is kept and no new attempt starts within SWITCH_RETRY_DELAY_MS. If
 * the old session dies first, the call reconnects under the old session's
 * transport and reports a gap. */
export async function switchTransport<C extends SwitchClient>(
	old: C,
	target: TransportMode,
	deps: SwitchDeps<C>,
): Promise<SwitchResult<C>> {
	if (Date.now() - (failedAt.get(old) ?? -Infinity) < SWITCH_RETRY_DELAY_MS)
		return { ok: false, reason: "a switch failed moments ago" };
	const oldWt = old.webTransport;
	const subs = old.subscriptions;
	// Settles when the old session ends, however it ends.
	const died = Promise.allSettled([oldWt?.closed]).then(() => undefined);
	try {
		// An old session already gone dials no `target` attempt.
		const next = oldWt && deps.make(target);
		const up = next && establish(next, subs, deps);
		up?.catch(() => {}); // settled after the old session died: nobody waits
		const won = up && (await Promise.race([up, died]));
		if (!won) {
			next?.close();
			const again = await establish(
				deps.make(modeOf(old.transportKind)),
				subs,
				deps,
			);
			return swapIn(again, deps, { ok: true, client: again, gap: true });
		}
		const r = swapIn(won, deps, { ok: true, client: won });
		if (r.ok && (await deps.adopt?.(won)) !== false) old.close();
		return r;
	} catch (err) {
		failedAt.set(old, Date.now());
		return {
			ok: false,
			reason: err instanceof Error ? err.message : String(err),
		};
	}
}

function swapIn<C extends SwitchClient>(
	c: C,
	deps: SwitchDeps<C>,
	ok: SwitchResult<C>,
): SwitchResult<C> {
	if (deps.swap(c)) return ok;
	c.close();
	return { ok: false, reason: "superseded" };
}

/** The transport a GOAWAY URI's scheme names, for the plain rejoin when no
 * seamless switch is possible: wss:// QMux over WebSocket, https://
 * WebTransport, anything else no opinion (the stored mode). */
export function schemeTransport(uri: string): TransportMode | undefined {
	if (uri.startsWith("wss:")) return "qmux";
	return uri.startsWith("https:") ? "quic" : undefined;
}

/** The transport a GOAWAY's New Session URI names, when it is not the
 * session's own: wss:// means QMux over WebSocket, https:// WebTransport.
 * Undefined keeps today's rejoin. */
export function goawayTarget(
	kind: SwitchClient["transportKind"],
	uri: string,
): TransportMode | undefined {
	if (uri.startsWith("wss:") && kind === "webtransport") return "qmux";
	if (uri.startsWith("https:") && kind === "qmux-ws") return "quic";
	return undefined;
}
