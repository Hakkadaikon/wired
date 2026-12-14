import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { shortNpub } from "@/lib/nostr";
import { presenceTemplate } from "@/lib/nostrRoom";
import { CLOSE_REASONS } from "@/lib/roomAuth";
import { enterRoom } from "@/lib/roomLink";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import { useNotificationsStore } from "@/stores/notificationsStore";
import {
	Countdown,
	RoomClosed,
	useEndOnRoomClosed,
	useHandToasts,
	useIdTakenRetry,
} from "../roomStatus";
import { Toast } from "../toast";

const notify = (text: string) =>
	useNotificationsStore.getState().notify("info", text);

beforeAll(() => {
	(
		globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }
	).IS_REACT_ACT_ENVIRONMENT = true;
});

let root: Root | null = null;
afterEach(() => {
	act(() => root?.unmount());
	root = null;
	document.body.innerHTML = "";
	useNotificationsStore.setState({ notifications: [], toasts: [] });
	vi.useRealTimers();
});

function render(node: React.ReactNode) {
	const el = document.createElement("div");
	document.body.append(el);
	root = createRoot(el);
	act(() => root?.render(node));
	return el;
}

const q = (el: HTMLElement, id: string) =>
	el.querySelector<HTMLElement>(`[data-testid="${id}"]`);

describe("RoomClosed", () => {
	it.each(Object.keys(CLOSE_REASONS))("%s: its message and Back", (token) => {
		const onBack = vi.fn();
		const el = render(<RoomClosed token={token} onBack={onBack} />);
		expect(q(el, "room-closed-message")?.textContent).toBe(
			CLOSE_REASONS[token],
		);
		act(() => q(el, "room-closed-back")?.click());
		expect(onBack).toHaveBeenCalledOnce();
	});

	it("takes the focus to its heading when it appears", () => {
		const el = render(<RoomClosed token="room-ended" onBack={() => {}} />);
		expect(document.activeElement).toBe(el.querySelector("h1"));
	});
});

function Probe({ end }: { end: () => void }) {
	useEndOnRoomClosed(end);
	return null;
}

describe("useEndOnRoomClosed", () => {
	it("ends the session once, as soon as a final reason lands", () => {
		const end = vi.fn();
		render(<Probe end={end} />);
		expect(end).not.toHaveBeenCalled();
		act(() => useMoqtChatStore.getState().setRoomClosed("room-full"));
		act(() => useMoqtChatStore.getState().setMuted(true)); // any other change
		expect(end).toHaveBeenCalledOnce();
		act(() => useMoqtChatStore.getState().setRoomClosed(null));
		expect(end).toHaveBeenCalledOnce();
	});
});

function RetryProbe(p: {
	id: string;
	rejoin: (id: string) => void;
	end?: () => void;
}) {
	useIdTakenRetry(p.id, p.rejoin, p.end ?? (() => {}));
	return null;
}

describe("useIdTakenRetry", () => {
	it("swaps the session to the next free id, says so, ends when none is left", () => {
		const rejoin = vi.fn();
		const end = vi.fn();
		const el = render(
			<>
				<Toast />
				<RetryProbe id="user3" rejoin={rejoin} end={end} />
			</>,
		);
		act(() => useMoqtChatStore.getState().setRoomClosed("id-taken"));
		expect(rejoin).toHaveBeenLastCalledWith("user4");
		expect(useMoqtChatStore.getState().roomClosed).toBeNull();
		expect(el.textContent).toContain(
			"user3 is in use in this room: joined as user4",
		);
		expect(q(el, "toast")?.dataset.level).toBe("info");
		for (const _ of ["user4", "user1", "user2"])
			act(() => useMoqtChatStore.getState().setRoomClosed("id-taken"));
		expect(rejoin).toHaveBeenCalledTimes(3);
		expect(end).toHaveBeenCalledOnce();
		expect(useMoqtChatStore.getState().roomClosed).toBe("id-taken");
		act(() => useMoqtChatStore.getState().setRoomClosed(null));
	});

	it("starts afresh after a connect that held, and in another room", () => {
		const rejoin = vi.fn();
		const end = vi.fn();
		render(<RetryProbe id="user1" rejoin={rejoin} end={end} />);
		const st = () => useMoqtChatStore.getState();
		for (const want of ["user2", "user3", "user4", "user1"]) {
			act(() => st().setConnectionState("connected"));
			act(() => st().setRoomClosed("id-taken"));
			expect(rejoin).toHaveBeenLastCalledWith(want);
			act(() => st().setConnectionState("disconnected"));
		}
		expect(end).not.toHaveBeenCalled();
		// three misses, then a new room: its first miss is not the fourth
		act(() => st().setRoomClosed("id-taken"));
		act(() => st().setRoomClosed("id-taken"));
		enterRoom({ id: "otherRoom00000000000A", host: "0".repeat(64) });
		act(() => st().setRoomClosed("id-taken"));
		act(() => st().setRoomClosed("id-taken"));
		expect(end).not.toHaveBeenCalled();
		act(() => st().setRoomClosed(null));
	});

	// The own id held before, seen as a peer's (our stale session holds it):
	// a signed-in participant takes it back first; a guest skips it.
	it.each([
		["a".repeat(64), "user1"],
		[null, "user4"],
	])("signed in (%s), id-taken on user3 retries %s", (pubkey, want) => {
		const rejoin = vi.fn();
		const st = () => useMoqtChatStore.getState();
		useMoqtChatStore.setState({ nostrPubkey: pubkey });
		render(<RetryProbe id="user1" rejoin={rejoin} />);
		act(() => st().setConnectionState("connected"));
		act(() => st().setConnectionState("disconnected"));
		act(() => root?.render(<RetryProbe id="user3" rejoin={rejoin} />));
		act(() => st().addPeer("user1"));
		act(() => st().setRoomClosed("id-taken"));
		expect(rejoin).toHaveBeenLastCalledWith(want);
		act(() => st().setRoomClosed(null));
		useMoqtChatStore.setState({ nostrPubkey: null, peers: [] });
		sessionStorage.clear();
	});

	// A reload keeps the held id (per room, sessionStorage): the stale
	// session of the page before the reload is reclaimed first.
	it("signed in, the id held before a reload is retried first", () => {
		const rejoin = vi.fn();
		const st = () => useMoqtChatStore.getState();
		useMoqtChatStore.setState({ nostrPubkey: "a".repeat(64) });
		render(<RetryProbe id="user2" rejoin={rejoin} />);
		act(() => st().setConnectionState("connected"));
		act(() => st().setConnectionState("disconnected"));
		act(() => root?.unmount()); // the reload
		render(<RetryProbe id="user4" rejoin={rejoin} />);
		act(() => st().addPeer("user2"));
		act(() => st().setRoomClosed("id-taken"));
		expect(rejoin).toHaveBeenLastCalledWith("user2");
		act(() => st().setRoomClosed(null));
		useMoqtChatStore.setState({ nostrPubkey: null, peers: [] });
		sessionStorage.clear();
	});

	it("leaves every other reason to the final screen", () => {
		const rejoin = vi.fn();
		render(<RetryProbe id="user1" rejoin={rejoin} />);
		act(() => useMoqtChatStore.getState().setRoomClosed("room-full"));
		expect(rejoin).not.toHaveBeenCalled();
		act(() => useMoqtChatStore.getState().setRoomClosed(null));
	});
});

describe("useEndOnRoomClosed and id-taken", () => {
	it("leaves id-taken to the retry (no teardown)", () => {
		const end = vi.fn();
		render(<Probe end={end} />);
		act(() => useMoqtChatStore.getState().setRoomClosed("id-taken"));
		expect(end).not.toHaveBeenCalled();
		act(() => useMoqtChatStore.getState().setRoomClosed(null));
	});
});

describe("Countdown", () => {
	it("shows the time left and ticks each second", () => {
		vi.useFakeTimers({ now: 1_000_000 * 1000 });
		const el = render(<Countdown ends={1_000_000 + 3601} />);
		expect(q(el, "room-countdown")?.textContent).toBe("1:00:01 left");
		act(() => vi.advanceTimersByTime(2000));
		expect(q(el, "room-countdown")?.textContent).toBe("0:59:59 left");
	});

	it("hides once past, and an ends beyond what a room can last", () => {
		vi.useFakeTimers({ now: 1_000_000 * 1000 });
		const el = render(<Countdown ends={1_000_001} />);
		expect(q(el, "room-countdown")).not.toBeNull();
		act(() => vi.advanceTimersByTime(1000));
		expect(q(el, "room-countdown")).toBeNull();
		act(() => root?.render(<Countdown ends={1_000_000 + 10 * 3600} />));
		expect(q(el, "room-countdown")).toBeNull();
	});
});

describe("Countdown colour (D-37)", () => {
	const T0 = 1_000_000;
	it("normal at 30 min, warn under 30 min, danger under 5 min", () => {
		vi.useFakeTimers({ now: T0 * 1000 });
		const el = render(<Countdown ends={T0 + 30 * 60 + 1} />);
		expect(q(el, "room-countdown")?.dataset.level).toBe("normal");
		act(() => vi.advanceTimersByTime(2000));
		expect(q(el, "room-countdown")?.dataset.level).toBe("warn");
		act(() => vi.advanceTimersByTime(25 * 60 * 1000));
		expect(q(el, "room-countdown")?.dataset.level).toBe("danger");
	});

	it("no toast when joining with under 5 min left, nor once past", () => {
		vi.useFakeTimers({ now: T0 * 1000 });
		notify("start");
		const el = render(
			<>
				<Toast />
				<Countdown ends={T0 + 60} />
			</>,
		);
		expect(q(el, "toast")?.textContent).toBe("start");
		for (let i = 0; i < 120; i++) {
			act(() => vi.advanceTimersByTime(1000));
			expect(el.textContent).not.toContain("5 minutes");
		}
	});

	it("toasts a warning once when 5 min are left, stacked with others", () => {
		vi.useFakeTimers({ now: T0 * 1000 });
		const el = render(
			<>
				<Toast />
				<Countdown ends={T0 + 5 * 60 + 1} />
			</>,
		);
		const fives = () =>
			[...el.querySelectorAll<HTMLElement>('[data-testid="toast"]')].filter(
				(t) => t.textContent?.includes("5 minutes left in this room"),
			);
		act(() => notify("before"));
		expect(fives().length).toBe(0);
		act(() => vi.advanceTimersByTime(2000));
		expect(fives().length).toBe(1);
		expect(fives()[0].dataset.level).toBe("warning");
		act(() => notify("after"));
		act(() => vi.advanceTimersByTime(1000));
		expect(fives().length).toBe(1); // the crossing warned once
		expect(el.textContent).toContain("after");
	});
});

function HandProbe() {
	useHandToasts();
	return <Toast />;
}

describe("useHandToasts (D-23)", () => {
	const SPACE = `30312:${"a".repeat(64)}:${"r".repeat(21)}A`;
	const presence = (pubkey: string, hand: boolean) => ({
		...presenceTemplate(SPACE, hand, Math.floor(Date.now() / 1000)),
		pubkey,
		id: pubkey,
		sig: "",
	});
	const setPresence = (p: Record<string, ReturnType<typeof presence>>) =>
		act(() => useMoqtChatStore.getState().setNostrRoom({ presence: p }));

	it("a peer's raised hand toasts its name to everyone; our own does not", () => {
		enterRoom({ id: `${"r".repeat(21)}A`, host: "a".repeat(64) });
		const peer = "b".repeat(64);
		const me = "c".repeat(64);
		act(() => {
			useMoqtChatStore.getState().setNostrPubkey(me);
			useMoqtChatStore
				.getState()
				.setNostrProfile(peer, { displayName: "Alice" });
		});
		const el = render(<HandProbe />);
		// [text, level] for every visible toast, so the level assertion reads
		// Alice's toast and not the helper's own "start" one.
		const pairs = () =>
			[...el.querySelectorAll<HTMLElement>('[data-testid="toast"]')].map(
				(t) => [t.textContent, t.dataset.level],
			);
		act(() => notify("start"));
		// Joining: hands already up (history replay) do not toast.
		setPresence({ [me]: presence(me, false), [peer]: presence(peer, true) });
		expect(pairs()).toEqual([["start", "info"]]);
		setPresence({ [me]: presence(me, true), [peer]: presence(peer, false) });
		expect(pairs()).toEqual([["start", "info"]]); // our own raise
		setPresence({ [me]: presence(me, true), [peer]: presence(peer, true) });
		expect(pairs()).toEqual([
			["start", "info"],
			["Alice raised their hand", "info"],
		]);
		const anon = "d".repeat(64);
		setPresence({ [anon]: presence(anon, false) });
		setPresence({ [anon]: presence(anon, true) });
		expect(pairs()).toEqual([
			["start", "info"],
			["Alice raised their hand", "info"],
			[`${shortNpub(anon)} raised their hand`, "info"],
		]);
	});
});
