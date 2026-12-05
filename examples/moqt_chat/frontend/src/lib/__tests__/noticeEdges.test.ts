import { describe, expect, it } from "vitest";
import {
	CONN_PHASE_START,
	type ConnPhase,
	connectionNotice,
	couldNotConnectText,
	panelErrorNotice,
	roomClosedText,
} from "@/lib/noticeEdges";
import { closeMessage } from "@/lib/roomAuth";

describe("panelErrorNotice (state-like error fields)", () => {
	it.each([
		["empty to a text raises it", null, "mic denied", "mic denied"],
		["the same text again raises nothing", "mic denied", "mic denied", null],
		[
			"a different text raises the new one",
			"mic denied",
			"no camera",
			"no camera",
		],
		["back to empty raises nothing", "mic denied", null, null],
		["empty to empty raises nothing", null, null, null],
		[
			"an undefined prev counts as empty",
			undefined,
			"mic denied",
			"mic denied",
		],
	] as const)("%s", (_, prev, curr, want) => {
		const got = panelErrorNotice(prev, curr);
		if (want === null) expect(got).toBeNull();
		else expect(got).toEqual({ level: "error", text: want, toast: false });
	});

	it("re-arms after an empty gap: the same text raises again", () => {
		expect(panelErrorNotice(null, "x")).not.toBeNull();
		expect(panelErrorNotice("x", null)).toBeNull();
		expect(panelErrorNotice(null, "x")).not.toBeNull();
	});
});

describe("couldNotConnectText", () => {
	it("prefixes the raw connect error for the history; null stays null", () => {
		expect(couldNotConnectText("Opening handshake failed.")).toBe(
			"Could not connect: Opening handshake failed.",
		);
		expect(couldNotConnectText(null)).toBeNull();
	});

	it.each([
		[
			"closed",
			"Could not connect: the hub closed the session before it was ready",
		],
		[
			"no hub SETUP in time",
			"Could not connect: the hub did not answer in time",
		],
	])("words the client's own reason %s for a reader", (raw, text) => {
		expect(couldNotConnectText(raw)).toBe(text);
	});
});

// Drives a sequence of {joined, connectionState} snapshots through the
// latch and collects what was raised.
function run(
	steps: {
		joined: boolean;
		connectionState: "connecting" | "connected" | "disconnected";
		roomClosed?: string | null;
	}[],
	start: ConnPhase = CONN_PHASE_START,
) {
	let phase = start;
	const raised: string[] = [];
	const toasts: boolean[] = [];
	for (const snap of steps) {
		const r = connectionNotice(phase, snap);
		phase = r.phase;
		if (r.notice) {
			raised.push(`${r.notice.level}:${r.notice.text}`);
			toasts.push(r.notice.toast);
		}
	}
	return { phase, raised, toasts };
}

const up = { joined: true, connectionState: "connected" as const };
const lost = { joined: true, connectionState: "disconnected" as const };
const retrying = { joined: true, connectionState: "connecting" as const };

describe("roomClosedText", () => {
	it("is the final screen's own message after Room closed", () => {
		expect(roomClosedText("no-such-room")).toBe(
			`Room closed: ${closeMessage("no-such-room")}`,
		);
		expect(roomClosedText("room-ended")).toBe(
			"Room closed: The room has ended.",
		);
	});

	it("is null for no close, and for id-taken (it retries with its own toast)", () => {
		expect(roomClosedText(null)).toBeNull();
		expect(roomClosedText("id-taken")).toBeNull();
	});
});

describe("connectionNotice (loss / recovery latch)", () => {
	it("the first connect of a join raises nothing", () => {
		const { raised } = run([
			{ joined: false, connectionState: "disconnected" },
			{ joined: false, connectionState: "connecting" },
			up,
		]);
		expect(raised).toEqual([]);
	});

	it("a loss raises Connection lost once, as an error without a toast", () => {
		const { raised, toasts } = run([up, lost, lost]);
		expect(raised).toEqual(["error:Connection lost"]);
		expect(toasts).toEqual([false]);
	});

	it("a recovery raises Reconnected once, as an info with a toast", () => {
		const { raised, toasts } = run([up, lost, retrying, up]);
		expect(raised).toEqual(["error:Connection lost", "info:Reconnected"]);
		expect(toasts).toEqual([false, true]);
	});

	it("a 5-attempt reconnect loop is one loss and one recovery", () => {
		const loop: Parameters<typeof run>[0] = [up];
		for (let i = 0; i < 5; i++) loop.push(lost, retrying);
		loop.push(up);
		const { raised } = run(loop);
		expect(raised).toEqual(["error:Connection lost", "info:Reconnected"]);
	});

	it("a deliberate leave raises nothing, and the next join is no Reconnected", () => {
		const { raised } = run([
			up,
			{ joined: false, connectionState: "disconnected" },
			{ joined: false, connectionState: "connecting" },
			up,
		]);
		expect(raised).toEqual([]);
	});

	it("a room end (roomClosed set) is not a loss", () => {
		const { raised } = run([
			up,
			{
				joined: true,
				connectionState: "disconnected",
				roomClosed: "room-ended",
			},
		]);
		expect(raised).toEqual([]);
	});

	it("connected -> connecting -> connected while joined (GOAWAY / id-taken rejoin) raises nothing", () => {
		const { raised } = run([up, retrying, up]);
		expect(raised).toEqual([]);
	});

	it("a loss followed by leaving resets: a later fresh join is no Reconnected", () => {
		const { raised } = run([
			up,
			lost,
			{ joined: false, connectionState: "disconnected" },
			{ joined: false, connectionState: "connecting" },
			up,
		]);
		expect(raised).toEqual(["error:Connection lost"]);
	});
});
