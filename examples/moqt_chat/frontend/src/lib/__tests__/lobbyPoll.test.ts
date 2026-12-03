import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { LobbyStats } from "../lobbyClient";
import { startLobbyPoll } from "../lobbyPoll";

const STATS: LobbyStats = { rooms: 1, roomsMax: 3, people: 2, peopleMax: 12 };
let visibility: DocumentVisibilityState = "visible";

function setVisibility(v: DocumentVisibilityState) {
	visibility = v;
	document.dispatchEvent(new Event("visibilitychange"));
}

describe("startLobbyPoll", () => {
	let stop = () => {};
	beforeEach(() => {
		vi.useFakeTimers();
		visibility = "visible";
		vi.spyOn(document, "visibilityState", "get").mockImplementation(
			() => visibility,
		);
	});
	afterEach(() => {
		stop();
		vi.restoreAllMocks();
		vi.useRealTimers();
	});

	const start = (
		load = vi.fn(async (): Promise<LobbyStats | null> => STATS),
		onStats = vi.fn(),
	) => {
		stop = startLobbyPoll({ load, onStats });
		return { load, onStats };
	};

	it("loads on start", async () => {
		const { load, onStats } = start();
		await vi.advanceTimersByTimeAsync(0);
		expect(load).toHaveBeenCalledTimes(1);
		expect(onStats).toHaveBeenCalledWith(STATS);
	});

	it("polls every 30 s while visible", async () => {
		const { load } = start();
		await vi.advanceTimersByTimeAsync(30_000);
		expect(load).toHaveBeenCalledTimes(2);
		await vi.advanceTimersByTimeAsync(30_000);
		expect(load).toHaveBeenCalledTimes(3);
	});

	it("no poll while hidden", async () => {
		const { load } = start();
		setVisibility("hidden");
		await vi.advanceTimersByTimeAsync(90_000);
		expect(load).toHaveBeenCalledTimes(1);
	});

	it("refetches once on becoming visible", async () => {
		const { load } = start();
		setVisibility("hidden");
		await vi.advanceTimersByTimeAsync(0);
		setVisibility("visible");
		await vi.advanceTimersByTimeAsync(0);
		expect(load).toHaveBeenCalledTimes(2);
	});

	it("one in flight", async () => {
		const load = vi.fn(() => new Promise<LobbyStats | null>(() => {}));
		start(load);
		await vi.advanceTimersByTimeAsync(60_000);
		setVisibility("visible");
		expect(load).toHaveBeenCalledTimes(1);
	});

	it("stop clears timer and listener", async () => {
		const { load } = start();
		await vi.advanceTimersByTimeAsync(0);
		stop();
		await vi.advanceTimersByTimeAsync(90_000);
		setVisibility("visible");
		expect(load).toHaveBeenCalledTimes(1);
	});

	it("no onStats after stop", async () => {
		let resolve: (s: LobbyStats | null) => void = () => {};
		const load = vi.fn(
			() =>
				new Promise<LobbyStats | null>((r) => {
					resolve = r;
				}),
		);
		const { onStats } = start(load);
		stop();
		resolve(STATS);
		await vi.advanceTimersByTimeAsync(0);
		expect(onStats).not.toHaveBeenCalled();
	});

	it("onStats(null) on load failure", async () => {
		const { onStats } = start(vi.fn(async () => Promise.reject(new Error())));
		await vi.advanceTimersByTimeAsync(0);
		expect(onStats).toHaveBeenCalledWith(null);
	});
});
