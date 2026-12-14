import { act, StrictMode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { fetchLobbyStats } from "@/lib/lobbyClient";
import { JoinScreen } from "../joinScreen";
import { LOBBY_URL, LobbyStats, LobbyStatsView } from "../lobbyStats";

vi.mock("@/lib/lobbyClient", async (orig) => ({
	...(await orig<typeof import("@/lib/lobbyClient")>()),
	fetchLobbyStats: vi.fn(),
}));
const fetchMock = vi.mocked(fetchLobbyStats);
const STATS = { rooms: 1, roomsMax: 3, people: 2, peopleMax: 12 };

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
	fetchMock.mockReset();
});

async function mount(node: React.ReactNode) {
	const el = document.createElement("div");
	document.body.append(el);
	root = createRoot(el);
	await act(async () => root?.render(node));
	return el;
}

const text = (el: HTMLElement, id: string) =>
	el.querySelector(`[data-testid="${id}"]`)?.textContent;

describe("LobbyStatsView", () => {
	it("reads the counts as numerator/denominator", async () => {
		const el = await mount(<LobbyStatsView stats={STATS} />);
		expect(text(el, "lobby-rooms")).toBe("Rooms 1/3");
		expect(text(el, "lobby-talking")).toBe("Talking 2/12");
	});

	it.each([null, undefined])("shows a quiet dash for %s", async (stats) => {
		const el = await mount(<LobbyStatsView stats={stats} />);
		expect(text(el, "lobby-rooms")).toBe("Rooms —");
		expect(text(el, "lobby-talking")).toBe("Talking —");
		expect(el.querySelector('[role="alert"]')).toBeNull();
		expect(el.querySelector('[data-testid="toast"]')).toBeNull();
		const dashes = el.querySelectorAll('[aria-label="unknown"]');
		expect([...dashes].map((d) => d.textContent)).toEqual(["—", "—"]);
	});

	it("is a group named Server status", async () => {
		const el = await mount(<LobbyStatsView stats={STATS} />);
		const g = el.querySelector("fieldset");
		expect(g?.getAttribute("aria-label")).toBe("Server status");
		expect(el.querySelector('[aria-label="unknown"]')).toBeNull();
	});
});

const HASH = "ab".repeat(32);

describe("LobbyStats", () => {
	it("pins the form's hash when the lobby shares its host", async () => {
		fetchMock.mockResolvedValue(STATS);
		const el = await mount(
			<LobbyStats formUrl="https://localhost:4433/" certHash={HASH} />,
		);
		expect(fetchMock).toHaveBeenCalledWith(LOBBY_URL, [HASH]);
		expect(text(el, "lobby-rooms")).toBe("Rooms 1/3");
	});

	it("does not pin a hash that is not 64 hex digits", async () => {
		fetchMock.mockResolvedValue(STATS);
		await mount(<LobbyStats formUrl="https://localhost:4433/" certHash="ab" />);
		expect(fetchMock).toHaveBeenCalledWith(LOBBY_URL, []);
	});

	it("does not reopen a session while typing an unpinned URL", async () => {
		fetchMock.mockResolvedValue(STATS);
		const at = (u: string) => <LobbyStats formUrl={u} certHash={HASH} />;
		await mount(at("https://example.org/"));
		await act(async () => root?.render(at("https://example.org:1/")));
		await act(async () => root?.render(at("https://example.net/")));
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it("keeps one poller under StrictMode and stops it on unmount", async () => {
		vi.useFakeTimers();
		fetchMock.mockResolvedValue(STATS);
		await mount(
			<StrictMode>
				<LobbyStats formUrl="https://localhost:4433/" certHash="" />
			</StrictMode>,
		);
		const calls = fetchMock.mock.calls.length;
		await act(async () => vi.advanceTimersByTime(30_000));
		expect(fetchMock.mock.calls.length).toBe(calls + 1);
		act(() => root?.unmount());
		root = null;
		await act(async () => vi.advanceTimersByTime(60_000));
		expect(fetchMock.mock.calls.length).toBe(calls + 1);
		vi.useRealTimers();
	});

	it("is on the join card", async () => {
		fetchMock.mockResolvedValue(STATS);
		const noop = () => {};
		const el = await mount(
			<JoinScreen
				url="https://localhost:4433/"
				setUrl={noop}
				certHash=""
				setCertHash={noop}
				relaysText=""
				setRelaysText={noop}
				transport="auto"
				setTransport={noop}
				nickname=""
				setNickname={noop}
				participantId="user1"
				setParticipantId={noop}
				connecting={false}
				onJoin={noop}
				onClearSaved={noop}
				room={null}
				roomError={null}
				setRoom={noop}
			/>,
		);
		expect(text(el, "lobby-rooms")).toBe("Rooms 1/3");
	});
});
