// The saved opt-out of direct connections, through the page: a wrong turn here
// shows the peers an address its user chose to keep.
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import {
	clearJoinPrefs,
	type JoinPrefs,
	loadJoinPrefs,
	saveJoinPrefs,
} from "@/lib/joinPrefs";
import { useMoqtChatStore } from "@/stores/moqtChatStore";
import Home from "../page";

vi.mock("@/lib/moqtClient", async (orig) => ({
	...(await orig<object>()),
	MoqtChatClient: vi.fn(function (this: object) {
		Object.assign(this, {
			connect: () => new Promise(() => {}),
			close: () => {},
		});
	}),
}));

const ROOM = `room=${"A".repeat(22)}&host=${"cd".repeat(32)}`;
const PREFS: JoinPrefs = {
	url: "https://h:4433/",
	certHash: "",
	name: "user1",
};
const isOn = () => useMoqtChatStore.getState().directEnabled;
const $ = (id: string) =>
	document.querySelector<HTMLElement>(`[data-testid="${id}"]`);

beforeAll(() => {
	(
		globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }
	).IS_REACT_ACT_ENVIRONMENT = true;
});
let root: Root | undefined;
beforeEach(() => {
	vi.useFakeTimers();
	for (const name of ["VideoDecoder", "EncodedVideoChunk", "AudioContext"])
		vi.stubGlobal(name, function ctor() {});
	useMoqtChatStore.setState({ directEnabled: true });
});
afterEach(() => {
	act(() => root?.unmount());
	document.body.innerHTML = "";
	clearJoinPrefs();
	window.history.replaceState(null, "", "/");
	useMoqtChatStore.setState(useMoqtChatStore.getInitialState());
	vi.unstubAllGlobals();
	vi.useRealTimers();
});

async function visit(search: string, saved?: JoinPrefs) {
	if (saved) saveJoinPrefs(saved);
	window.history.replaceState(null, "", `/?${ROOM}${search}`);
	const host = document.createElement("div");
	document.body.append(host);
	root = createRoot(host);
	act(() => root?.render(<Home />));
	await act(async () => vi.advanceTimersByTime(1)); // the saved form is in
}
const join = () => act(async () => $("connect")?.click());

it("a saved opt-out holds from the page's start, and through a join", async () => {
	await visit("", { ...PREFS, direct: false });
	expect(isOn()).toBe(false);
	await join();
	expect(loadJoinPrefs()?.direct).toBe(false);
});

it("joining saves what the switch says", async () => {
	await visit("", PREFS);
	act(() => $("direct-toggle")?.click());
	clearJoinPrefs(); // only the join is left to save it
	await join();
	expect(loadJoinPrefs()?.direct).toBe(false);
});

it("joining once with ?direct=0 does not save it", async () => {
	await visit("&direct=0", { ...PREFS, direct: true });
	useMoqtChatStore.setState({ directEnabled: false });
	await join();
	expect(loadJoinPrefs()).toMatchObject({ name: "user1", direct: true });
});
