import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { useMoqtChat } from "@/hooks/useMoqtChat";
import { type ChatMessage, useMoqtChatStore } from "@/stores/moqtChatStore";
import Home from "../page";

beforeAll(() => {
	(
		globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }
	).IS_REACT_ACT_ENVIRONMENT = true;
	vi.stubGlobal("AudioContext", class {}); // jsdom has none
});

let root: Root | null = null;
let rowsRendered = 0;
const AT = new Date(2026, 0, 2, 15, 4).getTime();

/** A message whose row counts its renders: only the row's clock reads `at`. */
const message = (id: number): ChatMessage => ({
	id,
	senderId: "peer",
	text: `m${id}`,
	own: false,
	get at() {
		rowsRendered++;
		return AT;
	},
});
const store = useMoqtChatStore;
const rows = () => document.querySelectorAll("[data-testid=message]");

beforeEach(() => {
	const host = document.createElement("div");
	document.body.append(host);
	root = createRoot(host);
	act(() => root?.render(<Home />));
	act(() =>
		store.setState({
			connectionState: "connected",
			messages: [1, 2, 3, 4, 5].map(message),
		}),
	);
	expect(rows()).toHaveLength(5);
	rowsRendered = 0;
});
afterEach(() => {
	act(() => root?.unmount());
	root = null;
	document.body.innerHTML = "";
	store.setState(store.getInitialState());
});

it("appending one message renders one row, with its 24 h time", () => {
	act(() => store.setState((s) => ({ messages: [...s.messages, message(6)] })));
	expect(rows()).toHaveLength(6);
	expect(rows()[5].querySelector(".message__time")?.textContent).toBe("15:04");
	expect(rowsRendered).toBe(1);
});

it("a render of the page itself renders no row", () => {
	act(() => store.setState({ connectionState: "connecting" }));
	expect(rows()).toHaveLength(5);
	expect(rowsRendered).toBe(0);
});

it("the 100 ms speaking poll renders no row, changed or not", () => {
	const { setSpeaking, setLocalSpeaking } = store.getState();
	act(() => setSpeaking("peer", false));
	rowsRendered = 0;
	for (let i = 0; i < 10; i++)
		act(() => {
			setSpeaking("peer", false);
			setLocalSpeaking(false);
		});
	expect(rowsRendered).toBe(0);
	act(() => {
		setSpeaking("peer", true);
		setLocalSpeaking(true);
	});
	expect(rowsRendered).toBe(0);
});

const probeRendered = vi.fn();
function Probe() {
	useMoqtChat();
	probeRendered();
	return null;
}

it("a store change the session hook does not use renders not even its caller", () => {
	act(() => root?.render(<Probe />));
	probeRendered.mockClear();
	act(() => store.getState().setSpeaking("peer", true));
	expect(probeRendered).not.toHaveBeenCalled();
});
