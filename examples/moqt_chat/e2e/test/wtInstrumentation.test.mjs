// WT_INSTRUMENTATION_SCRIPT's session log: the join card's LobbyStats
// opens a short ?lobby=1 WebTransport on mount and always closes it
// (frontend lobbyClient.ts's fetchLobbyStats), so a liveness check over
// window.__wtEvents ("no transport closed") must never see a lobby
// session -- the instrumentation records them in __wtLobbyEvents instead,
// keyed on the constructor's URL.
import assert from "node:assert/strict";
import { test } from "node:test";
import { WT_INSTRUMENTATION_SCRIPT } from "../lib/stabilityClient.mjs";

function instrumentedWindow() {
	const window = {
		WebTransport: class {
			constructor(url) {
				this.url = url;
				this.ready = Promise.resolve();
				this.closed = new Promise(() => {});
			}
			createUnidirectionalStream() {}
		},
	};
	// setInterval is shadowed with a no-op so the script's 1 s
	// decode-timeline timer cannot keep the test process alive.
	new Function("window", "setInterval", WT_INSTRUMENTATION_SCRIPT)(
		window,
		() => {},
	);
	return window;
}

test("a lobby WebTransport is recorded apart from room sessions", () => {
	const window = instrumentedWindow();
	new window.WebTransport("https://127.0.0.1:4434/?lobby=1");
	new window.WebTransport("https://127.0.0.1:25433/");
	assert.equal(window.__wtEvents.length, 1);
	assert.equal(window.__wtEvents[0].url, "https://127.0.0.1:25433/");
	assert.equal(window.__wtLobbyEvents.length, 1);
	assert.equal(
		window.__wtLobbyEvents[0].url,
		"https://127.0.0.1:4434/?lobby=1",
	);
});
