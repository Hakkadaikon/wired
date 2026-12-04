import { describe, expect, it, vi } from "vitest";
import {
	currentNickname,
	type NicknameState,
	startNicknameSync,
} from "../nicknameSync";
import { shortNpub } from "../nostr";

const A = "ab".repeat(32);
const B = "cd".repeat(32);

function fakeStore(init: NicknameState) {
	let s = init;
	const listeners = new Set<() => void>();
	return {
		state: () => s,
		set(patch: Partial<NicknameState>) {
			s = { ...s, ...patch };
			for (const l of [...listeners]) l();
		},
		subscribe(l: () => void) {
			listeners.add(l);
			return () => listeners.delete(l);
		},
	};
}

function start(
	typed: string,
	init: NicknameState,
	send: (n: string) => Promise<void> = () => Promise.resolve(),
) {
	const store = fakeStore(init);
	const sent: string[] = [];
	const own: string[] = [];
	const stop = startNicknameSync({
		typed,
		localId: "user1",
		state: store.state,
		subscribe: store.subscribe,
		send: (n) => {
			sent.push(n);
			return send(n);
		},
		setNickname: (id, n) => {
			expect(id).toBe("user1");
			own.push(n);
		},
	});
	return { store, sent, own, stop };
}

describe("currentNickname", () => {
	it("reads the profile of the CURRENT pubkey only", () => {
		const profiles = { [A]: { displayName: "Alice" } };
		expect(
			currentNickname("", { nostrPubkey: A, nostrProfiles: profiles }),
		).toBe("Alice");
		expect(
			currentNickname("", { nostrPubkey: B, nostrProfiles: profiles }),
		).toBe(shortNpub(B));
	});
	it("ignores every profile while logged out", () => {
		const profiles = { [A]: { name: "Alice" } };
		expect(
			currentNickname("", { nostrPubkey: null, nostrProfiles: profiles }),
		).toBe("");
		expect(
			currentNickname("Bob", { nostrPubkey: null, nostrProfiles: profiles }),
		).toBe("Bob");
	});
});

describe("startNicknameSync", () => {
	it("join before resolve announces the short npub", () => {
		const { sent, own } = start("", { nostrPubkey: A, nostrProfiles: {} });
		expect(sent).toEqual([shortNpub(A)]);
		expect(own).toEqual([shortNpub(A)]);
	});

	it("join after resolve announces the profile name", () => {
		const { sent } = start("", {
			nostrPubkey: A,
			nostrProfiles: { [A]: { displayName: "Alice" } },
		});
		expect(sent).toEqual(["Alice"]);
	});

	it("a late resolve re-sends and updates the own entry", () => {
		const { store, sent, own } = start("", {
			nostrPubkey: A,
			nostrProfiles: {},
		});
		store.set({ nostrProfiles: { [A]: { displayName: "Alice" } } });
		expect(sent).toEqual([shortNpub(A), "Alice"]);
		expect(own).toEqual([shortNpub(A), "Alice"]);
	});

	it("an unchanged effective name is not re-sent", () => {
		const { store, sent } = start("", {
			nostrPubkey: A,
			nostrProfiles: { [A]: { name: "Alice" } },
		});
		store.set({
			nostrProfiles: { [A]: { name: "Alice" }, [B]: { name: "X" } },
		});
		expect(sent).toEqual(["Alice"]);
	});

	it("a typed name wins; a resolve changes nothing", () => {
		const { store, sent } = start("Bob", {
			nostrPubkey: A,
			nostrProfiles: {},
		});
		store.set({ nostrProfiles: { [A]: { displayName: "Alice" } } });
		expect(sent).toEqual(["Bob"]);
	});

	it("nothing typed and logged out announces nothing", () => {
		const { sent, own } = start("", { nostrPubkey: null, nostrProfiles: {} });
		expect(sent).toEqual([]);
		expect(own).toEqual([]);
	});

	it("logout clears the own entry without sending an empty name", () => {
		const { store, sent, own } = start("", {
			nostrPubkey: A,
			nostrProfiles: {},
		});
		store.set({ nostrPubkey: null });
		expect(sent).toEqual([shortNpub(A)]);
		expect(own).toEqual([shortNpub(A), ""]);
	});

	it("a late resolve for a logged-out key changes nothing", () => {
		const { store, sent } = start("", { nostrPubkey: A, nostrProfiles: {} });
		store.set({ nostrPubkey: null });
		store.set({ nostrProfiles: { [A]: { displayName: "Alice" } } });
		expect(sent).toEqual([shortNpub(A)]);
	});

	it("a previous key's late resolve never leaks into the current login", () => {
		const { store, sent } = start("", { nostrPubkey: B, nostrProfiles: {} });
		store.set({ nostrProfiles: { [A]: { displayName: "Alice" } } });
		store.set({
			nostrProfiles: { [A]: { displayName: "Alice" }, [B]: { name: "Bea" } },
		});
		expect(sent).toEqual([shortNpub(B), "Bea"]);
	});

	it("a rejected send is swallowed", async () => {
		const { store } = start("", { nostrPubkey: A, nostrProfiles: {} }, () =>
			Promise.reject(new Error("not connected")),
		);
		store.set({ nostrProfiles: { [A]: { name: "Alice" } } });
		await vi.waitFor(() => {}); // a rejection would fail the test run
	});

	it("stop() unsubscribes", () => {
		const { store, sent, stop } = start("", {
			nostrPubkey: A,
			nostrProfiles: {},
		});
		stop();
		store.set({ nostrProfiles: { [A]: { displayName: "Alice" } } });
		expect(sent).toEqual([shortNpub(A)]);
	});
});
