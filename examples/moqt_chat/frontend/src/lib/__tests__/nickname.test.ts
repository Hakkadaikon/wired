import { describe, expect, it } from "vitest";
import {
	effectiveNickname,
	isShortNpubShape,
	nicknameHint,
	nicknamePlaceholder,
	profileDisplayName,
} from "../nickname";
import { shortNpub } from "../nostr";

const PK = "cd".repeat(32);

describe("effectiveNickname", () => {
	const rows: [
		string,
		string,
		string | null,
		Parameters<typeof effectiveNickname>[2],
		string,
	][] = [
		[
			"typed wins over everything",
			"Alice",
			PK,
			{ displayName: "D", name: "N" },
			"Alice",
		],
		["typed is trimmed", "  Alice  ", null, undefined, "Alice"],
		["whitespace-only typed falls through", "   ", PK, { name: "N" }, "N"],
		["display_name over name", "", PK, { displayName: "D", name: "N" }, "D"],
		["name when no display_name", "", PK, { name: "N" }, "N"],
		[
			"short npub when logged in without a profile",
			"",
			PK,
			undefined,
			shortNpub(PK),
		],
		["empty when logged out and nothing typed", "", null, undefined, ""],
	];
	it.each(rows)("%s", (_label, typed, pubkey, profile, want) => {
		expect(effectiveNickname(typed, pubkey, profile)).toBe(want);
	});
});

describe("profileDisplayName", () => {
	it("prefers display_name, then name, else empty", () => {
		expect(profileDisplayName({ displayName: "D", name: "N" })).toBe("D");
		expect(profileDisplayName({ name: "N" })).toBe("N");
		expect(profileDisplayName({})).toBe("");
		expect(profileDisplayName(undefined)).toBe("");
	});
});

describe("isShortNpubShape", () => {
	it("is true for exactly what shortNpub produces", () => {
		expect(isShortNpubShape(shortNpub(PK))).toBe(true);
		expect(isShortNpubShape(shortNpub("ab".repeat(32)))).toBe(true);
	});
	it("is false for a typed name, a full npub and an empty string", () => {
		expect(isShortNpubShape("Alice")).toBe(false);
		expect(isShortNpubShape(`npub1${"q".repeat(58)}`)).toBe(false);
		expect(isShortNpubShape("")).toBe(false);
	});
});

describe("nicknamePlaceholder", () => {
	it("names the profile while one is resolved", () => {
		expect(nicknamePlaceholder("Alice", PK)).toBe(
			"Alice (from your Nostr profile)",
		);
	});
	it("shows the short npub while logged in but unresolved (what is sent)", () => {
		expect(nicknamePlaceholder("", PK)).toBe(
			`${shortNpub(PK)} (your Nostr key)`,
		);
	});
	it("keeps today's placeholder while logged out", () => {
		expect(nicknamePlaceholder("", null)).toBe(
			"Shown instead of your participant id",
		);
	});
});

describe("nicknameHint", () => {
	it("explains the typed name wins while a profile name exists", () => {
		expect(nicknameHint("Bob", "Alice")).toBe(
			"Your typed name is used; clear it to use Alice.",
		);
	});
	it("is empty without a typed name or without a profile name", () => {
		expect(nicknameHint("", "Alice")).toBe("");
		expect(nicknameHint("   ", "Alice")).toBe("");
		expect(nicknameHint("Bob", "")).toBe("");
	});
});
