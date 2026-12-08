import { describe, expect, it } from "vitest";
import { canonMoqt, httpsToMoqt, moqtToHttps, relayHttps } from "../moqtUri";

// Shared with the SDK suite (tests/app/moquri_test.c); keep both verbatim.
const VECS: [string, string | null][] = [
	["moqt://Example.COM/app", "moqt://example.com:443/app"],
	["MOQT://example.com", "moqt://example.com:443"],
	["moqt://example.com./x", "moqt://example.com:443/x"],
	["moqt://example.com../x", null],
	["moqt://example.com:0443/a", "moqt://example.com:443/a"],
	["moqt://example.com:/a", "moqt://example.com:443/a"],
	["moqt://example.com:4433/a?b=1#frag:x", "moqt://example.com:4433/a?b=1"],
	["moqt://ex%41mple.com/%7euser/%2f", "moqt://example.com:443/~user/%2F"],
	["moqt://example.com/a/../b/./c", "moqt://example.com:443/a/../b/./c"],
	[
		"moqt://example.com/.well-known/moqt",
		"moqt://example.com:443/.well-known/moqt",
	],
	["moqt://192.0.2.1:4433", "moqt://192.0.2.1:4433"],
	["moqt://[2001:DB8::1]:8443/", "moqt://[2001:db8::1]:8443/"],
	["moqt://[fe80::1%25eth0]/", null],
	["moqt://[v1.x]/", null],
	["moqt://user@example.com/", null],
	["moqt:///path", null],
	["moqt://.:443/", null],
	["moqt://ex%C3%A4mple.com/", null],
	["moqt://ex\xC3\xA4mple.com/", null],
	["moqt://example.com:65536/", null],
	["moqt://example.com/%zz", null],
	["https://example.com/", null],
	["moqt://a%3ab.com", "moqt://a%3Ab.com:443"],
	["moqt://a%00b.com/", null],
	["moqt://a%20b.com/", null],
	["moqt://exa mple.com/", null],
	["moqt://h/a b", null],
	["moqt://h:65535", "moqt://h:65535"],
	["moqt://h:0", "moqt://h:0"],
	["moqt://h:000", "moqt://h:0"],
	["moqt://h?x", "moqt://h:443?x"],
	["moqt://h#f", "moqt://h:443"],
	["moqt://h%2E", "moqt://h:443"],
	["moqt://h%2E%2E", null],
	["moqt://h/A%41?B=C", "moqt://h:443/AA?B=C"],
];

describe("canonMoqt", () => {
	it.each(VECS)("%s -> %s", (input, want) => {
		expect(canonMoqt(input)).toBe(want);
		if (want === null) expect(moqtToHttps(input)).toBeNull();
		else expect(canonMoqt(want)).toBe(want); // idempotent
	});
	it("bounds the host at 255 bytes", () => {
		expect(canonMoqt(`moqt://${"a".repeat(255)}`)).toBe(
			`moqt://${"a".repeat(255)}:443`,
		);
		expect(canonMoqt(`moqt://${"a".repeat(256)}`)).toBeNull();
		expect(canonMoqt(`moqt://${"a".repeat(255)}.`)).toBe(
			`moqt://${"a".repeat(255)}:443`,
		);
	});
	it("counts the host length after %XX decoding", () => {
		expect(canonMoqt(`moqt://%41${"a".repeat(254)}`)).toBe(
			`moqt://${"a".repeat(255)}:443`,
		);
		expect(canonMoqt(`moqt://%41${"a".repeat(255)}`)).toBeNull();
	});
	it.each([
		["empty", ""],
		["a short scheme", "moqt:/"],
		["a bad fragment", "moqt://h#a b"],
		["a non-ASCII fragment", "moqt://h#ä"],
		["a closing bracket only", "moqt://[]/"],
		["junk after a literal", "moqt://[::1]x/"],
		["an unclosed literal", "moqt://[::1/"],
		["a bad port", "moqt://h:4a/"],
		["two ::", "moqt://[1::2::3]/"],
		["nine groups", "moqt://[1:2:3:4:5:6:7:8:9]/"],
		["eight groups and ::", "moqt://[1:2:3:4::5:6:7:8]/"],
		["an IPv4 head", "moqt://[1.2.3.4::]/"],
		["a 256 IPv4 tail", "moqt://[::1.2.3.256]/"],
		["a 5-digit group", "moqt://[12345::]/"],
	])("refuses %s", (_, input) => expect(canonMoqt(input)).toBeNull());
	it.each([
		["moqt://[::]", "moqt://[::]:443"],
		["moqt://[::FFFF:192.0.2.1]", "moqt://[::ffff:192.0.2.1]:443"],
		["moqt://[1:2:3:4:5:6:7:8]", "moqt://[1:2:3:4:5:6:7:8]:443"],
		["moqt://[1:2:3:4:5:6:1.2.3.4]", "moqt://[1:2:3:4:5:6:1.2.3.4]:443"],
	])("keeps the IPv6 literal %s", (input, want) =>
		expect(canonMoqt(input)).toBe(want),
	);
	it("caps the output at 1024 bytes", () => {
		const u = `moqt://h:1/${"a".repeat(2000)}`;
		expect(canonMoqt(u.slice(0, 1024))).toBe(u.slice(0, 1024));
		expect(canonMoqt(u.slice(0, 1025))).toBeNull();
		expect(moqtToHttps(u.slice(0, 1023))).toHaveLength(1024);
		expect(moqtToHttps(u.slice(0, 1024))).toBeNull();
	});
});

describe("moqtToHttps", () => {
	it("elides :443 and keeps any other port", () => {
		expect(moqtToHttps("moqt://Example.com:443/app?x")).toBe(
			"https://example.com/app?x",
		);
		expect(moqtToHttps("moqt://example.com:4433")).toBe(
			"https://example.com:4433/",
		);
		expect(moqtToHttps("moqt://[::1]")).toBe("https://[::1]/");
	});
	it.each(VECS.filter(([, want]) => want !== null))(
		"never throws on the accepted row %s",
		(input) => {
			const h = moqtToHttps(input);
			expect(h === null || typeof h === "string").toBe(true);
		},
	);
	it.each(["moqt://a%3ab.com", "moqt://1.2.3.256", "moqt://xn--a"])(
		"is null when URL refuses the host of %s",
		(input) => {
			expect(canonMoqt(input)).not.toBeNull();
			expect(moqtToHttps(input)).toBeNull();
			expect(relayHttps(input)).toBeNull();
		},
	);
	it("does not need URL.parse", () => {
		const parse = URL.parse;
		Object.defineProperty(URL, "parse", {
			value: undefined,
			configurable: true,
		});
		try {
			expect(httpsToMoqt("https://h/")).toBe("moqt://h:443");
			expect(relayHttps("https://h/")).toBe("https://h/");
			expect(httpsToMoqt("nope")).toBeNull();
		} finally {
			Object.defineProperty(URL, "parse", { value: parse, configurable: true });
		}
	});
});

describe("httpsToMoqt", () => {
	it("gives the canonical moqt form", () => {
		expect(httpsToMoqt("https://Hub.example:4433/")).toBe(
			"moqt://hub.example:4433",
		);
		expect(httpsToMoqt("https://h/r?x=1")).toBe("moqt://h:443/r?x=1");
	});
	it.each([
		["userinfo", "https://u@h/"],
		["a password", "https://:p@h/"],
		["a fragment", "https://h/#x"],
		["an empty fragment", "https://h/#"],
		["http", "http://h/"],
		["no URL", "nope"],
	])("refuses %s", (_, url) => expect(httpsToMoqt(url)).toBeNull());
	it.each(["https://hub.example:4433/", "https://hub.example/room?x=1"])(
		"round-trips %s",
		(u) => expect(moqtToHttps(httpsToMoqt(u) ?? "")).toBe(new URL(u).href),
	);
});

describe("relayHttps", () => {
	it.each([
		["https://Hub.example/x", "https://hub.example/x"],
		["moqt://Hub.example:443/x", "https://hub.example/x"],
		["http://hub.example/", null],
		["wss://hub.example/", null],
		["nope", null],
	])("%s -> %s", (input, want) => expect(relayHttps(input)).toBe(want));
});
