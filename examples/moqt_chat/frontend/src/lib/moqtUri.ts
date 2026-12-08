// moqt:// URIs (draft-jennings-moq-uri-01 4): the canonical form and the
// https URL a browser connects to. The SDK twin is src/app/moqt/uri/moquri.c;
// both suites carry one vector table. URL does not know `moqt:` as a special
// scheme (no host lowercasing, no default port), so the authority is parsed
// by hand and URL is used for the https side only.

const CAP = 1024; // WIRED_MOQURI_CAP
const HOST_MAX = 255; // RFC 1034 3.1
const UNRES = /^[A-Za-z0-9._~-]$/;
const PCT = /%([0-9A-Fa-f]{2})/g;
// RFC 3986 3.2.2 reg-name; 3.3-3.5 pchar / "/" / "?".
const REG = /^(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-Fa-f]{2})+$/;
const PQ = /^(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*$/;
const OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const V4 = new RegExp(`^${OCTET}(?:\\.${OCTET}){3}$`);
const GROUP = /^[0-9A-Fa-f]{1,4}$/;

const same = (c: string) => c;

/** RFC 3986 6.2.2.1-2: an unreserved octet decodes, others keep %XX. */
const pctNorm = (s: string, fold = same) =>
	s.replace(PCT, (_, h: string) => {
		const c = String.fromCharCode(Number.parseInt(h, 16));
		return UNRES.test(c) ? fold(c) : `%${h.toUpperCase()}`;
	});

/** RFC 4291 2.2 text form, without the brackets; a dotted IPv4 tail
 * counts as two groups. */
function ipv6Ok(s: string): boolean {
	const halves = s.split("::");
	const pieces = halves.map((h) => (h ? h.split(":") : []));
	const tail = pieces[pieces.length - 1];
	if (V4.test(tail[tail.length - 1] ?? "")) tail.splice(-1, 1, "0", "0");
	const n = pieces.flat();
	const count = halves.length === 2 ? n.length <= 7 : n.length === 8;
	return halves.length <= 2 && count && n.every((g) => GROUP.test(g));
}

/** A host pct octet must be printable ASCII: IDN is not converted, and a
 * control or space has no canonical form. */
const printable = (host: string) =>
	(host.match(PCT) ?? []).every((p) => {
		const v = Number.parseInt(p.slice(1), 16);
		return v > 0x20 && v < 0x7f;
	});

/** reg-name: lowercased, one trailing "." dropped, 1..255 octets. */
function regHost(host: string): string | null {
	if (!REG.test(host) || !printable(host)) return null;
	const h = pctNorm(host.toLowerCase(), (c) => c.toLowerCase());
	const t = h.replace(/\.$/, "");
	return t && !t.endsWith(".") && t.length <= HOST_MAX ? t : null;
}

/** "[" IPv6address "]" lowercased, not compressed; IPvFuture and zone ids
 * fail the IPv6 parse. */
const litHost = (host: string) =>
	ipv6Ok(host.slice(1, -1)) ? host.toLowerCase() : null;

/** host ":" port; 443 when the port is missing or empty, leading zeros
 * dropped; https elides ":443". */
function authority(a: string, https: boolean): string | null {
	const lit = a.startsWith("[");
	const c = lit ? a.indexOf("]") + 1 : `${a}:`.indexOf(":");
	const host = (lit ? litHost : regHost)(a.slice(0, c));
	const rest = a.slice(c);
	if (host === null || !/^(?::\d*)?$/.test(rest)) return null;
	const port = Number(rest.slice(1) || 443);
	if (port > 65535) return null;
	return https && port === 443 ? host : `${host}:${port}`;
}

/** authority, path-abempty ["?" query]; the fragment is checked, dropped. */
function run(uri: string, https: boolean): string | null {
	if (uri.slice(0, 7).toLowerCase() !== "moqt://") return null;
	const rest = uri.slice(7);
	const f = rest.includes("#") ? rest.indexOf("#") : rest.length;
	const body = rest.slice(0, f);
	const a = body.search(/[/?]|$/);
	const auth = authority(body.slice(0, a), https);
	const pq = body.slice(a);
	if (auth === null || !PQ.test(pq) || !PQ.test(rest.slice(f + 1))) return null;
	const out = `${https ? "https" : "moqt"}://${auth}${pctNorm(pq)}`;
	return out.length <= CAP ? out : null;
}

/** The canonical moqt:// form, or null when the URI has none. */
export const canonMoqt = (uri: string) => run(uri, false);

// Not URL.parse: Next polyfills only URL.canParse for older browsers.
const parse = (s: string) => (URL.canParse(s) ? new URL(s) : null);

/** The https URL of a moqt:// URI, as a browser's URL.href shows it; null
 * also when URL refuses a host canon accepts (e.g. `a%3Ab`, `1.2.3.256`). */
export const moqtToHttps = (uri: string) =>
	parse(run(uri, true) ?? "")?.href ?? null;

/** The canonical moqt:// form of an https URL without userinfo or a
 * fragment; null otherwise. */
export function httpsToMoqt(url: string): string | null {
	const u = parse(url);
	if (u?.protocol !== "https:" || u.username || u.password) return null;
	if (u.href.includes("#")) return null;
	const path = u.pathname === "/" ? "" : u.pathname;
	return canonMoqt(`moqt://${u.hostname}:${u.port || 443}${path}${u.search}`);
}

/** A relay address as https: an https URL as is, a moqt:// URI mapped. */
export function relayHttps(input: string): string | null {
	const u = parse(input);
	return u?.protocol === "https:" ? u.href : moqtToHttps(input);
}
