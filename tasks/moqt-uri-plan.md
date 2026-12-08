# moqt:// URIs in the SDK and moqt_chat Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** name a MoQ relay with a `moqt://` URI (draft-jennings-moq-uri-01):
the SDK parses and canonicalizes it, maps it to https, and lets a raw-QUIC
server refuse a client AUTHORITY that is not its own; moqt_chat carries the
relay in the invite link as `relay=moqt://...` and accepts `moqt://` in the
join field and in `--public-url`.

**Architecture:** one pure C module `src/app/moqt/uri/` (canonical form into
a caller buffer, no allocation, no state) used by an AUTHORITY policy hook for
the existing `moqraw_policy`, by `examples/moqt_interop` (`--authority`) and
by the chat server's `--public-url`. The frontend gets a TypeScript twin
`src/lib/moqtUri.ts` with the same rules and the same test vectors, wired into
the join form, the room link, the join screen and the GOAWAY reconnect.

**Tech Stack:** freestanding C (unity test build), Next.js/TypeScript
(vitest), puppeteer-core e2e.

**Spec:** draft-jennings-moq-uri-01 (§3, §3.1, §3.2, §4, §5.1) with RFC 3986
§3.2, §6.2.2-6.2.3 and draft-ietf-moq-transport-22 §6.1-6.2, §9.1.1, §9.2.
Requirements ledger (gitignored, with the decisions on every open question):
`tasks/loopeng/MoqUri.extract.md`; texts in `tasks/loopeng/moq-uri/`.

## Global Constraints

- Canonical form: `moqt://` + host + `:` + port + path-abempty + [`?` query].
  The fragment is dropped. The port is always written, 443 when missing or
  empty (draft §4). Leading zeros of the port are removed (`:000` -> `:0`, never
  empty); a value over 65535 is refused.
- Host: a percent-encoded unreserved octet is decoded, the other `%XX`
  keep their hex uppercased, and only the bytes outside `%XX` are lowercased; one
  trailing `.` is removed, and a host that still ends in `.` or is left empty
  is refused; at most 255 bytes after canonicalization. IPv4 is kept as written.
  An IPv6 literal is lowercased without RFC 5952 compression. An IPvFuture or a
  zone id (`%25`) is refused.
- Refused (no canonical form): a raw byte >= 0x80 anywhere, a pct-encoded
  octet >= 0x80 in the host (IDN is not converted, by decision), a
  pct-encoded control or space octet (`%00`-`%20`, `%7F`) in the host, any
  raw byte outside the RFC 3986 character class of its component (e.g. a
  raw space),
  userinfo (`@` in the authority), an empty host, a scheme other than `moqt`
  (scheme matched case-insensitively), a malformed `%`.
- Path and query stay case-sensitive. The `%XX` hex is uppercased; an
  encoded unreserved octet (ALPHA DIGIT `-._~`) is decoded; a reserved octet
  stays encoded. `.` and `..` segments are NOT removed. An empty path is NOT
  rewritten to `/` (draft §4 lists only the steps above).
- https mapping = canonical form with the scheme replaced by `https` and
  `:443` elided (this overrides the ledger's "replacement only" wording,
  decided at plan review: NIP-98 `u` must equal what the browser signs) (what a browser's `URL.href` shows for that origin, minus the
  `/` a browser adds to an empty path).
- AUTHORITY comparison: both sides canonicalized as `host:port`, then compared
  byte for byte. canon is idempotent: canon(canon(x)) == canon(x).
- The SDK and the frontend share one vector table (Task 1 Step 1); both test
  suites carry it verbatim.
- C: libc-free, CCN <= 3, nesting <= 2. The API the examples call is `wired_moquri_*` / `WIRED_MOQURI_*` (application-facing prefix rule); internal helpers `moquri_*`. Grep `src/`
  for every new name. New files go into `tests/run.c` (3 edits), and `just
  wire-check` must pass.
- Frontend: CCN <= 10 (`just js-check`); no new dependency.
- No ledger IDs or method names in code, comments or commits.
- The chat server stays WebTransport-only: no raw QUIC is opened for it
  (its NIP-98 admission reads CONNECT headers).

## Review Focus

1. A pasted invite with an uppercase or trailing-dot host must join the same
   room as the canonical link: covered by the shared vectors in Tasks 1 and 4.
2. An invite whose `relay=` points at another host must not connect until
   Join is pressed, and the join screen must show that host:port: Task 5
   tests "relay link prefills but does not connect" and "shows the relay
   host and port".
3. `--public-url moqt://host` must keep NIP-98 admission working, so the
   https form that admission concatenates must equal what the browser signs:
   Task 3 test "moqt public url admits the browser's https u".
4. A GOAWAY whose new URI is `moqt://` must reconnect over https, and an
   empty one must reuse the current URL: Task 5 test.
5. A configured `--authority` that does not canonicalize must stop startup,
   not accept everything: Task 2 test plus the die path.

---

### Task 1: SDK `moqt://` canonical form and https mapping

**Files:**
- Create: `src/app/moqt/uri/moquri.h`, `src/app/moqt/uri/moquri.c` (split a
  `moquri_host.c` sibling when Halstead or CCN asks)
- Create: `tests/app/moquri_test.c`
- Modify: `tests/run.c` (include the .c, the test, the `test_moquri();` call)

**Interfaces:**
- Produces:
  - `#define WIRED_MOQURI_CAP 1024` — the canonical URI cap. Rationale comment: the
    path a raw-QUIC client sends rides one SETUP message; 1024 covers any
    relay URI people type, and a longer one is refused, not truncated.
  - `usz wired_moquri_canon(wired_span uri, u8* out, usz cap)` — the canonical form
    into out, its length; 0 when refused or when it does not fit.
  - `usz wired_moquri_authority_canon(wired_span authority, u8* out, usz cap)` —
    `host:port` canonical form of a bare authority; 0 when refused.
  - `usz wired_moquri_to_https(wired_span uri, u8* out, usz cap)` — the https
    mapping; 0 when refused.

- [ ] **Step 1: Write the failing tests.** Table-driven over this shared
  vector list (input -> canonical, `REFUSE` = 0):

  | input | canonical |
  |---|---|
  | `moqt://Example.COM/app` | `moqt://example.com:443/app` |
  | `MOQT://example.com` | `moqt://example.com:443` |
  | `moqt://example.com./x` | `moqt://example.com:443/x` |
  | `moqt://example.com../x` | REFUSE |
  | `moqt://example.com:0443/a` | `moqt://example.com:443/a` |
  | `moqt://example.com:/a` | `moqt://example.com:443/a` |
  | `moqt://example.com:4433/a?b=1#frag:x` | `moqt://example.com:4433/a?b=1` |
  | `moqt://ex%41mple.com/%7euser/%2f` | `moqt://example.com:443/~user/%2F` |
  | `moqt://example.com/a/../b/./c` | `moqt://example.com:443/a/../b/./c` |
  | `moqt://example.com/.well-known/moqt` | `moqt://example.com:443/.well-known/moqt` |
  | `moqt://192.0.2.1:4433` | `moqt://192.0.2.1:4433` |
  | `moqt://[2001:DB8::1]:8443/` | `moqt://[2001:db8::1]:8443/` |
  | `moqt://[fe80::1%25eth0]/` | REFUSE |
  | `moqt://[v1.x]/` | REFUSE |
  | `moqt://user@example.com/` | REFUSE |
  | `moqt:///path` | REFUSE |
  | `moqt://.:443/` | REFUSE |
  | `moqt://ex%C3%A4mple.com/` | REFUSE |
  | `moqt://ex\xC3\xA4mple.com/` (raw UTF-8) | REFUSE |
  | `moqt://example.com:65536/` | REFUSE |
  | `moqt://example.com/%zz` | REFUSE |
  | `https://example.com/` | REFUSE |
  | `moqt://a%3ab.com` | `moqt://a%3Ab.com:443` |
  | `moqt://a%00b.com/` | REFUSE |
  | `moqt://a%20b.com/` | REFUSE |
  | `moqt://exa mple.com/` | REFUSE |
  | `moqt://h/a b` | REFUSE |
  | `moqt://h:65535` | `moqt://h:65535` |
  | `moqt://h:0` | `moqt://h:0` |
  | `moqt://h:000` | `moqt://h:0` |
  | `moqt://h?x` | `moqt://h:443?x` |
  | `moqt://h#f` | `moqt://h:443` |
  | 255-byte host `a...a` | accepted |
  | 256-byte host | REFUSE |

  Plus:
  - The idempotence test: every accepted canonical output, fed back through
    `wired_moquri_canon`, returns itself.
  - The fit test: `cap` one byte short of the output returns 0.
  - The https test: `moqt://Example.com:443/app?x` maps to
    `https://example.com/app?x`, `moqt://example.com:4433` maps to
    `https://example.com:4433`, and every REFUSE row maps to 0.
  - The authority test: `EXAMPLE.com.:0443` canonicalizes to
    `example.com:443`, and `user@example.com` is refused.
- [ ] **Step 2: Run** `nix develop -c just test-fast`. Expected: a build
  failure or FAIL on `moquri_*`.
- [ ] **Step 3: Implement** the three functions. Syntax checks may reuse
  `moqraw_authority_ok` and `moqraw_path_ok` (`src/app/moqt/qraw/moqraw.h`).
  Write into `out` in one forward pass. Never read past `uri.n`.
- [ ] **Step 4: Run** the three-point gate (`just test-fast`, `just ninja`,
  `just ccn`), then `just wire-check`, `just lint`, `just fmt-check`,
  `just halstead-check` and `just docs`. Expected: all green.
- [ ] **Step 5: Commit** `feat(moqt): canonicalize moqt:// URIs and map them
  to https`.

### Task 2: AUTHORITY policy hook and `moqt_interop --authority`

**Files:**
- Modify: `src/app/moqt/uri/moquri.h/.c` (or a sibling `moquri_policy.c`)
- Modify: `examples/moqt_interop/wired_server.c` (option parse + `raw_policy`)
- Test: `tests/app/moquri_test.c`

**Interfaces:**
- Consumes: Task 1 `wired_moquri_canon` and `wired_moquri_authority_canon`.
- Produces:
  - `#define WIRED_MOQURI_AUTHORITY_CAP 261` (255-byte host + `:` + 5 port digits) and `typedef struct { u8 canon[WIRED_MOQURI_AUTHORITY_CAP]; usz n; } wired_moquri_authority;`
  - `int wired_moquri_authority_set(wired_moquri_authority* a, wired_span uri)` — from a
    full `moqt://` URI; 1 on success, 0 when it does not canonicalize.
  - `int wired_moquri_accept_authority(void* ctx, wired_span authority)` — fits
    `moqraw_policy.accept_authority`, with ctx a `const wired_moquri_authority*`.

- [ ] **Step 1: Failing tests.** Configure with `moqt://Example.com/x`.
  - `wired_moquri_accept_authority` returns 1 for `example.com`, `EXAMPLE.COM:443`
    and `example.com.:0443`.
  - It returns 0 for `example.com:4433`, `user@example.com`, `other.com` and
    `ex%C3%A4mple.com`.
  - `wired_moquri_authority_set` returns 0 for `moqt:///x` and for `https://a/`.
  - Through `moqraw_setup_verdict(1, &setup, &pol)` with the hook installed:
    an AUTHORITY of `other.com` gives `MOQRAW_CLOSE_INVALID_AUTHORITY`, an
    absent AUTHORITY gives 0 (accepted, as decided), and
    `moqraw_setup_verdict(0, ...)` with an AUTHORITY still closes
    INVALID_AUTHORITY (the WebTransport rule is unchanged).
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement** the two functions. In `wired_server.c`:
  - Read `wired_cliargs_str(argc, argv, "--authority", 0)`.
  - When the option is given and `wired_moquri_authority_set` fails, call
    `wired_die("--authority: not a moqt:// URI\n")`.
  - When it is given and the set succeeds, install
    `hub.raw_policy.accept_authority` and `.ctx` after `wired_moqt_init`.
  - Without the option, behavior is unchanged.
  - Mention the option in the file's usage comment.
- [ ] **Step 4: Run** the gate as in Task 1, plus
  `nix develop -c just ninja examples/moqt_interop/wired_server`.
- [ ] **Step 5: Commit** `feat(moqt): refuse a raw-QUIC AUTHORITY that is not
  the server's moqt:// authority`.

### Task 3: chat server `--public-url moqt://`

**Files:**
- Modify: `examples/moqt_chat/server/cli/chatcfg.c` (`chatcfg_public_url` /
  `_ok`)
- Test: `tests/app/chatsrv_test.c` (or the chatcfg test location it uses)

**Interfaces:**
- Consumes: `wired_moquri_canon` and `wired_moquri_to_https`.
- Produces: `cfg->public_url` is always `https://host[:port]` (no path, no
  trailing `/`), whatever form was given, so `chatadmit.c:42` is unchanged.

- [ ] **Step 1: Failing tests.**
  - `--public-url moqt://Hub.Example:4433` gives
    `public_url == "https://hub.example:4433"`.
  - `moqt://hub.example` gives `"https://hub.example"`.
  - `moqt://hub.example/x` is refused (no path).
  - `moqt://user@hub` and `moqt://hub#x` are refused.
  - An https `--public-url` behaves exactly as before; the existing tests
    still pass.
  - "moqt public url admits the browser's https u": a NIP-98 event whose `u`
    is `https://hub.example:4433/<connect path>` is admitted with the moqt
    config.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement.**
  - A moqt value is first refused when it contains `#` (canon would drop
    the fragment silently). It is then canonicalized and refused when its
    path or query is non-empty, and converted to https with `wired_moquri_to_https`. Store it in a
    static buffer of `WIRED_MOQURI_CAP`, not in argv: argv is too short to rewrite
    in place.
  - For a moqt input only, log `public moqt URI: moqt://host:port` (the
    canonical form) with `wired_log_str` (as chatcfg_nip05.c:79 does).
  - Testable shape: a pure `int chatcfg_public_url_norm(wired_span in, char*
    out, usz cap)` (1 ok / 0 refused; https input keeps today's rules incl.
    one trailing `/` dropped), called by `chatcfg_public_url`, which still
    dies on 0. Update `views: public_url=caller` (chatcfg.h:14) and the
    comment at chatsrv_rooms.c:53 to the static buffer.
- [ ] **Step 4: Run** the gate, plus `just chat-layers`.
- [ ] **Step 5: Commit** `feat(moqt_chat): accept a moqt:// --public-url`.

### Task 4: frontend `moqtUri.ts`

**Files:**
- Create: `examples/moqt_chat/frontend/src/lib/moqtUri.ts`
- Create: `examples/moqt_chat/frontend/src/lib/__tests__/moqtUri.test.ts`

**Interfaces:**
- Produces:
  - `canonMoqt(uri: string): string | null` — the same rules as Task 1.
  - `moqtToHttps(uri: string): string | null` — `new URL(<https mapping>).href`.
    The browser form adds a trailing `/` to an empty path.
  - `httpsToMoqt(url: string): string | null` — null when the URL is not
    https, or has userinfo, or has a fragment. Otherwise the canonical moqt
    form, with an empty path when `pathname` is `/`.
  - `relayHttps(input: string): string | null` — accepts `https://` as is
    (via URL) or `moqt://` via `moqtToHttps`. Anything else gives null.

- [ ] **Step 1: Failing tests.**
  - The Task 1 vector table, verbatim, against `canonMoqt`.
  - Idempotence over the accepted rows.
  - `moqtToHttps("moqt://Example.com:443/app?x") ===
    "https://example.com/app?x"`.
  - `moqtToHttps("moqt://example.com:4433") === "https://example.com:4433/"`.
  - `httpsToMoqt("https://Hub.example:4433/") ===
    "moqt://hub.example:4433"`.
  - `httpsToMoqt("https://u@h/") === null` and
    `httpsToMoqt("https://h/#x") === null`.
  - Round trip: `moqtToHttps(httpsToMoqt(u))` equals `new URL(u).href` for
    `https://hub.example:4433/` and `https://hub.example/room?x=1`.
- [ ] **Step 2: Run** `nix develop -c pnpm -C examples/moqt_chat/frontend test
  moqtUri` and see it fail.
- [ ] **Step 3: Implement.** Parse the authority by hand: `URL` does not know
  `moqt:` as a special scheme and would not lowercase or default its host.
  Reuse `URL` only for the https side.
- [ ] **Step 4: Run** `pnpm test`, `pnpm check` and `just js-check`.
- [ ] **Step 5: Commit** `feat(moqt_chat): moqt:// URI canonical form and
  https mapping`.

### Task 5: frontend wiring — join field, invite `relay=`, join screen, connect entry, GOAWAY

All paths are under `examples/moqt_chat/frontend/src/`.

**Files and decisions:**

- `lib/joinForm.ts`
  - `urlError` accepts `moqt://` through `relayHttps`.
  - `#` and userinfo are still refused.

- `lib/roomUi.ts:24-26` `inviteLink(loc, room, serverUrl)`
  - It is the ONLY writer of `relay=`.
  - It writes `httpsToMoqt(serverUrl)` when that is defined, else the https
    URL as is. The ledger rule is that relay= is always written. A cert hash
    is a form value, not part of the URL, so it never enters the link.
  - Its callers are `app/roomPicker.tsx:16` and `:128`, which do not have the
    server URL today. Pass the URL field down to RoomPicker as a prop, and
    update `lib/__tests__/roomUi.test.ts:29` for the new argument.
  - `withRoom` (roomLink.ts), `roomAuth.ts:78` and `roomPicker.tsx:71` stay
    unchanged: the CONNECT :path and the NIP-98 `u` must not change.

- `lib/roomLink.ts`
  - `RoomLink` gets `relay?: string`.
  - `parseRoomLink` reads `relay`, validates it with `urlError` (so `#` and
    userinfo are refused) and then `relayHttps`. A failing relay is an error
    string.

- `lib/joinPrefs.ts` (or a new small pure fn in `lib/joinForm.ts`):
  `initialUrl(linkRelay: string | undefined, saved: string | undefined,
  fallback: string): string`, which prefers the link relay over the saved
  prefs and both over the default. Today `app/page.tsx` sets the URL from prefs and from the link in two
  separate deferred effects (:1374-1385, :1388-1397). Keep both effects. In
  the link effect, set the URL with `initialUrl(link.relay, <current>,
  DEFAULT_URL)` when the link has a relay, so the link overrides the prefs
  whatever order the two run in. The prefs effect must not overwrite a URL
  that already came from a link relay.

- `app/joinScreen.tsx`
  - While the join screen is shown, render `Relay: <host>:<port>` derived
    from the URL field (port 443 when omitted).
  - Render nothing while the field does not map.
  - Connecting starts only on Join.

- `hooks/useMoqtChat.ts`, connect entry, before
  `sessionArgsRef.current = {url,...}` (~L1288):
  - `const httpsUrl = relayHttps(url)`.
  - On null, surface the existing connect error and return without opening a
    session.
  - Every later use (`client.connect`, roomSession, `withRoom` /
    roomAuth NIP-98 `u`, `movedOrigin`) sees only the https URL.

- `handleGoaway` (~L884-889):
  - A non-empty `newUri` goes through `relayHttps`. A null result takes the
    existing reconnect-error path.
  - An empty `newUri` reuses `args.url`, which is already https.

- A failed connect after mapping keeps the existing error display and never
  retries another host.

**Interfaces:**
- Consumes: Task 4 `relayHttps`, `httpsToMoqt`.

- [ ] **Step 1: Failing tests.**
  - `__tests__/joinForm.test.ts`
    - `urlError("moqt://h:4433/")` returns null.
    - `urlError("moqt://u@h/")` returns an error.
    - `initialUrl` returns the link relay first, then the saved value, then
      the fallback.
  - `__tests__/roomLink.test.ts`
    - `parseRoomLink("?room=<id>&host=<hex>&relay=moqt%3A%2F%2Fh%3A4433")`
      returns `relay === "moqt://h:4433"`.
    - `relay=ftp://x` returns an error.
    - `relay=https%3A%2F%2Fh%2F%23x` returns an error.
  - The roomUi test (existing file, or a new one beside it)
    - `inviteLink(loc, room, "https://h:4433/")` contains
      `relay=moqt%3A%2F%2Fh%3A4433`.
    - `inviteLink(loc, room, "https://u@h/")` keeps the https form.
  - `app/__tests__/joinScreen.test.tsx`
    - "shows the relay host and port": a URL of `moqt://h` shows
      `Relay: h:443`.
    - "relay link prefills but does not connect": the field is prefilled and
      no connect callback fires before Join.
  - `hooks/__tests__/useMoqtChat.test.ts`, using its existing connect and
    GOAWAY patterns
    - connecting with `moqt://h:4433/p` calls the client with
      `https://h:4433/p`, and the NIP-98 `u` starts with `https://h:4433/p`.
    - an unmappable URL opens no session and shows the error.
    - a GOAWAY `newUri` of `moqt://h2` reconnects to `https://h2/`.
    - an empty `newUri` reuses the current https URL.
    - a failed connect does not retry another host.
- [ ] **Step 2: Run** and see them fail.
- [ ] **Step 3: Implement** as in Files.
- [ ] **Step 4: Run** `pnpm test`, `pnpm check`, `pnpm build` and
  `just js-check`.
- [ ] **Step 5: Commit** `feat(moqt_chat): carry the relay in the invite link
  as a moqt:// URI`.

### Task 6: e2e scenario and docs

**Files:**
- Create: `examples/moqt_chat/e2e/scenarios/s36-moqt-relay-link.mjs`
  (puppeteer-core, like the other scenarios).
- Modify: `examples/moqt_chat/e2e.md`, `examples/moqt_chat/frontend.md` (rows
  beside s35's), and the moqt_interop usage text for `--authority`.

- [ ] **Step 1: Write the scenario.**
  - User 1 joins the local hub with the harness's usual URL and cert hash.
  - Read user 1's invite link. Assert that it contains
    `relay=moqt%3A%2F%2F` (the local URL has no userinfo, so the moqt branch
    is the only one taken).
  - User 2 opens only that link in a fresh context. The harness fills the
    cert hash field as it does today (a form value). Assert that the URL
    field holds the moqt form and the relay label shows the hub's host:port.
  - User 2 presses Join. Assert that both users see each other.
- [ ] **Step 2: Run it** under the memory rules: `free -m` must show at least
  1500 MB available, then run
  `systemd-run --user --scope -p MemoryMax=1800M -p MemorySwapMax=0 nix
  develop ../..# -c just e2e-stability s36-moqt-relay-link` from
  `examples/moqt_chat`. Then run s22 once as a regression check.
- [ ] **Step 3: Docs rows**, then `just js-check`.
- [ ] **Step 4: Commit** `test(moqt_chat): s36 joins through a moqt:// relay
  link`.

## Progress

Ledger: `.superpowers/sdd/moqt-uri-plan/progress.md` is the source of truth;
the requirements ledger's traceability matrix gets each test name once its
task is complete.
