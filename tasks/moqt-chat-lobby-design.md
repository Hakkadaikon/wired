# moqt_chat lobby stats: design

closed (2026-12-04): implemented, see tasks/moqt-chat-lobby-plan.md

Status: approved by the user 2026-12-04 (labels on the join card in
English: "Rooms 1/3", "Talking 2/12"). Progress: tasks/moqt-chat-lobby-plan.md.

## Intent

The landing page (https://hakkadaikon.github.io/wired/moqt_chat/) shows, before
anyone joins, how busy the hosted hub is: how many rooms are open out of the
maximum, and how many people are in them out of the maximum, e.g.
"rooms 1/3 · talking 2/12". The user wants only these two numbers. Rooms stay
invite-only: no room id, host, name or link is ever shown or sent to a lobby
viewer.

The numbers travel the way room data already does: as a Nostr-shaped event,
carried as a MoQ Object through the hub (Nostr over MoQ), not via public
relays.

## Goals

- Landing page shows open rooms / WIRED_MOQT_CHAT_MAX_ROOMS and people /
  (MAX_ROOMS x CHATROOM_PEOPLE), refreshed while the page is open.
- The hub is the only source of the numbers (it alone knows them exactly).
- No NIP-07 extension, no login, no room needed to see them.

## Non-goals

- A room list, per-room counts, or joining from the landing page.
- Signing the event (option B, rejected for now: the SDK has BIP-340 verify
  only; a server signing key is a separate, security-sensitive project).
- Pushing stats to public Nostr relays.

## Anti-goals (failure even if it "works")

- Any room identity (id, host pubkey, NIP-05, title) reaching a lobby viewer.
- Lobby viewers crowding out participants: the connection table is 16
  (3 rooms x 4 people + 4 spare, scripts/just/flags.sh:53-60); an anonymous
  viewer that holds a slot can block a real participant's join.
- Numbers that drift from the hub's truth (client-reported counts).

## Approaches (user picked A)

- **A. Hub publishes an unsigned Nostr-shaped event (picked).** kind, tags,
  content and created_at as in NIP-01, `sig` omitted. TLS already
  authenticates the hub to the page, so a signature adds no trust for this
  viewer. Cheapest. Trade-off: not a valid NIP-01 event; cannot be forwarded
  to public relays.
- B. Hub signs with its own Nostr key. Valid NIP-01, but needs BIP-340
  signing in libc-free C plus key handling. Heaviest.
- C. Each host's browser signs and publishes; the page aggregates. Real Nostr
  and little hub work, but exposes hosts and rooms, drifts when a host drops,
  and trusts client numbers. Contradicts the anti-goals.

## Decided

### Event (coordinator's call, A)

```json
{"kind": 20312, "created_at": <unix s>, "pubkey": "", "content": "",
 "tags": [["rooms", "<open>", "<max>"], ["people", "<in rooms>", "<max>"]]}
```

- kind 20312: ephemeral range (NIP-01 20000-29999, no history), next to the
  NIP-53 kinds the app already uses (30312/30313/10312). Unregistered; local
  to this app. `id` and `sig` omitted (A).
- "open" = rooms in VERIFYING or LIVE (`chatroom_open`, server/room.c:67).
  "in rooms" = sum of `n` over open rooms. Max values come from
  WIRED_MOQT_CHAT_MAX_ROOMS and CHATROOM_PEOPLE so they follow a rebuild.

### Transport

- Namespace `wired/moqt_chat/lobby`, one Track `status`. Must not collide
  with a room namespace `wired/moqt_chat/<room>`: a room id is 22 base64url
  characters, `lobby` is 5, so the length tells them apart (state this in
  wire.md).
- The hub publishes the current event as its server-originated track. The
  existing API is `wired_moqt_publish_blob` (src/app/moqt/run/moqtrun.h:931;
  one blob track per hub, matched by name only, sent once per subscriber).
  The hub re-publishes the blob whenever the numbers change (room create,
  VERIFYING->LIVE, enter, leave, end: server/room_enter.c, room_life.c), so a
  new subscriber always gets the latest. Builder: confirm a re-publish only
  replaces the bytes for later subscribers; if a blob track cannot be
  re-published, add the smallest SDK change that allows it.

### Lobby port (user's choice: participants' slots are never shared)

The connection slot is taken at QUIC accept, before the CONNECT `:path` says
whether a session is a lobby viewer, so the split has to happen by port:

- The hub listens on a second UDP port for lobby viewers (`--lobby-port N`,
  default 0 = off; the hosted server uses 4434). That port has its own small
  connection pool (4 slots; user chose 4 over 2 on 2026-12-04); the participants' port keeps its full table
  (16), and no lobby connection can ever occupy one of those. When the lobby
  pool is full, a new lobby connection is refused at the QUIC level and the
  page shows "—".
- SDK work: let a server run a second listening socket whose connections are
  drawn from a separate, smaller slot pool (today every listener shares one
  table). Keep it general (a per-listener connection cap), not lobby-specific.
- On the lobby port, only the lobby session below is accepted; on the
  participants' port, `?lobby=1` is refused like any other bad path.
- Fly: a second `[[services]]` entry, UDP 4434 -> 4434, same dedicated IPv4,
  same certificate. The page's lobby URL is a build-time value
  (`NEXT_PUBLIC_LOBBY_URL`, default `https://localhost:4434/`), so the
  numbers always describe the hosted hub even if a visitor saved another
  join URL.

### Lobby session (bounded, short-lived)

- On the lobby port, CONNECT `:path` `/?lobby=1` (no room, no host) is
  accepted as a lobby session instead of closing it `no-such-room`
  (server/room_pend.c:50-88, room_admit.c:123-140). SETUP needs no token.
- A lobby session may SUBSCRIBE (and TRACK_STATUS) only
  `wired/moqt_chat/lobby` / `status`; everything else (PUBLISH, other
  namespaces, SUBSCRIBE_NAMESPACE, FETCH) is refused. Room members keep their
  current rules (server/room_hooks.c).
- One-shot: the page connects, subscribes, reads the one Object, and closes
  the session. The hub closes any lobby session after 10 s regardless, so a
  viewer never holds a slot for long.
- Cap: the lobby port's own pool (4 connections). The 10 s limit keeps that
  pool turning over so many viewers polling every 30 s mostly get through.
- Counted in the hub's 10 s stats line (e.g. `lobby=N lobby_busy=N`).

### Page

- A small stats block on the join card: "rooms 1/3", "talking 2/12", plus a
  quiet "—" state when the hub cannot be reached (do not show an error toast:
  the join form must stay usable).
- Fetch on load, then every 30 s while the tab is visible
  (`document.visibilityState`), and once on becoming visible again. At most
  one lobby session in flight.
- A minimal lobby client, separate from `MoqtChatClient` (which is
  participant-only: needs localId and room, always publishes,
  lib/moqtClient.ts:721-853): open WebTransport to `<url>?lobby=1`, SETUP,
  SUBSCRIBE `wired/moqt_chat/lobby` `status` with a Track Alias outside the
  existing ranges, parse the one Object as JSON, close. Reuse moqtWire.ts
  encoders and the URL/cert-hash handling the join screen already has.
- Server URL: `NEXT_PUBLIC_LOBBY_URL` (see Lobby port), not the join form's.
- Visual design: done with the frontend-design skill, matching the existing
  join card (purple palette, inline icons, tooltip component). The two
  numbers read as numerator/denominator.

### Docs and tests

- wire.md: lobby namespace, track, event shape, session rules. server.md:
  lobby caps, stats counters, the `?lobby=1` path.
- C tests: event JSON for 0/3, 3/3 and full-people cases; authorize rules
  (lobby session allowed only the status track; members unchanged); the
  10 s close; `/?lobby=1` accepted on the lobby port only, while `/` and
  malformed room paths still close `no-such-room`; SDK: a full lobby pool
  refuses a new lobby connection while the participants' table still accepts
  (and the reverse: a full participants' table does not block the lobby).
- Frontend unit tests: event parse (valid, missing tags, non-numeric, kind
  mismatch), polling/visibility logic. One e2e scenario: landing page shows
  0/3 then 1/3 after a room is created.

## Builder-check notes (coordinator's calls)

- The hub's blob track is matched by name only (moqtrun.h:915-935), so a
  room member subscribing `status` in its own room namespace would hit the
  lobby blob: the authorize hook must refuse `status` outside
  `wired/moqt_chat/lobby`. Name the track something no participant track can
  be (participant tracks are `<id>` or `<id>/<kind>`).
- `wired_moqt_publish_blob` is documented as call-once at boot; re-publishing
  on change needs a small SDK change (replace the bytes for later
  subscribers). In scope.
- `created_at` needs the wall clock (CLOCK_REALTIME); add the wrapper if the
  hub has none.

## Left to the builder

- Exact Track Alias value, stats-line wording, re-publish mechanics inside the
  SDK if needed, component structure in the frontend.
