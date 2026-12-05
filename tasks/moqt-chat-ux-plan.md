# moqt_chat frontend: send progress, notifications, NIP-07 name — plan

closed (2026-12-05), successor: none. All tasks are on main
(f4d5b8f14..ef6c54d97). Results per task below; open items at the end.

Status: reviewed (2026-12-04, one subagent pass: 4 blocking, 13 should-fix,
all folded in below; see "Review log"). Implementation starts after the
server-layers plan closes. Progress is filled in under "Results"; the SDD
ledger is `.superpowers/sdd/moqt-chat-ux-plan/progress.md`.

**Request (user, 2026-12-04):**

1. While a file is being sent: a progress bar, the actual numbers, and the
   transfer speed ("XX Mbps / XX Gbps"). A send that fails must be shown
   in the page or as a notification.
2. Notifications should be easier to read, and a notifications tab should
   show when which notification happened. Design with the design skill.
3. After a NIP-07 login the name becomes a truncated pubkey. Use the
   profile's display name (the field the spec defines).

**Scope:** `examples/moqt_chat/frontend/` and `examples/moqt_chat/e2e/`
only. The server and the wire format do not change. Paths below are
relative to `examples/moqt_chat/frontend/src/`.

## What is there today (verified by the plan review)

- **Send path.** `sendChatMessage` (`hooks/useMoqtChat.ts:393`) adds the
  own message with `pending: true`, awaits `client.sendMessage`, then clears
  `pending` or sets `failed` and `messageSendError = "message send failed"`.
  `MoqtChatClient.#sendAttachment` (`lib/moqtClient.ts:1033`) concatenates
  the header and every 15 KiB chunk Object into one `Uint8Array`;
  `#sendUniStream` (`:1065`) does one `await writer.write(wire)` of up to
  50 MiB, then `finally { await writer.close() }`. Nothing reports partial
  progress. Three places return silently: `sendMessage` without a
  transport (`:1012`), `#sendUniStream` without one (`:1066`), and
  `sendChatMessage` without a client (`useMoqtChat.ts:406`). Compose is
  disabled while disconnected, but the Retry button
  (`app/sendState.tsx:15`) is not, so the silent paths are reachable.
- **Failure display.** A generic `Notice` panel (`app/page.tsx:567`,
  `:1521`) plus "Not sent" and Retry on the bubble (`role="alert"`). A
  rejected file goes to the same `messageSendError` (`page.tsx:1582`).
- **Toast.** `app/toast.tsx`: one at a time, 5 s, the newer replaces the
  older, no level, no history, one always-mounted `role="status"` region.
  Three callers, all in `app/roomStatus.tsx` (`:29`, `:57`, `:123`).
- **Tabs.** `app/roomTabs.tsx`: `RoomView = "video" | "chat" | "people"`;
  one `view` state (`page.tsx:1365`) drives the phone tabs and the tablet
  drawer through CSS on `.room[data-view]`. No unread badge.
- **NIP-07 name.** `login()` (`app/joinScreen.tsx:54`) does
  `setNickname(shortNpub(pk))` then `lookupNostrName(pk)`; the resolved
  profile never reaches the field. The value is saved to localStorage
  (`lib/joinPrefs.ts`), sent once per session (`useMoqtChat.ts:1362`),
  kept in `sessionArgsRef` for auto-reconnect (`:1182`, `:1216`, `:1247`)
  and mirrored into the own `nicknames` entry (`:1195`). `profileFrom`
  (`lib/nostr.ts:270`) reads `display_name`, then the deprecated
  `displayName`, then `name`, each trimmed to 64 characters. Relays are
  set by a mount effect (`page.tsx:1407`), so the lookup at login does go
  out, except with an empty `?relays=` (e2e), where the resolver is a
  no-op (`nostr.ts:336`).
- **Gates.** `just js-check`: biome, `tsc --noEmit`, vitest, lizard CCN <=
  10, Halstead frontend profile. `hooks/useMoqtChat.ts` is at its Halstead
  cap (its own comment, `:302`): new logic goes into new modules.
- **e2e.** `s15`, `s20` (byte-exact), `s24`, `s25` do not read the
  nickname input, `data-testid="toast"`, the Notice text or
  `message-retry`. Unit tests that will change: `app/__tests__/
  joinScreen.test.tsx:280` (login sets the npub), `app/__tests__/
  toast.test.tsx:44` (the newer toast replaces), `hooks/__tests__/
  useMoqtChat.test.ts:512`, `lib/roomUi.ts:58`'s test.

## Design

### 1. Send progress

- **Writes on Object boundaries.** `#sendAttachment` writes the stream
  header, then the encoded chunk Objects four at a time (about 60 KiB),
  awaiting each `writer.write`. No whole-attachment concatenation. The
  bytes on the stream are the same as today's, so `s20` stays byte-exact,
  and a send that stops never ends inside an Object.
- **Progress is a per-call argument.** `sendMessage(text, attachments,
  onProgress?: (sent: number, total: number) => void)`. `sent` is the sum
  of the data lengths of the chunks written; `total` is the sum of the
  attachments' byte lengths. `sendChatMessage` closes over the store's
  message id; the client's wire message id stays internal. A throwing
  `onProgress` is caught and ignored: it must not break the send loop.
- **What "sent" means.** A resolved `writer.write` means the browser
  accepted the bytes (its backpressure paces the loop); it is not the
  receiver's acknowledgement, and `close()` may resolve later than 100%.
  The UI says "sent". If the bar is observed to jump to 100% at once in
  Chrome, record it under "Results" and only then add `writer.ready`.
- **Failure handling in the stream.** `close()` only after every write
  succeeded. On a failed write: `writer.abort(err).catch(() => {})`, then
  rethrow the ORIGINAL error (today's `finally { close() }` would replace
  it and put a FIN in the middle of the stream). All three silent returns
  become throws (`not connected`).
- **Speed.** `lib/sendProgress.ts` (pure): a sliding window over the last
  ~1 s of `(time, sent)` samples gives bits per second; `formatBitrate`
  prints `850 kbps`, `18.4 Mbps`, `1.20 Gbps` (decimal units, 3
  significant digits); `formatBytes` prints `12.3 MB`. While a send is in
  flight a 1 s tick recomputes the speed, so a stalled send drops to
  `0 bps` instead of freezing at the last value.
- **State.** Store: `sendProgress: Record<storeMessageId, {sent, total,
  bps}>`, updated at most ~5 times a second (the last sample, 100%, always
  passes), removed when the send settles. `ChatMessage` is unchanged.
  The wiring lives in a new module (`lib/sendTracker.ts`), not in
  `useMoqtChat.ts`.
- **UI.** In the own pending bubble, under the attachments: a native
  `<progress>` with an accessible name, then one line
  `12.3 / 48.0 MB · 26% · 18.4 Mbps`. Text-only messages keep today's
  spinner only.
- **Failure display.** `sendChatMessage` maps the cause to a text:
  `Not sent: not connected` / `Not sent: connection closed after 12.3 of
  48.0 MB` / `Not sent: <reason>`. It raises an error notification
  (toast + history) and the bubble keeps "Not sent" + Retry. The
  `messageSendError` Notice panel is removed (it would be a third report
  of the same failure). A rejected file raises a warning notification
  with today's three texts.
- **Not in scope:** receive-side progress, pause/resume, cancel, the
  average speed after completion.

### 2. Notifications

- **Model.** `lib/notifications.ts` (pure) + a store slice:
  `Notification = { id, at: number (ms), level: "info" | "warning" |
  "error", text: string }`. `notify(level, text, {toast = true})`
  appends (newest last, capped at 100, this page session only) and, unless
  `toast: false`, shows a toast. `unread` = entries added since the
  history was last visible.
- **Where notifications come from.** Not from the ~20 call sites that set
  error state. One subscriber (the pattern of `useHandToasts`,
  `app/roomStatus.tsx:45`) watches VALUE CHANGES: an error field going
  from empty to a text or from one text to another, and
  `connectionState` edges. A repeated identical error (a bad chunk on
  every frame, a reconnect loop) is therefore one notification.

  | Source | Level | Toast | Note |
  |---|---|---|---|
  | 5 minutes left | warning | yes | existing toast |
  | `<name>` raised their hand | info | yes | existing toast |
  | id in use, joined as `<next>` | info | yes | existing toast |
  | send failed (cause text) | error | yes | Notice panel removed |
  | file rejected (3 texts) | warning | yes | was `messageSendError` |
  | Nostr action failed (`nostrRoomSession.ts:332`) | error | yes | was `messageSendError` |
  | connection lost | error | no | the panel with Rejoin stays |
  | could not connect | error | no | the panel stays |
  | reconnected | info | yes | new edge: disconnected -> connected after a first connect |
  | microphone / playback blocked (`micError`) | error | no | panel stays |
  | screen share error | error | no | panel stays |
  | camera / file video error (`videoSection.tsx:109`) | error | no | its inline message stays |

  Out: errors before joining (login, room picker) stay inline; "Room
  ended" replaces the whole room view (`page.tsx:1523`), so there is no
  history to open and it is not recorded.
- **Toast.** Level icon and colour, the text, a close button that does
  not take focus; up to three stacked (the oldest leaves). Two
  always-mounted live regions, one `role="status"` (info) and one
  `role="alert"` (warning, error); toasts are inserted into them, so
  screen readers announce them. Lifetimes: info 5 s, warning 8 s, error
  15 s at most (or until closed); a hovered or focused toast does not
  expire. `data-testid="toast"` stays on each toast.
- **History.** `RoomView` gains `"notices"`: the same single `view`
  state. On phones it is a fourth tab with an unread badge; on wider
  screens a bell button with the same badge in the room header sets
  `view = "notices"`, which opens the list in the drawer the people rail
  uses (Esc closes, as today). Unread is zero whenever `view ===
  "notices"`. The list is newest first: time (`HH:MM:SS` in a `<time>`),
  level icon, text. Empty state: "No notifications yet". Before joining
  there is no bell; toasts only.
- **Design.** The UI task loads `example-skills:frontend-design` and
  works inside the existing visual language (globals.css tokens,
  golden-ratio spacing, 44 px controls, BEM-ish classes, light and dark):
  levels use `--primary`, `--warning`, `--danger` and their `-text`
  tokens; no new colours.
- **Not in scope:** OS notifications through the browser's Notification
  API, persistence across reloads, filtering, join/leave notifications.

### 3. NIP-07 name

- **Spec.** NIP-01's kind 0 content has `name`, `about`, `picture`.
  NIP-24 adds `display_name` ("an alternative, bigger name with richer
  characters than `name`") and marks `displayName` as deprecated in favour
  of `display_name`. So the name to show is `display_name`, else `name`;
  the deprecated spelling is read only as a fallback. That is what
  `profileFrom` already does. (From memory of the NIPs; the first task
  re-reads NIP-24 from the nips repository and corrects this paragraph if
  it differs.)
- **Derived, not stored.** The nickname state holds only what the user
  typed. Login no longer touches it. One pure function:

  ```ts
  // lib/nickname.ts
  effectiveNickname(typed: string, pubkey: string | null,
                    profile: NostrProfile | undefined): string
  //  = typed.trim() || profile?.displayName || profile?.name
  //    || (pubkey ? shortNpub(pubkey) : "")
  ```

  It is used for the value sent at join, at auto-reconnect and for the
  own `nicknames` entry. The profile is always looked up by the CURRENT
  `nostrPubkey`, so a late result for a key that was logged out, or for a
  previous key, cannot leak: there is nothing to cancel.
- **The field.** Shows what the user typed. While it is empty and the
  logged-in profile has a name, the placeholder is that name
  (`Alice (from your Nostr profile)`); otherwise `Nickname (optional)`.
  Nothing is written into the field by the app, so clearing and retyping
  works. When the user has typed a name while logged in, a one-line hint
  under the field says the typed name is used and that clearing it uses
  the profile name.
- **Late resolve.** After joining, a subscriber on
  `nostrProfiles[nostrPubkey]` recomputes the effective nickname; when it
  changes it sends the nickname again (an ordinary chat Object; receivers
  overwrite, `useMoqtChat.ts:361`), and updates `sessionArgsRef` and the
  own `nicknames` entry, so an auto-reconnect does not send the old short
  npub. This lives in a new module, not in `useMoqtChat.ts`'s body.
- **Saved name.** Only the typed name is saved. On load, a saved value
  with the short-npub shape (`npub1` + 6 characters + `…` + 4 characters)
  is dropped, so the old wrong value goes away.
- **Peers without a resolved profile** still see the short npub (today's
  fallback), not `user1`.

### Verification layer

Plain TDD. With the nickname derived there is no state machine left; the
send loop is sequential; the notification list is append-only behind one
value-change subscriber. Each rule above is a row in a table test. The
interleaving that would call for a model is a client instance being
re-attached to a new transport mid-send; today a client is created per
connect (`useMoqtChat.ts:304`) and loses its transport on close, and the
"not connected" throw makes that case one unit test. If client reuse is
ever introduced, model it then.

## Global constraints

- Checks through `nix develop -c just js-check` from the repo root
  (biome, tsc, vitest, lizard CCN <= 10, Halstead frontend profile). One
  build at a time (4 cores, 4 GB).
- Tests first: pure logic in `lib/` with `__tests__/<name>.test.ts`;
  components stay thin. Every new branch is covered.
- New logic goes into new modules; `hooks/useMoqtChat.ts` only gains
  call sites (Halstead cap).
- No wire or server change. `s20` stays byte-exact.
- Accessibility: `<progress>` with a name, always-mounted live regions,
  buttons with `aria-label` and the unread count in text, 44 px touch
  targets, visible focus, light and dark.
- Labels in English (the page's language).
- Implementers do not `git add` / `commit` / `push`.

## Review focus

1. A send that stalls or fails mid-way: the bar stops, the speed drops
   to 0, the cause is shown once, Retry works, no progress entry leaks.
2. A send while disconnected is reported, not swallowed (three places).
3. A failed write never leaves a FIN inside an Object; the original
   error is the one reported.
4. A burst (hands raised, a reconnect loop, a bad chunk per frame):
   three toasts at most, one notification per distinct error value, the
   history capped at 100, no re-render per progress sample.
5. NIP-07: a typed name is never overwritten; logout and a second login
   with another key never show the first key's name; auto-reconnect
   sends the current effective name.
6. `s15`, `s20`, `s24`, `s25` still pass.

## Tasks

- [x] **Task 1: NIP-07 nickname.** (done, see Results) Re-read NIP-24 (nips repository) and
  fix the Spec paragraph if needed. `lib/nickname.ts`
  (`effectiveNickname`, `isShortNpubShape`) with a table test covering:
  login -> resolve -> join; join before resolve -> late resolve (re-send,
  `sessionArgsRef`, own entry); typed "Alice" + login + resolve; A ->
  logout -> B; A -> logout -> late resolve(A); saved short npub dropped;
  saved "Alice" + login. `app/joinScreen.tsx` (no `setNickname` at
  login, placeholder, hint), `app/page.tsx`, `lib/joinPrefs.ts`, the
  late-resolve subscriber in a new module called from
  `hooks/useMoqtChat.ts`. Update `app/__tests__/joinScreen.test.tsx:280`.
- [x] **Task 2a: notification model and toast.** (done, see Results) `lib/notifications.ts`
  (append, cap 100, unread, lifetimes per level) + store slice + tests;
  the toast component (levels, stack of three, close button, two live
  regions, hover/focus pause); the three existing `showToast` callers use
  `notify`. Update `app/__tests__/toast.test.tsx` (replacement becomes
  stacking); no check dropped.
- [x] **Task 2b: error and connection notifications.** (done, see Results) The value-change
  subscriber for the table above (`micError` / `connectError` are hook
  state: picked up by a page effect), "Reconnected"; remove the
  `messageSendError` Notice panel and route rejected files and Nostr
  action failures to `notify`; update `hooks/__tests__/
  useMoqtChat.test.ts:512` and the `lib/roomUi.ts:58` test. Tests: a
  repeated identical error is one notification; a changed text is a new
  one; panel-backed errors do not toast.
- [x] **Task 3: notification history UI.** (done, see Results) `RoomView` `"notices"`, the
  tab and badge, the header bell, the list in the drawer, empty state,
  unread cleared while visible; CSS with existing tokens;
  `example-skills:frontend-design` loaded for the visual work; component
  tests (badge count, cleared on open, Esc); screenshots (light, dark,
  phone, wide) saved under the SDD workspace for the report.
- [x] **Task 4: send progress in the client.** (done, see Results) Writes on Object
  boundaries with `onProgress`; abort-and-rethrow on failure; the three
  silent returns throw; `lib/sendProgress.ts` (window speed, stall to 0,
  `formatBitrate`, `formatBytes`) + tests. Extend
  `lib/__tests__/fakeWebTransport.ts` (writer `abort`, a write that fails
  after N calls). Tests: progress monotonic and ends at total; the bytes
  written equal the single-write version; a mid-way failure rejects with
  the original error, `abort` called, `close` not called, bytes-sent
  reported; a throwing `onProgress` does not break the send; send without
  a transport rejects.
- [x] **Task 5: send progress UI and failure notices.** (done, see Results)
  `lib/sendTracker.ts` (throttle, 1 s tick, cleanup on settle), the store
  field, the bar and numbers in the pending bubble, the cause mapping in
  `sendChatMessage`, the error notification. e2e: `s20` records, with a
  MutationObserver installed before the send, that a `<progress>`
  appeared and its value rose, and still checks byte-exact delivery
  (use a size where the send takes seconds); a failure scenario stops
  the hub with SIGTERM (the `s21` path) during a large send and expects
  the error toast, the history entry and Retry.
- [x] **Task 6: docs and final proof.** (done, see Results) `frontend.md`, `e2e.md`; full
  `just js-check`; e2e `s15`, `s20`, `s24`, `s25` and the failure
  scenario; whole-change review; CI and the Pages deploy green; this
  file closed.

## Results

### Task 1: NIP-07 nickname — done 2026-12-05

- Commits `55aa3d6df`, `2805758` (pushed).
- Spec check: NIP-24 and NIP-01 were fetched from the nips repository;
  the plan's reading holds (`display_name` first, `displayName` is
  deprecated, `name` is the fallback). Quotes are in the SDD report.
- Built: `lib/nickname.ts` (`effectiveNickname`, `isShortNpubShape`,
  placeholder and hint text), `lib/nicknameSync.ts` (announces at connect
  and re-sends when the effective name changes), `joinScreen.tsx` (login
  no longer writes the field; placeholder shows the profile name, or the
  short npub while the profile is unresolved; a hint when a typed name
  overrides the profile), `joinPrefs.ts` (a saved short npub is dropped).
- Changed from the plan: `sessionArgsRef.nickname` keeps the typed value
  and the effective name is re-derived from the store at every
  (re)connect, instead of rewriting the ref on a late resolve. The review
  judged this better: a rewritten ref would later be treated as typed.
  The default placeholder keeps today's text ("Shown instead of your
  participant id"); the plan's "Nickname (optional)" is the label.
- Verified: `just js-check` green, 1378 unit tests; one review pass
  (spec OK; 2 Important + 3 Minor fixed: a stale own name after
  logout + rejoin, no test on the connect call site, the hint inside
  the label, the unresolved placeholder, a weak test).
- Not verified: in a real browser or by e2e (no scenario reads the
  nickname field; s22/s24/s25 read peer labels and are unaffected by
  reading their code). Task 6 runs them.
- Known limit, unchanged: after a logout, peers keep showing the old
  name, because an empty nickname cannot be sent without a wire change.

### Task 2a: notification model and toast — done 2026-12-05

- Commits `dad61f4d5` and the fix commit after it (pushed).
- Built: `lib/notifications.ts` (levels, cap 100, unread count,
  lifetimes 5 / 8 / 15 s, three visible), `stores/notificationsStore.ts`
  (`notify(level, text, {toast})`, `dismissToast`,
  `markNotificationsSeen`), the toast component (level icon and bar, an
  sr-only "Warning:" / "Error:" word, close button, two always-mounted
  live regions, hover and focus pause separately, arrival order, text
  clamped to three lines with the full text in `title`), the three
  existing callers migrated (5 minutes left = warning, raised hand and
  id in use = info).
- Changed from the plan: the slice is its own store, not part of
  `moqtChatStore`. `useMoqtChat()` subscribes to the whole chat store, so
  every toast would have re-rendered the room page.
- Design: `example-skills:frontend-design` was loaded; the result stays
  in the page's language (paper ground, 1 px ink frame, a colour bar on
  the left, line icons, existing tokens only). Screenshots: 20 PNGs in
  `.superpowers/sdd/moqt-chat-ux-plan/shots-2a/` (info, warning, error,
  stack, long text; light and dark; 390 and 1280 px), looked at by the
  implementer, the reviewer and the coordinator.
- Verified: `just js-check` green, 1409 unit tests. Contrast computed
  from the tokens: text 21:1, icons >= 5:1, bars >= 3:1 after the fix.
- Review: one pass, no Critical; fixed 4 Important (no expiry under
  StrictMode in `next dev`, expiry while focused, atomic live regions
  re-reading the stack, page re-render per toast) and 7 Minor.
- Incident: the implementer first overwrote
  `stores/__tests__/moqtChatStore.test.ts` (47 tests -> 7). The
  coordinator caught it by comparing test counts with HEAD; the file was
  restored unchanged. Later dispatches carry a "never overwrite a test
  file; compare it() counts with HEAD" rule.
- Not verified: with a real screen reader; on the real room page (the
  screenshots use a static harness; placement uses the old toast's
  formula). Task 3 and Task 6 look at the real page.

### Task 2b: error and connection notifications — done 2026-12-05

- Commits `ac6d82f6a` and the fix commit after it (pushed).
- Event-like failures call `notify` directly, each occurrence is a
  notification: a failed send (`message send failed`, error, toast), a
  rejected file (three texts, warning, toast), a failed Nostr action
  (`Could not raise your hand` / `Could not send the reaction` /
  `Could not delete the message`, error, toast).
- State-like errors go through `lib/noticeEdges.ts` (a pure edge
  detector) fed by `app/noticeFeed.ts`: `Connection lost` (error, no
  toast, once per loss), `Reconnected` (info, toast, once per recovery,
  never on the first connect, on Leave, at room end, or on a GOAWAY /
  id-in-use rejoin), `Could not connect: <reason>`, microphone, screen
  share and camera errors (error, no toast). The same text again is not
  a new notification until the value was cleared.
- `messageSendError`, its store field, its panel and `retryMessage`'s
  clearing of it are deleted; the bubble's "Not sent" + Retry and the
  notification report a failed send.
- Changed from the plan: connection edges come from a page effect, not
  a store subscriber, because "joined" is page state; a per-frame screen
  receive failure is mapped to one fixed text (`screen share receive
  failed`) because the decoder's message carried variable data.
- Verified: `just js-check` green, 1446 unit tests. One review pass
  (spec OK, no Critical; 1 Important + 5 Minor fixed).
- Not verified: in a real browser (the "nothing at room end / GOAWAY"
  rows rest on unit tests of the detector plus code reading); Task 6
  runs s21 (GOAWAY) and s12 (hub restart) and looks at the history.
- Open, by design: microphone / screen share failing again with the
  same text adds no second history entry while its panel is still
  showing; a connect failure before joining is in the history after
  joining (Task 3 decides whether it counts as unread).

### Task 3: notification history UI — done 2026-12-05

- Commits `6e9577b76`, `2540a5b21` (pushed).
- Built: a fourth room view `"notices"` on the same `view` state.
  Phones: a "Notices" tab with an unread badge. Wider screens: a bell
  with the badge in the room header. The list (`app/noticeList.tsx`):
  newest first, `HH:MM:SS` in a `<time>`, the level icon, an sr-only
  "Warning:" / "Error:" word, the full text, and the word `new` on rows
  that were unread when the list opened (and on rows arriving while it
  is open). Empty state "No notices yet". Badge: the count up to 99,
  then `99+`, none at zero.
- Unread rules, pinned by tests: zero while the view is open; rows are
  marked seen on open and on arrival while open; closing and reopening
  clears the `new` marks; notifications recorded before joining (a
  failed connect) count as unread when the room opens.
- Changed from the plan: the plan said the list opens in the people
  rail's drawer. On desktop it is a third column beside the chat (an
  overlay hid the composer's Send button); on tablets it is a right
  drawer; on phones it is the tab's view. The tablet header was
  tightened to one row (Copy invite link becomes icon-only there).
- Design: `example-skills:frontend-design` was loaded. Decisions: a
  wall-clock time rather than "2 min ago" (the request was "when");
  `new` as a word, not a colour; a square filled badge like the page's
  other signs; hairlines between rows, no boxes. Rejected: a popover
  under the bell (new layout machinery), relative times, a full-height
  drawer on desktop (it covered the bell).
- Screenshots of the real page (real hub, real events), light and dark,
  phone / tablet / desktop, with 1-digit and `99+` badges, the list
  scrolled to its end, the empty state: 20+ PNGs in
  `.superpowers/sdd/moqt-chat-ux-plan/shots-3/`, looked at by the
  implementer, the reviewer and the coordinator. Only the long-unbroken-
  text shot is from a harness.
- Verified: `just js-check` green (run by the coordinator with Task 4's
  files present), 1525 unit tests. One review pass (request met, no
  Critical; 3 Important + 9 Minor fixed: composer hidden on desktop,
  two-row tablet header, tab order to Close, Esc during IME
  composition, badge offsets, column alignment, wording).
- Not verified: with a real screen reader; Esc + IME in Firefox.
- Open: on a phone the two persistent panels (Connection lost, Could
  not connect) and the same two entries in the list are on one screen;
  notification texts differ in capitalisation ("attachment too large"
  vs "Connection lost") — Task 5 rewrites the send texts, Task 6 aligns
  the rest.

### Task 4: send progress in the client — done 2026-12-05

- Commits `ffb16a9dd` and the fix commit after it (pushed).
- Built: `sendMessage(text, attachments, onProgress?)`. An attachment
  is written header first, then four chunk Objects per write
  (`ATTACHMENT_WRITE_BATCH_CHUNKS`); `onProgress(sent, total)` after
  each write, in data bytes, ending at `(total, total)`. The bytes on
  the stream are unchanged (tests build the old single buffer
  independently and compare). A failed write aborts the stream (not
  awaited), never closes it, and rejects with `SendFailedError {sent,
  total, cause}`; no transport throws `NotConnectedError` (three
  formerly silent places, plus the Nostr path before the NIP-07
  signature is requested). `lib/sendProgress.ts`: a rate window with
  one baseline sample (`RATE_STALL_MS = 3000`: 3 s without a sample
  reads 0), `formatBitrate` (`850 kbps`, `18.4 Mbps`, `1.20 Gbps`),
  `formatBytes`, `formatProgress` (`12.3 / 48.0 MB · 26%`).
- Why abort is safe (review, by reading both sides): a receiver closes
  its whole session on a FIN inside an Object (`TRUNCATED_OBJECT`) but
  drops a reset stream quietly; the hub forwards neither a FIN nor a
  reset for a publisher's reset, subscribers see that stream stall.
  The old `finally { close() }` could produce the FIN case.
- Changed from the plan: the stall rule is "no sample for 3 s", not
  "none in the 1 s window": on an uplink under ~480 kbps writes are
  more than 1 s apart and the speed would have read 0 while the bar
  moved.
- Verified: `just js-check` green, 1557 unit tests. One review pass (1
  spec gap + 2 Important + 6 Minor fixed: a false "sent" with no
  transport on the Nostr path, the slow-link rate, digit and percent
  formatting, an error class instead of string matching, missing
  failure-path tests).
- Not verified: in a real browser — whether `write()` resolves
  gradually (a moving bar) or all at once, and that receivers survive a
  sender dying mid-send. Task 5's e2e checks both.
- Found, outside this plan (server side, existed before): the hub does
  not release a relay entry when a publisher resets a relayed stream
  while its session stays up. By code reading only. The new sender only
  aborts when a write has already failed, so it does not make this
  easier to reach. To be investigated after this plan; if another
  member can be affected it is handled as a private security report.

### Task 5: send progress UI and failure notices — done 2026-12-05

- Commits `510c53f1b`, `3b8c64fd5` (pushed).
- Built: `lib/sendTracker.ts` + `stores/sendProgressStore.ts` (own
  store, so a progress sample re-renders only the bar; at most ~5
  updates a second, the final one always; a 1 s tick so a stalled send
  drops to 0 bps after 3 s; the entry and timer removed when the send
  settles; a one-write attachment shows no bar), `app/sendProgressBar.tsx`
  (a `<progress>` and the line `11.8 / 50.0 MB · 23%` with the speed
  `46.4 Mbps` right-aligned once there is a real rate), failure texts by
  error type: `Not sent: not connected`, `Not sent: connection closed
  after 0.37 of 50.0 MB`, `Not sent: connection closed before the upload
  was confirmed`, `Not sent: <reason>`. One error notification per
  failed send; the bubble keeps "Not sent" + Retry; Retry is disabled
  while disconnected. Rejected-file texts are capitalised like the rest.
- Toast placement changed (found from the screenshots): on wide screens
  the stack sits in the bottom-right band; on narrow screens the message
  list keeps a lane under its last message, so a failed bubble's Retry
  is never under a toast. Limit: the lane fits one toast of up to two
  lines; a burst of three can still cover it, and on a 1280×800 window a
  burst of three covers Send.
- Measured in Chrome (e2e on loopback): the bar moves gradually — 16 MB,
  9 samples, 4 distinct values in 432 ms, 164-294 Mbps shown, no 0 bps
  during the send. The `writer.ready` fallback was not needed.
- e2e: `s20-attachment-1mb` now asserts the bar (a sample strictly
  between 0 and max, monotonic, ends at the file size, gone after
  delivery) and still checks the bytes exactly. New
  `s31-send-failure-notice`: the hub is stopped mid-send -> the error
  toast with the exact text, the same entry in Notices, "Not sent" and
  Retry visible and clickable while the toast shows, no bar left; after
  the hub returns, Retry delivers the file byte-exact; a sender tab
  closed mid-send does not disconnect the receiver, and the cut message
  never arrives. Runs: s20 PASS, s31 PASS ×2 (+3 before the fixes), s15
  PASS, s24 PASS.
- Verified: `just js-check` green, 1594 unit tests. One review pass
  (request met, no Critical; 4 Important + 9 Minor fixed). The first
  implementer stopped at an API limit mid-fix; a second one finished
  from the worktree.
- Screenshots of the real page: `.superpowers/sdd/moqt-chat-ux-plan/
  shots-5/` (sending and failed; 320 / 390 / 820 / 1280; light and dark).
- Not verified: Firefox's progress styling; a real slow uplink (the
  stall-to-0 path is unit-tested only); short tablet windows (~600 px
  high) where the toast lane takes most of the message list.

### Task 6: docs and final proof — done 2026-12-05

- Commits `27359b0b3` (docs, connect-failure wording), `ef6c54d97`
  (final fixes), pushed; CI and the Pages deploy green.
- Docs: `frontend.md` (the progress line and its numbers, failure texts
  and Retry, toasts and the Notices history, the nickname rule after a
  NIP-07 login), `e2e.md` (s31, the s12/s21 notices log).
- e2e, all 18 PASS at the first run: s1, s2, s8, s12, s15, s16, s19,
  s20, s21, s22, s24, s25, s26, s27, s28, s29, s30, s31 (the long soaks
  s6/s10/s11/s13 not run).
- Whole-change review: "ship with fixes", no Critical. Fixed: a stale
  "Could not connect" recorded on a manual rejoin (root cause: a closed
  session's late failure overwrote the error; now only the current
  client may set it), a history that said "Connection lost" and then
  nothing after a room closed (now "Room closed: <the final screen's
  message>"), lowercase microphone / screen share / camera texts, a
  failed hand lower reported as a failed raise, stale comments.
- Notices history after a hub restart (e2e, final code): host
  `Connection lost` -> `Reconnected`; guest `Connection lost` ->
  `Room closed: This room does not exist. Check the link; the hub may
  have restarted.` After SIGTERM + GOAWAY while the hub is down, the
  failed retries appear as `Could not connect: Opening handshake
  failed.` before `Reconnected`.
- Verified: `just js-check` green, 1606 unit tests.

## Open items (recorded, not done)

- Toast lane on narrow screens fits one toast; a burst of three can cover
  the newest bubble's Retry, and on a 1280x800 window three cover Send.
- Leaving during a send shows a 15 s "Not sent" toast on the join screen
  for a bubble that is gone.
- The notification history spans rooms in one page session (a room A
  entry counts as unread in room B; rows carry no room name).
- The failed bubble's "Not sent" (role=alert) and the error toast are
  both announced by screen readers.
- Not verified anywhere: a real screen reader, Firefox's progress
  styling, a real slow uplink, short tablet windows.
- Server side, found in Task 4, not verified: the hub may not release a
  relay entry when a publisher resets a relayed stream while its
  session stays up. To be investigated; if another member can be
  affected it goes to a private security advisory.

## Decisions made without asking

Each with what it costs if wrong.

- Toasts on narrow screens get a permanent lane under the message list
  (no JS). Cost: about one toast row of list height, all the time.
- Receive-side progress, cancel and the after-completion average speed
  are left out. Cost: one more task each; nothing here blocks them.
- OS notifications (Notification API) are left out: a send that fails
  while the tab is in the background is seen only on return (toast for
  15 s, then the history and the "Not sent" bubble). Cost: one task
  (permission prompt + `notify` hook).
- Joins and leaves are not notified. Cost: two `notify` calls.
- A typed nickname wins over the profile name, including one saved from
  an earlier visit; the hint under the field says so. Cost: a user who
  wants the profile name must clear the field once.
- History is per page session, not saved. Cost: a storage slice.

## Review log

- 2026-12-04, plan review (general-purpose subagent, read-only against
  the code). Blocking, all applied: B1 `finally { close() }` masks the
  error and can FIN mid-Object -> abort and rethrow; B2 the progress key
  was the wire id -> per-call `onProgress`; B3 slices vs. payload bytes ->
  writes on Object boundaries; B4 the nickname reducer could not express
  late results or reconnect -> derived `effectiveNickname`. Should-fix,
  all applied: two more silent returns, stall-to-zero speed, drop the
  average speed, value-change subscriber instead of call-site `notify`,
  the missing sources (Nostr action, camera/file video), remove the
  third report of a send failure, one `view` state for the history,
  always-mounted live regions, fake WebTransport extensions, new modules
  because of the Halstead cap, no lookup spinner hint, concrete e2e
  (MutationObserver, SIGTERM), Task 2 split in two. Not verified by the
  review: how the hub treats a FIN/RESET inside an Object, Chrome's
  actual `write`/`close` resolve timing, NIP-24's exact text (Task 1
  re-reads it), nickname ordering in history replay.
