# 抽出台帳: MoqtChatRooms

元仕様: tasks/moqt-chat-rooms.md (plan, revised 2026-11-24; Decisions D1-D6, Design > Wire / identity,
Close codes, Admission, Namespace confinement, Server, Verification layers) + the P5 task brief from the
controller (2026-11-24: rules and properties to model, quoted as "brief").
走査アンカー: 受け入れ条件・箇条書き単位(PRD 散文)。各 Decision / Design 箇条 / 表の各行 = 1 候補。

各 ID は元仕様の最小単位1つ。EARS へ変換し終えたら `[x]`。

## 台帳

- [x] S-001 D1 L10-11 「One hub process serves several rooms; a room is a namespace prefix」
      → The hub SHALL keep each room in one table slot, identified by its room id, with room ids unique among occupied slots. (ubiquitous)
- [x] S-002 D5 L20 「At most 3 rooms per hub」 / brief 「no free room slot at 3 rooms」
      → IF a valid create arrives and no slot is free THEN the hub SHALL refuse it with `no-room-slots`. (unwanted)
- [x] S-003 D5 L21 「4 participants per room」 / close table L91 「Room full (5th participant)」
      → IF a join would make a room exceed MaxMembers THEN the hub SHALL refuse it with `room-full`, except the S-057 takeover (a same-key join to a full auth room). (unwanted)
- [x] S-004 D3 L16-17 「Creating always needs NIP-98」
      → WHEN a session presents a valid create token for a room id not in the table and the create rules hold the hub SHALL create the room in `verifying` with the session as its only member. (event)
- [x] S-005 D3 L15-16 「per room whether joining needs NIP-98 (open / auth-required)」
      → IF a session without an accepted token joins an auth room THEN the hub SHALL refuse it (`unauthorized`). (unwanted)
- [x] S-006 D4 L19 「A creator must be NIP-98 authenticated AND NIP-05 verified」
      → WHILE a room is live the hub SHALL hold a positive NIP-05 verdict for that room's (domain, creator pubkey). (state)
- [x] S-007 Admission L101-102 「The room starts verifying: only the creator is admitted, joiners get no-such-room-style refusal」
      → WHILE a room is verifying the hub SHALL admit only sessions whose accepted token is signed by the room's creator key. (state)
- [x] S-008 Admission L102-103 「a failed or timed-out lookup (3 s) ends the room with nip05-unverified」
      → IF the NIP-05 verdict is fail, or no verdict arrives within VerifyTO while verifying, THEN the hub SHALL end the room with reason nip05. (unwanted)
- [x] S-009 Admission L101-102 (implied) 「joiners ... refused until verified」
      → WHEN a positive verdict for the room's own pending request arrives while verifying the hub SHALL make the room live. (event)
- [x] S-010 Verification L229-230 + Admission L103-108 「a late NIP-05 verdict for a closed session/room is ignored」 / brief
      → IF a verdict arrives whose request does not match the slot's current verifying room instance THEN the hub SHALL ignore it. (unwanted)
- [x] S-011 Server L152-158 「host end = kind 30313 status=ended, a = this room, pubkey = host, newest by created_at and created after the room」
      → WHEN a valid host-signed 30313 `ended` for this room, created after the room, not older than the newest seen `open` and dated at most CHATROOM_HOST_SKEW_S (30 s) ahead of now, arrives the hub SHALL end the room (reason host); IF a 30313 `open` or `ended` is dated more than 30 s ahead of now THEN the hub SHALL ignore it (round 6, B5a: room_life.c chatroom_host_news). (event/unwanted)
- [x] S-012 D6 L22-23 / Server L148-150 「lifetime >= 5 h」
      → WHEN a room's age reaches Life the hub SHALL end it (reason life). (event)
- [x] S-013 D6 L24 / Server L148-152 「alone >= 30 min (a join resets it)」
      → WHILE a room has exactly one member the alone timer SHALL run from the moment the count became 1, and WHEN it reaches Alone the hub SHALL end the room. (state)
- [x] S-014 D6 L24-26 / Server L148-152 「empty >= 60 s」
      → WHILE a room has no member the empty timer SHALL run from the moment the count became 0, and WHEN it reaches Grace the hub SHALL end the room. (state)
- [x] S-015 D6 L25-27 / Server L159-165 「Ending closes every session of the room directly ... with a reason token」
      → WHILE a room is ending the hub SHALL close each remaining member with a non-empty final reason token and detach it from the room. (state)
- [x] S-016 Server L161-162 「free the slot exactly once」
      → WHEN a room is ending and has no members the hub SHALL free its slot, and each room instance SHALL be freed at most once and only after it ended. (event)
- [x] S-017 Verification L228 + Server L159 「no join into an ending room」
      → IF a session tries to join a room that is ending THEN the hub SHALL refuse it. (unwanted)
- [x] S-018 Wire L63-67 「kind 27235; created_at within ±60 s; u ...; method; NIP-01 id and BIP-340 signature valid」
      → IF the token is forged (bad sig / wrong u / wrong method / malformed) or expired THEN the hub SHALL refuse the session without touching the replay cache. (unwanted)
- [x] S-019 Wire L68-70 + Server L166-167 「when full, refuse new tokens (never evict live entries)」; L166-167 「the replay cache admits only after authorisation」
      → IF a token id is in the cache, or the cache is full, THEN the hub SHALL refuse the token; the hub SHALL evict only ids whose token can no longer be fresh. (unwanted)
- [x] S-020 Wire L72-73 「the server refuses a join whose host does not equal the room's host」
      → IF a join's host query differs from the room's creator key THEN the hub SHALL refuse it (`unauthorized`). (unwanted)
- [x] S-021 Wire L78-81 / close table L91 「first PUBLISH_NAMESPACE ... claims the id; another session claiming it is refused; released on close」
      → WHEN a member first publishes `<room>/<id>` for a free id the hub SHALL bind the id to it; IF the id is held by another session THEN the hub SHALL close the claimant with `id-taken`; WHEN a member leaves its claim SHALL be released. (event/unwanted)
- [x] S-022 Wire L81 + Confinement L129-131 「in an auth room the claim is tied to the session's NIP-98 pubkey」
      → WHERE the room is auth the claim SHALL record the claimant's pubkey for attribution (no reservation across sessions; see 設計メモ). (optional)
- [x] S-023 Namespace confinement L117-131
      → The hub SHALL authorize a namespace request only for a current member of an active room whose id is the request's room field, and a publish only for the member's claimed id. (ubiquitous)
- [x] S-024 Server L141-147 「one verifying-or-live room per creator pubkey AND per NIP-05 domain」
      → IF a create's pubkey or NIP-05 domain already owns a verifying or live room THEN the hub SHALL refuse it with `no-room-slots`. (unwanted)
- [x] S-025 Admission L114-115 「Sessions without ?room= are closed immediately; a SETUP timeout (5 s)」
      → IF a session has no room query or sends no SETUP within 5 s THEN the hub SHALL close it before it touches the room table. (unwanted; outside the model, TDD)
- [x] S-026 Admission L110-111 + close table L95 「per-tick cap on BIP-340 verifications」
      → IF the per-tick verification cap is reached THEN the hub SHALL refuse the session without inserting into the replay cache. (unwanted; outside the model: a refusal with no room-table effect; reason `server-busy` per close table L95)
- [x] S-027 Admission L112-113 「token value copied into fixed per-session storage (1 KiB) only while verifying」
      → WHILE a room is verifying the hub SHALL keep the creator token copy, and SHALL drop it when the room leaves verifying. (state; outside the model, view-check/TDD)
- [x] S-028 close table L85-95 + Server L163-165
      → WHEN the hub closes a member because its room ended it SHALL send `room-ended`, or `nip05-unverified` when the reason is nip05. (event)
- [x] S-029 D6 L27 「clients stop rejoining」
      → IF a session connects to a room id whose room has ended THEN the hub SHALL refuse it (`no-such-room`). (unwanted)
- [x] S-030 Server L169-170 「a restart still ends all rooms (in-memory)」
      → WHEN the hub restarts all rooms SHALL be gone. (event; outside the model, documented limitation)
- [x] S-031 brief 「no token accepted twice」
      → The hub SHALL accept each token id at most once. (ubiquitous)
- [x] S-032 brief 「every room eventually ends once its lifetime passes」
      → WHEN a room's lifetime has passed the hub SHALL eventually move it out of verifying/live. (event, liveness)
- [x] S-033 brief 「a session whose room ended is eventually closed」
      → WHILE a member's room is ending the hub SHALL eventually close that member. (state, liveness)
- [x] S-034 brief 「auth room members all presented valid tokens」
      → WHILE a room is auth each member SHALL hold an accepted (signature-verified) token. (state)
- [x] S-035 derived (S-001 + Wire L71) a create token for a room id already in the table
      → IF a create token names a room id already in the table THEN the hub SHALL treat it as a join to that room. (unwanted)
- [x] S-036 Admission L108-109 + Frontend L215-217 (re-sign on reconnect)
      → WHEN the creator reconnects with a fresh token to its verifying room the hub SHALL admit it (count permitting). (event)
- [x] S-037 derived (failure semantics, fail closed)
      → IF a session presents an invalid token to an open room THEN the hub SHALL refuse it rather than ignore the token. (unwanted)
- [x] S-038 derived (S-021)
      → IF a member that already holds an id publishes another id THEN the hub SHALL refuse that request. (unwanted)
- [x] S-039 derived (S-015 + S-023)
      → WHILE a session is closing (detached by the end of its room) the hub SHALL authorize none of its requests. (state)
- [x] S-040 Confinement L133-134 「REQUEST_UPDATE cannot change names; a joining FETCH inherits its subscription's grant」
      → The hub SHALL not re-authorize names on REQUEST_UPDATE / joining FETCH. (ubiquitous; outside the model, TDD)
- [x] S-041 Confinement L134-135 「TRACK_STATUS answers an unknown name before any check」
      → (known minor oracle, accepted) recorded; not modeled.
- [x] S-042 derived (Wire L71-73)
      → IF a create token's host query differs from its signer key THEN the hub SHALL refuse it (`unauthorized`). (unwanted)
- [x] S-043 Server L143-144 「optional operator allowlist of domains/pubkeys (flag)」
      → WHERE an allowlist is configured the hub SHALL refuse creates outside it. (optional; stateless filter, TDD)
- [x] S-044 derived (S-010 + S-016, slot reuse) 「what the verdict must carry」
      → The NIP-05 request and its verdict SHALL carry the slot and a per-instance nonce, and the hub SHALL apply a verdict only to that exact instance while verifying. (ubiquitous)
- [x] S-045 derived (S-015 + S-016, ending is not resurrectable)
      → IF any event (verdict, host event, timer) arrives for a room instance that already entered ending THEN the hub SHALL NOT make it verifying/live again. (unwanted)
- [x] S-046 derived (mutation oracle: sessions) a refused or closed session
      → IF a session was refused or closed THEN it SHALL never become a member again (a reconnect is a new session). (unwanted)
- [x] S-047 derived (mutation oracle: timers) a timer restart without a membership change
      → The alone and empty timers SHALL only advance while membership is unchanged; only a membership change restarts them. (ubiquitous)
- [x] S-048 Server L166-167 + Wire L66-67, L68-70 「A token rejected for any reason is NOT recorded as used (the replay cache admits only after authorisation)」 [Q6]
      → IF a session is refused for any reason THEN the hub SHALL NOT record its token id in the replay cache. (unwanted)
- [x] S-049 D2 L12-14 「NIP-98 authentication, carried in MoQT CLIENT_SETUP's AUTHORIZATION_TOKEN」
      → WHEN a session sends CLIENT_SETUP the hub SHALL read the NIP-98 event from its AUTHORIZATION_TOKEN. (event; outside the model: the model's "token presented at SETUP" abstracts the carrier; P3 `moqctl_setup` token tests)
- [x] S-050 Wire L51-57 「Alias Type USE_VALUE (0x3), Token Type 0 ... raw UTF-8; also accept `Nostr <base64>` ... The first USE_VALUE token with Token Type 0 is used; KVP values may be up to 0xFFFF bytes」
      → The hub SHALL take the first USE_VALUE/Token Type 0 value as the event, raw JSON or `Nostr <base64>`, up to 0xFFFF bytes. (ubiquitous; outside the model: encoding, P2/P3 TDD + fuzz_nip98)
- [x] S-051 Wire L58-62 「`u` = `<public-url><:path>` exactly ... `method` = `CONNECT`; a creator adds `["nip05", ...]` and `["wired-room", "<id>", "open"|"auth"]`」
      → The hub SHALL take the room id, host, create intent, mode and NIP-05 domain only from these signed tags. (ubiquitous; modeled as the token record Tok(t) = (pk, room, host, create, mode, dom); tag parsing is P2 TDD)
- [x] S-052 Wire L74-77 「Space coordinate `30312:<host>:<room id>`; NIP-53 `status` = `open` ... or `private` ...; NEXT_PUBLIC_NOSTR_* go away」
      → WHERE a room is announced the frontend SHALL use `30312:<host>:<room id>` and status open/private. (optional; outside the model: frontend presentation, P1/P7 tests and wire.md)
- [x] S-053 Wire L68 「Replay cache: fixed size >= (admission rate limit x 120 s)」
      → The hub SHALL size the replay cache to at least the admission rate limit times 120 s. (ubiquitous; outside the model: a sizing formula, CacheCap is a free constant in the model; P2/P6 `_Static_assert` + unit test)
- [x] S-054 examples/moqt_chat/server/room_hooks.c chatroom_free_for / chatroom_same_key (P8) + plan L321 「new token `replaced`」
      → WHEN a member of an auth room claims an id held by another session with the same NIP-98 pubkey the hub SHALL close the holder with `replaced`, detach it, and give the id to the new session; IF the room is open or the keys differ THEN the claimant SHALL be closed with `id-taken`. (event/unwanted)
- [x] S-055 examples/moqt_chat/server/room_life.c chatroom_note_gone / chatroom_recently_gone, room_rules.c chatroom_decide, room.h CHATROOM_GONE_MS (P8, R10, HEAD 50ca33aae) + server.md 5.2
      → WHEN a room that reached live ends the hub SHALL record its id; IF a session asks for an id that has no room (an ending room is already gone) and that id was recorded less than CHATROOM_GONE_MS (60 s) ago THEN the hub SHALL close it with `room-ended`, before the create, host and join rules and whatever the tags; WHEN a room ends while still verifying (a NIP-05 failure or its own end) the hub SHALL NOT record it, so it can be re-created at once. (event/unwanted)
- [x] S-056 examples/moqt_chat/server/room_life.c chatroom_note_gone (ring of CHATROOM_GONE_N = 2 x WIRED_MOQT_CHAT_MAX_ROOMS entries, oldest overwritten) + server.md 5.2 「記録は 6 件(ルームの上限の 2 倍)までで、満杯なら最も古いものから消す」
      → WHEN the ring is full the hub SHALL overwrite the oldest entry, even a young one. ACCEPTED RESIDUAL (coordinator ruling 2026-11-27; ACCEPTED BY THE USER 2026-11-28 in answer to a question from the coordinator): an evicted id can be re-created inside 60 s; churning the ring needs NIP-05-verified rooms that reach live, and the only effect is that the original host's auto-rejoin may re-create its own ended room (server.md 5.2). The model keeps the eviction; NoEarlyRecreate holds except for evicted ids, and MoqtChatRooms_ringstrong.cfg shows the strong form fails only through an eviction. (unwanted, accepted)
- [x] S-057 tasks/moqt-chat-rooms.md L389-393 (P8 round 3) + examples/moqt_chat/server.md L204 「満員でも同じ鍵なら入室を認め、入室の時点で古いセッションと入れ替える」 + room_rules.c chatroom_seat_for, room_enter.c chatroom_make_seat (code-derived)
      → WHEN a session whose NIP-98 key already holds a seat joins a full auth room the hub SHALL admit it and close that key's old session with `replaced` at admission, so the count never exceeds MaxMembers; IF the room is open or the key holds no seat THEN the hub SHALL refuse with `room-full`. (event/unwanted; OUTSIDE THE MODEL by user decision 2026-11-28, 設計メモ 23)

## トレーサビリティ・マトリクス(全ループ共通の消し込み台帳)

| 仕様条項 | 要件(EARS) | 形式手法(TLA+ INV / action / property) | テスト |
|----------|------------|------------------------------|--------|
| S-001 | R-001 | Inv RoomIdsUnique; Create guard | feature: Two rooms coexist on one hub |
| S-002 | R-002 | CreateRefused (free-slot guard, exercised in _slots cfg: MaxRooms = 1); reach NotP32; PROPERTY RefusalJustified | feature: No free slot; Refusals carry the reason of the rule that refused |
| S-003 | R-003 | Inv MembersCap; JoinTokRefused / JoinOpenRefused (count guard); PROPERTY RefusalJustified | feature: Room full; Refusals carry the reason of the rule that refused |
| S-004 | R-004 | Create | feature: Create a room and go live after NIP-05 |
| S-005 | R-005 | Inv AuthRoomTokens; JoinOpenRefused; PROPERTY RefusalJustified | feature: An auth room refuses a session without a token; Refusals carry the reason of the rule that refused |
| S-006 | R-006 | Inv LiveCreatorVerified (note a) | feature: Create a room and go live after NIP-05; A late NIP-05 verdict is ignored |
| S-007 | R-007 | Inv VerifyingOnlyCreator | feature: A verifying room admits only its creator |
| S-008 | R-008 | VerdictFail, VerifyTimeout; Inv VerifyClock, VerifyingHasRequest; PROPERTY EndJustified, VerifyResolves | feature: NIP-05 failure or timeout ends the room |
| S-009 | R-009 | VerdictOk | feature: Create a room and go live after NIP-05 |
| S-010 | R-010 | VerdictIgnored; Inv LiveCreatorVerified, EndedStaysEnding | feature: A late NIP-05 verdict is ignored |
| S-011 | R-011 | HostEnded, HostOpenSeen (ts in 0..TsMax vs born, ts <= epoch + Skew); Inv HostEndValid (ghost openMax, upper bound epoch + Skew), OpenInRange, HostNewsHonoured; PROPERTY EndJustified (note b) | feature: The host ends the room; Old host events are ignored; A host event dated too far ahead is ignored |
| S-012 | R-012 | EndLife; Tick waits for Due ends; PROPERTY EndJustified, LifeEnds, TimeAdvances, TimeWaitsForDueEnds | feature: Lifetime ends the room |
| S-013 | R-013 | EndAlone (WF in LiveSpec); Inv TimerShape; PROPERTY EndJustified, AloneEnds, TimeWaitsForDueEnds, TimersMonotone, TimeAdvances | feature: Alone timeout, restarted by a join |
| S-014 | R-014 | EndEmpty (WF in LiveSpec); Inv TimerShape; PROPERTY EndJustified, EmptyEnds, TimeWaitsForDueEnds, TimersMonotone, TimeAdvances | feature: Empty grace |
| S-015 | R-015 | CloseMember; Inv ClosingHasReason; PROPERTY CloseJustified, EndReasonStable | feature: Ending closes every member with the reason |
| S-016 | R-016 | FreeSlot; Inv FreedOnce | feature: The slot is freed once, after the last member is detached |
| S-017 | R-017 | PROPERTY NoJoinIntoEnding | feature: No join into an ending room |
| S-018 | R-018 | ForgedRefused, ExpiredRefused; Inv CacheVerified; PROPERTY RefusalJustified | feature: Invalid tokens are refused and spend nothing; Refusals carry the reason of the rule that refused |
| S-019 | R-019 | ReplayRefused, CacheFullRefused, Evict; Inv TokenOnce, CacheHoldsVerified; PROPERTY FreshMonotone; PROPERTY RefusalJustified | feature: A token is admitted only once; A full replay cache refuses with server-busy; Refusals carry the reason of the rule that refused |
| S-020 | R-020 | JoinTokRefused / JoinOpenRefused (host guard); Inv MembersHostMatch; PROPERTY RefusalJustified | feature: Host mismatch is refused; Refusals carry the reason of the rule that refused |
| S-021 | R-021 | Claim, ClaimTaken (~SameKey), Leave; Inv ClaimsConsistent; PROPERTY CloseJustified | feature: Participant ids are unique and released |
| S-022 | R-022 | partial: attribution only (stok of the claimant); no reservation across reconnects (Q3 decided) | P6 TDD (claim per session) |
| S-023 | R-023 | outside the model (note e): no action publishes or subscribes; MemberConsistent / ClaimsConsistent check the membership facts the hooks read | P3/P6 hook tests (room_hooks.c); feature: Namespace confinement |
| S-024 | R-024 | CreateRefused; Inv OnePerHostAndDomain (_limit cfg: tQ same key, tR same domain); PROPERTY RefusalJustified | feature: One verifying-or-live room per key and per domain; Refusals carry the reason of the rule that refused |
| S-025 | R-025 | outside the model: no room-table effect | P6 unit test (no ?room=, SETUP timeout) |
| S-026 | R-026 | outside the model: refusal without state; reason server-busy (Q2 decided) | P6 unit test (verify cap) |
| S-027 | R-027 | outside the model: storage | P3 view-check + P6 unit test |
| S-028 | R-028 | CloseMember EndToken; PROPERTY CloseJustified | feature: Ending closes every member with the reason |
| S-029 | R-029 | JoinTokRefused / JoinOpenRefused (SlotOf = NoSlot); PROPERTY RefusalJustified | feature: No such room; Refusals carry the reason of the rule that refused |
| S-030 | R-030 | outside the model: documented limitation | P8 docs (server.md limitations) |
| S-031 | R-031 | Inv TokenOnce | feature: A token is admitted only once |
| S-032 | R-032 | PROPERTY LifeEnds | feature: Lifetime ends the room |
| S-033 | R-033 | PROPERTY EndedMembersClosed, EndingFreed | feature: Ending closes every member with the reason |
| S-034 | R-034 | Inv AuthRoomTokens | feature: An auth room refuses a session without a token |
| S-035 | R-035 | JoinTok (create token, room exists) | feature: The creator reconnects while verifying |
| S-036 | R-036 | JoinTok / CanJoin verifying | feature: The creator reconnects while verifying |
| S-037 | R-037 | outside the model (note c): ForgedRefused abstracts only "cache untouched" | P2 nip98 checker tests (malformed / bad sig never "no token") + fuzz_nip98 |
| S-038 | R-038 | Claim guard spid = NoId | feature: Participant ids are unique and released |
| S-039 | R-039 | outside the model (note e); MemberConsistent (a closing / left session is no member) | P3/P6 hook tests; feature: Namespace confinement |
| S-040 | R-040 | outside the model | P3 hook tests |
| S-041 | R-041 | outside the model: accepted minor oracle | - (documented) |
| S-042 | R-042 | Create guard host = pk; Inv HostQueryIsCreator | feature: Host mismatch is refused |
| S-043 | R-043 | outside the model: stateless filter | P6 unit test (allowlist flag) |
| S-044 | R-044 | Verdict* match slot + inst; Inv LiveCreatorVerified; LIVE PendDrains (every request leaves pend, under the resolver fairness in LiveSpec) | feature: A late NIP-05 verdict is ignored |
| S-045 | R-045 | Inv EndedStaysEnding; PROPERTY EndReasonStable | feature: A late NIP-05 verdict is ignored |
| S-046 | R-046 | PROPERTY SessionsOneShot (idle -> member / gone, member -> closing / gone, closing -> gone); PROPERTY ClosingGone (LiveSpec) | feature: A refused or closed session never comes back; A closed session's transport goes away |
| S-047 | R-047 | PROPERTY TimersMonotone, ClocksTickTogether, ClocksMonotone, FreshMonotone; Inv VerifyClock, ActiveHasNoReason | feature: Room clocks run from creation and are never reset by other events |
| S-048 | R-048 | CreateRefused / JoinTokRefused (no Accept); Inv CacheVerified; PROPERTY RefusalSpendsNothing | feature: A refused admission does not spend the token |
| S-049 | R-049 | outside the model: carrier of the token | P3 moqctl_setup token test |
| S-050 | R-050 | outside the model: encoding | P2/P3 TDD + fuzz_nip98 |
| S-051 | R-051 | token record Tok(t) (signed fields only) | P2 nip98 tag tests |
| S-052 | R-052 | outside the model: frontend presentation | P1/P7 frontend tests, wire.md |
| S-053 | R-053 | outside the model: sizing formula (CacheCap is a free constant; full-cache refusal is CacheFullRefused) | P2/P6 `_Static_assert` + unit test |
| S-054 | R-054 (code-derived, note f) | Replace, ClaimTaken (~SameKey); PROPERTY CloseJustified (id-taken / replaced conditions) | feature: An auth-room member's own reconnect takes its id over |
| S-055 | R-055 (code-derived, note f) | NoteGone in StartEnding (live rooms only), CreateAllowed ~Recently, CreateRefused / JoinKind kind `gone` (missing or ending room), Tick ages gage; INV NoEarlyRecreate; PROPERTY GoneRecorded, GoneTableFrame, RefusalJustified (gone); LIVE GoneExpires | feature: An ended room id cannot be re-created at once; A room that never went live can be re-created at once |
| S-056 | R-056 (code-derived, note f) | ring of GoneCap = 2 x MaxRooms, cursor gnext, ghost `evicted`; PROPERTY RingEvictsOnlyWhenFull; INV NoEarlyRecreate (weak) everywhere, NoEarlyRecreateStrong in the green set; MoqtChatRooms_ring.cfg (weak holds) / _ringstrong.cfg (strong fails by an eviction) | feature: A full recently-ended ring forgets its oldest id (accepted residual) |
| S-057 | R-057 (code-derived, note f) | outside the model (user decision 2026-11-28, 設計メモ 23): CanJoin / JoinKind refuse a full room unconditionally | test_chatroom_full_takeover (T-46); no .feature scenario because the model has no trace of it |

Matrix notes:
- (a) Owns (nostr.json truth) is an abstract relation. Judgement axis: the resolver fetches `https://<domain>/.well-known/nostr.json`, lowercases the local part, and maps `names[local]` to a 64-char lowercase hex key equal to the token signer. Non-TLC check: nip05d `main_test.go` (wrong pubkey, missing name, redirect, oversize, private address, timeout).
- (b) "valid host-signed 30313 for this room" is abstracted to the HostOpenSeen / HostEnded actions. Judgement axis: kind 30313, `a` = `30312:<host>:<room id>` of this room, `pubkey` = room host, NIP-01 id and BIP-340 signature valid, `status` open / ended, `created_at` (seconds) >= floor(created_ms / 1000) of the room. Non-TLC check: P2 BIP-340 test-vectors.csv + NIP-01 vectors, fuzz_nostrev, and a P6 unit test per field (wrong `a`, wrong pubkey, bad sig, pre-room created_at).
- (c) S-037 fail-closed is a property of the stateless token checker (a present-but-invalid token never collapses into "no token"); the room model has no state that distinguishes it, so it is checked by the P2 checker tests and fuzz_nip98, not by TLC.
- (d) Round 4: every SETUP refusal records its kind (forged, expired, replay, busy, slots, create-host, nosuch, host, auth, full) and the close token WireToken(kind) as the server does (room_admit.c / room_rules.c); RefusalJustified checks each kind's condition, so a guard mutation of any refusal is observable. malformed-auth is folded into forged (the model has no unparsable token); the token table itself is a P6 table test.
- (e) Round 4: Confined / Authorize were removed. No action used Authorize and Confined followed from MemberConsistent and ClaimsConsistent; publish and subscribe are outside the model (S-023, S-039).
- (f) Code-derived vs intended spec. S-001..S-053 come from the plan (tasks/moqt-chat-rooms.md) and the P5 brief, written before the code. S-054..S-057 were added in P8 from the code at HEAD (room_hooks.c chatroom_free_for / chatroom_same_key, room_life.c chatroom_note_gone / chatroom_recently_gone, room_rules.c chatroom_decide) and the operator doc server.md 5.2. For these the model checks the design the code implements (S-057 is not modeled). Who confirmed it is the intended spec: S-054 and S-055 by coordinator ruling (server.md 5.2 is the user-facing text); S-056 young-entry eviction accepted by the user 2026-11-28; S-057 takeover recorded (not modeled) by the user's decision 2026-11-28.
- (g) TypeOK (every variable stays in its declared range; all 39 variables) is checked in every cfg except _ringstrong and serves every row; it is not listed per row.

## 閉じる前のチェック

- [x] 全 ID が `[x]`(未チェックなし)
- [x] S-001 から連番に欠番なし(S-001..S-057)
      `awk '/^## 台帳/{f=1;next} /^## /{if(f)exit} f' MoqtChatRooms.extract.md | grep -oE '^- \[x\] S-[0-9]+' | grep -oE '[0-9]+' | sort -n | awk 'NR==1{a=$1} {if($1!=a+NR-1) m++} END{print NR" IDs, first "a", last "$1", missing "m+0}'`
      → 57 IDs, first 001, last 057, missing 0 (2026-11-28 round 6, S-057)
- [x] 仕様の目次/章立てと突き合わせ: Decisions D1-D6 (D2 = S-049), Wire/identity (L51-62 = S-050/S-051, L68 = S-053, L74-77 = S-052), Close codes, Admission, Namespace confinement, Server (room table, anti-squat, lifecycle, end, goaway, logging), Verification layers を走査。SDK changes / Frontend / capacities / logging / goaway は状態機械の外(P2/P3/P6/P7 の TDD)。
- [x] 信頼境界: (B1) browser → hub (SETUP token, :path room/host, namespace requests, objects incl. 30313), (B2) NIP-05 resolver → hub (verdict), (B3) clock (timers).
- [x] STRIDE を信頼境界ごとに当てた
      - B1 S なりすまし: S-018 (forged sig/u), S-020/S-042 (host query), S-007 (verifying only creator), S-011 (host-signed 30313)
      - B1 T 改ざん: S-018 (u binds room+host into the signed token), S-011 (signature on 30313)
      - B1 R 否認: S-022 (claim records pubkey in auth rooms); logging of create/end is P6 TDD (Server L171-172)
      - B1 I 情報漏洩: S-023 (confinement); token never logged (Server L171-172, TDD); S-041 accepted minor oracle
      - B1 D サービス拒否: S-019 (cache full refuses, not evicts), S-026 (verify cap), S-024 (squatting); domain squat during verifying noted in 設計メモ 5
      - B1 E 権限昇格: S-023, S-039 (closing session acts), S-005/S-034 (auth room), S-017
      - B2 S なりすまし: S-044 (verdict bound to slot+nonce); resolver channel auth is P4 (0600 socket)
      - B2 T 改ざん: S-044; verdict content checked against the request (設計メモ 2)
      - B2 R 否認: 該当なし: the resolver is our own local helper behind a 0600 socket, so there is no outside party to repudiate; the hub logs each verdict (P6)
      - B2 I 情報漏洩: 該当なし: the verdict carries only domain, pubkey and ok, all of which are public (published in kind 0 and nostr.json)
      - B2 D サービス拒否: S-008 (timeout 3 s ends the room, hub never blocks)
      - B2 E 権限昇格: S-006, S-010, S-045 (late ok cannot promote another instance)
      - B3 (clock) S/T/R/I/E: 該当なし: monotonic local clock, not attacker controlled; D: S-012..S-014 bound every room's life
- [x] CWE: パース・長さ算術はこのモデルの外(event parser/NIP-98 checker は P2 で fuzz + vectors)。モデル内の算術は件数カウンタのみ:
      - CWE-190/191 (count overflow/underflow): S-003 (cap check before insert), S-016 (free only once)
      - CWE-416 (use after free of a slot): S-016, S-039, S-044 (stale slot index / verdict)
      - CWE-294 (replay): S-019, S-031; a replayed host 30313 `ended` against a same-id re-created room: S-011, S-055 (blocked by the 60 s ring entry and the now + 30 s bound on arrival; a future-dated `ended` replayed once the clock reaches it, and an evicted id (S-056), remain: accepted residuals, user 2026-11-28)
      - CWE-862 (missing authorization): S-023, S-005
- [x] 境界と失敗時の意味論:
      - admission (token check):
        - 空・未設定: no token → only open live rooms (S-005); no ?room= → S-025
        - 取得失敗・エラー: parse error → refuse (fail closed, S-018/S-037)
        - エラーを真偽値に畳んで否定していないか: token check returns ok/refusal kind, refusal never maps to "no token" (S-037)
        - 境界の向き: created_at ±60 s inclusive (Q4, P2 boundary test); members `< MaxMembers` before insert (S-003)
        - 値を決めるのは誰か: room id/host/mode/domain come from the signed token, not the bare query (S-018 u binding, S-042)
        - 境界をまたぐ表現の約束: room id base64url 22 chars, host lowercase hex (P2/P6 TDD)
        - 死んだ設定・効いていない設定: mode tag on a join token ignored (S-035)
      - NIP-05 verdict:
        - 空・未設定: no verdict → timeout ends room (S-008)
        - 取得失敗・エラー: fail-close (S-008)
        - エラーを真偽値に畳んで否定していないか: ok/fail/timeout are 3 outcomes; only ok promotes (S-009)
        - 境界の向き: timeout `>= 3 s` (VerifyTO reached)
        - 値を決めるのは誰か: hub's resolver, keyed by request nonce (S-044)
        - 境界をまたぐ表現の約束: verdict must echo slot + nonce + (domain, pk) (S-044)
        - 死んだ設定・効いていない設定: 該当なし: the verify timeout is the only setting and it always applies to a verifying room (VerifyClock)
      - lifecycle timers / host end:
        - 空・未設定: no 30313 seen → seen = 0, first valid ended honoured (S-011)
        - 取得失敗・エラー: invalid signature → ignored (S-011)
        - エラーを真偽値に畳んで否定していないか: 該当なし: an invalid 30313 is dropped before any comparison, and no negated predicate is applied to the check result
        - 境界の向き: `>=` for all durations (plan L130-131); host event `created_at >= floor(created_ms/1000)` (Q5 decided) and `created_at <= now + 30 s` inclusive (CHATROOM_HOST_SKEW_S, B5a; NotP59 reaches the boundary); tie between ended and newest open → ended wins (設計メモ 6)
        - 値を決めるのは誰か: created_at is host-chosen (bounded by host's own key)
        - 境界をまたぐ表現の約束: created_at is seconds and created_ms is milliseconds; compare in seconds with floor (Q5 decided, 設計メモ 6)
        - 死んだ設定・効いていない設定: the real order is VerifyTO < Grace < Alone < Life (3 s, 60 s, 30 min, 5 h, 設計メモ 1); Grace < Alone < Life is required, else a lone creator never sees alone (flag check, TDD)
      - replay cache:
        - 空・未設定: empty cache accepts
        - 取得失敗・エラー: full → refuse (fail closed, S-019)
        - エラーを真偽値に畳んで否定していないか: 該当なし: the cache lookup has two outcomes (present / absent) and a full cache is its own refusal, never folded into "absent"
        - 境界の向き: evict only when created_at + 60 s has passed (S-019)
        - 値を決めるのは誰か: id = sha256 of the event, computed by the hub
        - 境界をまたぐ表現の約束: 該当なし: the id is computed by the hub itself from the event bytes, it never crosses a system boundary
        - 死んだ設定・効いていない設定: 該当なし: CacheCap is sized from the admission rate (plan L68, S-053) and used by every admission
      - namespace authorize (S-023, S-039):
        - 空・未設定: a session with no room (sroom = NoSlot) or not yet admitted is authorized for nothing (the hooks in room_hooks.c chatroom_authorize_* require a current member of an active room, S-039)
        - 取得失敗・エラー: a namespace that does not parse into `wired/moqt_chat/<room>/...` is refused (fail closed; P3 hook tests)
        - エラーを真偽値に畳んで否定していないか: 該当なし: the hooks (room_hooks.c chatroom_authorize_ns / _pub / _sub) are positive conjunctions (member AND active room AND room id match AND claimed id); no negated lookup result is used
        - 境界の向き: PUBLISH_NAMESPACE needs exactly 4 fields, SUBSCRIBE_NAMESPACE >= 3 fields (plan L121-122; P3 boundary tests)
        - 値を決めるのは誰か: the room id comes from the hub's membership record, never from the request (S-023, plan L126-128)
        - 境界をまたぐ表現の約束: namespace tuple fields compared byte for byte with the room id string (P3 tests)
        - 死んだ設定・効いていない設定: 該当なし: there is no authorize configuration; every request kind goes through one of the three hooks (plan L119-124)
      - id claim (S-021, S-038):
        - 空・未設定: a member without a claim may publish nothing until its first PUBLISH_NAMESPACE claims an id (room_hooks.c chatroom_authorize_pub needs the member's claimed id)
        - 取得失敗・エラー: claiming an id held by another session closes the claimant with `id-taken` (fail closed, S-021)
        - エラーを真偽値に畳んで否定していないか: 該当なし: the claim table lookup has three outcomes (free / held by me / held by another), each with its own action
        - 境界の向き: ids user1..user4 = MaxMembers; a 5th session is refused at admission before any claim (S-003)
        - 値を決めるのは誰か: the hub's claim table; the id in the namespace is only a request
        - 境界をまたぐ表現の約束: id string `user<N>` (P6 tests)
        - 死んだ設定・効いていない設定: 該当なし: the pool size is MaxMembers and every slot of the pool is reachable (reach NotP04)
- [x] 失敗時の倒れ方を機構ごとに並べ、揃っているか:
      - token check: close (refuse). replay cache full: close. verify cap: close (server-busy, Q2 decided). refused admission: token not spent (S-048, Q6 decided). NIP-05 resolver down: close (room ends). host 30313 invalid: ignore (room continues) — intended: ignoring a bad end request is the safe side. confinement: refuse the request.

## 設計メモ(ID 別の補足・他 ID との関係・レビュー対応の経緯)

1. Model abstraction: sessions are one-shot (a reconnect is a new session); a token is a fixed signed event (signer, room, host, create?, mode, domain) and its id; "genuine" = signature/u/method all valid. Room ids, keys, domains, tokens are small fixed sets in the spec; time is per-room saturating age counters (ordering only, not real values). The real order is VerifyTO < Grace < Alone < Life (3 s, 60 s, 30 min, 5 h). Most cfgs use Life 2 and Alone = Grace = VerifyTO = 1, so those three come due on the same tick; MoqtChatRooms_timers.cfg uses the real strict order VerifyTO 1 < Grace 2 < Alone 3 < Life 4 (round 6).
2. S-044: the verdict must carry (slot, instance nonce); the model uses the creator session as the nonce. Matching by slot alone or by room id alone lets a late `ok` promote a re-created room (see feature "late ok verdict").
3. S-022: Q3 decided — no reservation across reconnects; in an auth room the claim is held only for the session's lifetime (plan L129-131). Modeled as attribution only (released on close per S-021).
4. S-026: Q2 decided — replay cache full and per-tick verify cap close with `server-busy` (UNAUTHORIZED 0x2), the client retries with back-off (close table L95).
5. S-024: an attacker can claim another person's domain in a verifying room and block that domain for up to VerifyTO (3 s); bounded, recorded as limitation.
6. S-011: Q5 decided — "created after the room" compares seconds: `created_at >= floor(created_ms / 1000)` (plan L155-157); equal created_at ties between ended and the newest open go to ended. Modeled with a wall-clock second `epoch` (0..TsMax), the room's creation second `born`, and event timestamps 0..TsMax, so a pre-room 30313 exists as a value; the _host cfg re-creates room A (tA1 then tA2) to check that an `ended` dated before the new room's creation second cannot end it (G35). It does NOT show that the previous room's `ended` cannot end the new room: ticks and wall-clock seconds are unrelated in the model, so the new room can be created in the same second as the old `ended` and that `ended` (ts = born) is accepted (read-back r5 F11, residual, note 20). In the code a live end blocks the id for 60 s (S-055), so a replayed `ended` is older than the new room; the gaps are an evicted id (S-056) and a room that never went live (F4), where re-creation in the same second as the `ended` is possible. Since round 6 an `ended` dated more than 30 s ahead of now is ignored on arrival (B5a), but the same signed event becomes acceptable once the hub's clock reaches created_at - 30 s and can then end a same-id re-created room (BEHAVIOUR residual accepted by the user 2026-11-28, note 21 last paragraphs).
7. Q4: created_at window ±60 s, inclusive at both ends (P2 boundary test). Q1 is the plan's OD1 (who fetches nostr.json: Go helper, decided) and needs no S-ID.
8. Outside the model (recorded so they are not lost): S-025, S-026, S-027, S-030, S-037 (matrix note c), S-040, S-041, S-043, S-049, S-050, S-052, reason-token mapping per refusal kind (matrix note d), BIP-340/NIP-01 correctness (P2 vectors), resolver SSRF (P4).
9. R-NNN in the matrix = the EARS sentence of S-NNN (1:1).
10. S-046/S-047 and the properties EndJustified, EndReasonStable, CloseJustified, CacheHoldsVerified, VerifyResolves were added after the first mutation-oracle pass showed survivors (premature end, wrong close token, verify timeout never firing, a gone session re-admitted, a spurious timer restart, a refused admission that did not consume its token — superseded by S-048/Q6: a refused token is now NOT recorded).
11. VerifyClock and TimeAdvances were added after the rewrite pass showed that a Tick that forgets to advance one clock survived every earlier property (LifeEnds/VerifyResolves only speak about a clock that has already reached its limit).
12. ClocksTickTogether, ClocksMonotone, FreshMonotone, VerifyClock and ActiveHasNoReason (frame properties: a room's clocks run from its creation and never go back, a running timer ticks with the room clock, a stale token stays stale, an active room has no end reason) were added after the per-variable reset rewrites showed that resetting the lifetime clock or a token's freshness in an unrelated step went undetected.
13. Round 2 (review): S-048 (Q6) inverted CreateRefused / JoinTokRefused to not record the token; CacheVerified now reads "the cache holds only admitted ids" and CacheHoldsVerified "an admitted id stays cached while fresh"; RefusalSpendsNothing added. E1: ghost openMax (newest open delivered) so forgetting to record `seen` is caught by HostEndValid. VerifyingHasRequest added (a verifying room always has its own request outstanding). E2: WF on EndAlone / EndEmpty in LiveSpec with AloneEnds / EmptyEnds. E3: timestamps 0..TsMax compared with the room's creation second.
14. Round 2 (E2): with only WF on EndAlone / EndEmpty, a hub that never ends a room for alone/empty still satisfied AloneEnds / EmptyEnds, because the lifetime end eventually ends the room anyway. The design now makes a due timer end urgent: the lifecycle tick ends every room whose timer reached its limit before time moves on (Tick is disabled while Due(r) holds; property TimeWaitsForDueEnds). For P6 this means: on each tick, evaluate and end all due rooms first.
15. Round 3 (review 2): B1 checker ghost `bornG` copies the creation second at Create; HostEndValid / EndJustified compare against it (a Create that forgets `born` is G44). B2 TimeWaitsForDueEnds now states its own due conditions (independent of `Due`) and requires every clock of the room to stand still; each Due term has its own guard mutant (G45-G48). TimeAdvances now covers every clock value below its limit (all k), not only the step from 0. S-053 records the replay-cache size formula (outside the model).
16. Round 4 (strict read-back + implementation): R1 S-054 Replace (same pubkey in an auth room takes the id over; holder closed `replaced`); ClaimTaken requires another key or an open room. R2 refusal kinds (matrix note d); RefusalJustified writes the wire.md close table out itself instead of calling WireToken, so a wrong row in WireToken is caught (oracle eq->neq on WireToken survived before this). R3 SessionsOneShot is the one-way order idle -> member | gone, member -> closing | gone, closing -> gone. R4 ClosingGone under LiveSpec with WF on TransportGone. R5 Confined / Authorize removed (note e). R6 every run ends in a terminal state (all sessions gone, all slots free) because sessions are one-shot; that end is intended, so every cfg sets CHECK_DEADLOCK FALSE. R7 Tok(NoTok) = NoRec (never a room's token), TokQ names tA1 explicitly and maps the rest to NoRec, ASSUMEs fix the constants' ranges.
17. R8 checked against examples/moqt_chat/server (2026-11-25):
    (a) the alone timer runs from creation, also while verifying (room_life.c: one member from create) - the model does the same (SetMem at Create); with Alone = VerifyTO = 1 an alone end and the verify timeout can be due in the same tick, and either may be taken (both are justified ends).
    (b) a create token for an existing room id becomes a join (room_rules.c chatroom_decide: an existing room goes to chatroom_join_rule and the create tag is ignored) - the model is the same (S-035).
    (c) a 30313 created_at may lie in the future; the server records an `open` at min(created_at, now + 60 s) (room_life.c chatroom_host, CHATROOM_OPEN_SKEW_S) - the model now clamps seen / openMax to epoch + Skew. SUPERSEDED in round 6 (B5a, 設計メモ 21): the clamp is removed from the code; an `open` or `ended` dated more than CHATROOM_HOST_SKEW_S (30 s) ahead is ignored and an accepted `open` records its created_at exactly; the model guards both actions with ts <= epoch + Skew and records ts.
    (d) decision: VerdictFail has no ownership check (nip05d may answer fail for anyone, e.g. network errors), so no "owner's room eventually goes live" property is required; only LiveCreatorVerified (ok only for the true owner) is.

18. R10 (room_life.c at HEAD 50ca33aae, P8): recently-ended ids. The table is a ring of GoneCap = 2 x MaxRooms entries (id, ticks since the end) aged by the same Tick as the room clocks (Tick is also enabled while an entry is young, so an id unblocks with no room open). Only a room that reached live leaves an entry. `lastEnd` (ticks since the id's last end as a live room) and `evicted` (ids whose young entry was overwritten) are the checker's own records, written by StartEnding.
    (a) S-056 accepted residual (coordinator ruling 2026-11-27, server.md 5.2): the ring overwrites the oldest entry even when young; the model keeps that eviction (no reservation rule). NoEarlyRecreate excludes evicted ids, RingEvictsOnlyWhenFull pins eviction to a full ring of young entries, and MoqtChatRooms_ringstrong.cfg (four sessions, three verified rooms) shows the strong form fails only through an eviction.
    (b) the round-4 finding that a timer end was stamped with the previous tick's time is fixed at HEAD: chatroom_tick sets t->clock_ms = now_ms before ending due rooms and the entry is stamped with clock_ms, which is what the model does (an entry starts at 0 when the end happens).
    (c) gate order (room_rules.c chatroom_decide, server.md 5.2): when the asked id has no room, a recently ended id is room-ended before the create rule and before ?host= is looked at; an ending room is already gone from the server's table, so a join for it is room-ended or no-such-room (JoinKind).
    Checker independence (oracle / rewrite evidence): RefusalJustified writes out the close table and the slot lookup itself, and GoneTableFrame pins every step other than an end or a tick to leave the table alone.
19. Round 5 (strict read-back of the round-4 text, coordinator rulings):
    F3 fixed: `evicted` means "the entry written at this id's last live end is gone". Only a new live end replaces that entry and lastEnd together, so only a live end removes the id; a verifying room's end writes no entry and leaves lastEnd, so it leaves `evicted` alone (it used to remove the id, which could make the weak NoEarlyRecreate fail on a third create).
    F7 fixed: GoneRecorded now pins the write to entry gnext, the cursor to gnext + 1 mod GoneCap and every other entry unchanged; GoneTableFrame lets an end change at most one entry and keeps the cursor outside ends.
    F12 fixed: TimeWaitsForDueEnds is global: while any room is due no room clock and no table entry may age (a Tick past a lifetime-due room with two members is now visible).
    F5: MoqtChatRooms_timers.cfg (Alone 1, Grace 2, Life 3, VerifyTO 1, Skew 0). F13: PendDrains (every request leaves pend) under a resolver-answers fairness in LiveSpec; MoqtChatRooms_live2.cfg (TsMax 1, Expiry TRUE).
    F11: Replace's write of sreq[s].i was read by no property; removed.
    Decisions: F1 VerdictFail has no ownership guard, nip05d may fail anyone (R8d, server.md 5.2 NIP-05 row). F2 ForgedRefused is environment nondeterminism (any bytes may be a bad signature), so its justification is only "a token was presented". F4 bornG / openMax equal born / seen by construction; they are independent copies that catch a mutated recording (G44, rewrite evidence). F8 a verifying room answers unauthorized on a host mismatch and no-such-room otherwise (room_rules.c chatroom_join_rule checks the host first); ids are 16 random bytes (room.h CHATROOM_ID_LEN), so this leaks nothing guessable. F9 lifetime / alone / empty / host ends apply to verifying rooms too and leave no entry (room_life.c chatroom_due covers every open room; chatroom_note_gone records only CHATROOM_LIVE). F10 no-room-slots is both a full table and the host / domain caps (room_rules.c chatroom_slot_rule: chatroom_squats or no free slot). F11 the "not s" halves in ClaimTaken / Replace are implied by spid[s] = NoId and ClaimsConsistent; kept as harmless. F6 / F14 RingEvictsOnlyWhenFull and the eviction arm of NoEarlyRecreate are live only in _ring, OnePerHostAndDomain / RoomIdsUnique are vacuous with MaxRooms = 1: by design, the other cfgs cover them.
20. Read-back round 5 (strict, input only; coordinator rulings 2026-11-27). Stop rule agreed with the user: only a BEHAVIOUR finding reopens the model; MODEL-ONLY findings are recorded here as residuals.
    BEHAVIOUR, checked against examples/moqt_chat/server at 50ca33aae, no change:
    F1 the per-host / per-domain cap counts verifying rooms, so a create naming another's domain blocks that domain for up to the NIP-05 lookup (3 s), and can be repeated with fresh keys. Accepted design residual (rooms plan anti-squatting note); rate limiting is outside this model.
    F2 an `open` was recorded at min(created_at, now + skew) (room_life.c chatroom_host at 50ca33aae, CHATROOM_OPEN_SKEW_S), so an `ended` older than a far-future `open` still ended the room. Superseded in round 6 (note 21, B5a): an `open` or `ended` dated more than 30 s ahead is now ignored, so a far-future `open` is never recorded and an `ended` older than it still ends the room (same outcome, now because the open was dropped, not clamped). The model matches the code (HostOpenSeen / HostEnded guard ts <= epoch + Skew).
    F4 a verifying room ended by a timer leaves no ring entry, so its id can be re-created at once; F9 JoinKind checks the host before the state; F10 cap refusals share `no-room-slots`. Same rulings as round 4 (note 19: ids are 16 random bytes, only live ends are recorded, one refusal token for both caps).
    MODEL-ONLY: F5 only partly fixed in round 5: that _timers had Alone 1 < VerifyTO 2 = Grace 2 < Life 3 (137863 distinct states, no error, now kept as mcr/tlc_timers.r5-verifyto2.log), so verify timeout and empty still fell on the same tick and no cfg had the real order VerifyTO < Grace < Alone < Life (3 s, 60 s, 30 min, 5 h). Fixed in round 6 (note 21, B5b). Residuals: F3 openMax / bornG duplicate seen / born (they exist to catch a forgotten write, G44 / E1); F6 no per-tick upper bound on `age` beyond ClocksTickTogether; F7 eviction only in _ring, so RingEvictsOnlyWhenFull is vacuous elsewhere; F8 PendDrains rests on the resolver fairness in LiveSpec; F11 no property links `born` of a re-created room to the previous room's end within one epoch; F12 the forged clause of RefusalJustified is weak by construction (note 19 F2); F13 deadlock checking is off by design (R6); F14 stale-verdict rejection relies on one-shot sessions as instance ids (the server uses a per-room nonce, rooms plan). _live2 (clock + expiry liveness) was stopped after 1 h with no violation (mcr/tlc_live2.stopped-1h.log): not exhaustive.
21. Round 6 (2026-11-27; reviewer FAIL on the round-5 artifacts, coordinator brief B1-B5, N2-N8).
    Stop rule: agreed by the user in the conversation of 2026-11-27 ("その線引きでいいよ"): only a BEHAVIOUR finding reopens the model; MODEL-ONLY findings are recorded as residuals. The individual residuals S-056 (ring eviction) and read-back r5 F1, F2, F4, F9, F10 were accepted by coordinator ruling under that rule; the user did not rule on each item.
    B5a (the one model change, BEHAVIOUR): the server ignores a host 30313 `open` or `ended` whose created_at is more than CHATROOM_HOST_SKEW_S (renamed from CHATROOM_OPEN_SKEW_S; 30 s after the code review, deliberately shorter than CHATROOM_GONE_MS = 60 s) ahead of now (room_life.c chatroom_host_news: created_s <= created_at <= now_s + 30; coder's final code, uncommitted at the time of this round). The open clamp is removed: an accepted `open` records open_at = created_at exactly, which is what the model does (seen' = ts). 17(c) / R8c, which described the clamp, is marked superseded. Model: HostOpenSeen and HostEnded gain `ts <= epoch + Skew`; HostOpenSeen records ts itself (seen, ghost openMax); HostEndValid and the host case of EndJustified gain `hend <= epoch + Skew`; new invariant OpenInRange (`openMax <= epoch + Skew`), added to every cfg's INVARIANTS except _ringstrong. Guard mutants G73 (ended guard removed) and G74 (open guard removed) killed on _host by HostEndValid and OpenInRange; G24 G35 G39 G44 re-run on the new text, killed. Reach: NotP59 (an `ended` dated exactly now + Skew, ahead of now, ends the room) reachable on _host; NotP06 NotP22 NotP31 NotP33 NotP46 still reachable (mcr/guard-mutants.log and MoqtChatRooms.reach.log, "round 6").
    Re-run scope: the guard only bites when TsMax > Skew, i.e. _host (TsMax 2, Skew 1) and _timers (TsMax 1, Skew 0). In every other cfg TsMax <= Skew, so ts <= TsMax <= Skew <= epoch + Skew and the new guards are always true and OpenInRange / the HostEndValid bound hold trivially: their state spaces are unchanged. Re-run in round 6: base (150263 distinct, same as round 5), _host (591670, was 617146), _timers, and the TsMax 1 cfgs _auth1, _oracle, _cachefull, _crefuse, _mix (mcr/baseline-runs.log "baseline round 6"). Not re-run on the round-6 text: _auth, _full, _slots, _replay, _limit, _gone, _gone3, _wide, _ring, _ringstrong, _auth3, _live, _live2 (their evidence is the round-5 run). Why the round-6 change cannot alter them: each has TsMax <= Skew (TsMax 0 with Skew 1, or _live2 TsMax 1 with Skew 1), so every ts in 0..TsMax satisfies ts <= epoch + Skew, the two new guards are always true, seen' = ts equals the old Min(ts, epoch + Skew), and their reachable states and behaviours are those of round 5; OpenInRange, the new HostEndValid bound and HostNewsHonoured are not listed in their INVARIANTS except OpenInRange, which holds there trivially (openMax <= TsMax <= Skew).
    B5b: MoqtChatRooms_timers.cfg now has the real order VerifyTO 1 < Grace 2 < Alone 3 < Life 4 (TsMax 1, Skew 0): 163885 distinct states, no error, 39 s (mcr/tlc_timers.log). N6: the due-timer guard mutants G43 G45 G46 G47 G48 re-run on this cfg: 5/5 killed by TimeWaitsForDueEnds. Reach on it: NotP60 (verify timeout ends a room before alone is due), NotP61 (alone ends a room before the lifetime), NotP09 NotP10 NotP11 NotP58 all reachable. The round-5 _timers (VerifyTO 2) result is kept as mcr/tlc_timers.r5-verifyto2.log; the _timers lines before "baseline round 6" in baseline-runs.log refer to that older cfg.
    F11 (MODEL-ONLY residual, restated; design note 6 corrected): ticks and wall-clock seconds are unrelated, so the model lets a room be re-created in the same second as the previous room's `ended` and accepts that `ended` against the new room. No property relates a new room's creation second to the previous end. In the code the 60 s block (S-055) makes the replayed `ended` older than the new room except for an evicted id (S-056) or a room that never went live (F4); with B5a a future-dated `ended` (beyond now + 30 s) is ignored when it arrives, but the same signed event becomes acceptable once the hub's clock reaches created_at - 30 s and can then end a same-id re-created room (BEHAVIOUR residual accepted by the user 2026-11-28, note 21 last paragraphs) (tests/app/chatroom_test.c test_chatroom_future_ended_replay, which checks the arrival case, plus boundary checks in test_chatroom_host_end and test_chatroom_host_future_ignored (renamed from test_chatroom_open_clamped); coder's tree).
    N2 matrix note f (S-054..S-056 code-derived). N3 matrix: PendDrains on S-044, RefusalJustified and the scenario "Refusals carry the reason of the rule that refused" on the refusal rows, "A closed session's transport goes away" on S-046, TypeOK in note g. N4 the Authorize references in the boundary checklist now name the hooks in room_hooks.c. N5 timer order: 設計メモ 1 and the boundary checklist both state VerifyTO < Grace < Alone < Life. N7: all 12 leads-to antecedents reachable under the _live constants (NotP07 09 10 11 12 13 28 29 34 35 51 57; MoqtChatRooms.reach.log "round 6 reach under _live", mcr/reach-summary.round6-live.txt). Round 6c baseline with HostNewsHonoured: base, _host, _timers, _auth1, _oracle, _cachefull, _crefuse, _mix all No error with the same state counts as round 6 (mcr/baseline-runs.log "baseline round 6c"). N8 mcr/tlc_q.log was a 9 s quick run of the _auth cfg (34128 distinct) before the round-5 baseline; renamed mcr/tlc_auth.r5-quickcheck.log.
    Skew < Gone (coordinator, after the code review: CHATROOM_HOST_SKEW_S = 30 s < CHATROOM_GONE_MS = 60 s, so an `ended` the hub accepted is dated at most now + 30 s and is older than any room re-created after the 60 s tombstone). NOT expressible in this model, recorded instead: Skew counts wall-clock seconds (epoch, Second) and Gone counts ticks (Tick), and the two clocks are unrelated (F11), so `ASSUME Skew < Gone` would compare different units and constrain nothing (most cfgs have Skew = Gone = 1). For the same reason, and because a host event carries no identity in the model (HostEnded(r, ts) is any event with that ts), the property "a re-created room is never ended by an `ended` accepted for an earlier instance" cannot be stated: the model cannot tell a replayed `ended` from a fresh one with the same ts, and it lets a re-create happen in the same second as the old end. Stating it would need a single clock for ticks and seconds plus an event identity bound to the room instance. The ordering argument is carried by the code (Skew < Gone in room.h) and its tests.
    BEHAVIOUR residual (found by the coordinator 2026-11-28; ACCEPTED BY THE USER 2026-11-28 in answer to a question from the coordinator; not modeled; documented in examples/moqt_chat/server.md 5.2): an `ended` dated beyond now + 30 s is ignored when it arrives, but the same signed event becomes acceptable once the hub's clock reaches its created_at - 30 s, and if replayed then it can end a room re-created with the same id. Closing it needs host events bound to the room instance (for example a creation nonce in the event), which the 30313 format does not carry. In the model this is part of F11 (no event identity).
    Round 6c (rx-full.r6.log): the regex oracle's plus->minus on the open guard (`ts <= epoch - Skew`) survived every cfg: nothing required that a valid host event IS acted on, only that an accepted one was valid. Added invariant HostNewsHonoured (S-011 positive side): in an active room, for every ts from the creation second (ghost bornG) to now + Skew, an `open` newer than the newest recorded one (ghost openMax) and an `ended` not older than it are enabled. Listed in the cfgs re-run in round 6 (base, _host, _timers, _auth1, _oracle, _cachefull, _crefuse, _mix); the other cfgs do not list it (not re-run). Restricting rewrites G77 (seen records ts + 1), G78 (tie goes to open), G79 / G80 (bound now - Skew) and the UNVERIFIED rewrites G75 (ghost openMax not updated) / G76 (seen records ts - 1): results in mcr/guard-mutants.log "round 6c"; lines 522-532 and the new property re-judged in mcr/rx-full.r6b.log.

22. Read-back round 6 (the three points B2 asked for, input only: MoqtChatRooms.readback-r6.md; coordinator rulings 2026-11-28, under the user's stop rule).
    BEHAVIOUR, checked against examples/moqt_chat/server.md 5.2 at 6ff00212a, no change: R6-1 young ring entries are overwritten (S-056 residual, server.md 5.2 "満杯なら最も古いものから消す"); R6-2 / R6-12 a room that ends while verifying (any reason, host 30313 included) leaves no entry and can be re-created at once (server.md 5.2 "確認中のまま終えたルーム ... すぐに作り直せる"); R6-11 an `ended` equal to the newest open, or older than now but not older than the newest open, is accepted (newest event wins, ties go to ended; server.md 5.2 row "ホストが終える"); R6-14 the window counts from the end and a due room ends before time moves (room_life.c chatroom_tick), so it does not stretch in the code; R6-10 sessions may stay idle / member forever in the model: transport idle timeouts are outside this model.
    MODEL-ONLY residuals: R6-3 / R6-4 / R6-5 (eviction only reached in _ring / _ringstrong under RingScenario; _ringstrong is the expected violation, mcr/tlc_ringstrong.residual.log), R6-6 (ghosts share the actions they check), R6-8 (HostNewsHonoured's open side is vacuous where TsMax = 0), R6-9 (deadlock off, progress only in _live / _live2, R6), R6-13 (30313 author / signature / room tag abstracted, note b), R6-15 (GoneExpires only with Gone = 1), R6-16 (Create picks the slot by CHOOSE). R6-7 fixed: the input's configuration facts now name the cfgs that list HostNewsHonoured (mcr/mkfaith.py).
23. S-057, known unmodeled code path (verifiability review 2026-11-28, HEAD 3f619c894; RECORDED, NOT MODELED, by the user's decision 2026-11-28 in answer to a question from the coordinator): a same-key session joining a FULL auth room is admitted (room_rules.c chatroom_seat_for passes the full check when the room is auth and the key already has a member), and room_enter.c chatroom_enter -> chatroom_make_seat closes that key's old session with `replaced` to free the seat, so the room stays at most full. The model does not cover this: CanJoin / JoinKind refuse a full room with room-full unconditionally, and Replace exists only at id claim (S-054). Covered only by the unit test tests/app/chatroom_test.c test_chatroom_full_takeover (T-46: the count stays 4; another key and an open room get room-full). The e2e scenarios s5-reconnect-churn and s9-survivor-hears-rejoin check that a key's rejoin closes the crashed session `replaced`, but not that the room was full. MembersCap, MemberConsistent and CloseJustified (replaced) are therefore not checked on this path.
24. Admission order differs between code and model (verifiability review 2026-11-28; coordinator ruling: recorded, not a behaviour bug). Code (room_admit.c chatroom_admit_path -> chatroom_admit_who): token check (nip98: signature, u, method, created_at window) -> chatroom_decide (room rules) -> chatroom_spend (replay cache insert, chatroom_by_replay maps OK / SEEN / FULL to none / unauthorized / server-busy) -> chatroom_enter. Model: TokenOk (fresh, not cached, cache space) is checked before the room rules, so ReplayRefused / CacheFullRefused fire first. Consequence: a replayed or cache-full token that also fails a room rule is refused with the room rule's reason in the code and with replay / busy in the model. Either way the session is refused and the cache does not grow (RefusalSpendsNothing; the code spends only after decide passed). RefusalJustified checks the model's order, so the close-token choice in this overlap is not checked against the code.

