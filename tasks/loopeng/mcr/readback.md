# MoqtChatRooms: faithfulness read-back (independent reader, 2026-11-24)

Input: `tasks/loopeng/MoqtChatRooms.faithfulness-input.md` (restated before reading the
requirements), then `tasks/loopeng/MoqtChatRooms.extract.md` (S-001..S-047) and the Design
section of `tasks/moqt-chat-rooms.md` (L48-231). Reachability of guards was judged from the
ten `MoqtChatRooms*.cfg` constant sets and `MCMoqtChatRooms.tla` (NotP01..27); TLC was not
re-run by the reader.

Verdicts: **match** / **mismatch** (formula says something else than the requirement) /
**vacuous** (trivially true, guard never enabled, or weaker than intended).

Totals: 70 items — match 64, mismatch 3, vacuous 3. Requirements without a formula: see the
last section.

## Table

| # | Item | Plain restatement (from the formula alone) | Req | Verdict | Note |
|---|------|--------------------------------------------|-----|---------|------|
| 1 | Init | Every slot is free with no token, no creator instance, no members, no id claims, all clocks zero or off, no end reason. Every session is idle with no room, token, id, reason or host. Replay cache empty, every token fresh, no pending NIP-05 request, all ghost counters zero. | S-030 (restart = empty table) | match | |
| 2 | TypeOK | Each variable stays in its declared range (room state one of free/verifying/live/ending, clocks saturating at their limits, alone/empty either off or a count, at most MaxRooms slots, ...). | S-001, D5 (<= N rooms is structural) | match | "<= 3 rooms" holds by construction (Slots = 1..MaxRooms), not by a checked predicate. |
| 3 | Create | An idle session with a fresh, not-yet-cached token (cache not full) that is a create token for a room id not in the table, and whose create rules hold, takes a free slot: the room becomes verifying, records the token and the session as its instance, has that session as only member (alone timer starts at 0), clears claims and clocks, queues a NIP-05 request (slot, instance, token), and the token id enters the cache. | S-004, S-044 | match | |
| 4 | CreateAllowed: host = signer | A create is allowed only if the token's host field equals its signer key. | S-042 | match | Exercised by `tH`. |
| 5 | CreateAllowed: a free slot exists | A create is allowed only if some slot is free. | S-002 | **vacuous** | Never false in any reachable state of any of the ten configs: MaxRooms = 2, and a third create for a third room id needs a third idle session and three room ids in TokIds. Only `_wide` has 3 sessions and its tokens name rooms A and B only; every 2-session config spends both sessions on the two creates. The "no free slot" refusal is therefore never taken, and `CHOOSE x : rst[x] = "free"` is never stressed. `survivors-classified.txt` L17 lists the mutant of this conjunct as a survivor. Fix: a config with 3 sessions and TokIds {tA1, tB, tP} (or MaxRooms = 1 with tA1, tB). |
| 6 | CreateAllowed: one room per host and per domain | A create is allowed only if no verifying/live room has the same creator key or the same NIP-05 domain. | S-024 | match | Host-only case via `tP` (main), domain-only via `tR` (`_limit`). Reason token `no-room-slots` not modeled. |
| 7 | CreateRefused | An idle session with a fresh, uncached create token for an absent room id whose create rules fail is refused (session gone, reason "refused"); the room table is untouched; **the token id is put into the replay cache and counted as accepted**. | S-002, S-024, S-042; Design L163-164 | **mismatch** | Design L163-164 [P5 Q6]: "A token rejected for any reason is NOT recorded as used (the replay cache admits only after authorisation)". The formula records it (`Accept(t)`). The extract has no S-item for L163; memo 10 shows the spec was pushed the other way by a mutation survivor. Either the plan line or the spec must change. |
| 8 | JoinTok | An idle session with a fresh, uncached token that is not a create-for-an-absent-room (a join token, or a create token for a room already in the table) joins the room named in the token if the room exists, the token's host equals the room's creator, the room is under the member cap, and either the room is verifying and the signer is the creator, or the room is live. The token id enters the cache. | S-035, S-036, S-007, S-020, S-003, S-034 | match | |
| 9 | JoinTokRefused | Same token conditions, but the join conditions fail (no such room, host mismatch, full, verifying and not the creator, ending): session refused, room table untouched, **token id recorded in the cache and counted as accepted**. | S-003, S-007, S-017, S-020, S-029; Design L163-164 | **mismatch** | Same contradiction with Design L163-164 as #7. |
| 10 | JoinOpen | An idle session without a token joins the room with the given id if it exists, the given host equals the room's creator, the room is live and open, and the member cap is not reached. No cache or ghost change. | S-005, S-020 | match | |
| 11 | JoinOpenRefused | An idle token-less session whose target is missing, has another host, is not live, is auth-required, or is full is refused; nothing else changes. | S-005, S-017, S-020, S-029, S-003 | match | Reason tokens (`unauthorized`, `no-such-room`, `room-full`) collapsed to "refused". |
| 12 | ForgedRefused | Any idle session may be refused at any time; nothing else changes. The token parameter is not used in the guard. | S-018, S-037 | **vacuous** | The guard is only "idle", so the action says "a session can always be refused", not "a forged token is refused". No state marks a token as forged, so no property can tell fail-closed (S-037) from a fallback to an anonymous join. Acceptable as an abstraction of S-018's "cache untouched" half (UNCHANGED envVars), but S-037 has no checking formula. |
| 13 | ExpiredRefused | An idle session presenting a token that is no longer fresh is refused; cache untouched. | S-018 | match | Enabled only with Expiry = TRUE (`_replay`, `_oracle`). |
| 14 | ReplayRefused | An idle session presenting a fresh token whose id is already in the cache is refused; cache untouched. | S-019, S-031 | match | |
| 15 | CacheFullRefused | An idle session presenting a fresh, uncached token while the cache is at capacity is refused; cache untouched. | S-019 | match | Reachable in `_replay` (CacheCap = 1). `server-busy` token not modeled. |
| 16 | TokenStale | (Only when expiry is switched on) a fresh token becomes stale. | S-018 (window), S-019 | match | Environment step. |
| 17 | Evict | A cached id whose token is stale is removed from the cache. | S-019 | match | Never evicts a fresh entry. |
| 18 | Claim | A member of a verifying/live room that holds no id takes a free participant id. | S-021, S-038 | match | A member that already holds an id has no enabled claim step (S-038 = absence of an action). |
| 19 | ClaimTaken | A member holding no id that asks for an id held by another session is moved to closing with reason `id-taken` and removed from the room. | S-021 | match | |
| 20 | Leave | A member leaves at any time (any room state): it becomes gone, drops its id, is removed from the member set and its claim is released; alone/empty timers restart per the new count. | S-021, S-013, S-014 | match | |
| 21 | VerdictOk | A pending request whose slot is still verifying with the same instance, and whose (domain, signer) is a true NIP-05 binding, is consumed and the room becomes live. | S-009, S-006, S-044 | match | |
| 22 | VerdictFail | A pending request matching the slot's current verifying instance is consumed and the room starts ending with reason nip05 (a failure may happen even for a true binding). | S-008 | match | |
| 23 | VerdictIgnored | A pending request that does not match (slot not verifying, or another instance) is dropped with no other effect. | S-010, S-044, S-045 | match | |
| 24 | VerifyTimeout | A verifying room whose verify clock has reached the limit starts ending with reason nip05. | S-008 | match | |
| 25 | Tick | When some occupied room has a clock below its limit, time advances one unit for all rooms at once: age for every occupied room, running alone/empty timers, and the verify clock of verifying rooms; all saturate. | S-012..S-014, S-047 | match | |
| 26 | EndLife | A verifying/live room whose age reached Life starts ending with reason life. | S-012 | match | |
| 27 | EndAlone | A verifying/live room whose alone timer reached its limit starts ending with reason alone. | S-013 | match | The action matches; the obligation "SHALL end" has no formula (see last section). |
| 28 | EndEmpty | A verifying/live room whose empty timer reached Grace starts ending with reason empty. | S-014 | match | Same remark as #27. |
| 29 | HostOpenSeen | For a verifying/live room, a host "open" event strictly newer than the newest seen is recorded as the newest. | S-011 | match | Enabled only with TsMax >= 1 (`_host`, `_mix`, `_oracle`). |
| 30 | HostEnded | For a verifying/live room, a host "ended" event not older than the newest seen open starts ending with reason host and records its timestamp. | S-011 | match | Ties go to ended (`>=`), as in Design L153-154. Signature / `a` tag / pubkey validity are abstracted away (an invalid event is simply no step). |
| 31 | CloseMember | While a room is ending, each member is moved to closing with `nip05-unverified` if the end reason is nip05, else `room-ended`; in the same step it loses its id, leaves the member set and its claim is released. | S-015, S-028 | match | |
| 32 | TransportGone | A closing session becomes gone; the room table is untouched. | Design L159-160 (on-close of a detached session is a no-op) | match | |
| 33 | FreeSlot | An ending room with no members frees its slot, resets all its fields, and counts one free for that room instance. | S-016 | match | |
| 34 | Spec / Fairness / LiveSpec | Init, then steps of Next; time keeps advancing while it can; a room past its life is eventually ended; an ending room's members are eventually closed and its slot eventually freed. LiveSpec adds: a verify timeout that stays possible eventually fires. | S-032, S-033, S-008 | match | No fairness for EndAlone / EndEmpty (see last section). |
| 35 | Authorize (definition) | A request is authorized only for a session that is a member, whose slot is verifying/live and has the requested room id; publish kinds additionally need the session's own claimed id. | S-023, S-039 | match | A definition, not an action: nothing records a grant. |
| 36 | RoomIdsUnique | Two different occupied slots never hold the same room id. | S-001 | match | |
| 37 | MembersCap | No room has more than MaxMembers members. | S-003 | match | Bites in `_full` (cap 1) and `_wide` (3 sessions, cap 2). |
| 38 | MemberConsistent | A session in a room's member set is in state member, points at that slot, and the slot is occupied; every member session is in its slot's member set. | S-015, S-023, S-029 | match | |
| 39 | FreedOnce | Each room instance is freed at most once, and only after it entered ending. | S-016 | match | |
| 40 | EndedStaysEnding | An occupied slot whose instance has ended is in state ending (never verifying/live again). | S-045, S-010 | match | |
| 41 | ClaimsConsistent | A claimed id belongs to a current member of that room whose own id it is; a session with an id is a member and holds exactly that claim. | S-021, S-038 | match | |
| 42 | VerifyingOnlyCreator | Every member of a verifying room holds a token signed by the room's creator key. | S-007, S-036 | match | |
| 43 | LiveCreatorVerified | A live room's (domain, creator key) is a true NIP-05 binding. | S-006, S-010, S-044 | match | |
| 44 | HostQueryIsCreator | In every occupied room the creating token's host field equals its signer. | S-042 | match | |
| 45 | AuthRoomTokens | Every member of an auth room holds a token; every token held by a session passed the signature check. | S-005, S-034 | match | Auth rooms exist only in `_auth`, `_live`, `_mix`, `_wide` (token `tB`). |
| 46 | TokenOnce | No token id passes the acceptance step more than once. | S-031, S-019 | match | "Accepted" here includes the refused-but-recorded paths of #7/#9. |
| 47 | CacheVerified | Every cached id passed the signature check; the cache never exceeds its capacity. | S-018, S-019 | match | First half holds by construction (the ghost set and the cache are updated by the same operator); it only catches a step that inserts outside that operator. |
| 48 | MembersHostMatch | Every member's host query equals its room's creator key. | S-020 | match | |
| 49 | OnePerHostAndDomain | Two different verifying/live rooms never share a creator key or a NIP-05 domain. | S-024 | match | |
| 50 | TimerShape | In an occupied room the alone timer runs exactly when there is one member, the empty timer exactly when there is none. | S-013, S-014, "a join resets the alone timer" | match | |
| 51 | HostEndValid | A room ending for reason host recorded an ended timestamp that is >= 1 and not older than the newest open seen. | S-011 | **vacuous** (partly) | The `>= seen` half is real (`_host`, TsMax = 2). The `>= 1` half ("created after the room") is trivially true: timestamps are drawn from 1..TsMax, so an event older than the room cannot be expressed and the `ts >= 1` guard never rejects anything. "Created after the room" (Design L152-153, Q5) is effectively unmodeled. Same remark for the host branch of EndJustified. |
| 52 | ClosingHasReason | A closing session always carries a non-empty reason token. | S-015 | match | |
| 53 | Confined | Whenever Authorize holds for (session, room id, id, kind), the session is a member of the verifying/live slot that holds that room id, and for publish kinds it holds the claim on that id. | S-023, S-039 | match | Follows from the definition of Authorize plus MemberConsistent / ClaimsConsistent / RoomIdsUnique; it detects table drift (stale slot index after reuse), not a hook that grants too much. |
| 54 | CacheHoldsVerified | Every token that passed the signature check and is still fresh is in the replay cache. | S-019; Design L163-164 | **mismatch** | Together with #7/#9 this requires a signature-valid but refused token to stay in the cache while fresh, the opposite of Design L163-164 (Q6). Consistent with Wire L67-69 only. |
| 55 | VerifyClock | While a room is verifying, its verify clock equals its age capped at the timeout (the timeout runs from creation). | S-008 | match | |
| 56 | ActiveHasNoReason | A verifying/live room has no end reason. | S-045, S-047 (frame) | match | |
| 57 | NoJoinIntoEnding | Whenever an idle session becomes a member, its room was verifying or live before the step, or was a free slot that the session itself just created. | S-017 | match | |
| 58 | EndJustified | Whenever a verifying/live room starts ending, the instance is unchanged and the reason is backed: life = age at Life; alone = alone timer at limit with exactly one member; empty = empty timer at Grace with no member; nip05 = room was verifying and either the verify clock hit the limit or a matching verdict was consumed in this step; host = recorded ended timestamp >= 1 and >= newest open; no other reason. | S-008, S-011..S-014 | match | Host branch `>= 1` trivially true (see #51). |
| 59 | EndReasonStable | While a room stays ending its end reason does not change. | S-015, S-045 | match | |
| 60 | CloseJustified | A member moves to closing only with `id-taken`, or because its room is ending with the token matching the room's end reason. | S-015, S-028, S-021 | match | |
| 61 | SessionsOneShot | A closing or gone session never becomes anything else. | S-046 | match | |
| 62 | TimersMonotone | While a room's instance and membership are unchanged, its alone and empty timers never go down (no restart). | S-047 | match | |
| 63 | ClocksTickTogether | When a room's age advances by one with instance and membership unchanged, a running, unsaturated alone/empty timer advances by one too. | S-047, S-013, S-014 | match | |
| 64 | ClocksMonotone | While a room instance persists, its age, verify clock and newest-open timestamp never go down. | Design L147 "clock never rewinds", S-011 | match | |
| 65 | FreshMonotone | A stale token never becomes fresh again. | S-018, S-019 | match | Trivial where Expiry = FALSE; real in `_replay`, `_oracle`. |
| 66 | LifeEnds | A verifying/live room whose age reached Life eventually leaves verifying/live. | S-032, S-012 | match | Conditional on the clock having reached Life; progress from age 1 to Life is not asserted by any property (TimeAdvances speaks only about 0). Holds in the model via fair Tick. |
| 67 | EndedMembersClosed | A member whose room is ending is eventually closing or gone. | S-033, S-015 | match | |
| 68 | EndingFreed | An ending room's slot eventually becomes free. | S-033, S-016 | match | |
| 69 | VerifyResolves | A verifying room eventually stops being verifying. | S-008 | match | Checked under LiveSpec (`_live`). |
| 70 | TimeAdvances | For a verifying/live room, an age / alone / empty clock at 0 eventually moves off 0 (or the room stops being active). | S-012..S-014 (memo 11) | match | Covers the whole range only because Alone = Grace = 1; for age (Life = 2) it covers the first step only. |

## Requirements with no formula (or only part of one)

Declared outside the model by the extract (no action needed here, listed for completeness):
S-025 (no `?room=`, SETUP timeout), S-026 (per-tick verify cap), S-027 (token copy storage),
S-030 (restart), S-040 (REQUEST_UPDATE / joining FETCH), S-041 (TRACK_STATUS oracle),
S-043 (allowlist), S-022 (attribution only; partial).

Not declared, found by this read-back:

1. **Design L163-164 (Q6) "a rejected token is NOT recorded as used"** — no S-id in the
   extract, and the spec does the opposite (#7, #9, #54).
2. **S-002 "no free slot -> refuse"** — the formula exists but is never exercised (#5).
3. **S-013 / S-014 "WHEN the timer reaches the limit the hub SHALL end the room"** — only the
   safety half exists (EndJustified: an alone/empty end is justified). There is no fairness
   on EndAlone / EndEmpty and no leads-to, so a model that never ends a room for alone/empty
   satisfies every listed property (the room still ends at Life). S-012 has LifeEnds; these
   two have no counterpart.
4. **S-011 "created after the room" and "valid host-signed / `a` = this room"** — not
   expressible in the model (#51); the extract does not list this as outside the model.
5. **S-037 fail-closed on an invalid token to an open room** — action only, no property (#12).
6. **Refusal reason tokens** (S-002/S-024 `no-room-slots`, S-003 `room-full`,
   S-005/S-020/S-042 `unauthorized`, S-029 `no-such-room`, `server-busy`, `malformed-auth`,
   `expired-auth`): every refusal is the single token "refused". Memo 8 moves the mapping to
   P6 TDD, but the EARS sentences of those S-ids still name the token; only `id-taken`,
   `room-ended`, `nip05-unverified` are checked (CloseJustified).
7. Matrix naming drift: the matrix cites `JoinRefused*` / `JoinRefusedTok`; the spec's
   actions are `JoinTokRefused` / `JoinOpenRefused`.
