# MoqtChatRooms read-back, round 5

Source: /home/hakkadaikon/repos/hakkadaikon/wired/tasks/loopeng/MoqtChatRooms.faithfulness-input.md only. Nothing else was opened.
Nothing was run (no TLC). Every "reachable / survives" statement below is hand reasoning over the text.

## Part 1 - plain-language restatement

### Constants and ASSUMEs

- `Sessions`: non-empty set of client connections. `MaxRooms`, `MaxMembers`, `CacheCap`: positive sizes of the
  room table, a room, and the replay cache. `Life`, `Alone`, `Grace`, `VerifyTO`, `Gone`: positive tick limits
  (room lifetime, one-member timeout, empty-room grace, NIP-05 verification timeout, how long an ended id blocks
  re-creation). `TsMax`, `Skew`: naturals (largest wall-clock second, allowed future skew of a host "open").
  `Expiry`: whether tokens may go stale. `TokIds`: the tokens in play, a subset of `AllToks`.
- Not assumed: any ordering among `VerifyTO`, `Alone`, `Grace`, `Life`.
- Derived: `Slots = 1..MaxRooms`, `PIds = 1..MaxMembers` (participant ids), ring of `GoneCap = 2*MaxRooms`
  entries, `Ts = 0..TsMax`, three keys p1/p2/pX, three room ids A/B/C, `Owns` = d1 belongs to p1, d2 to p2.
- Tokens (`Tok`): tA1/tA2 = p1 creates open room A, domain d1 (verifiable). tB/tB2 = p2 creates auth room B, d2
  (verifiable). tJ = p1 joins B (host p2). tXA = pX creates A claiming d1 (fails NIP-05). tXB = pX joins B.
  tP = p1 creates C claiming d2 (fails NIP-05). tH = pX "creates" C naming p1 as host (host != signer).
  tC = p2 creates C, d2 (verifiable). `TokQ` (only in _limit): tQ = p1 creates C with d1 (verifiable),
  tR = pX creates C with d1 (fails), tA1 as before, everything else is the null record.
- `WireToken(k)`: refusal kind to wire reason. forged/replay/create-host/host/auth -> "unauthorized",
  expired -> "expired-auth", busy -> "server-busy", slots -> "no-room-slots", nosuch -> "no-such-room",
  full -> "room-full", gone -> "room-ended".

### Variables and Init

Per slot: state `rst` (free/verifying/live/ending), creating token `rtok`, creating session `rinst` (used as the
room-instance id), members `mem`, participant-id owners `claim`, tick counters `age`/`alone`/`empty`/`vage`
(`Off` = -1 means not running), newest host-open second `seen`, end reason `why`, creation second `born`.
Ring: `gid` (ended room ids), `gage` (their age), `gnext` (next write position).
Per session: `sst` (idle/member/closing/gone), `sroom`, `stok`, `spid`, `sreason`, `shost`, `sreq` (the last
refused request, plus the contested id for id-taken).
Environment: replay `cache`, `fresh` per token, pending NIP-05 lookups `pend`, wall clock `epoch`.
Ghosts: `admitted` (tokens ever accepted), `accN` (accept count, capped at 2), `freeN` (times a room instance was
freed, capped at 2), `endedI` (instances that started ending), `hend` (timestamp of the accepted host end),
`openMax`, `bornG`, `lastEnd` (ticks since an id last ended from live, capped at `Gone`), `evicted` (ids whose
still-young ring entry was overwritten).
`Init`: all slots free and zeroed, ring empty with `gnext = 1`, all sessions idle, cache empty, every token
fresh, no pending lookups, epoch 0, all ghosts empty / zero / Off.
`TypeOK` gives each variable the range above.

### Helpers

- `Occupied` = not free. `Active` = verifying or live. `RoomId/Host/Mode/Dom(r)` come from the creating token.
  `SlotOf(q)` = the occupied slot holding id q (ending included), else `NoSlot`.
- `TokenOk(t)`: fresh, not in the cache, cache not full. `Accept(t)`: put t in the cache and in `admitted`, bump `accN`.
- `SetMem(r, m)`: set members; start `alone` at 0 iff exactly one member, `empty` at 0 iff none, otherwise Off.
- `CanJoin(r, pk, authed)`: room not full, and either verifying with an authenticated creator key, or live and
  (open mode or authenticated).
- `Young(j)`: ring entry used and younger than `Gone`. `Recently(q)`: some young entry holds q.
- `NoteGone(r)`: only if the room is live, write its id at `gnext` with age 0 and advance `gnext` round-robin.
- `IsCreate(t)`: a create token whose room id has no occupied slot. A create token for an existing room is a join.
- `CreateAllowed(t)`: id not recently ended, token's host is its signer, a free slot exists, and no Active room
  (verifying counts) has the same host key or the same domain.
- `JoinOk(t)`: the room exists, its host equals the token's host, `CanJoin` as authenticated.
- `Admit`: session becomes member with host, slot, token recorded. `Refuse`: session goes straight to gone with
  the wire reason, and the request (kind, token, room, host) is recorded; nothing else changes.
- `JoinKind`: no room or room ending -> "gone" if recently ended else "nosuch"; else host mismatch -> "host";
  else live: auth room without token -> "auth", full -> "full"; else verifying with the creator's key: full ->
  "full"; else "nosuch".
- `StartEnding(r, w)`: room becomes ending with reason w, instance joins `endedI`, `NoteGone`; if it was live,
  `lastEnd[id] = 0`, the overwritten ring entry's id (if young) joins `evicted`, and this id leaves `evicted`.
- `EndToken(w)`: "nip05-unverified" for nip05, else "room-ended".

### Actions of Next

- `Create(s, t)`: idle session, usable token, `IsCreate`, `CreateAllowed`. Takes the CHOOSE-picked free slot,
  sets it verifying with s as sole member and instance, resets all per-room counters and ghosts, `born` = epoch,
  queues a NIP-05 lookup, admits s, spends t.
- `CreateRefused(s, t)`: same but not `CreateAllowed`. Kind: "gone" if recently ended, else "create-host" if
  host != signer, else "slots" (covers both no free slot and the per-host / per-domain limit).
- `JoinTok(s, t)`: idle, usable token, not `IsCreate`, `JoinOk`. Adds s to the room, admits, spends t.
- `JoinTokRefused(s, t)`: same but not `JoinOk`; kind from `JoinKind` (authenticated). Token not spent.
- `JoinOpen(s, q, h)`: idle, room q exists, host is h, `CanJoin` unauthenticated (live and open only). No token.
- `JoinOpenRefused(s, q, h)`: the negation; kind from `JoinKind` (unauthenticated).
- `ForgedRefused(s, t)`: any idle session, any token id: refused "forged". No other guard.
- `ExpiredRefused`: token not fresh. `ReplayRefused`: fresh and in the cache. `CacheFullRefused`: fresh, not
  cached, cache at capacity -> "busy".
- `TokenStale(t)`: only if `Expiry`; a fresh token becomes stale for good. `Evict(t)`: a stale cached token
  leaves the cache. `Second`: epoch + 1 while below `TsMax`. None of the three touch rooms or sessions.
- `Claim(s, i)`: member of an Active room without an id takes a free id.
- `ClaimTaken(s, i)`: id held by another session that is not the same key (`SameKey` = auth room, both hold
  tokens, same signer): the newcomer s goes closing with "id-taken", leaves the room, the id is recorded in `sreq`.
- `Replace(s, i)`: id held by another session of the same key in an auth room: the old holder goes closing with
  "replaced" and leaves; s takes the id.
- `Leave(s)`: any member (any room state) goes gone, leaves the room, its id is released.
- `VerdictOk(p)`: a pending lookup whose slot is still verifying with the same creating session, and the
  token's (domain, key) is in `Owns`: room goes live, lookup removed.
- `VerdictFail(p)`: same match, no ownership condition: lookup removed, room ends with "nip05".
- `VerdictIgnored(p)`: lookup that no longer matches is dropped.
- `VerifyTimeout(r)`: verifying and `vage = VerifyTO`: ends with "nip05". The lookup stays in `pend`.
- `Tick`: allowed only when no Active room is due (`Due` = age at Life, alone at Alone, empty at Grace, or
  verifying at VerifyTO) and something can still advance (an occupied room's counter below its limit, or a young
  ring entry). Adds 1 (capped) to age / running alone / running empty of every occupied room, to `vage` of
  verifying rooms, to every used ring entry and every running `lastEnd`; drops from `evicted` ids whose
  `lastEnd` reaches `Gone`.
- `EndLife/EndAlone/EndEmpty(r)`: Active and the matching counter at its limit: `StartEnding` with that reason.
- `HostOpenSeen(r, ts)`: Active, `ts >= born`, `ts > seen`: `seen` becomes min(ts, epoch + Skew); `openMax`
  takes the max with the same value.
- `HostEnded(r, ts)`: Active, `ts >= born`, `ts >= seen`: `StartEnding("host")`, `hend = ts`. No upper bound on ts.
- `CloseMember(r, s)`: room ending, s a member: s goes closing with `EndToken(why)`, leaves, id released.
- `TransportGone(s)`: closing -> gone.
- `FreeSlot(r)`: ending and no members: slot free, everything per-room reset, `freeN` of the instance bumped.

### Fairness and specs

- `Fairness` (in `Spec`): weak fairness of `Tick`, and per slot of `EndLife`, `FreeSlot`, and per slot and
  session of `CloseMember`. No configuration uses `Spec` alone.
- `LiveSpec` = `Spec` plus weak fairness of `VerifyTimeout`, `EndAlone`, `EndEmpty` per slot, `TransportGone`
  per session, and of "some verdict (ok / fail / ignored) for p" for every possible request p. Used by _live, _live2.
- Safety configurations use `INIT Init` / `NEXT Next` (no fairness) with `SYMMETRY SessionSym`.
- `RingScenario` (constraint in _ring, _ringstrong): no session was refused and no session holds a participant id.

### Invariants (all in every cfg except _ringstrong; _ring omits NoEarlyRecreateStrong)

- `RoomIdsUnique`: two occupied slots never hold the same id. `MembersCap`: at most `MaxMembers`.
- `MemberConsistent`: a slot's members are exactly the member-state sessions pointing at it; slot occupied.
- `FreedOnce`: an instance is freed at most once and only after it started ending.
- `EndedStaysEnding`: a slot whose instance started ending is in state ending.
- `ClaimsConsistent`: id table and `spid` agree, and holders are members.
- `VerifyingOnlyCreator`: every member of a verifying room holds a token signed by the room's host.
- `VerifyingHasRequest`: a verifying room has its lookup pending.
- `LiveCreatorVerified`: a live room's (domain, host) is in `Owns`.
- `HostQueryIsCreator`: an occupied room's token names its signer as host.
- `AuthRoomTokens`: every member of an auth room holds a token; every held token was admitted.
- `TokenOnce`: no token accepted twice. `CacheVerified`: cache within admitted and within capacity.
  `CacheHoldsVerified`: an admitted token that is still fresh is still cached.
- `MembersHostMatch`: each member's recorded host equals the room's host.
- `OnePerHostAndDomain`: two Active rooms (verifying counts) never share a host key or a domain.
- `TimerShape`: in an occupied room, alone runs iff one member, empty runs iff none.
- `HostEndValid`: a room ended by the host has `hend >= bornG` and `hend >= openMax`.
- `ClosingHasReason`: a closing session has a reason. `VerifyClock`: verifying => `vage = min(age, VerifyTO)`.
- `ActiveHasNoReason`: an Active room has reason "none".
- `NoEarlyRecreateStrong`: an Active room's id either never ended from live or ended at least `Gone` ticks ago.
  `NoEarlyRecreate`: the same, or the id is in `evicted`.

### Action properties (all cfgs except _ringstrong)

- `NoJoinIntoEnding`: a session becoming member lands in a slot that was verifying/live, or free and now its own.
- `EndJustified`: Active -> ending keeps the instance and the reason matches the pre-state (life: age at Life;
  alone: alone at Alone with one member; empty: empty at Grace with none; nip05: was verifying and timed out or
  its own lookup was consumed; host: `hend' >= bornG, openMax`).
- `EndReasonStable`: reason does not change while ending.
- `GoneRecorded`: Active -> ending writes exactly the ring entry at `gnext` and advances it iff the room was live.
- `GoneTableFrame`: the ring changes only by nothing, by one entry during a room end, or by uniform ageing.
- `RingEvictsOnlyWhenFull`: an id enters `evicted` only when every ring entry was young.
- `CloseJustified`: member -> closing is id-taken (id held by another, not same key or open room), replaced
  (had an id now held by a same-key token holder in an auth room), or the room was ending with the right token.
- `RefusalJustified`: idle -> gone carries the wire reason of its recorded kind, and the kind's condition held
  in the pre-state (re-derived independently of `JoinKind` / `CreateRefused`).
- `SessionsOneShot`: session state never goes backwards; idle never goes to closing.
- `RefusalSpendsNothing`: a refusal leaves the cache unchanged.
- `TimersMonotone`, `ClocksMonotone`: counters never decrease while instance (and members) are unchanged; `born` fixed.
- `ClocksTickTogether`: when age advances by one, running alone / empty counters advance by one too.
- `FreshMonotone`: a stale token never becomes fresh.
- `TimeWaitsForDueEnds`: while some Active room is due, no room's counters move and ring ages only reset to 0.

### Temporal properties (only _live and _live2)

`LifeEnds`, `AloneEnds`, `EmptyEnds` (a due timer leads to the room not being Active, or the timer no longer
due), `EndedMembersClosed`, `EndingFreed`, `ClosingGone`, `GoneExpires` (a recently-ended id stops being
recent), `PendDrains` (every pending lookup leaves `pend`), `VerifyResolves`, `TimeAdvances` (each counter value
below its limit is eventually left).

### Configurations (21)

All: Life 2, Alone 1, Grace 1, VerifyTO 1 unless noted; deadlock check off.

| cfg | sessions / rooms / members / cache | tokens | TsMax / Expiry / Skew / Gone | exercises |
|---|---|---|---|---|
| base | 2 / 2 / 2 / 3 | tA1 tXA tP tH | 0 / F / 1 / 1 | NIP-05 fail, create-host, re-create of A |
| _auth | 2 / 2 / 2 / 3 | tB tB2 tJ tXB | 0 / F / 1 / 1 | auth room, Replace |
| _auth1 | as _auth | as _auth | 1 / F / 1 / 1 | coverage only: same with wall clock |
| _auth3 | 3 / 2 / 2 / 3 | tA1 tB tB2 | 0 / F / 1 / 1 | coverage only: Replace while A ends |
| _cachefull | 2 / 2 / 2 / 1 | tA1 tA2 | 1 / T / 1 / 1 | busy, stale, evict |
| _crefuse | 2 / 2 / 2 / 2 | tA1 tP | 1 / F / 1 / 1 | same-host second room refused |
| _full | 2 / 2 / 1 / 3 | tA1 tA2 | 0 / F / 1 / 1 | room-full |
| _gone | 3 / 1 / 1 / 3 | tA1 tXA tP tB | 0 / F / 1 / 2 | room-ended, NIP-05 exemption, no slots |
| _gone3 | 3 / 1 / 1 / 3 | tA1 tXA tP | 0 / F / 1 / 2 | coverage only |
| _host | 2 / 2 / 2 / 3 | tA1 tA2 | 2 / F / 1 / 1 | host open / end timestamps, clamp |
| _limit | 2 / 2 / 2 / 3 | tA1 tQ tR (TokQ) | 0 / F / 1 / 1 | per-host and per-domain limit |
| _live | 2 / 2 / 2 / 3 | tA1 tB | 0 / F / 1 / 1 | LiveSpec, no symmetry |
| _live2 | 2 / 1 / 2 / 3 | tA1 tXA | 1 / T / 1 / 1 | LiveSpec with clock and expiry |
| _mix | 2 / 2 / 2 / 3 | tA1 tB tJ | 1 / F / 1 / 1 | open + auth rooms |
| _oracle | 2 / 2 / 2 / 2 | tA1 tXA | 1 / T / 1 / 1 | verdicts with expiry |
| _replay | 2 / 2 / 2 / 1 | tA1 tA2 | 0 / T / 1 / 1 | replay, busy |
| _ring | 4 / 1 / 1 / 4 | tA1 tA2 tB tC | 0 / F / 1 / 2 | ring overwrite, weak NoEarlyRecreate, RingScenario |
| _ringstrong | as _ring | as _ring | as _ring | only NoEarlyRecreateStrong, expected to fail |
| _slots | 2 / 1 / 2 / 3 | tA1 tB | 0 / F / 1 / 1 | no-room-slots |
| _timers | 2 / 1 / 2 / 3 | tA1 tXA | 1 / F / 0 / 1; Life 3, Grace 2 | distinct limits, Skew 0 |
| _wide | 3 / 2 / 2 / 3 | tA1 tB tJ | 0 / F / 1 / 1 | three sessions |

## Part 2 - suspicions

### F1 - BEHAVIOUR - an unverified claimant blocks the real owner
Definitions: `CreateAllowed` (4th conjunct), `OnePerHostAndDomain`, `RefusalJustified` ("slots", "host"),
`NoteGone`, `IsCreate`.
Trace (_limit): s1 `Create(tR)` (pX claims d1, room C) -> slot verifying. s2 presents tA1 (p1, the real owner of
d1, room A): `IsCreate` true, `CreateAllowed` false because `Active(r) /\ Dom(r) = d1` counts the verifying
room -> `CreateRefused` kind "slots", wire "no-room-slots". `RefusalJustified` accepts it. Same shape for the
room id (base): `Create(tXA)` then tA1 -> not `IsCreate`, `JoinTokRefused` kind "host" -> "unauthorized".
The window is `VerifyTO`, but a verifying room that ends is never written to the ring (`NoteGone` needs live),
so the claimant can create again at once with a new token. One-shot sessions hide the repetition. The invariant
`OnePerHostAndDomain` is stated over Active, so it requires this behaviour rather than questioning it.

### F2 - BEHAVIOUR - a host "ended" older than an already-seen "open" is applied
Definitions: `HostOpenSeen`, `HostEnded`, `HostEndValid`, `EndJustified` (host case), ghost `openMax`.
Trace (_host, TsMax 2, Skew 1): epoch 0, `HostOpenSeen(r, 2)` -> `seen = min(2, 0+1) = 1`, `openMax = 1`.
`HostEnded(r, 1)`: `1 >= born`, `1 >= seen` -> room ends. The end (ts 1) is older than the open (ts 2) the
server has processed. `HostEndValid` holds because `openMax` holds the clamped 1, not 2. If the clamp is meant
to do exactly this, the property name overstates what is proven.

### F3 - MODEL-ONLY - the Skew clamp is not asserted by anything independent
Definitions: `HostOpenSeen`, `openMax`, `bornG`, `HostEndValid`, `EndJustified`; _timers comment "the open
clamp is exact".
`seen <= epoch + Skew` always, so `min(ts, epoch+Skew) >= seen` and `openMax` equals `seen` in every reachable
state; `bornG` equals `born`. The ghost repeats the same `Min(ts, epoch + Skew)` expression as the real
variable. Removing or changing the clamp in `seen'` alone only strengthens the `HostEnded` guard, and changing
it in both changes nothing a property reads. No property says `seen[r] <= epoch + Skew`, or that a far-future
open cannot make a room un-endable by the host. Also `HostEnded` accepts any `ts` up to `TsMax` with no skew
bound, unlike opens; nothing states whether that is intended.

### F4 - BEHAVIOUR (low) - the re-creation exemption is keyed on state, not on the nip05 reason
Definitions: `NoteGone`, `StartEnding`, `EndAlone`, `EndLife`, `EndEmpty`, `HostEnded`, `JoinKind`, `CloseMember`;
_gone comment "the NIP-05 exemption".
A verifying room can end with reason host / life / alone / empty. Trace (any cfg): `Create(tA1)`, `Tick` ->
`alone = 1 = Alone` and `vage = 1 = VerifyTO`; `EndAlone` fires -> reason "alone". The creator is closed with
"room-ended", yet nothing is recorded: a later joiner gets "no-such-room" and the id can be re-created
immediately. Related: a room that stays ending longer than `Gone` ticks answers "no-such-room" while its members
are still being closed (`JoinKind` first branch).

### F5 - MODEL-ONLY - Alone = VerifyTO = 1 in all 21 configurations
Definitions: `Due`, `Tick`, `EndAlone`, `VerifyTimeout`; _timers comment "distinct timer limits (Alone 1 <
Grace 2 < Life 3; VerifyTO 1) ... come due on different ticks".
For a just-created room the alone deadline and the verify deadline always fall on the same tick, so neither
"verification times out first" (the realistic order) nor "alone first" is ever explored on its own, and F4's
trace is reachable everywhere. The _timers comment claims distinctness that does not hold for this pair.

### F6 - MODEL-ONLY - nothing bounds how far age moves per tick
Definitions: `Tick`, `ClocksMonotone`, `ClocksTickTogether`, `VerifyClock`, `TimeAdvances`.
`ClocksMonotone` only says `age' >= age`. `ClocksTickTogether` applies only when `age' = age + 1`.
`VerifyClock` uses `min(age, VerifyTO)`. A `Tick` that added 2 to age (room dies at half its lifetime) would, by
my reading, pass every property: age 0 -> 2 = Life, `vage` 1 = min(2, 1), `EndJustified` life case holds, the
liveness properties hold. The ring's ageing is pinned exactly (`GoneTableFrame` third disjunct); age is not.

### F7 - MODEL-ONLY - eviction is reachable in _ring only
Definitions: `RingEvictsOnlyWhenFull`, `NoEarlyRecreate`, ghost `evicted`, `RingScenario`.
An eviction needs `2*MaxRooms + 1` live rooms ended within `Gone` ticks, and each live room needs its own
session and a verifiable create token. MaxRooms 2 cfgs would need 5; _gone / _slots have two verifiable creators,
_gone3 / _live2 / _timers one. So in 19 cfgs `evicted` is always empty: `RingEvictsOnlyWhenFull` is vacuous and
`NoEarlyRecreate` equals the strong form. In _ring the constraint `RingScenario` cuts every path after a refusal
or a participant-id claim, so "eviction, then a refused join/create on the evicted id" (the "gone" vs "nosuch"
classification) and eviction combined with Claim / Replace are explored at most one step, if at all.

### F8 - MODEL-ONLY - PendDrains holds by assumption
Definitions: `PendDrains`, `LiveSpec` (last conjunct), `VerifyTimeout`, `VerdictIgnored`; _live comment.
`VerifyTimeout` leaves the request in `pend`; only a verdict action removes it, and `LiveSpec` assumes weak
fairness of a verdict for every request, i.e. that every lookup eventually answers. The property therefore says
nothing about the server discarding a lookup that never returns. The _live comment lists the fair actions and
omits this one.

### F9 - BEHAVIOUR (low) - host is checked before room state, which reveals unverified rooms
Definitions: `JoinKind`, `JoinOpenRefused`, `RefusalJustified` ("host", "nosuch").
For a verifying room an anonymous join naming the right host gets "no-such-room" (hidden), but naming a wrong
host gets "host" -> "unauthorized" (room exists). `RefusalJustified`'s "host" clause (`~gone /\ Host(r) # h`)
includes verifying rooms, so it approves the leak.

### F10 - BEHAVIOUR (low) - per-host / per-domain limit is reported as "no-room-slots"
Definitions: `CreateRefused`, `CreateAllowed`, `RefusalJustified` ("slots"), `WireToken`.
Trace (_crefuse): `Create(tA1)`, then tP (same host p1, a slot is free) -> kind "slots". A client cannot tell
"table full" from "you already host a room". Text and property agree with each other; the question is whether
the wire reason matches the intent.

### F11 - MODEL-ONLY - ticks and wall-clock seconds are unrelated
Definitions: `Tick`, `Second`, `Create` (`born' = epoch`), `HostEnded` (`ts >= born`).
`Life` or `Gone` ticks can pass with `epoch` unchanged. Trace (_host): `Create(tA1)` at epoch 0, verdict ok,
`HostEnded(r, 0)`, `Tick` (Gone 1), close, `FreeSlot`, `Create(tA2)` with `born = 0`; the same ts-0 "ended" is
accepted again and ends the new room. In reality `Gone` seconds separate the two, unless the ring evicted the id
(accepted residual) or the first room never went live (F4). No property relates a new room's `born` to the
previous end.

### F12 - MODEL-ONLY - trivially true or unreachable pieces
Definitions: `RefusalJustified` ("forged" case), `ForgedRefused`, `CacheFullRefused`.
The "forged" case requires only `t # NoTok`, always true for `t \in TokIds`; `ForgedRefused` has no guard beyond
idle, so there is nothing to justify. `CacheCap = 2` in _crefuse and _oracle cannot produce "busy": filling the
cache uses both sessions, leaving none idle; those cfgs behave as with 3. "busy" is reachable only in
_cachefull and _replay.

### F13 - MODEL-ONLY - "every run ends cleanly" is claimed, not checked, outside the two liveness cfgs
Definitions: `CHECK_DEADLOCK FALSE` (all cfgs), `EndingFreed`, `ClosingGone`, `Spec`, `Fairness`.
With deadlock checking off, a stuck state (for example a slot that can never leave ending) is invisible in the
19 safety cfgs; only _live / _live2 (two sessions, two tokens, no Replace, no ring wrap) would notice. `Spec`
is never used on its own, so the `Fairness` / `LiveSpec` split has no effect on what is checked.

### F14 - MODEL-ONLY - stale-verdict protection rests on "creating session = instance id"
Definitions: `Matches`, `VerdictOk`, `VerdictFail`, `rinst`, `SessionsOneShot`.
`Matches` compares slot and creating session only, not the token. It is sound here because a session creates at
most once. Dropping the session comparison would be caught (`EndJustified` nip05 case, `LiveCreatorVerified`,
in base / _oracle / _gone). What the model cannot say is how unique the implementation's instance id must be;
it should be stated outside the model that it must never repeat for a slot.

### Looked at, no suspicion
- Every action's UNCHANGED list covers all 39 variables once the primed ones are added.
- All eleven refusal kinds are reachable in some cfg; Replace in _auth / _auth1 / _auth3; id-taken wherever two
  members share a room; `NoEarlyRecreateStrong` is non-vacuous (A is re-created after its window in base,
  _gone, _full, _host).
- Claims never outlive membership (`Leave`, `CloseMember` release; `Replace` overwrites; `ClaimTaken` had none).
- Every `Due` disjunct has an end action with the same guard, fair in `LiveSpec`, so time cannot stop for good.
- _ringstrong failing "by an eviction" follows from _ring passing the weak form over the same state space.
- `Create` picks its slot by CHOOSE (always the same free slot); slots are interchangeable, so no loss seen.
