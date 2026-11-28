# MoqtChatRooms read-back, round 6 (3 points)

Source: /home/hakkadaikon/repos/hakkadaikon/wired/tasks/loopeng/MoqtChatRooms.faithfulness-input.md only. Nothing else was opened.
Nothing was run. All statements about reachability are hand-derived from the text, not from a TLC run.

## 1. Recently-ended-id table (gid / gage / gnext)

**Shape.** A ring of `2 * MaxRooms` slots. Each slot holds a room id (or "none") and an age `0..Gone`.
`gnext` is the next write position, starting at 1.

**Written.** Only inside `StartEnding`, and only when the room was `live` at that moment.
The room id is stored at `gnext` with age 0, and `gnext` advances cyclically.
A room that ends while still `verifying` (failed/timed-out NIP-05 verdict, but also a host end, life,
alone or empty timeout that fires during verifying) writes nothing.
`GoneRecorded` pins exactly this: live end => write at `gnext`, all other slots untouched, `gnext` + 1 wrapped;
non-live end => table unchanged. `GoneTableFrame` says the table changes only by (a) a room starting to end
(at most one slot differs) or (b) the uniform ageing step.

**Aged.** Only by `Tick`: every non-empty slot gets +1, capped at `Gone`. An entry is "young" while its age
is below `Gone`. Entries are never erased; an expired entry keeps its id until overwritten.
`Tick` is disabled while any active room has a due timer, so the table does not age then
(`TimeWaitsForDueEnds`: ages stay, or reset to 0 by a write).

**Overwritten.** Strictly round-robin. The write does not look for an expired or empty slot and does not
check whether the victim is young. Because all entries age together, the slot at `gnext` is the oldest,
so a young victim implies every slot is occupied and young.

**Effect on creation.** `Create` requires that no young entry carries the token's room id (`~Recently`).
A create attempt for an id with a young entry is refused with kind "gone" (wire "room-ended"); joins to a
missing or ending room get "gone" if a young entry exists, otherwise "nosuch".

**Early re-creation after overwrite: yes, it is possible.** If a young entry for id q is overwritten by another
room's live end, `Recently(q)` becomes false and q can be created again before `Gone` ticks have passed.
The model records this with two ghosts written in the same step:
- `lastEnd[q]`: ticks since q last ended from live (0 at the end, +1 per Tick, capped at `Gone`, "off" if never).
- `evicted`: ids whose young entry was overwritten. Added when the slot at `gnext` is non-empty and young at a
  live end; the id being ended is removed; an id leaves the set at the Tick that brings its `lastEnd` to `Gone`.

**Invariants.**
- `NoEarlyRecreate` (weak): an active room's id never ended from live, or ended at least `Gone` ticks ago,
  or is in `evicted`. Early re-creation is allowed only for an evicted id.
- `NoEarlyRecreateStrong`: same without the `evicted` exemption. No early re-creation at all.
- `RingEvictsOnlyWhenFull` (action property): an id enters `evicted` only when every ring slot is occupied and young.

**Which configurations.**
- Weak: all 20 configurations except `_ringstrong`.
- Strong: all except `_ring` (19 configurations, including `_ringstrong` where it is the only check).
- `RingEvictsOnlyWhenFull`: all except `_ringstrong`.

**Expected violation (inferred).** `_ring` and `_ringstrong` have identical constants and constraint.
`_ring` drops the strong invariant; `_ringstrong` checks nothing else. The text states no verdict, but the
only reading is that `_ringstrong` is expected to FAIL, as the witness that eviction-then-early-re-create
is reachable. By hand it is reachable there: ring size 2, `Gone` = 2, four sessions create and end
A (tA1), B (tB), C (tC) from live with no Tick in between (third end overwrites A's young entry),
then tA2 re-creates A with `lastEnd[A]` = 0.

**Reach in the other configurations.** Eviction needs `2*MaxRooms + 1` live ends inside the window and one more
creator session to re-create. Sessions are one-shot, and no other configuration has enough sessions with
verifiable create tokens (`_gone`: 3 sessions but only tA1 and tB can go live; `_gone3`: only tA1).
So `evicted` stays empty everywhere but `_ring` / `_ringstrong`; the strong invariant holds in the other 18
because of scope, and `RingEvictsOnlyWhenFull` is non-vacuous only in `_ring`.

## 2. Deadlock

**Setting.** All 21 configurations set `CHECK_DEADLOCK FALSE`.

**Terminal states.** Sessions only move forward (idle -> member -> closing -> gone; `SessionsOneShot`), and
the session set is finite, so runs can end. A state with no enabled action has, by hand:
every session gone, every slot free, no pending verdict, every table entry aged to `Gone`,
`epoch = TsMax`, and (when `Expiry`) every token stale and out of the cache.
I found no stuck state short of that: an idle session can always be refused (forged, or open-join refusal),
a member can leave, a closing session can go, an active room either ticks or has an enabled end,
an ending room either closes a member or frees. In `_ring` / `_ringstrong` exploration also stops at
constraint-cut states, which are not deadlocks.

**Progress properties.** Only `_live` and `_live2` (SPECIFICATION LiveSpec, no symmetry) check any:
- `TimeAdvances`: an active room's age / alone / empty counter below its cap eventually changes, or the room
  stops being active. This is the property that fails if the clock freezes.
- `LifeEnds`, `AloneEnds`, `EmptyEnds`, `VerifyResolves`, `PendDrains`, `EndedMembersClosed`, `EndingFreed`,
  `ClosingGone`, `GoneExpires`.

No property says a run reaches the terminal state, that an idle or member session ever finishes, or that
`epoch` or token staleness advances. The other 19 configurations use INIT/NEXT (no fairness) and check
safety only, so nothing there forces progress, and a wrongly stuck state would go unreported.

## 3. Coverage-only / narrowed configurations

- `_ringstrong`: one invariant only (`NoEarlyRecreateStrong`), not even `TypeOK`; under `RingScenario`.
  Purpose reads as a reachability witness (expected red).
- `_ring`: full safety list minus the strong invariant, under `CONSTRAINT RingScenario`.
  `RingScenario` discards any state where a session was refused or any session holds a participant id.
  Reachable: create, verdict, every room end, close, free, ring write/overwrite, early re-create.
  Not reachable: every refusal (including the "gone" refusal the table exists to produce), `Claim`,
  `ClaimTaken`, `Replace`; joins are also out (`MaxMembers` = 1). No liveness.
- `_gone3`, `_auth1`, `_auth3`: per the text, used only to re-run mutants; no property's evidence cites them.
- `_limit`: replaces the token table (`AllToks <- AllToksQ`, `Tok <- TokQ`); only tA1, tQ, tR are defined.
  It reaches the one-room-per-host and one-room-per-domain refusal ("slots") and little else; no joins by token.
- `TsMax = 0` (13 configurations: base, `_auth`, `_auth3`, `_full`, `_gone`, `_gone3`, `_limit`, `_live`,
  `_replay`, `_ring`, `_ringstrong`, `_slots`, `_wide`): the wall clock never moves, the only timestamp is 0,
  `HostOpenSeen` can never fire, and `HostEnded` fires only with ts = 0. The timestamp guards are untested there.
- `Gone = 1` (all but `_gone`, `_gone3`, `_ring`, `_ringstrong`): the window is a single Tick.
- `Create` picks the free slot with a deterministic CHOOSE, so only one slot assignment is explored.
- Liveness is checked only with 2 sessions, `Gone` = 1, tokens {tA1, tB} or {tA1, tXA}: never with a ring
  that wraps, never with `Gone` = 2, never with token joins to an auth room.

## 4. Host 30313 actions

**HostOpenSeen(r, ts).** Room is verifying or live; `ts >= born[r]` (wall-clock second at creation);
`ts > seen[r]` (strictly newer than the last accepted one); `ts <= epoch + Skew`. Effect: `seen` becomes ts
(ghost `openMax` too). Nothing else changes.

**HostEnded(r, ts).** Room is verifying or live; `ts >= born[r]`; `ts >= seen[r]` (equal is accepted);
`ts <= epoch + Skew`. Effect: room starts ending with reason "host" (table write only if it was live);
ghost `hend` = ts. There is no lower bound relative to now: any old timestamp not before creation and not
before the last seen one is accepted. There is no author or room-tag check; the event is taken as the host's.

**Properties.**
- `HostEndValid` (invariant, all but `_ringstrong`): an ending room with reason "host" has
  `hend >= bornG`, `hend >= openMax`, `hend <= epoch + Skew`.
- `OpenInRange` (invariant, same set): `openMax <= epoch + Skew`.
- `EndJustified`, "host" case (action property, same set): the same three bounds at the ending step.
- `ClocksMonotone` (same set): `seen` never decreases and `born` never changes while the slot keeps its instance.
- `HostNewsHonoured` (invariant with ENABLED): for an active room and any ts in `[bornG, epoch + Skew]`,
  ts above `openMax` must be acceptable as an open, ts at or above `openMax` as an end. This is the
  "valid news is not dropped" direction. Checked only in base, `_auth1`, `_cachefull`, `_crefuse`, `_host`,
  `_mix`, `_oracle`, `_timers`.
- Where the guards actually bite: upper bound only in `_host` (TsMax 2, Skew 1) and `_timers` (Skew 0, TsMax 1);
  `born` lower bound for an open only in `_host`; for an end in any `TsMax >= 1` configuration.

## Suspicions

| ID | Kind | Reasoning |
|----|------|-----------|
| R6-1 | BEHAVIOUR | A young entry can be overwritten by round-robin, so an id can be re-created inside the window after `2*MaxRooms + 1` live ends; the weak invariant accepts this by exemption. Whether the requirement tolerates it is not in the text. |
| R6-2 | BEHAVIOUR | A room ended while verifying (also by host end, life, alone, empty) is not recorded, so the same id can be re-created at once; no invariant speaks about it because `lastEnd` uses the same `live` condition. |
| R6-3 | MODEL-ONLY | `NoEarlyRecreateStrong` passes in 18 configurations only because none has enough sessions/verifiable tokens to evict; its green there says nothing about the design. |
| R6-4 | MODEL-ONLY | `_ringstrong` is inferred to be an expected-red witness, but the text gives no verdict or marker; if it were green, the eviction path would be unexercised and the `evicted` exemption vacuous everywhere. |
| R6-5 | MODEL-ONLY | `RingScenario` cuts every refusal, so the "gone" refusal and the eviction never meet in one run: nobody checks what a joiner or creator is told about an evicted id. |
| R6-6 | MODEL-ONLY | The ghosts `lastEnd`, `evicted`, `bornG`, `openMax` are written by the same actions under the same conditions as the real variables (`bornG` = `born`, `openMax` = `seen` at all times), so the properties catch a mutated guard but not a wrong design choice. |
| R6-7 | MODEL-ONLY | The closing note says the safety configurations share the same INVARIANTS list, but `HostNewsHonoured` is present in 8 and absent in 10 (plus both live ones). The note and the lists disagree. |
| R6-8 | MODEL-ONLY | `HostNewsHonoured` is listed in base where `TsMax` = 0: the open half is vacuous there (no ts above 0). The upper guard is tested only in `_host` and `_timers`. |
| R6-9 | MODEL-ONLY | Deadlock checking is off everywhere and progress is checked only in two small liveness configurations; a wrongly stuck state in any larger scope (3-4 sessions, `Gone` = 2, wrapped ring) would not be reported. |
| R6-10 | BEHAVIOUR | No property requires that sessions or the system ever settle: an idle or member session may stay forever, and nothing bounds `epoch` or token expiry progress. Only room-side timers are forced. |
| R6-11 | BEHAVIOUR | `HostEnded` accepts ts equal to the last seen open and any old ts down to the creation second; there is no "too old" bound, only the future bound `epoch + Skew`. |
| R6-12 | BEHAVIOUR | Host open/end are honoured while the room is still verifying; a host end there closes members with "room-ended" and leaves no table entry. |
| R6-13 | MODEL-ONLY | The model has no author, signature or room tag on the 30313 event; "it is the host's event for this room" is assumed, not modelled. |
| R6-14 | BEHAVIOUR | The window is counted in Ticks from the start of ending, and Tick stops while any room has a due timer; the entry can expire while the slot is still ending, and the window stretches under due timers. |
| R6-15 | MODEL-ONLY | `GoneExpires` is checked only with `Gone` = 1 and no ring wrap; expiry with a longer window or duplicate old entries for one id is unchecked for liveness. |
| R6-16 | MODEL-ONLY | `Create` chooses the free slot by CHOOSE; slot-order-dependent behaviour (with `SlotOf`'s CHOOSE) is explored for one assignment only. |
