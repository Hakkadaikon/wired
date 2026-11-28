---------------------------- MODULE MoqtChatRooms ----------------------------
(* moqt_chat multi-room hub: admission (NIP-98 token, async NIP-05), rooms,
   participant id claims, namespace confinement, lifecycle and ending.
   Source: tasks/loopeng/MoqtChatRooms.extract.md (S-xxx = R-xxx). *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS Sessions,      \* one-shot WebTransport sessions (a reconnect = new one)
          MaxRooms,      \* room table slots (plan: 3)
          MaxMembers,    \* participants per room (plan: 4)
          CacheCap,      \* replay cache entries
          Life, Alone, Grace, VerifyTO, \* timer limits in abstract ticks
          TokIds,        \* tokens that exist in this run (subset of AllToks)
          TsMax,         \* wall-clock seconds 0..TsMax for room creation and 30313 created_at
          Expiry         \* TRUE: tokens may go stale and leave the cache

NoSess == "nos"
NoTok  == "notok"
NoSlot == 0
NoId   == 0
Off    == -1

Slots    == 1..MaxRooms
PIds     == 1..MaxMembers
Ts       == 0..TsMax
Keys     == {"p1", "p2", "pX"}
RoomIds  == {"A", "B", "C"}
Owns     == {<<"d1", "p1">>, <<"d2", "p2">>}   \* nostr.json truth
RoomStates == {"free", "verifying", "live", "ending"}
EndWhy   == {"none", "host", "life", "alone", "empty", "nip05"}
Reasons  == {"", "refused", "id-taken", "room-ended", "nip05-unverified"}

(* A token = one signed NIP-98 event: signer, the room/host in its u, whether
   it carries the wired-room create tag, the mode and the nip05 domain. *)
T(pk, room, host, create, mode, dom) ==
  [pk |-> pk, room |-> room, host |-> host, create |-> create, mode |-> mode, dom |-> dom]
AllToks == {"tA1", "tA2", "tB", "tJ", "tXA", "tXB", "tP", "tH"}
Tok(t) ==
  CASE t = "tA1" -> T("p1", "A", "p1", TRUE,  "open", "d1")  \* p1 creates A
    [] t = "tA2" -> T("p1", "A", "p1", TRUE,  "open", "d1")  \* p1 re-signs (reconnect / re-create)
    [] t = "tB"  -> T("p2", "B", "p2", TRUE,  "auth", "d2")  \* p2 creates auth B
    [] t = "tJ"  -> T("p1", "B", "p2", FALSE, "open", "d1")  \* p1 joins B
    [] t = "tXA" -> T("pX", "A", "pX", TRUE,  "open", "d1")  \* pX re-creates A, claims d1
    [] t = "tXB" -> T("pX", "B", "p2", FALSE, "open", "d1")  \* pX joins auth B
    [] t = "tP"  -> T("p1", "C", "p1", TRUE,  "open", "d2")  \* p1 second room, claims d2
    [] t = "tH"  -> T("pX", "C", "p1", TRUE,  "open", "d2")  \* pX creates C for host p1

VARIABLES
  rst, rtok, rinst, mem, claim, age, alone, empty, vage, seen, why, born, \* room table
  sst, sroom, stok, spid, sreason, shost,                                  \* sessions
  cache, fresh, pend, epoch,                                               \* tokens / resolver / clock
  admitted, accN, freeN, endedI, hend, openMax, bornG                      \* ghosts

roomVars == <<rst, rtok, rinst, mem, claim, age, alone, empty, vage, seen, why, born>>
sessVars == <<sst, sroom, stok, spid, sreason, shost>>
envVars  == <<cache, fresh, pend, epoch>>
ghostVars == <<admitted, accN, freeN, endedI, hend, openMax, bornG>>
vars == <<roomVars, sessVars, envVars, ghostVars>>

Req == [slot : Slots, inst : Sessions, tok : AllToks]

TypeOK ==
  /\ rst \in [Slots -> RoomStates]
  /\ rtok \in [Slots -> AllToks \cup {NoTok}]
  /\ rinst \in [Slots -> Sessions \cup {NoSess}]
  /\ mem \in [Slots -> SUBSET Sessions]
  /\ claim \in [Slots -> [PIds -> Sessions \cup {NoSess}]]
  /\ age \in [Slots -> 0..Life]
  /\ alone \in [Slots -> {Off} \cup 0..Alone]
  /\ empty \in [Slots -> {Off} \cup 0..Grace]
  /\ vage \in [Slots -> 0..VerifyTO]
  /\ seen \in [Slots -> Ts]
  /\ why \in [Slots -> EndWhy]
  /\ born \in [Slots -> Ts]
  /\ sst \in [Sessions -> {"idle", "member", "closing", "gone"}]
  /\ sroom \in [Sessions -> Slots \cup {NoSlot}]
  /\ stok \in [Sessions -> AllToks \cup {NoTok}]
  /\ spid \in [Sessions -> PIds \cup {NoId}]
  /\ sreason \in [Sessions -> Reasons]
  /\ shost \in [Sessions -> Keys \cup {"nohost"}]
  /\ cache \subseteq TokIds
  /\ fresh \in [TokIds -> BOOLEAN]
  /\ pend \subseteq Req
  /\ epoch \in Ts
  /\ admitted \subseteq TokIds
  /\ accN \in [TokIds -> 0..2]
  /\ freeN \in [Sessions -> 0..2]
  /\ endedI \subseteq Sessions
  /\ hend \in [Slots -> Ts]
  /\ openMax \in [Slots -> Ts]
  /\ bornG \in [Slots -> Ts]

Init ==
  /\ rst = [r \in Slots |-> "free"]
  /\ rtok = [r \in Slots |-> NoTok]
  /\ rinst = [r \in Slots |-> NoSess]
  /\ mem = [r \in Slots |-> {}]
  /\ claim = [r \in Slots |-> [i \in PIds |-> NoSess]]
  /\ age = [r \in Slots |-> 0]
  /\ alone = [r \in Slots |-> Off]
  /\ empty = [r \in Slots |-> Off]
  /\ vage = [r \in Slots |-> 0]
  /\ seen = [r \in Slots |-> 0]
  /\ why = [r \in Slots |-> "none"]
  /\ born = [r \in Slots |-> 0]
  /\ sst = [s \in Sessions |-> "idle"]
  /\ sroom = [s \in Sessions |-> NoSlot]
  /\ stok = [s \in Sessions |-> NoTok]
  /\ spid = [s \in Sessions |-> NoId]
  /\ sreason = [s \in Sessions |-> ""]
  /\ shost = [s \in Sessions |-> "nohost"]
  /\ cache = {}
  /\ fresh = [t \in TokIds |-> TRUE]
  /\ pend = {}
  /\ epoch = 0
  /\ admitted = {}
  /\ accN = [t \in TokIds |-> 0]
  /\ freeN = [s \in Sessions |-> 0]
  /\ endedI = {}
  /\ hend = [r \in Slots |-> 0]
  /\ openMax = [r \in Slots |-> 0]
  /\ bornG = [r \in Slots |-> 0]

----------------------------------------------------------------------------
(* Helpers *)
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b
Occupied(r) == rst[r] # "free"
Active(r) == rst[r] \in {"verifying", "live"}
RoomId(r) == Tok(rtok[r]).room
Host(r) == Tok(rtok[r]).pk
Mode(r) == Tok(rtok[r]).mode
Dom(r) == Tok(rtok[r]).dom
SlotOf(q) == IF \E r \in Slots : Occupied(r) /\ RoomId(r) = q
             THEN CHOOSE r \in Slots : Occupied(r) /\ RoomId(r) = q
             ELSE NoSlot

(* Token check (synchronous at SETUP): fresh, not replayed, cache has room.
   The id enters the replay cache only when the session is admitted (S-048). *)
TokenOk(t) == fresh[t] /\ t \notin cache /\ Cardinality(cache) < CacheCap
Accept(t) ==
  /\ cache' = cache \cup {t}
  /\ admitted' = admitted \cup {t}
  /\ accN' = [accN EXCEPT ![t] = Min(@ + 1, 2)]

(* Membership change restarts the alone / empty timers (a join resets alone). *)
SetMem(r, m) ==
  /\ mem' = [mem EXCEPT ![r] = m]
  /\ alone' = [alone EXCEPT ![r] = IF Cardinality(m) = 1 THEN 0 ELSE Off]
  /\ empty' = [empty EXCEPT ![r] = IF Cardinality(m) = 0 THEN 0 ELSE Off]

CanJoin(r, pk, authed) ==
  /\ Cardinality(mem[r]) < MaxMembers
  /\ \/ rst[r] = "verifying" /\ authed /\ pk = Host(r)
     \/ rst[r] = "live" /\ (Mode(r) = "open" \/ authed)

IsCreate(t) == Tok(t).create /\ SlotOf(Tok(t).room) = NoSlot
CreateAllowed(t) ==
  /\ Tok(t).host = Tok(t).pk
  /\ \E r \in Slots : rst[r] = "free"
  /\ ~\E r \in Slots : Active(r) /\ (Host(r) = Tok(t).pk \/ Dom(r) = Tok(t).dom)
JoinOk(t) ==
  LET r == SlotOf(Tok(t).room) IN
  /\ r # NoSlot
  /\ Host(r) = Tok(t).host
  /\ CanJoin(r, Tok(t).pk, TRUE)

Admit(s, r, t, h) ==
  /\ sst' = [sst EXCEPT ![s] = "member"]
  /\ shost' = [shost EXCEPT ![s] = h]
  /\ sroom' = [sroom EXCEPT ![s] = r]
  /\ stok' = [stok EXCEPT ![s] = t]
Refuse(s) ==
  /\ sst' = [sst EXCEPT ![s] = "gone"]
  /\ sreason' = [sreason EXCEPT ![s] = "refused"]
  /\ UNCHANGED <<sroom, stok, spid, shost>>

StartEnding(r, w) ==
  /\ rst' = [rst EXCEPT ![r] = "ending"]
  /\ why' = [why EXCEPT ![r] = w]
  /\ endedI' = endedI \cup {rinst[r]}

EndToken(w) == IF w = "nip05" THEN "nip05-unverified" ELSE "room-ended"

----------------------------------------------------------------------------
(* Admission: one disjunct per EARS clause *)

\* S-004: valid create token, room id unused, slot free, no live/verifying room per key/domain
Create(s, t) ==
  /\ sst[s] = "idle" /\ TokenOk(t) /\ IsCreate(t) /\ CreateAllowed(t)
  /\ LET r == CHOOSE x \in Slots : rst[x] = "free" IN
     /\ rst' = [rst EXCEPT ![r] = "verifying"]
     /\ rtok' = [rtok EXCEPT ![r] = t]
     /\ rinst' = [rinst EXCEPT ![r] = s]
     /\ SetMem(r, {s})
     /\ claim' = [claim EXCEPT ![r] = [i \in PIds |-> NoSess]]
     /\ age' = [age EXCEPT ![r] = 0]
     /\ vage' = [vage EXCEPT ![r] = 0]
     /\ seen' = [seen EXCEPT ![r] = 0]
     /\ why' = [why EXCEPT ![r] = "none"]
     /\ born' = [born EXCEPT ![r] = epoch]
     /\ hend' = [hend EXCEPT ![r] = 0]
     /\ openMax' = [openMax EXCEPT ![r] = 0]
     /\ bornG' = [bornG EXCEPT ![r] = epoch]   \* checker's own copy of the creation second
     /\ pend' = pend \cup {[slot |-> r, inst |-> s, tok |-> t]}
     /\ Admit(s, r, t, Tok(t).host)
  /\ Accept(t)
  /\ UNCHANGED <<spid, sreason, fresh, epoch, freeN, endedI>>

\* S-002, S-024, S-042, S-048: create refused (no slot / key or domain busy / host != signer); token not spent
CreateRefused(s, t) ==
  /\ sst[s] = "idle" /\ TokenOk(t) /\ IsCreate(t) /\ ~CreateAllowed(t)
  /\ Refuse(s)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

\* S-035, S-036, S-005: join with an accepted token (incl. creator reconnect)
JoinTok(s, t) ==
  /\ sst[s] = "idle" /\ TokenOk(t) /\ ~IsCreate(t) /\ JoinOk(t)
  /\ LET r == SlotOf(Tok(t).room) IN
     /\ SetMem(r, mem[r] \cup {s})
     /\ Admit(s, r, t, Tok(t).host)
  /\ Accept(t)
  /\ UNCHANGED <<rst, rtok, rinst, claim, age, vage, seen, why, born, spid, sreason,
                 fresh, pend, epoch, freeN, endedI, hend, openMax, bornG>>

\* S-003, S-007, S-017, S-020, S-029, S-048: join with a token refused by the room rules; token not spent
JoinTokRefused(s, t) ==
  /\ sst[s] = "idle" /\ TokenOk(t) /\ ~IsCreate(t) /\ ~JoinOk(t)
  /\ Refuse(s)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

\* open join without a token: path ?room=q&host=h chosen freely by the client
JoinOpen(s, q, h) ==
  LET r == SlotOf(q) IN
  /\ sst[s] = "idle" /\ r # NoSlot /\ Host(r) = h /\ CanJoin(r, "anon", FALSE)
  /\ SetMem(r, mem[r] \cup {s})
  /\ Admit(s, r, NoTok, h)
  /\ UNCHANGED <<rst, rtok, rinst, claim, age, vage, seen, why, born, spid, sreason,
                 envVars, ghostVars>>

\* S-005, S-007, S-017, S-020, S-029 without a token
JoinOpenRefused(s, q, h) ==
  LET r == SlotOf(q) IN
  /\ sst[s] = "idle"
  /\ ~(r # NoSlot /\ Host(r) = h /\ CanJoin(r, "anon", FALSE))
  /\ Refuse(s)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

\* S-018: forged / malformed / wrong u / wrong method -> refuse, cache untouched
\* (S-037 fail-closed is a property of the stateless checker, outside this model)
ForgedRefused(s, t) ==
  /\ sst[s] = "idle"
  /\ Refuse(s)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

\* S-018: genuine but outside the created_at window
ExpiredRefused(s, t) ==
  /\ sst[s] = "idle" /\ ~fresh[t]
  /\ Refuse(s)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

\* S-019: replayed id
ReplayRefused(s, t) ==
  /\ sst[s] = "idle" /\ fresh[t] /\ t \in cache
  /\ Refuse(s)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

\* S-019: cache full -> refuse (server-busy), never evict a live entry
CacheFullRefused(s, t) ==
  /\ sst[s] = "idle" /\ fresh[t] /\ t \notin cache /\ Cardinality(cache) >= CacheCap
  /\ Refuse(s)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

----------------------------------------------------------------------------
(* Tokens age; the cache may drop only stale ids (S-019). Wall-clock seconds pass. *)
TokenStale(t) ==
  /\ Expiry /\ fresh[t]
  /\ fresh' = [fresh EXCEPT ![t] = FALSE]
  /\ UNCHANGED <<roomVars, sessVars, cache, pend, epoch, ghostVars>>

Evict(t) ==
  /\ t \in cache /\ ~fresh[t]
  /\ cache' = cache \ {t}
  /\ UNCHANGED <<roomVars, sessVars, fresh, pend, epoch, ghostVars>>

Second ==
  /\ epoch < TsMax
  /\ epoch' = epoch + 1
  /\ UNCHANGED <<roomVars, sessVars, cache, fresh, pend, ghostVars>>

----------------------------------------------------------------------------
(* Participant ids (S-021, S-038) *)
Claim(s, i) ==
  LET r == sroom[s] IN
  /\ sst[s] = "member" /\ Active(r) /\ spid[s] = NoId /\ claim[r][i] = NoSess
  /\ claim' = [claim EXCEPT ![r][i] = s]
  /\ spid' = [spid EXCEPT ![s] = i]
  /\ UNCHANGED <<rst, rtok, rinst, mem, age, alone, empty, vage, seen, why, born,
                 sst, sroom, stok, sreason, shost, envVars, ghostVars>>

\* id held by another session -> the hub closes the claimant with id-taken
ClaimTaken(s, i) ==
  LET r == sroom[s] IN
  /\ sst[s] = "member" /\ Active(r) /\ spid[s] = NoId
  /\ claim[r][i] \notin {NoSess, s}
  /\ sst' = [sst EXCEPT ![s] = "closing"]
  /\ sreason' = [sreason EXCEPT ![s] = "id-taken"]
  /\ SetMem(r, mem[r] \ {s})
  /\ UNCHANGED <<rst, rtok, rinst, claim, age, vage, seen, why, born,
                 sroom, stok, spid, shost, envVars, ghostVars>>

Release(r, s) ==
  claim' = [claim EXCEPT ![r] = [i \in PIds |-> IF @[i] = s THEN NoSess ELSE @[i]]]

\* client closes / network drop: detach, release claim
Leave(s) ==
  LET r == sroom[s] IN
  /\ sst[s] = "member"
  /\ sst' = [sst EXCEPT ![s] = "gone"]
  /\ spid' = [spid EXCEPT ![s] = NoId]
  /\ SetMem(r, mem[r] \ {s})
  /\ Release(r, s)
  /\ UNCHANGED <<rst, rtok, rinst, age, vage, seen, why, born,
                 sroom, stok, sreason, shost, envVars, ghostVars>>

----------------------------------------------------------------------------
(* NIP-05 verdict (S-008..S-010, S-044, S-045). The resolver answers each
   request at most once; ok only when nostr.json really maps the pair. *)
Matches(p) == rst[p.slot] = "verifying" /\ rinst[p.slot] = p.inst

VerdictOk(p) ==
  /\ p \in pend /\ Matches(p) /\ <<Tok(p.tok).dom, Tok(p.tok).pk>> \in Owns
  /\ pend' = pend \ {p}
  /\ rst' = [rst EXCEPT ![p.slot] = "live"]
  /\ UNCHANGED <<rtok, rinst, mem, claim, age, alone, empty, vage, seen, why, born,
                 sessVars, cache, fresh, epoch, ghostVars>>

VerdictFail(p) ==
  /\ p \in pend /\ Matches(p)
  /\ pend' = pend \ {p}
  /\ StartEnding(p.slot, "nip05")
  /\ UNCHANGED <<rtok, rinst, mem, claim, age, alone, empty, vage, seen, born,
                 sessVars, cache, fresh, epoch, admitted, accN, freeN, hend, openMax, bornG>>

\* late verdict (room/session gone, slot reused, timed out): dropped
VerdictIgnored(p) ==
  /\ p \in pend /\ ~Matches(p)
  /\ pend' = pend \ {p}
  /\ UNCHANGED <<roomVars, sessVars, cache, fresh, epoch, ghostVars>>

VerifyTimeout(r) ==
  /\ rst[r] = "verifying" /\ vage[r] = VerifyTO
  /\ StartEnding(r, "nip05")
  /\ UNCHANGED <<rtok, rinst, mem, claim, age, alone, empty, vage, seen, born,
                 sessVars, envVars, admitted, accN, freeN, hend, openMax, bornG>>

----------------------------------------------------------------------------
(* Lifecycle (S-011..S-014) *)
\* a timer of an active room has reached its limit: the hub's tick ends such a room before time moves on
Due(r) ==
  /\ Active(r)
  /\ \/ age[r] = Life
     \/ alone[r] = Alone
     \/ empty[r] = Grace
     \/ rst[r] = "verifying" /\ vage[r] = VerifyTO

Tick ==
  /\ ~\E r \in Slots : Due(r)
  /\ \E r \in Slots : Occupied(r) /\
       \/ age[r] < Life
       \/ alone[r] # Off /\ alone[r] < Alone
       \/ empty[r] # Off /\ empty[r] < Grace
       \/ rst[r] = "verifying" /\ vage[r] < VerifyTO
  /\ age' = [r \in Slots |-> IF Occupied(r) THEN Min(age[r] + 1, Life) ELSE age[r]]
  /\ alone' = [r \in Slots |-> IF Occupied(r) /\ alone[r] # Off
                               THEN Min(alone[r] + 1, Alone) ELSE alone[r]]
  /\ empty' = [r \in Slots |-> IF Occupied(r) /\ empty[r] # Off
                               THEN Min(empty[r] + 1, Grace) ELSE empty[r]]
  /\ vage' = [r \in Slots |-> IF rst[r] = "verifying"
                              THEN Min(vage[r] + 1, VerifyTO) ELSE vage[r]]
  /\ UNCHANGED <<rst, rtok, rinst, mem, claim, seen, why, born, sessVars, envVars, ghostVars>>

EndLife(r) ==
  /\ Active(r) /\ age[r] = Life
  /\ StartEnding(r, "life")
  /\ UNCHANGED <<rtok, rinst, mem, claim, age, alone, empty, vage, seen, born,
                 sessVars, envVars, admitted, accN, freeN, hend, openMax, bornG>>

EndAlone(r) ==
  /\ Active(r) /\ alone[r] = Alone
  /\ StartEnding(r, "alone")
  /\ UNCHANGED <<rtok, rinst, mem, claim, age, alone, empty, vage, seen, born,
                 sessVars, envVars, admitted, accN, freeN, hend, openMax, bornG>>

EndEmpty(r) ==
  /\ Active(r) /\ empty[r] = Grace
  /\ StartEnding(r, "empty")
  /\ UNCHANGED <<rtok, rinst, mem, claim, age, alone, empty, vage, seen, born,
                 sessVars, envVars, admitted, accN, freeN, hend, openMax, bornG>>

\* a valid host-signed 30313 `open` for this room, created_at ts >= the room's creation second:
\* the hub records the newest created_at (seen); openMax is the checker's own copy
HostOpenSeen(r, ts) ==
  /\ Active(r) /\ ts >= born[r] /\ ts > seen[r]
  /\ seen' = [seen EXCEPT ![r] = ts]
  /\ openMax' = [openMax EXCEPT ![r] = Max(@, ts)]
  /\ UNCHANGED <<rst, rtok, rinst, mem, claim, age, alone, empty, vage, why, born,
                 sessVars, envVars, admitted, accN, freeN, endedI, hend, bornG>>

\* valid host-signed `ended`: created_at >= the room's creation second, not older than the newest
\* `open` seen (an equal created_at goes to ended)
HostEnded(r, ts) ==
  /\ Active(r) /\ ts >= born[r] /\ ts >= seen[r]
  /\ StartEnding(r, "host")
  /\ hend' = [hend EXCEPT ![r] = ts]
  /\ UNCHANGED <<rtok, rinst, mem, claim, age, alone, empty, vage, seen, born,
                 sessVars, envVars, admitted, accN, freeN, openMax, bornG>>

----------------------------------------------------------------------------
(* Ending (S-015, S-016, S-028) *)
CloseMember(r, s) ==
  /\ rst[r] = "ending" /\ s \in mem[r]
  /\ sst' = [sst EXCEPT ![s] = "closing"]
  /\ sreason' = [sreason EXCEPT ![s] = EndToken(why[r])]
  /\ spid' = [spid EXCEPT ![s] = NoId]
  /\ SetMem(r, mem[r] \ {s})
  /\ Release(r, s)
  /\ UNCHANGED <<rst, rtok, rinst, age, vage, seen, why, born,
                 sroom, stok, shost, envVars, ghostVars>>

TransportGone(s) ==
  /\ sst[s] = "closing"
  /\ sst' = [sst EXCEPT ![s] = "gone"]
  /\ UNCHANGED <<roomVars, sroom, stok, spid, sreason, shost, envVars, ghostVars>>

FreeSlot(r) ==
  /\ rst[r] = "ending" /\ mem[r] = {}
  /\ rst' = [rst EXCEPT ![r] = "free"]
  /\ freeN' = [freeN EXCEPT ![rinst[r]] = Min(@ + 1, 2)]
  /\ rtok' = [rtok EXCEPT ![r] = NoTok]
  /\ rinst' = [rinst EXCEPT ![r] = NoSess]
  /\ alone' = [alone EXCEPT ![r] = Off]
  /\ empty' = [empty EXCEPT ![r] = Off]
  /\ age' = [age EXCEPT ![r] = 0]
  /\ vage' = [vage EXCEPT ![r] = 0]
  /\ seen' = [seen EXCEPT ![r] = 0]
  /\ why' = [why EXCEPT ![r] = "none"]
  /\ born' = [born EXCEPT ![r] = 0]
  /\ hend' = [hend EXCEPT ![r] = 0]
  /\ openMax' = [openMax EXCEPT ![r] = 0]
  /\ bornG' = [bornG EXCEPT ![r] = 0]
  /\ UNCHANGED <<mem, claim, sessVars, envVars, admitted, accN, endedI>>

----------------------------------------------------------------------------
Next ==
  \/ \E s \in Sessions, t \in TokIds :
       \/ Create(s, t) \/ CreateRefused(s, t)
       \/ JoinTok(s, t) \/ JoinTokRefused(s, t)
       \/ ForgedRefused(s, t) \/ ExpiredRefused(s, t)
       \/ ReplayRefused(s, t) \/ CacheFullRefused(s, t)
  \/ \E s \in Sessions, q \in RoomIds, h \in Keys :
       JoinOpen(s, q, h) \/ JoinOpenRefused(s, q, h)
  \/ \E t \in TokIds : TokenStale(t) \/ Evict(t)
  \/ Second
  \/ \E s \in Sessions, i \in PIds : Claim(s, i) \/ ClaimTaken(s, i)
  \/ \E s \in Sessions : Leave(s) \/ TransportGone(s)
  \/ \E p \in pend : VerdictOk(p) \/ VerdictFail(p) \/ VerdictIgnored(p)
  \/ Tick
  \/ \E r \in Slots :
       \/ VerifyTimeout(r) \/ EndLife(r) \/ EndAlone(r) \/ EndEmpty(r)
       \/ FreeSlot(r)
       \/ \E ts \in Ts : HostOpenSeen(r, ts) \/ HostEnded(r, ts)
       \/ \E s \in Sessions : CloseMember(r, s)

Fairness ==
  /\ WF_vars(Tick)
  /\ \A r \in Slots : WF_vars(EndLife(r)) /\ WF_vars(FreeSlot(r))
  /\ \A r \in Slots, s \in Sessions : WF_vars(CloseMember(r, s))

Spec == Init /\ [][Next]_vars /\ Fairness

\* liveness runs: also the verify timeout and the alone / empty ends are taken when due
LiveSpec == Spec /\ \A r \in Slots :
              WF_vars(VerifyTimeout(r)) /\ WF_vars(EndAlone(r)) /\ WF_vars(EndEmpty(r))

SessionSym == Permutations(Sessions)   \* sessions are interchangeable (safety runs only)

----------------------------------------------------------------------------
(* Namespace authorization as the hook would compute it from session state. *)
Kinds == {"pubns", "pub", "sub"}
Authorize(s, q, i, k) ==
  LET r == sroom[s] IN
  /\ sst[s] = "member" /\ r # NoSlot /\ Active(r) /\ RoomId(r) = q
  /\ k \in {"pubns", "pub"} => (spid[s] = i /\ i # NoId)

(* Safety: invariants *)
RoomIdsUnique ==
  \A r1, r2 \in Slots : r1 # r2 /\ Occupied(r1) /\ Occupied(r2) => RoomId(r1) # RoomId(r2)

MembersCap == \A r \in Slots : Cardinality(mem[r]) <= MaxMembers

MemberConsistent ==
  /\ \A r \in Slots, s \in Sessions :
       s \in mem[r] => sst[s] = "member" /\ sroom[s] = r /\ Occupied(r)
  /\ \A s \in Sessions : sst[s] = "member" => s \in mem[sroom[s]]

FreedOnce ==
  \A i \in Sessions : freeN[i] <= 1 /\ (freeN[i] = 1 => i \in endedI)

EndedStaysEnding ==
  \A r \in Slots : Occupied(r) /\ rinst[r] \in endedI => rst[r] = "ending"

ClaimsConsistent ==
  /\ \A r \in Slots, i \in PIds :
       claim[r][i] # NoSess => claim[r][i] \in mem[r] /\ spid[claim[r][i]] = i
  /\ \A s \in Sessions :
       spid[s] # NoId => sst[s] = "member" /\ claim[sroom[s]][spid[s]] = s

VerifyingOnlyCreator ==
  \A r \in Slots : rst[r] = "verifying" =>
    \A s \in mem[r] : stok[s] # NoTok /\ Tok(stok[s]).pk = Host(r)

\* every verifying room has its own request outstanding at the resolver
VerifyingHasRequest ==
  \A r \in Slots : rst[r] = "verifying" =>
    [slot |-> r, inst |-> rinst[r], tok |-> rtok[r]] \in pend

LiveCreatorVerified ==
  \A r \in Slots : rst[r] = "live" => <<Dom(r), Host(r)>> \in Owns

HostQueryIsCreator ==
  \A r \in Slots : Occupied(r) => Tok(rtok[r]).host = Host(r)

AuthRoomTokens ==
  /\ \A r \in Slots : Occupied(r) /\ Mode(r) = "auth" =>
       \A s \in mem[r] : stok[s] # NoTok
  /\ \A s \in Sessions : stok[s] # NoTok => stok[s] \in admitted

TokenOnce == \A t \in TokIds : accN[t] <= 1

\* the replay cache holds only ids of admitted tokens (a refused token is not spent, S-048)
CacheVerified == cache \subseteq admitted /\ Cardinality(cache) <= CacheCap

\* an admitted token stays in the cache while it can still be fresh (S-019)
CacheHoldsVerified == \A t \in admitted : fresh[t] => t \in cache

MembersHostMatch == \A r \in Slots : \A s \in mem[r] : shost[s] = Host(r)

OnePerHostAndDomain ==
  \A r1, r2 \in Slots : r1 # r2 /\ Active(r1) /\ Active(r2) =>
    Host(r1) # Host(r2) /\ Dom(r1) # Dom(r2)

TimerShape ==
  \A r \in Slots : Occupied(r) =>
    /\ (alone[r] # Off) <=> Cardinality(mem[r]) = 1
    /\ (empty[r] # Off) <=> Cardinality(mem[r]) = 0

\* a host end came from an `ended` created at or after the room's creation second and
\* not older than the newest `open` ever delivered for this room instance
HostEndValid ==
  \A r \in Slots : rst[r] = "ending" /\ why[r] = "host" =>
    hend[r] >= bornG[r] /\ hend[r] >= openMax[r]

ClosingHasReason ==
  \A s \in Sessions : sst[s] = "closing" => sreason[s] # ""

Confined ==
  \A s \in Sessions, q \in RoomIds, i \in PIds, k \in Kinds :
    Authorize(s, q, i, k) =>
      LET r == SlotOf(q) IN
      /\ r # NoSlot /\ s \in mem[r] /\ Active(r)
      /\ k \in {"pubns", "pub"} => claim[r][i] = s

\* while verifying, the verify clock runs with the room's age (S-008)
VerifyClock ==
  \A r \in Slots : rst[r] = "verifying" => vage[r] = Min(age[r], VerifyTO)

ActiveHasNoReason == \A r \in Slots : Active(r) => why[r] = "none"

(* Safety: action properties *)
NoJoinIntoEnding ==
  [][\A s \in Sessions :
       sst[s] = "idle" /\ sst'[s] = "member" =>
         sroom'[s] # NoSlot /\
         \/ rst[sroom'[s]] \in {"verifying", "live"}
         \/ rst[sroom'[s]] = "free" /\ rinst'[sroom'[s]] = s]_vars  \* its own create

\* a room enters ending only for a reason whose condition holds (S-008, S-011..S-014)
EndJustified ==
  [][\A r \in Slots :
       Active(r) /\ rst'[r] = "ending" =>
         /\ rinst'[r] = rinst[r]
         /\ CASE why'[r] = "life"  -> age[r] = Life
              [] why'[r] = "alone" -> alone[r] = Alone /\ Cardinality(mem[r]) = 1
              [] why'[r] = "empty" -> empty[r] = Grace /\ mem[r] = {}
              [] why'[r] = "nip05" -> rst[r] = "verifying" /\
                                     (vage[r] = VerifyTO \/ \E p \in pend \ pend' : p.slot = r /\ p.inst = rinst[r])
              [] why'[r] = "host"  -> hend'[r] >= bornG[r] /\ hend'[r] >= openMax[r]
              [] OTHER -> FALSE]_vars

EndReasonStable ==
  [][\A r \in Slots : rst[r] = "ending" /\ rst'[r] = "ending" => why'[r] = why[r]]_vars

\* the hub closes a member only because its room ends (with the table's token) or its id is taken
CloseJustified ==
  [][\A s \in Sessions :
       sst[s] = "member" /\ sst'[s] = "closing" =>
         \/ sreason'[s] = "id-taken"
         \/ /\ rst[sroom[s]] = "ending"
            /\ sreason'[s] = IF why[sroom[s]] = "nip05" THEN "nip05-unverified" ELSE "room-ended"]_vars

\* sessions are one-shot: once refused/closed they never come back
SessionsOneShot ==
  [][\A s \in Sessions : sst[s] \in {"closing", "gone"} => sst'[s] \in {"closing", "gone"}]_vars

\* a refused session spends no token: the replay cache only changes on admission or eviction (S-048)
RefusalSpendsNothing ==
  [][\A s \in Sessions : sst[s] = "idle" /\ sst'[s] = "gone" => cache' = cache]_vars

\* timers only move forward unless the membership (or the room instance) changes
TimersMonotone ==
  [][\A r \in Slots :
       Occupied(r) /\ rinst'[r] = rinst[r] /\ mem'[r] = mem[r] =>
         alone'[r] >= alone[r] /\ empty'[r] >= empty[r]]_vars

\* when a room's clock ticks, every running timer of that room ticks with it
ClocksTickTogether ==
  [][\A r \in Slots :
       Occupied(r) /\ rinst'[r] = rinst[r] /\ mem'[r] = mem[r] /\ age'[r] = age[r] + 1 =>
         /\ (alone[r] # Off /\ alone[r] < Alone) => alone'[r] = alone[r] + 1
         /\ (empty[r] # Off /\ empty[r] < Grace) => empty'[r] = empty[r] + 1]_vars

\* per room instance the clocks, the creation second and the newest host timestamp never go back
ClocksMonotone ==
  [][\A r \in Slots :
       Occupied(r) /\ rinst'[r] = rinst[r] =>
         /\ age'[r] >= age[r] /\ vage'[r] >= vage[r] /\ seen'[r] >= seen[r]
         /\ born'[r] = born[r]]_vars

FreshMonotone == [][\A t \in TokIds : fresh'[t] => fresh[t]]_vars

\* a due timer end is taken before the room's clock moves on (S-012..S-014)
\* (its own conditions, independent of Due: no room clock moves while a limit is reached)
TimeWaitsForDueEnds ==
  [][\A r \in Slots :
       /\ Active(r) /\ rinst'[r] = rinst[r] /\ mem'[r] = mem[r]
       /\ \/ age[r] = Life
          \/ alone[r] = Alone
          \/ empty[r] = Grace
          \/ rst[r] = "verifying" /\ vage[r] = VerifyTO
       => /\ age'[r] = age[r] /\ alone'[r] = alone[r]
          /\ empty'[r] = empty[r] /\ vage'[r] = vage[r]]_vars

(* Liveness *)
LifeEnds == \A r \in Slots : (Active(r) /\ age[r] = Life) ~> ~Active(r)
AloneEnds == \A r \in Slots : (Active(r) /\ alone[r] = Alone) ~> (~Active(r) \/ alone[r] # Alone)
EmptyEnds == \A r \in Slots : (Active(r) /\ empty[r] = Grace) ~> (~Active(r) \/ empty[r] # Grace)
EndedMembersClosed ==
  \A s \in Sessions :
    (sst[s] = "member" /\ rst[sroom[s]] = "ending") ~> sst[s] \in {"closing", "gone"}
EndingFreed == \A r \in Slots : rst[r] = "ending" ~> rst[r] = "free"
VerifyResolves == \A r \in Slots : rst[r] = "verifying" ~> rst[r] # "verifying"
\* every clock value below its limit is eventually left (or the room stops being active)
TimeAdvances ==
  \A r \in Slots :
    /\ \A k \in 0..(Life - 1) : (Active(r) /\ age[r] = k) ~> (age[r] # k \/ ~Active(r))
    /\ \A k \in 0..(Alone - 1) : (Active(r) /\ alone[r] = k) ~> (alone[r] # k \/ ~Active(r))
    /\ \A k \in 0..(Grace - 1) : (Active(r) /\ empty[r] = k) ~> (empty[r] # k \/ ~Active(r))

(* Extra tokens for the key/domain limit (operator substitution in MoqtChatRooms_limit.cfg). *)
AllToksQ == {"tA1", "tA2", "tB", "tJ", "tXA", "tXB", "tP", "tH", "tQ", "tR"}
TokQ(t) == CASE t = "tQ" -> T("p1", "C", "p1", TRUE, "open", "d1")   \* p1 second room on d1
             [] t = "tR" -> T("pX", "C", "pX", TRUE, "open", "d1")   \* pX squats p1's domain
             [] OTHER -> T("p1", "A", "p1", TRUE, "open", "d1")      \* only for TokIds \subseteq {"tA1", "tQ", "tR"}
=============================================================================
