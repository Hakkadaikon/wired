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
          Expiry,        \* TRUE: tokens may go stale and leave the cache
          Skew,          \* the hub records an `open` created_at at most Skew seconds ahead of now
          Gone           \* ticks an ended room id stays blocked from re-creation (CHATROOM_GONE_MS)

ASSUME /\ MaxRooms \in Nat \ {0} /\ MaxMembers \in Nat \ {0} /\ CacheCap \in Nat \ {0}
       /\ Life \in Nat \ {0} /\ Alone \in Nat \ {0} /\ Grace \in Nat \ {0} /\ VerifyTO \in Nat \ {0}
       /\ TsMax \in Nat /\ Skew \in Nat /\ Expiry \in BOOLEAN /\ Sessions # {}
       /\ Gone \in Nat \ {0}

NoSess == "nos"
NoTok  == "notok"
NoSlot == 0
NoId   == 0
Off    == -1
NoRoom == "none"

Slots    == 1..MaxRooms
PIds     == 1..MaxMembers
GoneCap  == 2 * MaxRooms   \* room.h CHATROOM_GONE_N: the recently-ended ring
GSlots   == 1..GoneCap
Ts       == 0..TsMax
Keys     == {"p1", "p2", "pX"}
RoomIds  == {"A", "B", "C"}
Owns     == {<<"d1", "p1">>, <<"d2", "p2">>}   \* nostr.json truth
RoomStates == {"free", "verifying", "live", "ending"}
EndWhy   == {"none", "host", "life", "alone", "empty", "nip05"}
Reasons  == {"", "unauthorized", "expired-auth", "server-busy", "no-room-slots", "no-such-room",
             "room-full", "id-taken", "replaced", "room-ended", "nip05-unverified"}
\* refusal kinds at SETUP (the model keeps the kind; WireToken maps it to the close table)
Kinds    == {"none", "forged", "expired", "replay", "busy", "slots", "create-host",
             "nosuch", "host", "auth", "full", "gone"}
WireToken(k) ==
  CASE k = "forged" -> "unauthorized"   [] k = "expired" -> "expired-auth"
    [] k = "replay" -> "unauthorized"   [] k = "busy" -> "server-busy"
    [] k = "slots" -> "no-room-slots"   [] k = "create-host" -> "unauthorized"
    [] k = "nosuch" -> "no-such-room"   [] k = "host" -> "unauthorized"
    [] k = "auth" -> "unauthorized"     [] k = "full" -> "room-full"
    [] k = "gone" -> "room-ended"
    [] OTHER -> ""

(* A token = one signed NIP-98 event: signer, the room/host in its u, whether
   it carries the wired-room create tag, the mode and the nip05 domain. *)
T(pk, room, host, create, mode, dom) ==
  [pk |-> pk, room |-> room, host |-> host, create |-> create, mode |-> mode, dom |-> dom]
AllToks == {"tA1", "tA2", "tB", "tB2", "tJ", "tXA", "tXB", "tP", "tH", "tC"}
NoRec   == T("nopk", "noroom", "nohost", FALSE, "open", "nodom")   \* the record of NoTok (never a room's token)
Tok(t) ==
  CASE t = "tA1" -> T("p1", "A", "p1", TRUE,  "open", "d1")  \* p1 creates A
    [] t = "tA2" -> T("p1", "A", "p1", TRUE,  "open", "d1")  \* p1 re-signs (reconnect / re-create)
    [] t = "tB"  -> T("p2", "B", "p2", TRUE,  "auth", "d2")  \* p2 creates auth B
    [] t = "tB2" -> T("p2", "B", "p2", TRUE,  "auth", "d2")  \* p2 reconnects to its auth B (same key)
    [] t = "tJ"  -> T("p1", "B", "p2", FALSE, "open", "d1")  \* p1 joins B
    [] t = "tXA" -> T("pX", "A", "pX", TRUE,  "open", "d1")  \* pX re-creates A, claims d1
    [] t = "tXB" -> T("pX", "B", "p2", FALSE, "open", "d1")  \* pX joins auth B
    [] t = "tP"  -> T("p1", "C", "p1", TRUE,  "open", "d2")  \* p1 second room, claims d2
    [] t = "tH"  -> T("pX", "C", "p1", TRUE,  "open", "d2")  \* pX creates C for host p1
    [] t = "tC"  -> T("p2", "C", "p2", TRUE,  "open", "d2")  \* p2 creates C (verified: a third live room id)
    [] OTHER     -> NoRec

ASSUME TokIds \subseteq AllToks

VARIABLES
  rst, rtok, rinst, mem, claim, age, alone, empty, vage, seen, why, born, \* room table
  gid, gage, gnext,                                                        \* recently-ended ids
  sst, sroom, stok, spid, sreason, shost, sreq,                            \* sessions
  cache, fresh, pend, epoch,                                               \* tokens / resolver / clock
  admitted, accN, freeN, endedI, hend, openMax, bornG, lastEnd, evicted    \* ghosts

roomVars == <<rst, rtok, rinst, mem, claim, age, alone, empty, vage, seen, why, born, gid, gage, gnext>>
goneVars == <<gid, gage, gnext, lastEnd, evicted>>
sessVars == <<sst, sroom, stok, spid, sreason, shost, sreq>>
envVars  == <<cache, fresh, pend, epoch>>
ghostVars == <<admitted, accN, freeN, endedI, hend, openMax, bornG, lastEnd, evicted>>
vars == <<roomVars, sessVars, envVars, ghostVars>>

Req == [slot : Slots, inst : Sessions, tok : AllToks]
\* what a session asked for (checker's record): its refusal kind, the token it presented, the
\* ?room=&host= path, and the participant id it last asked to claim
Req0  == [k : Kinds, t : AllToks \cup {NoTok}, q : RoomIds \cup {"noroom"}, h : Keys \cup {"nohost"},
          i : PIds \cup {NoId}]
NoReq == [k |-> "none", t |-> NoTok, q |-> "noroom", h |-> "nohost", i |-> NoId]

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
  /\ gid \in [GSlots -> RoomIds \cup {NoRoom}]
  /\ gage \in [GSlots -> 0..Gone]
  /\ gnext \in GSlots
  /\ sst \in [Sessions -> {"idle", "member", "closing", "gone"}]
  /\ sroom \in [Sessions -> Slots \cup {NoSlot}]
  /\ stok \in [Sessions -> AllToks \cup {NoTok}]
  /\ spid \in [Sessions -> PIds \cup {NoId}]
  /\ sreason \in [Sessions -> Reasons]
  /\ shost \in [Sessions -> Keys \cup {"nohost"}]
  /\ sreq \in [Sessions -> Req0]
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
  /\ lastEnd \in [RoomIds -> {Off} \cup 0..Gone]
  /\ evicted \subseteq RoomIds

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
  /\ gid = [j \in GSlots |-> NoRoom]
  /\ gage = [j \in GSlots |-> 0]
  /\ gnext = 1
  /\ sst = [s \in Sessions |-> "idle"]
  /\ sroom = [s \in Sessions |-> NoSlot]
  /\ stok = [s \in Sessions |-> NoTok]
  /\ spid = [s \in Sessions |-> NoId]
  /\ sreason = [s \in Sessions |-> ""]
  /\ shost = [s \in Sessions |-> "nohost"]
  /\ sreq = [s \in Sessions |-> NoReq]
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
  /\ lastEnd = [q \in RoomIds |-> Off]
  /\ evicted = {}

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

(* Recently ended ids (room_life.c chatroom_note_gone / chatroom_recently_gone) *)
Young(j) == gid[j] # NoRoom /\ gage[j] < Gone
Recently(q) == \E j \in GSlots : gid[j] = q /\ Young(j)
\* only a room that reached live leaves an entry (a NIP-05 failure or a verifying room's own end does
\* not); it goes to the ring cursor and overwrites the oldest entry, young or not (accepted, S-056)
NoteGone(r) ==
  IF rst[r] = "live"
  THEN /\ gid' = [gid EXCEPT ![gnext] = RoomId(r)]
       /\ gage' = [gage EXCEPT ![gnext] = 0]
       /\ gnext' = (gnext % GoneCap) + 1
  ELSE UNCHANGED <<gid, gage, gnext>>

IsCreate(t) == Tok(t).create /\ SlotOf(Tok(t).room) = NoSlot
CreateAllowed(t) ==
  /\ ~Recently(Tok(t).room)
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
Refuse(s, k, t, q, h) ==
  /\ sst' = [sst EXCEPT ![s] = "gone"]
  /\ sreason' = [sreason EXCEPT ![s] = WireToken(k)]
  /\ sreq' = [sreq EXCEPT ![s] = [k |-> k, t |-> t, q |-> q, h |-> h, i |-> NoId]]
  /\ UNCHANGED <<sroom, stok, spid, shost>>

\* the server's rules (room_rules.c chatroom_decide / chatroom_join_rule): a room that is not there
\* (an ending room is already gone from the server's table) is room-ended while its id is recently
\* ended, else no-such-room; then host, state, auth, seat
JoinKind(q, h, pk, authed) ==
  LET r == SlotOf(q) IN
  IF r = NoSlot \/ rst[r] = "ending" THEN IF Recently(q) THEN "gone" ELSE "nosuch"
  ELSE IF Host(r) # h THEN "host"
  ELSE IF rst[r] = "live"
       THEN IF Mode(r) = "auth" /\ ~authed THEN "auth"
            ELSE IF Cardinality(mem[r]) >= MaxMembers THEN "full" ELSE "none"
  ELSE IF rst[r] = "verifying" /\ authed /\ pk = Host(r)
       THEN IF Cardinality(mem[r]) >= MaxMembers THEN "full" ELSE "none"
  ELSE "nosuch"

StartEnding(r, w) ==
  /\ rst' = [rst EXCEPT ![r] = "ending"]
  /\ why' = [why EXCEPT ![r] = w]
  /\ endedI' = endedI \cup {rinst[r]}
  /\ NoteGone(r)
  \* checker's own records: ticks since the id's last end as a live room, and the ids whose
  \* still-young entry this end overwrites (the accepted residual, S-056)
  /\ lastEnd' = IF rst[r] = "live" THEN [lastEnd EXCEPT ![RoomId(r)] = 0] ELSE lastEnd
  \* evicted = ids whose entry from their last live end is gone; only a new live end (a fresh entry, and
  \* a fresh lastEnd) takes an id out, a verifying room's end touches neither the table nor lastEnd
  /\ evicted' = IF rst[r] = "live"
                THEN (IF gid[gnext] # NoRoom /\ gage[gnext] < Gone THEN evicted \cup {gid[gnext]} ELSE evicted)
                     \ {RoomId(r)}
                ELSE evicted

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
  /\ UNCHANGED <<goneVars, spid, sreason, sreq, fresh, epoch, freeN, endedI>>

\* S-002, S-024, S-042, S-048, S-055: create refused (recently ended / no slot / key or domain busy /
\* host != signer); token not spent
CreateRefused(s, t) ==
  /\ sst[s] = "idle" /\ TokenOk(t) /\ IsCreate(t) /\ ~CreateAllowed(t)
  \* room_rules.c order: recently ended first, then the creator check, then capacity
  /\ Refuse(s, IF Recently(Tok(t).room) THEN "gone"
              ELSE IF Tok(t).host # Tok(t).pk THEN "create-host" ELSE "slots", t, Tok(t).room, Tok(t).host)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

\* S-035, S-036, S-005: join with an accepted token (incl. creator reconnect)
JoinTok(s, t) ==
  /\ sst[s] = "idle" /\ TokenOk(t) /\ ~IsCreate(t) /\ JoinOk(t)
  /\ LET r == SlotOf(Tok(t).room) IN
     /\ SetMem(r, mem[r] \cup {s})
     /\ Admit(s, r, t, Tok(t).host)
  /\ Accept(t)
  /\ UNCHANGED <<goneVars, rst, rtok, rinst, claim, age, vage, seen, why, born, spid, sreason, sreq,
                 fresh, pend, epoch, freeN, endedI, hend, openMax, bornG>>

\* S-003, S-007, S-017, S-020, S-029, S-048: join with a token refused by the room rules; token not spent
JoinTokRefused(s, t) ==
  /\ sst[s] = "idle" /\ TokenOk(t) /\ ~IsCreate(t) /\ ~JoinOk(t)
  /\ Refuse(s, JoinKind(Tok(t).room, Tok(t).host, Tok(t).pk, TRUE), t, Tok(t).room, Tok(t).host)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

\* open join without a token: path ?room=q&host=h chosen freely by the client
JoinOpen(s, q, h) ==
  LET r == SlotOf(q) IN
  /\ sst[s] = "idle" /\ r # NoSlot /\ Host(r) = h /\ CanJoin(r, "anon", FALSE)
  /\ SetMem(r, mem[r] \cup {s})
  /\ Admit(s, r, NoTok, h)
  /\ UNCHANGED <<goneVars, rst, rtok, rinst, claim, age, vage, seen, why, born, spid, sreason, sreq,
                 envVars, ghostVars>>

\* S-005, S-007, S-017, S-020, S-029 without a token
JoinOpenRefused(s, q, h) ==
  LET r == SlotOf(q) IN
  /\ sst[s] = "idle"
  /\ ~(r # NoSlot /\ Host(r) = h /\ CanJoin(r, "anon", FALSE))
  /\ Refuse(s, JoinKind(q, h, "anon", FALSE), NoTok, q, h)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

\* S-018: forged / malformed / wrong u / wrong method -> refuse, cache untouched
\* (S-037 fail-closed is a property of the stateless checker, outside this model)
ForgedRefused(s, t) ==
  /\ sst[s] = "idle"
  /\ Refuse(s, "forged", t, Tok(t).room, Tok(t).host)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

\* S-018: genuine but outside the created_at window
ExpiredRefused(s, t) ==
  /\ sst[s] = "idle" /\ ~fresh[t]
  /\ Refuse(s, "expired", t, Tok(t).room, Tok(t).host)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

\* S-019: replayed id
ReplayRefused(s, t) ==
  /\ sst[s] = "idle" /\ fresh[t] /\ t \in cache
  /\ Refuse(s, "replay", t, Tok(t).room, Tok(t).host)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

\* S-019: cache full -> refuse (server-busy), never evict a live entry
CacheFullRefused(s, t) ==
  /\ sst[s] = "idle" /\ fresh[t] /\ t \notin cache /\ Cardinality(cache) >= CacheCap
  /\ Refuse(s, "busy", t, Tok(t).room, Tok(t).host)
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
  /\ UNCHANGED <<goneVars, rst, rtok, rinst, mem, age, alone, empty, vage, seen, why, born,
                 sst, sroom, stok, sreason, shost, sreq, envVars, ghostVars>>

\* room_hooks.c chatroom_same_key: only an auth room ties an id to a key, and both must be keyed
SameKey(r, a, b) ==
  /\ Mode(r) = "auth" /\ stok[a] # NoTok /\ stok[b] # NoTok
  /\ Tok(stok[a]).pk = Tok(stok[b]).pk

\* id held by another session with another key (or any open room) -> the claimant is closed id-taken
ClaimTaken(s, i) ==
  LET r == sroom[s] IN
  /\ sst[s] = "member" /\ Active(r) /\ spid[s] = NoId
  /\ claim[r][i] \notin {NoSess, s}
  /\ ~SameKey(r, claim[r][i], s)
  /\ sst' = [sst EXCEPT ![s] = "closing"]
  /\ sreason' = [sreason EXCEPT ![s] = "id-taken"]
  /\ sreq' = [sreq EXCEPT ![s].i = i]
  /\ SetMem(r, mem[r] \ {s})
  /\ UNCHANGED <<goneVars, rst, rtok, rinst, claim, age, vage, seen, why, born,
                 sroom, stok, spid, shost, envVars, ghostVars>>

\* S-054: in an auth room the same key takes the id over: the old holder is closed "replaced"
\* and detached, the new session holds the id (room_hooks.c chatroom_free_for)
Replace(s, i) ==
  LET r == sroom[s]
      h == claim[r][i] IN
  /\ sst[s] = "member" /\ Active(r) /\ spid[s] = NoId
  /\ h \notin {NoSess, s}
  /\ SameKey(r, h, s)
  /\ sst' = [sst EXCEPT ![h] = "closing"]
  /\ sreason' = [sreason EXCEPT ![h] = "replaced"]
  /\ spid' = [spid EXCEPT ![h] = NoId, ![s] = i]
  /\ claim' = [claim EXCEPT ![r][i] = s]
  /\ SetMem(r, mem[r] \ {h})
  /\ UNCHANGED <<goneVars, rst, rtok, rinst, age, vage, seen, why, born,
                 stok, sroom, shost, sreq, envVars, ghostVars>>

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
  /\ UNCHANGED <<goneVars, rst, rtok, rinst, age, vage, seen, why, born,
                 sroom, stok, sreason, shost, sreq, envVars, ghostVars>>

----------------------------------------------------------------------------
(* NIP-05 verdict (S-008..S-010, S-044, S-045). The resolver answers each
   request at most once; ok only when nostr.json really maps the pair. *)
Matches(p) == rst[p.slot] = "verifying" /\ rinst[p.slot] = p.inst

VerdictOk(p) ==
  /\ p \in pend /\ Matches(p) /\ <<Tok(p.tok).dom, Tok(p.tok).pk>> \in Owns
  /\ pend' = pend \ {p}
  /\ rst' = [rst EXCEPT ![p.slot] = "live"]
  /\ UNCHANGED <<goneVars, rtok, rinst, mem, claim, age, alone, empty, vage, seen, why, born,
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
  /\ \/ \E r \in Slots : Occupied(r) /\
          \/ age[r] < Life
          \/ alone[r] # Off /\ alone[r] < Alone
          \/ empty[r] # Off /\ empty[r] < Grace
          \/ rst[r] = "verifying" /\ vage[r] < VerifyTO
     \/ \E j \in GSlots : Young(j)   \* an ended id is still blocked: its clock runs
  /\ age' = [r \in Slots |-> IF Occupied(r) THEN Min(age[r] + 1, Life) ELSE age[r]]
  /\ alone' = [r \in Slots |-> IF Occupied(r) /\ alone[r] # Off
                               THEN Min(alone[r] + 1, Alone) ELSE alone[r]]
  /\ empty' = [r \in Slots |-> IF Occupied(r) /\ empty[r] # Off
                               THEN Min(empty[r] + 1, Grace) ELSE empty[r]]
  /\ vage' = [r \in Slots |-> IF rst[r] = "verifying"
                              THEN Min(vage[r] + 1, VerifyTO) ELSE vage[r]]
  /\ gage' = [j \in GSlots |-> IF gid[j] # NoRoom THEN Min(gage[j] + 1, Gone) ELSE gage[j]]
  /\ lastEnd' = [q \in RoomIds |-> IF lastEnd[q] # Off THEN Min(lastEnd[q] + 1, Gone) ELSE Off]
  /\ evicted' = {q \in evicted : lastEnd[q] + 1 < Gone}
  /\ UNCHANGED <<rst, rtok, rinst, mem, claim, seen, why, born, gid, gnext, sessVars, envVars,
                 admitted, accN, freeN, endedI, hend, openMax, bornG>>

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

\* a valid host-signed 30313 `open` for this room, created_at ts >= the room's creation second and
\* at most Skew seconds ahead of now (room_life.c chatroom_host_news, CHATROOM_HOST_SKEW_S: a later one
\* is ignored; an accepted open is recorded as its created_at, no clamp): the hub records the newest
\* created_at (seen); openMax is the checker's own copy
HostOpenSeen(r, ts) ==
  /\ Active(r) /\ ts >= born[r] /\ ts > seen[r]
  /\ ts <= epoch + Skew   \* open: not beyond now + skew
  /\ seen' = [seen EXCEPT ![r] = ts]
  /\ openMax' = [openMax EXCEPT ![r] = Max(@, ts)]
  /\ UNCHANGED <<goneVars, rst, rtok, rinst, mem, claim, age, alone, empty, vage, why, born,
                 sessVars, envVars, admitted, accN, freeN, endedI, hend, bornG>>

\* valid host-signed `ended`: created_at >= the room's creation second, not older than the newest
\* `open` seen (an equal created_at goes to ended), at most Skew seconds ahead of now
HostEnded(r, ts) ==
  /\ Active(r) /\ ts >= born[r] /\ ts >= seen[r]
  /\ ts <= epoch + Skew   \* ended: not beyond now + skew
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
  /\ UNCHANGED <<goneVars, rst, rtok, rinst, age, vage, seen, why, born,
                 sroom, stok, shost, sreq, envVars, ghostVars>>

TransportGone(s) ==
  /\ sst[s] = "closing"
  /\ sst' = [sst EXCEPT ![s] = "gone"]
  /\ UNCHANGED <<roomVars, sroom, stok, spid, sreason, shost, sreq, envVars, ghostVars>>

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
  /\ UNCHANGED <<goneVars, mem, claim, sessVars, envVars, admitted, accN, endedI>>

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
  \/ \E s \in Sessions, i \in PIds : Claim(s, i) \/ ClaimTaken(s, i) \/ Replace(s, i)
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
LiveSpec == /\ Spec
            /\ \A r \in Slots :
                 WF_vars(VerifyTimeout(r)) /\ WF_vars(EndAlone(r)) /\ WF_vars(EndEmpty(r))
            /\ \A s \in Sessions : WF_vars(TransportGone(s))   \* the transport eventually finishes a close
            \* the resolver eventually answers every request it was given (nip05d always replies)
            /\ \A p \in [slot : Slots, inst : Sessions, tok : TokIds] :
                 WF_vars(VerdictOk(p) \/ VerdictFail(p) \/ VerdictIgnored(p))

\* state CONSTRAINT used only by the S-056 residual cfgs (_ring, _ringstrong): no SETUP refusals and no id
\* claims, so four one-shot sessions reach "three verified rooms end, then the first id is re-created"
RingScenario == \A s \in Sessions : (sst[s] = "gone" => sreq[s].k = "none") /\ spid[s] = NoId

SessionSym == Permutations(Sessions)   \* sessions are interchangeable (safety runs only)

----------------------------------------------------------------------------
(* S-023 / S-039 namespace authorization is outside this model: no action publishes or
   subscribes. The facts the hooks read (a session's current membership of a verifying/live
   room, its claimed id) are what MemberConsistent and ClaimsConsistent check; the hook
   decision itself is tested in P3/P6 (room_hooks.c). *)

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
\* not older than the newest `open` ever delivered for this room instance, and not dated beyond
\* now + Skew (an `ended` from further in the future never ends a room)
HostEndValid ==
  \A r \in Slots : rst[r] = "ending" /\ why[r] = "host" =>
    hend[r] >= bornG[r] /\ hend[r] >= openMax[r] /\ hend[r] <= epoch + Skew

\* no recorded `open` is dated beyond now + Skew (a far-future open is ignored, not recorded)
OpenInRange == \A r \in Slots : openMax[r] <= epoch + Skew

\* (S-011, positive side) an active room acts on every host event dated from its creation second to
\* now + Skew that is newer than the newest recorded open (an `ended` also when equal); stated over the
\* checker's copies bornG / openMax, so a guard that drops such an event is caught
HostNewsHonoured ==
  \A r \in Slots, ts \in Ts :
    Active(r) /\ ts >= bornG[r] /\ ts <= epoch + Skew =>
      /\ (ts > openMax[r] => ENABLED HostOpenSeen(r, ts))
      /\ (ts >= openMax[r] => ENABLED HostEnded(r, ts))

ClosingHasReason ==
  \A s \in Sessions : sst[s] = "closing" => sreason[s] # ""

\* while verifying, the verify clock runs with the room's age (S-008)
VerifyClock ==
  \A r \in Slots : rst[r] = "verifying" => vage[r] = Min(age[r], VerifyTO)

ActiveHasNoReason == \A r \in Slots : Active(r) => why[r] = "none"

\* (R10, S-055) no verifying/live room has an id that ended as a live room less than Gone ticks ago,
\* unless that id's entry was overwritten while still young (S-056, accepted residual, server.md 5.2)
NoEarlyRecreate == \A r \in Slots : Active(r) => lastEnd[RoomId(r)] \in {Off, Gone} \/ RoomId(r) \in evicted
\* the strong form without the residual: holds in every cfg but MoqtChatRooms_ring.cfg, which shows it
\* fails only through an eviction
NoEarlyRecreateStrong == \A r \in Slots : Active(r) => lastEnd[RoomId(r)] \in {Off, Gone}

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
              [] why'[r] = "host"  -> hend'[r] >= bornG[r] /\ hend'[r] >= openMax[r] /\ hend'[r] <= epoch + Skew
              [] OTHER -> FALSE]_vars

\* (R10) a room end records its id as recently ended, except a NIP-05 failure, which leaves the table alone
GoneRecorded ==
  [][\A r \in Slots :
       Active(r) /\ rst'[r] = "ending" =>
         IF rst[r] # "live" THEN gid' = gid /\ gage' = gage /\ gnext' = gnext
         ELSE \* the entry at the cursor, the cursor one further round the ring, nothing else
              /\ gid'[gnext] = RoomId(r) /\ gage'[gnext] = 0
              /\ \A j \in GSlots \ {gnext} : gid'[j] = gid[j] /\ gage'[j] = gage[j]
              /\ gnext' = IF gnext = GoneCap THEN 1 ELSE gnext + 1]_vars

\* (R10) the table changes only when a room ends (one entry is written) or when time passes (every
\* entry ages by one tick, the cursor stays); no other step touches it
GoneTableFrame ==
  [][\/ gid' = gid /\ gage' = gage /\ gnext' = gnext
     \/ /\ \E r \in Slots : Active(r) /\ rst'[r] = "ending"
        /\ \E j \in GSlots : \A k \in GSlots \ {j} : gid'[k] = gid[k] /\ gage'[k] = gage[k]
     \/ /\ gid' = gid /\ gnext' = gnext
        /\ gage' = [j \in GSlots |-> IF gid[j] # NoRoom THEN Min(gage[j] + 1, Gone) ELSE gage[j]]]_vars

\* (S-056) the ring evicts oldest-first: an end overwrites a still-young entry only when every entry is young
RingEvictsOnlyWhenFull ==
  [][(\E q \in RoomIds : q \in evicted' /\ q \notin evicted) =>
       \A j \in GSlots : gid[j] # NoRoom /\ gage[j] < Gone]_vars

EndReasonStable ==
  [][\A r \in Slots : rst[r] = "ending" /\ rst'[r] = "ending" => why'[r] = why[r]]_vars

\* the hub closes a member only because its room ends (with the table's token) or its id is taken
\* (S-021, S-054) id-taken only when another session holds the asked id and (open room or another
\* key); replaced only when a newer session of the same key in an auth room takes the id over
CloseJustified ==
  [][\A s \in Sessions :
       sst[s] = "member" /\ sst'[s] = "closing" =>
         LET r == sroom[s] IN
         \/ /\ sreason'[s] = "id-taken"
            /\ LET i == sreq'[s].i IN
               /\ i # NoId /\ claim[r][i] \notin {NoSess, s}
               /\ \/ Mode(r) = "open"
                  \/ stok[s] = NoTok \/ stok[claim[r][i]] = NoTok
                  \/ Tok(stok[s]).pk # Tok(stok[claim[r][i]]).pk
         \/ /\ sreason'[s] = "replaced"
            /\ spid[s] # NoId
            /\ \E n \in Sessions \ {s} :
                 /\ claim'[r][spid[s]] = n /\ Mode(r) = "auth"
                 /\ stok[n] # NoTok /\ stok[s] # NoTok /\ Tok(stok[n]).pk = Tok(stok[s]).pk
         \/ /\ rst[r] = "ending"
            /\ sreason'[s] = IF why[r] = "nip05" THEN "nip05-unverified" ELSE "room-ended"]_vars

\* (R2) every SETUP refusal records a kind whose condition held, and the close token of that kind
RefusalJustified ==
  [][\A s \in Sessions :
       sst[s] = "idle" /\ sst'[s] = "gone" =>
         LET k == sreq'[s].k
             t == sreq'[s].t
             q == sreq'[s].q
             h == sreq'[s].h
             \* the slot holding room q, written out here independently of SlotOf
             r == IF \E x \in Slots : rst[x] # "free" /\ Tok(rtok[x]).room = q
                  THEN CHOOSE x \in Slots : rst[x] # "free" /\ Tok(rtok[x]).room = q ELSE NoSlot
             pk == IF t = NoTok THEN "anon" ELSE Tok(t).pk
             spendable == t # NoTok /\ fresh[t] /\ t \notin cache /\ Cardinality(cache) < CacheCap
             blocked == \E j \in GSlots : gid[j] = q /\ gage[j] < Gone
             gone == r = NoSlot \/ rst[r] = "ending" IN
         \* the close table (wire.md), written out here independently of WireToken
         /\ sreason'[s] = (CASE k \in {"forged", "replay", "create-host", "host", "auth"} -> "unauthorized"
                              [] k = "expired" -> "expired-auth" [] k = "busy" -> "server-busy"
                              [] k = "slots" -> "no-room-slots" [] k = "nosuch" -> "no-such-room"
                              [] k = "full" -> "room-full" [] k = "gone" -> "room-ended"
                              [] OTHER -> "?")
         /\ CASE k = "forged"  -> t # NoTok
              [] k = "expired" -> t # NoTok /\ ~fresh[t]
              [] k = "replay"  -> t # NoTok /\ fresh[t] /\ t \in cache
              [] k = "busy"    -> t # NoTok /\ fresh[t] /\ t \notin cache /\ Cardinality(cache) >= CacheCap
              [] k = "gone"    -> (t = NoTok \/ spendable) /\ gone /\ blocked
              [] k = "create-host" -> spendable /\ Tok(t).create /\ r = NoSlot /\ ~blocked /\ Tok(t).host # Tok(t).pk
              [] k = "slots"   -> /\ spendable /\ Tok(t).create /\ r = NoSlot /\ Tok(t).host = Tok(t).pk
                                  /\ ~blocked
                                  /\ \/ \A x \in Slots : rst[x] # "free"
                                     \/ \E x \in Slots : Active(x) /\ (Host(x) = pk \/ Dom(x) = Tok(t).dom)
              [] k = "nosuch"  -> /\ t = NoTok \/ (spendable /\ ~(Tok(t).create /\ r = NoSlot))
                                  /\ \/ gone /\ ~blocked
                                     \/ /\ ~gone /\ Host(r) = h
                                        /\ rst[r] = "verifying" /\ (t = NoTok \/ pk # Host(r))
              [] k = "host"    -> /\ t = NoTok \/ spendable
                                  /\ ~gone /\ Host(r) # h
              [] k = "auth"    -> t = NoTok /\ r # NoSlot /\ Host(r) = h /\ rst[r] = "live" /\ Mode(r) = "auth"
              [] k = "full"    -> /\ t = NoTok \/ spendable
                                  /\ r # NoSlot /\ Host(r) = h /\ Cardinality(mem[r]) >= MaxMembers
                                  /\ \/ rst[r] = "live" /\ (Mode(r) = "open" \/ t # NoTok)
                                     \/ rst[r] = "verifying" /\ t # NoTok /\ pk = Host(r)
              [] OTHER -> FALSE]_vars

\* (R3) a session only moves forward: idle -> member | gone, member -> closing | gone, closing -> gone
Rank(x) == CASE x = "idle" -> 0 [] x = "member" -> 1 [] x = "closing" -> 2 [] OTHER -> 3
SessionsOneShot ==
  [][\A s \in Sessions :
       /\ Rank(sst'[s]) >= Rank(sst[s])
       /\ sst[s] = "idle" => sst'[s] # "closing"]_vars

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
\* (round 5) while any room is due, no clock anywhere moves: no other room's timers and no table entry age,
\* so a tick taken past a room whose lifetime ran out is seen even when that room's own clocks are capped
TimeWaitsForDueEnds ==
  [][(\E r \in Slots :
        /\ Active(r)
        /\ \/ age[r] = Life
           \/ alone[r] = Alone
           \/ empty[r] = Grace
           \/ rst[r] = "verifying" /\ vage[r] = VerifyTO)
     => /\ \A x \in Slots : Occupied(x) /\ rinst'[x] = rinst[x] /\ mem'[x] = mem[x] =>
             /\ age'[x] = age[x] /\ alone'[x] = alone[x]
             /\ empty'[x] = empty[x] /\ vage'[x] = vage[x]
        /\ \A j \in GSlots : gage'[j] \in {gage[j], 0}]_vars

(* Liveness *)
LifeEnds == \A r \in Slots : (Active(r) /\ age[r] = Life) ~> ~Active(r)
AloneEnds == \A r \in Slots : (Active(r) /\ alone[r] = Alone) ~> (~Active(r) \/ alone[r] # Alone)
EmptyEnds == \A r \in Slots : (Active(r) /\ empty[r] = Grace) ~> (~Active(r) \/ empty[r] # Grace)
EndedMembersClosed ==
  \A s \in Sessions :
    (sst[s] = "member" /\ rst[sroom[s]] = "ending") ~> sst[s] \in {"closing", "gone"}
EndingFreed == \A r \in Slots : rst[r] = "ending" ~> rst[r] = "free"
\* (R4) a closed session's transport eventually goes away
ClosingGone == \A s \in Sessions : sst[s] = "closing" ~> sst[s] = "gone"
\* (R10) an ended id is blocked only for a while
GoneExpires == \A q \in RoomIds : Recently(q) ~> ~Recently(q)
\* (round 5) every request handed to the resolver eventually leaves pend (a verdict, or dropped as late)
PendDrains == \A p \in [slot : Slots, inst : Sessions, tok : TokIds] : p \in pend ~> p \notin pend
VerifyResolves == \A r \in Slots : rst[r] = "verifying" ~> rst[r] # "verifying"
\* every clock value below its limit is eventually left (or the room stops being active)
TimeAdvances ==
  \A r \in Slots :
    /\ \A k \in 0..(Life - 1) : (Active(r) /\ age[r] = k) ~> (age[r] # k \/ ~Active(r))
    /\ \A k \in 0..(Alone - 1) : (Active(r) /\ alone[r] = k) ~> (alone[r] # k \/ ~Active(r))
    /\ \A k \in 0..(Grace - 1) : (Active(r) /\ empty[r] = k) ~> (empty[r] # k \/ ~Active(r))

(* Extra tokens for the key/domain limit (operator substitution in MoqtChatRooms_limit.cfg). *)
AllToksQ == {"tA1", "tA2", "tB", "tB2", "tJ", "tXA", "tXB", "tP", "tH", "tC", "tQ", "tR"}
TokQ(t) == CASE t = "tQ" -> T("p1", "C", "p1", TRUE, "open", "d1")   \* p1 second room on d1
             [] t = "tR" -> T("pX", "C", "pX", TRUE, "open", "d1")   \* pX squats p1's domain
             [] t = "tA1" -> T("p1", "A", "p1", TRUE, "open", "d1")  \* the limit cfg uses only tA1, tQ, tR
             [] OTHER -> NoRec
=============================================================================
