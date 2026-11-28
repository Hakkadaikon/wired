# MoqtChatRooms: formal text for the read-back check (round 6)

Below is the complete module text with comments removed (constants, ASSUMEs, initial state,
every action of Next, invariants, action properties, temporal properties, the fairness
conditions in Spec / LiveSpec, and every operator they reference), followed by EVERY
configuration file the checks use (21), also with comments removed. Restate in plain language
what each definition asserts or does, including what each guard requires, and which configuration
exercises it.

```tla
---------------------------- MODULE MoqtChatRooms ----------------------------

EXTENDS Integers, FiniteSets, TLC

CONSTANTS Sessions,
          MaxRooms,
          MaxMembers,
          CacheCap,
          Life, Alone, Grace, VerifyTO,
          TokIds,
          TsMax,
          Expiry,
          Skew,
          Gone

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
GoneCap  == 2 * MaxRooms
GSlots   == 1..GoneCap
Ts       == 0..TsMax
Keys     == {"p1", "p2", "pX"}
RoomIds  == {"A", "B", "C"}
Owns     == {<<"d1", "p1">>, <<"d2", "p2">>}
RoomStates == {"free", "verifying", "live", "ending"}
EndWhy   == {"none", "host", "life", "alone", "empty", "nip05"}
Reasons  == {"", "unauthorized", "expired-auth", "server-busy", "no-room-slots", "no-such-room",
             "room-full", "id-taken", "replaced", "room-ended", "nip05-unverified"}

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

T(pk, room, host, create, mode, dom) ==
  [pk |-> pk, room |-> room, host |-> host, create |-> create, mode |-> mode, dom |-> dom]
AllToks == {"tA1", "tA2", "tB", "tB2", "tJ", "tXA", "tXB", "tP", "tH", "tC"}
NoRec   == T("nopk", "noroom", "nohost", FALSE, "open", "nodom")
Tok(t) ==
  CASE t = "tA1" -> T("p1", "A", "p1", TRUE,  "open", "d1")
    [] t = "tA2" -> T("p1", "A", "p1", TRUE,  "open", "d1")
    [] t = "tB"  -> T("p2", "B", "p2", TRUE,  "auth", "d2")
    [] t = "tB2" -> T("p2", "B", "p2", TRUE,  "auth", "d2")
    [] t = "tJ"  -> T("p1", "B", "p2", FALSE, "open", "d1")
    [] t = "tXA" -> T("pX", "A", "pX", TRUE,  "open", "d1")
    [] t = "tXB" -> T("pX", "B", "p2", FALSE, "open", "d1")
    [] t = "tP"  -> T("p1", "C", "p1", TRUE,  "open", "d2")
    [] t = "tH"  -> T("pX", "C", "p1", TRUE,  "open", "d2")
    [] t = "tC"  -> T("p2", "C", "p2", TRUE,  "open", "d2")
    [] OTHER     -> NoRec

ASSUME TokIds \subseteq AllToks

VARIABLES
  rst, rtok, rinst, mem, claim, age, alone, empty, vage, seen, why, born,
  gid, gage, gnext,
  sst, sroom, stok, spid, sreason, shost, sreq,
  cache, fresh, pend, epoch,
  admitted, accN, freeN, endedI, hend, openMax, bornG, lastEnd, evicted

roomVars == <<rst, rtok, rinst, mem, claim, age, alone, empty, vage, seen, why, born, gid, gage, gnext>>
goneVars == <<gid, gage, gnext, lastEnd, evicted>>
sessVars == <<sst, sroom, stok, spid, sreason, shost, sreq>>
envVars  == <<cache, fresh, pend, epoch>>
ghostVars == <<admitted, accN, freeN, endedI, hend, openMax, bornG, lastEnd, evicted>>
vars == <<roomVars, sessVars, envVars, ghostVars>>

Req == [slot : Slots, inst : Sessions, tok : AllToks]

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

TokenOk(t) == fresh[t] /\ t \notin cache /\ Cardinality(cache) < CacheCap
Accept(t) ==
  /\ cache' = cache \cup {t}
  /\ admitted' = admitted \cup {t}
  /\ accN' = [accN EXCEPT ![t] = Min(@ + 1, 2)]

SetMem(r, m) ==
  /\ mem' = [mem EXCEPT ![r] = m]
  /\ alone' = [alone EXCEPT ![r] = IF Cardinality(m) = 1 THEN 0 ELSE Off]
  /\ empty' = [empty EXCEPT ![r] = IF Cardinality(m) = 0 THEN 0 ELSE Off]

CanJoin(r, pk, authed) ==
  /\ Cardinality(mem[r]) < MaxMembers
  /\ \/ rst[r] = "verifying" /\ authed /\ pk = Host(r)
     \/ rst[r] = "live" /\ (Mode(r) = "open" \/ authed)

Young(j) == gid[j] # NoRoom /\ gage[j] < Gone
Recently(q) == \E j \in GSlots : gid[j] = q /\ Young(j)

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

  /\ lastEnd' = IF rst[r] = "live" THEN [lastEnd EXCEPT ![RoomId(r)] = 0] ELSE lastEnd

  /\ evicted' = IF rst[r] = "live"
                THEN (IF gid[gnext] # NoRoom /\ gage[gnext] < Gone THEN evicted \cup {gid[gnext]} ELSE evicted)
                     \ {RoomId(r)}
                ELSE evicted

EndToken(w) == IF w = "nip05" THEN "nip05-unverified" ELSE "room-ended"

----------------------------------------------------------------------------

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
     /\ bornG' = [bornG EXCEPT ![r] = epoch]
     /\ pend' = pend \cup {[slot |-> r, inst |-> s, tok |-> t]}
     /\ Admit(s, r, t, Tok(t).host)
  /\ Accept(t)
  /\ UNCHANGED <<goneVars, spid, sreason, sreq, fresh, epoch, freeN, endedI>>

CreateRefused(s, t) ==
  /\ sst[s] = "idle" /\ TokenOk(t) /\ IsCreate(t) /\ ~CreateAllowed(t)

  /\ Refuse(s, IF Recently(Tok(t).room) THEN "gone"
              ELSE IF Tok(t).host # Tok(t).pk THEN "create-host" ELSE "slots", t, Tok(t).room, Tok(t).host)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

JoinTok(s, t) ==
  /\ sst[s] = "idle" /\ TokenOk(t) /\ ~IsCreate(t) /\ JoinOk(t)
  /\ LET r == SlotOf(Tok(t).room) IN
     /\ SetMem(r, mem[r] \cup {s})
     /\ Admit(s, r, t, Tok(t).host)
  /\ Accept(t)
  /\ UNCHANGED <<goneVars, rst, rtok, rinst, claim, age, vage, seen, why, born, spid, sreason, sreq,
                 fresh, pend, epoch, freeN, endedI, hend, openMax, bornG>>

JoinTokRefused(s, t) ==
  /\ sst[s] = "idle" /\ TokenOk(t) /\ ~IsCreate(t) /\ ~JoinOk(t)
  /\ Refuse(s, JoinKind(Tok(t).room, Tok(t).host, Tok(t).pk, TRUE), t, Tok(t).room, Tok(t).host)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

JoinOpen(s, q, h) ==
  LET r == SlotOf(q) IN
  /\ sst[s] = "idle" /\ r # NoSlot /\ Host(r) = h /\ CanJoin(r, "anon", FALSE)
  /\ SetMem(r, mem[r] \cup {s})
  /\ Admit(s, r, NoTok, h)
  /\ UNCHANGED <<goneVars, rst, rtok, rinst, claim, age, vage, seen, why, born, spid, sreason, sreq,
                 envVars, ghostVars>>

JoinOpenRefused(s, q, h) ==
  LET r == SlotOf(q) IN
  /\ sst[s] = "idle"
  /\ ~(r # NoSlot /\ Host(r) = h /\ CanJoin(r, "anon", FALSE))
  /\ Refuse(s, JoinKind(q, h, "anon", FALSE), NoTok, q, h)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

ForgedRefused(s, t) ==
  /\ sst[s] = "idle"
  /\ Refuse(s, "forged", t, Tok(t).room, Tok(t).host)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

ExpiredRefused(s, t) ==
  /\ sst[s] = "idle" /\ ~fresh[t]
  /\ Refuse(s, "expired", t, Tok(t).room, Tok(t).host)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

ReplayRefused(s, t) ==
  /\ sst[s] = "idle" /\ fresh[t] /\ t \in cache
  /\ Refuse(s, "replay", t, Tok(t).room, Tok(t).host)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

CacheFullRefused(s, t) ==
  /\ sst[s] = "idle" /\ fresh[t] /\ t \notin cache /\ Cardinality(cache) >= CacheCap
  /\ Refuse(s, "busy", t, Tok(t).room, Tok(t).host)
  /\ UNCHANGED <<roomVars, envVars, ghostVars>>

----------------------------------------------------------------------------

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

Claim(s, i) ==
  LET r == sroom[s] IN
  /\ sst[s] = "member" /\ Active(r) /\ spid[s] = NoId /\ claim[r][i] = NoSess
  /\ claim' = [claim EXCEPT ![r][i] = s]
  /\ spid' = [spid EXCEPT ![s] = i]
  /\ UNCHANGED <<goneVars, rst, rtok, rinst, mem, age, alone, empty, vage, seen, why, born,
                 sst, sroom, stok, sreason, shost, sreq, envVars, ghostVars>>

SameKey(r, a, b) ==
  /\ Mode(r) = "auth" /\ stok[a] # NoTok /\ stok[b] # NoTok
  /\ Tok(stok[a]).pk = Tok(stok[b]).pk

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
     \/ \E j \in GSlots : Young(j)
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

HostOpenSeen(r, ts) ==
  /\ Active(r) /\ ts >= born[r] /\ ts > seen[r]
  /\ ts <= epoch + Skew
  /\ seen' = [seen EXCEPT ![r] = ts]
  /\ openMax' = [openMax EXCEPT ![r] = Max(@, ts)]
  /\ UNCHANGED <<goneVars, rst, rtok, rinst, mem, claim, age, alone, empty, vage, why, born,
                 sessVars, envVars, admitted, accN, freeN, endedI, hend, bornG>>

HostEnded(r, ts) ==
  /\ Active(r) /\ ts >= born[r] /\ ts >= seen[r]
  /\ ts <= epoch + Skew
  /\ StartEnding(r, "host")
  /\ hend' = [hend EXCEPT ![r] = ts]
  /\ UNCHANGED <<rtok, rinst, mem, claim, age, alone, empty, vage, seen, born,
                 sessVars, envVars, admitted, accN, freeN, openMax, bornG>>

----------------------------------------------------------------------------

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

LiveSpec == /\ Spec
            /\ \A r \in Slots :
                 WF_vars(VerifyTimeout(r)) /\ WF_vars(EndAlone(r)) /\ WF_vars(EndEmpty(r))
            /\ \A s \in Sessions : WF_vars(TransportGone(s))

            /\ \A p \in [slot : Slots, inst : Sessions, tok : TokIds] :
                 WF_vars(VerdictOk(p) \/ VerdictFail(p) \/ VerdictIgnored(p))

RingScenario == \A s \in Sessions : (sst[s] = "gone" => sreq[s].k = "none") /\ spid[s] = NoId

SessionSym == Permutations(Sessions)

----------------------------------------------------------------------------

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

CacheVerified == cache \subseteq admitted /\ Cardinality(cache) <= CacheCap

CacheHoldsVerified == \A t \in admitted : fresh[t] => t \in cache

MembersHostMatch == \A r \in Slots : \A s \in mem[r] : shost[s] = Host(r)

OnePerHostAndDomain ==
  \A r1, r2 \in Slots : r1 # r2 /\ Active(r1) /\ Active(r2) =>
    Host(r1) # Host(r2) /\ Dom(r1) # Dom(r2)

TimerShape ==
  \A r \in Slots : Occupied(r) =>
    /\ (alone[r] # Off) <=> Cardinality(mem[r]) = 1
    /\ (empty[r] # Off) <=> Cardinality(mem[r]) = 0

HostEndValid ==
  \A r \in Slots : rst[r] = "ending" /\ why[r] = "host" =>
    hend[r] >= bornG[r] /\ hend[r] >= openMax[r] /\ hend[r] <= epoch + Skew

OpenInRange == \A r \in Slots : openMax[r] <= epoch + Skew

HostNewsHonoured ==
  \A r \in Slots, ts \in Ts :
    Active(r) /\ ts >= bornG[r] /\ ts <= epoch + Skew =>
      /\ (ts > openMax[r] => ENABLED HostOpenSeen(r, ts))
      /\ (ts >= openMax[r] => ENABLED HostEnded(r, ts))

ClosingHasReason ==
  \A s \in Sessions : sst[s] = "closing" => sreason[s] # ""

VerifyClock ==
  \A r \in Slots : rst[r] = "verifying" => vage[r] = Min(age[r], VerifyTO)

ActiveHasNoReason == \A r \in Slots : Active(r) => why[r] = "none"

NoEarlyRecreate == \A r \in Slots : Active(r) => lastEnd[RoomId(r)] \in {Off, Gone} \/ RoomId(r) \in evicted

NoEarlyRecreateStrong == \A r \in Slots : Active(r) => lastEnd[RoomId(r)] \in {Off, Gone}

NoJoinIntoEnding ==
  [][\A s \in Sessions :
       sst[s] = "idle" /\ sst'[s] = "member" =>
         sroom'[s] # NoSlot /\
         \/ rst[sroom'[s]] \in {"verifying", "live"}
         \/ rst[sroom'[s]] = "free" /\ rinst'[sroom'[s]] = s]_vars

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

GoneRecorded ==
  [][\A r \in Slots :
       Active(r) /\ rst'[r] = "ending" =>
         IF rst[r] # "live" THEN gid' = gid /\ gage' = gage /\ gnext' = gnext
         ELSE
              /\ gid'[gnext] = RoomId(r) /\ gage'[gnext] = 0
              /\ \A j \in GSlots \ {gnext} : gid'[j] = gid[j] /\ gage'[j] = gage[j]
              /\ gnext' = IF gnext = GoneCap THEN 1 ELSE gnext + 1]_vars

GoneTableFrame ==
  [][\/ gid' = gid /\ gage' = gage /\ gnext' = gnext
     \/ /\ \E r \in Slots : Active(r) /\ rst'[r] = "ending"
        /\ \E j \in GSlots : \A k \in GSlots \ {j} : gid'[k] = gid[k] /\ gage'[k] = gage[k]
     \/ /\ gid' = gid /\ gnext' = gnext
        /\ gage' = [j \in GSlots |-> IF gid[j] # NoRoom THEN Min(gage[j] + 1, Gone) ELSE gage[j]]]_vars

RingEvictsOnlyWhenFull ==
  [][(\E q \in RoomIds : q \in evicted' /\ q \notin evicted) =>
       \A j \in GSlots : gid[j] # NoRoom /\ gage[j] < Gone]_vars

EndReasonStable ==
  [][\A r \in Slots : rst[r] = "ending" /\ rst'[r] = "ending" => why'[r] = why[r]]_vars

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

RefusalJustified ==
  [][\A s \in Sessions :
       sst[s] = "idle" /\ sst'[s] = "gone" =>
         LET k == sreq'[s].k
             t == sreq'[s].t
             q == sreq'[s].q
             h == sreq'[s].h

             r == IF \E x \in Slots : rst[x] # "free" /\ Tok(rtok[x]).room = q
                  THEN CHOOSE x \in Slots : rst[x] # "free" /\ Tok(rtok[x]).room = q ELSE NoSlot
             pk == IF t = NoTok THEN "anon" ELSE Tok(t).pk
             spendable == t # NoTok /\ fresh[t] /\ t \notin cache /\ Cardinality(cache) < CacheCap
             blocked == \E j \in GSlots : gid[j] = q /\ gage[j] < Gone
             gone == r = NoSlot \/ rst[r] = "ending" IN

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

Rank(x) == CASE x = "idle" -> 0 [] x = "member" -> 1 [] x = "closing" -> 2 [] OTHER -> 3
SessionsOneShot ==
  [][\A s \in Sessions :
       /\ Rank(sst'[s]) >= Rank(sst[s])
       /\ sst[s] = "idle" => sst'[s] # "closing"]_vars

RefusalSpendsNothing ==
  [][\A s \in Sessions : sst[s] = "idle" /\ sst'[s] = "gone" => cache' = cache]_vars

TimersMonotone ==
  [][\A r \in Slots :
       Occupied(r) /\ rinst'[r] = rinst[r] /\ mem'[r] = mem[r] =>
         alone'[r] >= alone[r] /\ empty'[r] >= empty[r]]_vars

ClocksTickTogether ==
  [][\A r \in Slots :
       Occupied(r) /\ rinst'[r] = rinst[r] /\ mem'[r] = mem[r] /\ age'[r] = age[r] + 1 =>
         /\ (alone[r] # Off /\ alone[r] < Alone) => alone'[r] = alone[r] + 1
         /\ (empty[r] # Off /\ empty[r] < Grace) => empty'[r] = empty[r] + 1]_vars

ClocksMonotone ==
  [][\A r \in Slots :
       Occupied(r) /\ rinst'[r] = rinst[r] =>
         /\ age'[r] >= age[r] /\ vage'[r] >= vage[r] /\ seen'[r] >= seen[r]
         /\ born'[r] = born[r]]_vars

FreshMonotone == [][\A t \in TokIds : fresh'[t] => fresh[t]]_vars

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

LifeEnds == \A r \in Slots : (Active(r) /\ age[r] = Life) ~> ~Active(r)
AloneEnds == \A r \in Slots : (Active(r) /\ alone[r] = Alone) ~> (~Active(r) \/ alone[r] # Alone)
EmptyEnds == \A r \in Slots : (Active(r) /\ empty[r] = Grace) ~> (~Active(r) \/ empty[r] # Grace)
EndedMembersClosed ==
  \A s \in Sessions :
    (sst[s] = "member" /\ rst[sroom[s]] = "ending") ~> sst[s] \in {"closing", "gone"}
EndingFreed == \A r \in Slots : rst[r] = "ending" ~> rst[r] = "free"

ClosingGone == \A s \in Sessions : sst[s] = "closing" ~> sst[s] = "gone"

GoneExpires == \A q \in RoomIds : Recently(q) ~> ~Recently(q)

PendDrains == \A p \in [slot : Slots, inst : Sessions, tok : TokIds] : p \in pend ~> p \notin pend
VerifyResolves == \A r \in Slots : rst[r] = "verifying" ~> rst[r] # "verifying"

TimeAdvances ==
  \A r \in Slots :
    /\ \A k \in 0..(Life - 1) : (Active(r) /\ age[r] = k) ~> (age[r] # k \/ ~Active(r))
    /\ \A k \in 0..(Alone - 1) : (Active(r) /\ alone[r] = k) ~> (alone[r] # k \/ ~Active(r))
    /\ \A k \in 0..(Grace - 1) : (Active(r) /\ empty[r] = k) ~> (empty[r] # k \/ ~Active(r))

AllToksQ == {"tA1", "tA2", "tB", "tB2", "tJ", "tXA", "tXB", "tP", "tH", "tC", "tQ", "tR"}
TokQ(t) == CASE t = "tQ" -> T("p1", "C", "p1", TRUE, "open", "d1")
             [] t = "tR" -> T("pX", "C", "pX", TRUE, "open", "d1")
             [] t = "tA1" -> T("p1", "A", "p1", TRUE, "open", "d1")
             [] OTHER -> NoRec
=============================================================================
```

## Configurations

### MoqtChatRooms.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 2
  MaxMembers = 2
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tXA", "tP", "tH"}
  TsMax = 0
  Expiry = FALSE
  Skew = 1
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange HostNewsHonoured ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_auth.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 2
  MaxMembers = 2
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tB", "tB2", "tJ", "tXB"}
  TsMax = 0
  Expiry = FALSE
  Skew = 1
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_auth1.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 2
  MaxMembers = 2
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tB", "tB2", "tJ", "tXB"}
  TsMax = 1
  Expiry = FALSE
  Skew = 1
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange HostNewsHonoured ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_auth3.cfg

```
CONSTANTS
  Sessions = {s1, s2, s3}
  MaxRooms = 2
  MaxMembers = 2
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tB", "tB2"}
  TsMax = 0
  Expiry = FALSE
  Skew = 1
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_cachefull.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 2
  MaxMembers = 2
  CacheCap = 1
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tA2"}
  TsMax = 1
  Expiry = TRUE
  Skew = 1
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange HostNewsHonoured ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_crefuse.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 2
  MaxMembers = 2
  CacheCap = 2
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tP"}
  TsMax = 1
  Expiry = FALSE
  Skew = 1
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange HostNewsHonoured ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_full.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 2
  MaxMembers = 1
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tA2"}
  TsMax = 0
  Expiry = FALSE
  Skew = 1
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_gone.cfg

```
CONSTANTS
  Sessions = {s1, s2, s3}
  MaxRooms = 1
  MaxMembers = 1
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tXA", "tP", "tB"}
  TsMax = 0
  Expiry = FALSE
  Skew = 1
  Gone = 2
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_gone3.cfg

```
CONSTANTS
  Sessions = {s1, s2, s3}
  MaxRooms = 1
  MaxMembers = 1
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tXA", "tP"}
  TsMax = 0
  Expiry = FALSE
  Skew = 1
  Gone = 2
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_host.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 2
  MaxMembers = 2
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tA2"}
  TsMax = 2
  Expiry = FALSE
  Skew = 1
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange HostNewsHonoured ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_limit.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 2
  MaxMembers = 2
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tQ", "tR"}
  TsMax = 0
  Expiry = FALSE
  Skew = 1
  Gone = 1
  AllToks <- AllToksQ
  Tok <- TokQ
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_live.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 2
  MaxMembers = 2
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tB"}
  TsMax = 0
  Expiry = FALSE
  Skew = 1
  Gone = 1
SPECIFICATION LiveSpec
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES PendDrains GoneExpires LifeEnds AloneEnds EmptyEnds EndedMembersClosed EndingFreed ClosingGone VerifyResolves TimeAdvances NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_live2.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 1
  MaxMembers = 2
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tXA"}
  TsMax = 1
  Expiry = TRUE
  Skew = 1
  Gone = 1
SPECIFICATION LiveSpec
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES PendDrains GoneExpires LifeEnds AloneEnds EmptyEnds EndedMembersClosed EndingFreed ClosingGone VerifyResolves TimeAdvances NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_mix.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 2
  MaxMembers = 2
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tB", "tJ"}
  TsMax = 1
  Expiry = FALSE
  Skew = 1
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange HostNewsHonoured ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_oracle.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 2
  MaxMembers = 2
  CacheCap = 2
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tXA"}
  TsMax = 1
  Expiry = TRUE
  Skew = 1
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange HostNewsHonoured ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_replay.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 2
  MaxMembers = 2
  CacheCap = 1
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tA2"}
  TsMax = 0
  Expiry = TRUE
  Skew = 1
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_ring.cfg

```
CONSTANTS
  Sessions = {s1, s2, s3, s4}
  MaxRooms = 1
  MaxMembers = 1
  CacheCap = 4
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tA2", "tB", "tC"}
  TsMax = 0
  Expiry = FALSE
  Skew = 1
  Gone = 2
SYMMETRY SessionSym
CONSTRAINT RingScenario
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_ringstrong.cfg

```
CONSTANTS
  Sessions = {s1, s2, s3, s4}
  MaxRooms = 1
  MaxMembers = 1
  CacheCap = 4
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tA2", "tB", "tC"}
  TsMax = 0
  Expiry = FALSE
  Skew = 1
  Gone = 2
SYMMETRY SessionSym
CONSTRAINT RingScenario
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANT NoEarlyRecreateStrong
```

### MoqtChatRooms_slots.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 1
  MaxMembers = 2
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tB"}
  TsMax = 0
  Expiry = FALSE
  Skew = 1
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_timers.cfg

```
CONSTANTS
  Sessions = {s1, s2}
  MaxRooms = 1
  MaxMembers = 2
  CacheCap = 3
  Life = 4
  Alone = 3
  Grace = 2
  VerifyTO = 1
  TokIds = {"tA1", "tXA"}
  TsMax = 1
  Expiry = FALSE
  Skew = 0
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange HostNewsHonoured ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

### MoqtChatRooms_wide.cfg

```
CONSTANTS
  Sessions = {s1, s2, s3}
  MaxRooms = 2
  MaxMembers = 2
  CacheCap = 3
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = {"tA1", "tB", "tJ"}
  TsMax = 0
  Expiry = FALSE
  Skew = 1
  Gone = 1
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid OpenInRange ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason NoEarlyRecreate NoEarlyRecreateStrong
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable GoneRecorded GoneTableFrame RingEvictsOnlyWhenFull CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
```

