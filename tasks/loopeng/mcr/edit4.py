#!/usr/bin/env python3
# Round-4 spec edits (R1 Replace, R2 refusal kinds, R7 NoRec/Skew, R8c clamp). Run once on the round-3 text.
import sys
p = sys.argv[1]
s = open(p).read()


def rep(a, b, n=1):
    global s
    c = s.count(a)
    assert c == n, (a[:80], c)
    s = s.replace(a, b)


rep("""          Expiry         \\* TRUE: tokens may go stale and leave the cache
""", """          Expiry,        \\* TRUE: tokens may go stale and leave the cache
          Skew           \\* the hub records an `open` created_at at most Skew seconds ahead of now
""")
rep('''Reasons  == {"", "refused", "id-taken", "room-ended", "nip05-unverified"}''', '''Reasons  == {"", "unauthorized", "expired-auth", "server-busy", "no-room-slots", "no-such-room",
             "room-full", "id-taken", "replaced", "room-ended", "nip05-unverified"}
\\* refusal kinds at SETUP (the model keeps the kind; WireToken maps it to the close table)
Kinds    == {"none", "forged", "expired", "replay", "busy", "slots", "create-host",
             "nosuch", "host", "auth", "full"}
WireToken(k) ==
  CASE k = "forged" -> "unauthorized"   [] k = "expired" -> "expired-auth"
    [] k = "replay" -> "unauthorized"   [] k = "busy" -> "server-busy"
    [] k = "slots" -> "no-room-slots"   [] k = "create-host" -> "unauthorized"
    [] k = "nosuch" -> "no-such-room"   [] k = "host" -> "unauthorized"
    [] k = "auth" -> "unauthorized"     [] k = "full" -> "room-full"
    [] OTHER -> ""''')
rep('''AllToks == {"tA1", "tA2", "tB", "tJ", "tXA", "tXB", "tP", "tH"}''', '''AllToks == {"tA1", "tA2", "tB", "tB2", "tJ", "tXA", "tXB", "tP", "tH"}
NoRec   == T("nopk", "noroom", "nohost", FALSE, "open", "nodom")   \\* the record of NoTok (never a room's token)''')
rep('''    [] t = "tB"  -> T("p2", "B", "p2", TRUE,  "auth", "d2")  \\* p2 creates auth B''', '''    [] t = "tB"  -> T("p2", "B", "p2", TRUE,  "auth", "d2")  \\* p2 creates auth B
    [] t = "tB2" -> T("p2", "B", "p2", TRUE,  "auth", "d2")  \\* p2 reconnects to its auth B (same key)''')
rep('''    [] t = "tH"  -> T("pX", "C", "p1", TRUE,  "open", "d2")  \\* pX creates C for host p1''', '''    [] t = "tH"  -> T("pX", "C", "p1", TRUE,  "open", "d2")  \\* pX creates C for host p1
    [] OTHER     -> NoRec''')
rep("  sst, sroom, stok, spid, sreason, shost,                                  \\* sessions",
    "  sst, sroom, stok, spid, sreason, shost, sreq,                            \\* sessions")
rep("sessVars == <<sst, sroom, stok, spid, sreason, shost>>", "sessVars == <<sst, sroom, stok, spid, sreason, shost, sreq>>")
rep("  /\\ shost \\in [Sessions -> Keys \\cup {\"nohost\"}]\n",
    "  /\\ shost \\in [Sessions -> Keys \\cup {\"nohost\"}]\n  /\\ sreq \\in [Sessions -> Req0]\n")
rep("  /\\ shost = [s \\in Sessions |-> \"nohost\"]\n",
    "  /\\ shost = [s \\in Sessions |-> \"nohost\"]\n  /\\ sreq = [s \\in Sessions |-> NoReq]\n")
rep("Req == [slot : Slots, inst : Sessions, tok : AllToks]",
    """Req == [slot : Slots, inst : Sessions, tok : AllToks]
\\* what a session asked for (checker's record): its refusal kind, the token it presented, the
\\* ?room=&host= path, and the participant id it last asked to claim
Req0  == [k : Kinds, t : AllToks \\cup {NoTok}, q : RoomIds \\cup {"noroom"}, h : Keys \\cup {"nohost"},
          i : PIds \\cup {NoId}]
NoReq == [k |-> "none", t |-> NoTok, q |-> "noroom", h |-> "nohost", i |-> NoId]""")
rep('''Refuse(s) ==
  /\\ sst' = [sst EXCEPT ![s] = "gone"]
  /\\ sreason' = [sreason EXCEPT ![s] = "refused"]
  /\\ UNCHANGED <<sroom, stok, spid, shost>>''', '''Refuse(s, k, t, q, h) ==
  /\\ sst' = [sst EXCEPT ![s] = "gone"]
  /\\ sreason' = [sreason EXCEPT ![s] = WireToken(k)]
  /\\ sreq' = [sreq EXCEPT ![s] = [k |-> k, t |-> t, q |-> q, h |-> h, i |-> NoId]]
  /\\ UNCHANGED <<sroom, stok, spid, shost>>

\\* the server's join rule (room_rules.c chatroom_join_rule): host first, then state, auth, seat
JoinKind(q, h, pk, authed) ==
  LET r == SlotOf(q) IN
  IF r = NoSlot THEN "nosuch"
  ELSE IF Host(r) # h THEN "host"
  ELSE IF rst[r] = "live"
       THEN IF Mode(r) = "auth" /\\ ~authed THEN "auth"
            ELSE IF Cardinality(mem[r]) >= MaxMembers THEN "full" ELSE "none"
  ELSE IF rst[r] = "verifying" /\\ authed /\\ pk = Host(r)
       THEN IF Cardinality(mem[r]) >= MaxMembers THEN "full" ELSE "none"
  ELSE "nosuch"''')
rep('''  /\\ sst[s] = "idle" /\\ TokenOk(t) /\\ IsCreate(t) /\\ ~CreateAllowed(t)
  /\\ Refuse(s)
''', '''  /\\ sst[s] = "idle" /\\ TokenOk(t) /\\ IsCreate(t) /\\ ~CreateAllowed(t)
  /\\ Refuse(s, IF Tok(t).host # Tok(t).pk THEN "create-host" ELSE "slots", t, Tok(t).room, Tok(t).host)
''')
rep('''  /\\ sst[s] = "idle" /\\ TokenOk(t) /\\ ~IsCreate(t) /\\ ~JoinOk(t)
  /\\ Refuse(s)
''', '''  /\\ sst[s] = "idle" /\\ TokenOk(t) /\\ ~IsCreate(t) /\\ ~JoinOk(t)
  /\\ Refuse(s, JoinKind(Tok(t).room, Tok(t).host, Tok(t).pk, TRUE), t, Tok(t).room, Tok(t).host)
''')
rep('''  /\\ ~(r # NoSlot /\\ Host(r) = h /\\ CanJoin(r, "anon", FALSE))
  /\\ Refuse(s)
''', '''  /\\ ~(r # NoSlot /\\ Host(r) = h /\\ CanJoin(r, "anon", FALSE))
  /\\ Refuse(s, JoinKind(q, h, "anon", FALSE), NoTok, q, h)
''')
rep('''ForgedRefused(s, t) ==
  /\\ sst[s] = "idle"
  /\\ Refuse(s)
''', '''ForgedRefused(s, t) ==
  /\\ sst[s] = "idle"
  /\\ Refuse(s, "forged", t, Tok(t).room, Tok(t).host)
''')
rep('''  /\\ sst[s] = "idle" /\\ ~fresh[t]
  /\\ Refuse(s)
''', '''  /\\ sst[s] = "idle" /\\ ~fresh[t]
  /\\ Refuse(s, "expired", t, Tok(t).room, Tok(t).host)
''')
rep('''  /\\ sst[s] = "idle" /\\ fresh[t] /\\ t \\in cache
  /\\ Refuse(s)
''', '''  /\\ sst[s] = "idle" /\\ fresh[t] /\\ t \\in cache
  /\\ Refuse(s, "replay", t, Tok(t).room, Tok(t).host)
''')
rep('''  /\\ sst[s] = "idle" /\\ fresh[t] /\\ t \\notin cache /\\ Cardinality(cache) >= CacheCap
  /\\ Refuse(s)
''', '''  /\\ sst[s] = "idle" /\\ fresh[t] /\\ t \\notin cache /\\ Cardinality(cache) >= CacheCap
  /\\ Refuse(s, "busy", t, Tok(t).room, Tok(t).host)
''')
# explicit session lists: add sreq (before Replace exists)
rep("                 sst, sroom, stok, sreason, shost, envVars, ghostVars>>", "                 sst, sroom, stok, sreason, shost, sreq, envVars, ghostVars>>")
rep("  /\\ UNCHANGED <<spid, sreason, fresh, epoch, freeN, endedI>>", "  /\\ UNCHANGED <<spid, sreason, sreq, fresh, epoch, freeN, endedI>>")
rep("""  /\\ UNCHANGED <<rst, rtok, rinst, claim, age, vage, seen, why, born, spid, sreason,
                 fresh, pend, epoch, freeN, endedI, hend, openMax, bornG>>""", """  /\\ UNCHANGED <<rst, rtok, rinst, claim, age, vage, seen, why, born, spid, sreason, sreq,
                 fresh, pend, epoch, freeN, endedI, hend, openMax, bornG>>""")
rep("""  /\\ UNCHANGED <<rst, rtok, rinst, claim, age, vage, seen, why, born, spid, sreason,
                 envVars, ghostVars>>""", """  /\\ UNCHANGED <<rst, rtok, rinst, claim, age, vage, seen, why, born, spid, sreason, sreq,
                 envVars, ghostVars>>""")
rep("""  /\\ UNCHANGED <<rst, rtok, rinst, age, vage, seen, why, born,
                 sroom, stok, sreason, shost, envVars, ghostVars>>""", """  /\\ UNCHANGED <<rst, rtok, rinst, age, vage, seen, why, born,
                 sroom, stok, sreason, shost, sreq, envVars, ghostVars>>""")
rep("""  /\\ UNCHANGED <<rst, rtok, rinst, age, vage, seen, why, born,
                 sroom, stok, shost, envVars, ghostVars>>""", """  /\\ UNCHANGED <<rst, rtok, rinst, age, vage, seen, why, born,
                 sroom, stok, shost, sreq, envVars, ghostVars>>""")
rep("  /\\ UNCHANGED <<roomVars, sroom, stok, spid, sreason, shost, envVars, ghostVars>>", "  /\\ UNCHANGED <<roomVars, sroom, stok, spid, sreason, shost, sreq, envVars, ghostVars>>")
# ClaimTaken tightened + Replace (after the list edits)
rep('''\\* id held by another session -> the hub closes the claimant with id-taken
ClaimTaken(s, i) ==
  LET r == sroom[s] IN
  /\\ sst[s] = "member" /\\ Active(r) /\\ spid[s] = NoId
  /\\ claim[r][i] \\notin {NoSess, s}
  /\\ sst' = [sst EXCEPT ![s] = "closing"]
  /\\ sreason' = [sreason EXCEPT ![s] = "id-taken"]
  /\\ SetMem(r, mem[r] \\ {s})
  /\\ UNCHANGED <<rst, rtok, rinst, claim, age, vage, seen, why, born,
                 sroom, stok, spid, shost, envVars, ghostVars>>''', '''\\* room_hooks.c chatroom_same_key: only an auth room ties an id to a key, and both must be keyed
SameKey(r, a, b) ==
  /\\ Mode(r) = "auth" /\\ stok[a] # NoTok /\\ stok[b] # NoTok
  /\\ Tok(stok[a]).pk = Tok(stok[b]).pk

\\* id held by another session with another key (or any open room) -> the claimant is closed id-taken
ClaimTaken(s, i) ==
  LET r == sroom[s] IN
  /\\ sst[s] = "member" /\\ Active(r) /\\ spid[s] = NoId
  /\\ claim[r][i] \\notin {NoSess, s}
  /\\ ~SameKey(r, claim[r][i], s)
  /\\ sst' = [sst EXCEPT ![s] = "closing"]
  /\\ sreason' = [sreason EXCEPT ![s] = "id-taken"]
  /\\ sreq' = [sreq EXCEPT ![s].i = i]
  /\\ SetMem(r, mem[r] \\ {s})
  /\\ UNCHANGED <<rst, rtok, rinst, claim, age, vage, seen, why, born,
                 sroom, stok, spid, shost, envVars, ghostVars>>

\\* S-054: in an auth room the same key takes the id over: the old holder is closed "replaced"
\\* and detached, the new session holds the id (room_hooks.c chatroom_free_for)
Replace(s, i) ==
  LET r == sroom[s]
      h == claim[r][i] IN
  /\\ sst[s] = "member" /\\ Active(r) /\\ spid[s] = NoId
  /\\ h \\notin {NoSess, s}
  /\\ SameKey(r, h, s)
  /\\ sst' = [sst EXCEPT ![h] = "closing"]
  /\\ sreason' = [sreason EXCEPT ![h] = "replaced"]
  /\\ spid' = [spid EXCEPT ![h] = NoId, ![s] = i]
  /\\ sreq' = [sreq EXCEPT ![s].i = i]
  /\\ claim' = [claim EXCEPT ![r][i] = s]
  /\\ SetMem(r, mem[r] \\ {h})
  /\\ UNCHANGED <<rst, rtok, rinst, age, vage, seen, why, born,
                 stok, sroom, shost, envVars, ghostVars>>''')
rep("""  /\\ seen' = [seen EXCEPT ![r] = ts]
  /\\ openMax' = [openMax EXCEPT ![r] = Max(@, ts)]""", """  /\\ seen' = [seen EXCEPT ![r] = Min(ts, epoch + Skew)]   \\* room_life.c: open_at = min(created_at, now + skew)
  /\\ openMax' = [openMax EXCEPT ![r] = Max(@, Min(ts, epoch + Skew))]""")
rep("  \\/ \\E s \\in Sessions, i \\in PIds : Claim(s, i) \\/ ClaimTaken(s, i)",
    "  \\/ \\E s \\in Sessions, i \\in PIds : Claim(s, i) \\/ ClaimTaken(s, i) \\/ Replace(s, i)")
open(p, "w").write(s)
print("ok")
