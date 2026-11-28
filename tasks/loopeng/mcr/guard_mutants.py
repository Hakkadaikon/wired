#!/usr/bin/env python3
"""Targeted guard mutations for MoqtChatRooms: break each invariant-protecting
guard once, run TLC on the named cfg, and classify. Every mutant is checked to
differ from the base (exactly one replacement) before TLC runs.
Usage: guard_mutants.py [ID ...]   (no args = all)"""
import os, re, subprocess, sys, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
LOOP = os.path.dirname(HERE)
BASE = os.path.join(LOOP, "MoqtChatRooms.tla")
TIMEOUT = int(os.environ.get("MUT_TIMEOUT", "300"))

# (id, cfg suffix, guard broken, old, new, property expected to catch it)
M = [
 ("G01", "", "create: room id must be unused",
  "IsCreate(t) == Tok(t).create /\\ SlotOf(Tok(t).room) = NoSlot", "IsCreate(t) == Tok(t).create", "RoomIdsUnique / MemberConsistent"),
 ("G02", "", "create: needs a free slot (pick any slot)",
  "  /\\ LET r == CHOOSE x \\in Slots : rst[x] = \"free\" IN", "  /\\ LET r == CHOOSE x \\in Slots : TRUE IN", "MemberConsistent / FreedOnce"),
 ("G03", "", "create: one active room per key/domain",
  "  /\\ ~\\E r \\in Slots : Active(r) /\\ (Host(r) = Tok(t).pk \\/ Dom(r) = Tok(t).dom)", "  /\\ TRUE", "OnePerHostAndDomain"),
 ("G04", "", "create: per key/domain counted over live rooms only",
  "  /\\ ~\\E r \\in Slots : Active(r) /\\ (Host(r) = Tok(t).pk \\/ Dom(r) = Tok(t).dom)",
  "  /\\ ~\\E r \\in Slots : rst[r] = \"live\" /\\ (Host(r) = Tok(t).pk \\/ Dom(r) = Tok(t).dom)", "OnePerHostAndDomain"),
 ("G05", "", "create: host query must equal signer",
  "  /\\ Tok(t).host = Tok(t).pk\n", "  /\\ TRUE\n", "HostQueryIsCreator"),
 ("G06", "_full", "join: member cap",
  "  /\\ Cardinality(mem[r]) < MaxMembers\n", "  /\\ TRUE\n", "MembersCap"),
 ("G07", "_auth", "join: verifying room admits only its creator",
  "  /\\ \\/ rst[r] = \"verifying\" /\\ authed /\\ pk = Host(r)", "  /\\ \\/ rst[r] = \"verifying\" /\\ authed", "VerifyingOnlyCreator"),
 ("G08", "", "join: no join into an ending room",
  "     \\/ rst[r] = \"live\" /\\ (Mode(r) = \"open\" \\/ authed)", "     \\/ rst[r] \\in {\"live\", \"ending\"} /\\ (Mode(r) = \"open\" \\/ authed)", "NoJoinIntoEnding"),
 ("G09", "_auth", "join: auth room needs an accepted token",
  "     \\/ rst[r] = \"live\" /\\ (Mode(r) = \"open\" \\/ authed)", "     \\/ rst[r] = \"live\"", "AuthRoomTokens"),
 ("G10", "", "join (token): host query must match",
  "  /\\ Host(r) = Tok(t).host\n", "  /\\ TRUE\n", "MembersHostMatch"),
 ("G11", "", "join (open): host query must match",
  "  /\\ sst[s] = \"idle\" /\\ r # NoSlot /\\ Host(r) = h /\\ CanJoin(r, \"anon\", FALSE)",
  "  /\\ sst[s] = \"idle\" /\\ r # NoSlot /\\ CanJoin(r, \"anon\", FALSE)", "MembersHostMatch"),
 ("G12", "_replay", "token: replay check",
  "TokenOk(t) == fresh[t] /\\ t \\notin cache /\\ Cardinality(cache) < CacheCap",
  "TokenOk(t) == fresh[t] /\\ Cardinality(cache \\ {t}) < CacheCap", "TokenOnce"),
 ("G13", "_replay", "token: cache full refuses",
  "TokenOk(t) == fresh[t] /\\ t \\notin cache /\\ Cardinality(cache) < CacheCap",
  "TokenOk(t) == fresh[t] /\\ t \\notin cache", "CacheVerified (cap)"),
 ("G14", "_replay", "cache: evict only stale ids",
  "  /\\ t \\in cache /\\ ~fresh[t]\n", "  /\\ t \\in cache\n", "TokenOnce"),
 ("G15", "_replay", "token: freshness (expired)",
  "TokenOk(t) == fresh[t] /\\ t \\notin cache /\\ Cardinality(cache) < CacheCap",
  "TokenOk(t) == t \\notin cache /\\ Cardinality(cache) < CacheCap", "TokenOnce"),
 ("G16", "", "forged token must not enter the cache",
  "ForgedRefused(s, t) ==\n  /\\ sst[s] = \"idle\"\n  /\\ Refuse(s, \"forged\", t, Tok(t).room, Tok(t).host)\n  /\\ UNCHANGED <<roomVars, envVars, ghostVars>>",
  "ForgedRefused(s, t) ==\n  /\\ sst[s] = \"idle\"\n  /\\ Refuse(s, \"forged\", t, Tok(t).room, Tok(t).host)\n  /\\ cache' = cache \\cup {t}\n  /\\ UNCHANGED <<roomVars, fresh, pend, epoch, ghostVars>>", "CacheVerified"),
 ("G17", "", "claim: id must be free",
  "  /\\ sst[s] = \"member\" /\\ Active(r) /\\ spid[s] = NoId /\\ claim[r][i] = NoSess\n",
  "  /\\ sst[s] = \"member\" /\\ Active(r) /\\ spid[s] = NoId\n", "ClaimsConsistent"),
 ("G18", "", "claim: one id per session",
  "  /\\ sst[s] = \"member\" /\\ Active(r) /\\ spid[s] = NoId /\\ claim[r][i] = NoSess\n",
  "  /\\ sst[s] = \"member\" /\\ Active(r) /\\ claim[r][i] = NoSess\n", "ClaimsConsistent"),
 ("G19", "", "leave: release the claim",
  "  /\\ SetMem(r, mem[r] \\ {s})\n  /\\ Release(r, s)\n  /\\ UNCHANGED <<goneVars, rst, rtok, rinst, age, vage, seen, why, born,\n                 sroom, stok, sreason,",
  "  /\\ SetMem(r, mem[r] \\ {s})\n  /\\ UNCHANGED claim\n  /\\ UNCHANGED <<goneVars, rst, rtok, rinst, age, vage, seen, why, born,\n                 sroom, stok, sreason,", "ClaimsConsistent"),
 ("G20", "", "a join resets the alone timer",
  "  /\\ alone' = [alone EXCEPT ![r] = IF Cardinality(m) = 1 THEN 0 ELSE Off]",
  "  /\\ alone' = [alone EXCEPT ![r] = IF Cardinality(m) = 1 THEN 0 ELSE alone[r]]", "TimerShape"),
 ("G21", "", "verdict: match slot AND instance (slot only)",
  "Matches(p) == rst[p.slot] = \"verifying\" /\\ rinst[p.slot] = p.inst",
  "Matches(p) == rst[p.slot] = \"verifying\"", "LiveCreatorVerified"),
 ("G22", "", "verdict: match by room id instead of instance",
  "Matches(p) == rst[p.slot] = \"verifying\" /\\ rinst[p.slot] = p.inst",
  "Matches(p) == rst[p.slot] = \"verifying\" /\\ RoomId(p.slot) = Tok(p.tok).room", "LiveCreatorVerified"),
 ("G23", "", "verdict: only while verifying (late ok on ending room)",
  "Matches(p) == rst[p.slot] = \"verifying\" /\\ rinst[p.slot] = p.inst",
  "Matches(p) == rst[p.slot] # \"free\" /\\ rinst[p.slot] = p.inst", "EndedStaysEnding"),
 ("G24", "_host", "host end: newest wins",
  "  /\\ Active(r) /\\ ts >= born[r] /\\ ts >= seen[r]\n", "  /\\ Active(r) /\\ ts >= born[r]\n", "HostEndValid"),
 ("G25", "", "free: only when no member remains",
  "  /\\ rst[r] = \"ending\" /\\ mem[r] = {}\n", "  /\\ rst[r] = \"ending\"\n", "MemberConsistent"),
 ("G26", "", "free: only an ending room",
  "  /\\ rst[r] = \"ending\" /\\ mem[r] = {}\n", "  /\\ rst[r] # \"free\" /\\ mem[r] = {}\n", "FreedOnce"),
 ("G27", "", "end closes with a reason token",
  "  /\\ sreason' = [sreason EXCEPT ![s] = EndToken(why[r])]", "  /\\ sreason' = [sreason EXCEPT ![s] = \"\"]", "ClosingHasReason"),
 ("G32", "", "close member: detach from the room",
  "  /\\ spid' = [spid EXCEPT ![s] = NoId]\n  /\\ SetMem(r, mem[r] \\ {s})\n  /\\ Release(r, s)\n  /\\ UNCHANGED <<goneVars, rst, rtok, rinst, age, vage, seen, why, born,\n                 sroom, stok, shost,",
  "  /\\ spid' = [spid EXCEPT ![s] = NoId]\n  /\\ UNCHANGED <<mem, alone, empty>>\n  /\\ Release(r, s)\n  /\\ UNCHANGED <<goneVars, rst, rtok, rinst, age, vage, seen, why, born,\n                 sroom, stok, shost,", "MemberConsistent"),
 ("G33", "_live", "lifetime end action exists (liveness)",
  "  /\\ Active(r) /\\ age[r] = Life\n", "  /\\ FALSE /\\ Active(r) /\\ age[r] = Life\n", "LifeEnds"),
 ("G34", "_live", "ending closes every member (liveness)",
  "  /\\ rst[r] = \"ending\" /\\ s \\in mem[r]\n", "  /\\ rst[r] = \"ending\" /\\ s \\in mem[r] /\\ Cardinality(mem[r]) = 1\n", "EndedMembersClosed / EndingFreed"),
 ("G35", "_host", "host end: created at or after the room (re-created room id + host)",
  "  /\\ Active(r) /\\ ts >= born[r] /\\ ts >= seen[r]\n", "  /\\ Active(r) /\\ ts >= seen[r]\n", "HostEndValid"),
 ("G36", "_crefuse", "a refused create must not spend its token",
  "ELSE IF Tok(t).host # Tok(t).pk THEN \"create-host\" ELSE \"slots\", t, Tok(t).room, Tok(t).host)\n  /\\ UNCHANGED <<roomVars, envVars, ghostVars>>",
  "ELSE IF Tok(t).host # Tok(t).pk THEN \"create-host\" ELSE \"slots\", t, Tok(t).room, Tok(t).host)\n  /\\ cache' = cache \\cup {t}\n  /\\ UNCHANGED <<roomVars, fresh, pend, epoch, ghostVars>>", "RefusalSpendsNothing / CacheVerified"),
 ("G37", "_auth", "a refused join must not spend its token",
  "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ ~IsCreate(t) /\\ ~JoinOk(t)\n  /\\ Refuse(s, JoinKind(Tok(t).room, Tok(t).host, Tok(t).pk, TRUE), t, Tok(t).room, Tok(t).host)\n  /\\ UNCHANGED <<roomVars, envVars, ghostVars>>",
  "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ ~IsCreate(t) /\\ ~JoinOk(t)\n  /\\ Refuse(s, JoinKind(Tok(t).room, Tok(t).host, Tok(t).pk, TRUE), t, Tok(t).room, Tok(t).host)\n  /\\ cache' = cache \\cup {t}\n  /\\ UNCHANGED <<roomVars, fresh, pend, epoch, ghostVars>>", "RefusalSpendsNothing / CacheVerified"),
 ("G38", "", "create issues the NIP-05 request",
  "     /\\ pend' = pend \\cup {[slot |-> r, inst |-> s, tok |-> t]}\n", "     /\\ pend' = pend\n", "VerifyingHasRequest"),
 ("G39", "_host", "the newest open created_at is recorded",
  "  /\\ seen' = [seen EXCEPT ![r] = ts]", "  /\\ seen' = seen", "HostEndValid"),
 ("G40", "_live", "alone end is taken (liveness)",
  "  /\\ Active(r) /\\ alone[r] = Alone\n", "  /\\ FALSE /\\ Active(r) /\\ alone[r] = Alone\n", "AloneEnds"),
 ("G41", "_live", "empty end is taken (liveness)",
  "  /\\ Active(r) /\\ empty[r] = Grace\n", "  /\\ FALSE /\\ Active(r) /\\ empty[r] = Grace\n", "EmptyEnds"),
 ("G42", "_slots", "create: needs a free slot (refusal path exercised)",
  "  /\\ \\E r \\in Slots : rst[r] = \"free\"\n  /\\ ~\\E|||CHOOSE x \\in Slots : rst[x] = \"free\" IN", "  /\\ TRUE\n  /\\ ~\\E|||CHOOSE x \\in Slots : rst[x] = \"free\" \\/ x = MaxRooms IN", "MemberConsistent / RoomIdsUnique"),
 ("G43", "", "time waits for due timer ends",
  "  /\\ ~\\E r \\in Slots : Due(r)\n  /\\ \\/ \\E r \\in Slots : Occupied(r) /\\", "  /\\ \\/ \\E r \\in Slots : Occupied(r) /\\", "TimeWaitsForDueEnds"),
 ("G44", "_host", "creation second recorded at create",
  "     /\\ born' = [born EXCEPT ![r] = epoch]\n", "     /\\ born' = [born EXCEPT ![r] = 0]\n", "HostEndValid (ghost bornG)"),
 ("G45", "", "Due includes the lifetime term",
  "  /\\ \\/ age[r] = Life\n     \\/ alone[r] = Alone", "  /\\ \\/ FALSE\n     \\/ alone[r] = Alone", "TimeWaitsForDueEnds"),
 ("G46", "", "Due includes the alone term",
  "     \\/ alone[r] = Alone\n     \\/ empty[r] = Grace\n     \\/ rst[r] = \"verifying\" /\\ vage[r] = VerifyTO\n\nTick",
  "     \\/ FALSE\n     \\/ empty[r] = Grace\n     \\/ rst[r] = \"verifying\" /\\ vage[r] = VerifyTO\n\nTick", "TimeWaitsForDueEnds"),
 ("G47", "", "Due includes the empty term",
  "     \\/ empty[r] = Grace\n     \\/ rst[r] = \"verifying\" /\\ vage[r] = VerifyTO\n\nTick",
  "     \\/ FALSE\n     \\/ rst[r] = \"verifying\" /\\ vage[r] = VerifyTO\n\nTick", "TimeWaitsForDueEnds"),
 ("G48", "", "Due includes the verify-timeout term",
  "     \\/ rst[r] = \"verifying\" /\\ vage[r] = VerifyTO\n\nTick",
  "     \\/ FALSE\n\nTick", "TimeWaitsForDueEnds"),
 ("G49", "_replay", "expired refusal only for a stale token",
  "  /\\ sst[s] = \"idle\" /\\ ~fresh[t]\n  /\\ Refuse(s, \"expired\"", "  /\\ sst[s] = \"idle\"\n  /\\ Refuse(s, \"expired\"", "RefusalJustified"),
 ("G50", "_replay", "replay refusal only for a cached id",
  "  /\\ sst[s] = \"idle\" /\\ fresh[t] /\\ t \\in cache\n", "  /\\ sst[s] = \"idle\" /\\ fresh[t]\n", "RefusalJustified"),
 ("G51", "_replay", "busy refusal only when the cache is full",
  "/\\ t \\notin cache /\\ Cardinality(cache) >= CacheCap\n  /\\ Refuse(s, \"busy\"", "/\\ t \\notin cache\n  /\\ Refuse(s, \"busy\"", "RefusalJustified"),
 ("G52", "", "create refusal only when the create rules fail",
  "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ IsCreate(t) /\\ ~CreateAllowed(t)\n", "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ IsCreate(t)\n", "RefusalJustified"),
 ("G53", "_auth", "token join refusal only when the join rules fail",
  "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ ~IsCreate(t) /\\ ~JoinOk(t)\n", "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ ~IsCreate(t)\n", "RefusalJustified"),
 ("G54", "", "open join refusal only when the join rules fail",
  "  /\\ ~(r # NoSlot /\\ Host(r) = h /\\ CanJoin(r, \"anon\", FALSE))\n", "  /\\ TRUE\n", "RefusalJustified"),
 ("G55", "_auth", "id-taken only for another key (auth room)",
  "  /\\ ~SameKey(r, claim[r][i], s)\n", "  /\\ TRUE\n", "CloseJustified"),
 ("G56", "_auth", "replace only for the same key",
  "  /\\ SameKey(r, h, s)\n", "  /\\ TRUE\n", "CloseJustified"),
 ("G57", "_host", "replace only in an auth room",
  "  /\\ Mode(r) = \"auth\" /\\ stok[a] # NoTok /\\ stok[b] # NoTok\n", "  /\\ stok[a] # NoTok /\\ stok[b] # NoTok\n", "CloseJustified"),
 ("G58", "", "a session never goes back (leave -> idle)",
  "  /\\ sst[s] = \"member\"\n  /\\ sst' = [sst EXCEPT ![s] = \"gone\"]\n", "  /\\ sst[s] = \"member\"\n  /\\ sst' = [sst EXCEPT ![s] = \"idle\"]\n", "SessionsOneShot"),
 ("G59", "_live", "the transport finishes a close (liveness)",
  "  /\\ sst[s] = \"closing\"\n  /\\ sst' = [sst EXCEPT ![s] = \"gone\"]\n", "  /\\ FALSE /\\ sst[s] = \"closing\"\n  /\\ sst' = [sst EXCEPT ![s] = \"gone\"]\n", "ClosingGone"),
 ("G60", "_gone", "create refused for a recently ended id",
  "  /\\ ~Recently(Tok(t).room)\n  /\\ Tok(t).host = Tok(t).pk\n", "  /\\ Tok(t).host = Tok(t).pk\n", "NoEarlyRecreate"),
 ("G66", "_live", "time runs while an ended id is blocked",
  "     \\/ \\E j \\in GSlots : Young(j)   \\*", "     \\/ FALSE   \\*", "GoneExpires"),
 ("G67", "_gone", "room-ended is checked before the creator and capacity rules",
  "  /\\ Refuse(s, IF Recently(Tok(t).room) THEN \"gone\"", "  /\\ Refuse(s, IF FALSE THEN \"gone\"", "RefusalJustified"),
 ("G68", "_wide", "SlotOf picks the slot of that room (oracle and->or#84 survivor)",
  "             THEN CHOOSE r \\in Slots : Occupied(r) /\\ RoomId(r) = q\n", "             THEN CHOOSE r \\in Slots : Occupied(r) \\/ RoomId(r) = q\n", "RefusalJustified"),
 ("G61", "_gone", "only a room that reached live leaves an entry",
  "  IF rst[r] = \"live\"\n  THEN /\\ gid'", "  IF TRUE\n  THEN /\\ gid'", "GoneRecorded"),
 ("G62", "", "an end writes its id to the table",
  "  THEN /\\ gid' = [gid EXCEPT ![gnext] = RoomId(r)]\n", "  THEN /\\ gid' = gid\n", "GoneRecorded / NoEarlyRecreate"),
 ("G64", "_gone", "the ring cursor advances (oldest-first eviction)",
  "       /\\ gnext' = (gnext % GoneCap) + 1\n", "       /\\ gnext' = gnext\n", "RingEvictsOnlyWhenFull"),
 ("G65", "_live", "Tick ages the table",
  "  /\\ gage' = [j \\in GSlots |-> IF gid[j] # NoRoom THEN Min(gage[j] + 1, Gone) ELSE gage[j]]\n  /\\ lastEnd'", "  /\\ gage' = [j \\in GSlots |-> IF gid[j] # NoRoom THEN gage[j] ELSE gage[j]]\n  /\\ lastEnd'", "GoneExpires"),
 ("G69", "_gone", "a missing or ending room is room-ended while its id is recently ended",
  "IF Recently(q) THEN \"gone\" ELSE \"nosuch\"", "IF FALSE THEN \"gone\" ELSE \"nosuch\"", "RefusalJustified"),
 ("G70", "_live", "late verdicts are dropped (the resolver drains pend)",
  "VerdictIgnored(p) ==\n  /\\ p \\in pend /\\ ~Matches(p)\n", "VerdictIgnored(p) ==\n  /\\ FALSE /\\ p \\in pend /\\ ~Matches(p)\n", "PendDrains"),
 ("G71", "_live", "the resolver answers (fairness for PendDrains; oracle UNVERIFIED and->or#354)",
  "            /\\ \\A p \\in [slot : Slots, inst : Sessions, tok : TokIds] :\n                 WF_vars(VerdictOk(p) \\/ VerdictFail(p) \\/ VerdictIgnored(p))\n", "            /\\ TRUE\n", "PendDrains"),
 ("G73", "_host", "host ended: not beyond now + skew (B5a, chatroom_host_news)",
  "  /\\ ts <= epoch + Skew   \\* ended: not beyond now + skew\n", "  /\\ TRUE   \\* ended: not beyond now + skew\n", "HostEndValid / EndJustified"),
 ("G74", "_host", "host open: not beyond now + skew (B5a, chatroom_host_news)",
  "  /\\ ts <= epoch + Skew   \\* open: not beyond now + skew\n", "  /\\ TRUE   \\* open: not beyond now + skew\n", "OpenInRange"),
 ("G75", "_host", "open: ghost openMax recorded (rx r6 UNVERIFIED eq->neq#233 rewritten: not updated)",
  "  /\\ openMax' = [openMax EXCEPT ![r] = Max(@, ts)]\n", "  /\\ openMax' = openMax\n", "HostEndValid / OpenInRange (ghost class if green)"),
 ("G76", "_host", "open: seen records ts (rx r6 UNVERIFIED eq->neq#231 rewritten: one second less)",
  "  /\\ seen' = [seen EXCEPT ![r] = ts]\n", "  /\\ seen' = [seen EXCEPT ![r] = ts - 1]\n", "HostEndValid"),
 ("G77", "_host", "open: seen records ts (one second more: blocks an equal-dated ended)",
  "  /\\ seen' = [seen EXCEPT ![r] = ts]\n", "  /\\ seen' = [seen EXCEPT ![r] = ts + 1]\n", "HostNewsHonoured"),
 ("G78", "_host", "ended: an equal created_at goes to ended (tie restricted to >)",
  "  /\\ Active(r) /\\ ts >= born[r] /\\ ts >= seen[r]\n", "  /\\ Active(r) /\\ ts >= born[r] /\\ ts > seen[r]\n", "HostNewsHonoured"),
 ("G79", "", "ended: accepted up to now + Skew (bound restricted to now - Skew; rx r6 plus->minus survivor)",
  "  /\\ ts <= epoch + Skew   \\* ended: not beyond now + skew\n", "  /\\ ts <= epoch - Skew   \\* ended: not beyond now + skew\n", "HostNewsHonoured"),
 ("G80", "", "open: accepted up to now + Skew (bound restricted to now - Skew; rx r6 plus->minus#10 survivor)",
  "  /\\ ts <= epoch + Skew   \\* open: not beyond now + skew\n", "  /\\ ts <= epoch - Skew   \\* open: not beyond now + skew\n", "HostNewsHonoured"),
 ("G72", "_ring", "StartEnding records evictions (oracle UNVERIFIED on the evicted update)",
  "  /\\ evicted' = IF rst[r] = \"live\"\n                THEN (IF gid[gnext] # NoRoom /\\ gage[gnext] < Gone THEN evicted \\cup {gid[gnext]} ELSE evicted)\n                     \\ {RoomId(r)}\n                ELSE evicted\n", "  /\\ evicted' = evicted\n", "NoEarlyRecreate"),
]

def classify(out):
    m = re.search(r"(Invariant|Action property|Temporal properties were) (\w+)? ?(is )?violated", out)
    if "violated" in out:
        line = next(l for l in out.splitlines() if "violated" in l)
        return "killed", line.strip()
    if "No error has been found" in out:
        return "SURVIVOR", ""
    if "Parse Error" in out or "Semantic error" in out or "***Parse" in out:
        return "invalid", ""
    err = next((l for l in out.splitlines() if l.startswith("Error")), "?")
    return "UNVERIFIED", err

def main():
    base = open(BASE).read()
    want = set(sys.argv[1:])
    for mid, cfg, what, old, new, expect in M:
        if want and mid not in want:
            continue
        cfg = os.environ.get("MUT_CFG", cfg)   # re-run a guard on another cfg (round 6: _timers)
        mut, bad = base, False
        for o_, n_ in zip(old.split("|||"), new.split("|||")):
            if mut.count(o_) != 1:
                bad = True
            mut = mut.replace(o_, n_)
        if bad:
            print(f"{mid} NOT-APPLIED (pattern not unique) {what}", flush=True); continue
        assert mut != base
        d = os.path.join(HERE, "mut", mid); os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "MoqtChatRooms.tla"), "w").write(mut)
        shutil.copy(os.path.join(LOOP, f"MoqtChatRooms{cfg}.cfg"), os.path.join(d, "MoqtChatRooms.cfg"))
        env = dict(os.environ, JAVA_TOOL_OPTIONS="-Xmx768m")
        try:
            out = subprocess.run(["tlc", "-workers", "1", "-deadlock", "-metadir", os.path.join(d, "meta"),
                                  "-config", "MoqtChatRooms.cfg", "MoqtChatRooms.tla"],
                                 cwd=d, env=env, capture_output=True, text=True, timeout=TIMEOUT).stdout
            verdict, why = classify(out)
        except subprocess.TimeoutExpired:
            out, verdict, why = "", "TIMEOUT", ""
        open(os.path.join(d, "tlc.log"), "w").write(out)
        shutil.rmtree(os.path.join(d, "meta"), ignore_errors=True)
        print(f"{mid} {verdict:10} cfg=MoqtChatRooms{cfg}.cfg guard='{what}' expect={expect} :: {why}", flush=True)

main()
