#!/usr/bin/env python3
"""Round-2 re-check of the reviewer's unverified classes on the FINAL spec, one
meaningful rewrite at a time: Init conjuncts (one variable starts dirty), token
table (a token bound to another valid record), rtok corrupted in an unrelated
step, FreeSlot that does not free, `seen` reset in refusal / token steps.
Each rewrite runs on its cfgs until one kills it. Usage: recheck2.py [ID ...]"""
import os, re, shutil, subprocess, sys, concurrent.futures

HERE = os.path.dirname(os.path.abspath(__file__))
LOOP = os.path.dirname(HERE)
BASE = open(os.path.join(LOOP, "MoqtChatRooms.tla")).read()
TIMEOUT = int(os.environ.get("MUT_TIMEOUT", "300"))
J = []

# Init: one variable starts with a non-initial (type-correct) value
dirty = {
    "rst": '[r \\in Slots |-> IF r = 1 THEN "ending" ELSE "free"]',
    "rtok": '[r \\in Slots |-> IF r = 1 THEN "tA1" ELSE NoTok]',
    "rinst": '[r \\in Slots |-> IF r = 1 THEN CHOOSE x \\in Sessions : TRUE ELSE NoSess]',
    "mem": '[r \\in Slots |-> IF r = 1 THEN Sessions ELSE {}]',
    "claim": '[r \\in Slots |-> [i \\in PIds |-> IF r = 1 /\\ i = 1 THEN CHOOSE x \\in Sessions : TRUE ELSE NoSess]]',
    "age": '[r \\in Slots |-> IF r = 1 THEN 1 ELSE 0]',
    "alone": '[r \\in Slots |-> IF r = 1 THEN 0 ELSE Off]',
    "empty": '[r \\in Slots |-> IF r = 1 THEN 0 ELSE Off]',
    "vage": '[r \\in Slots |-> IF r = 1 THEN 1 ELSE 0]',
    "seen": '[r \\in Slots |-> IF r = 1 THEN TsMax ELSE 0]',
    "why": '[r \\in Slots |-> IF r = 1 THEN "host" ELSE "none"]',
    "born": '[r \\in Slots |-> IF r = 1 THEN TsMax ELSE 0]',
    "sst": '[s \\in Sessions |-> "gone"]',
    "sroom": '[s \\in Sessions |-> 1]',
    "stok": '[s \\in Sessions |-> CHOOSE x \\in TokIds : TRUE]',
    "spid": '[s \\in Sessions |-> 1]',
    "sreason": '[s \\in Sessions |-> "refused"]',
    "shost": '[s \\in Sessions |-> "p1"]',
    "cache": 'TokIds',
    "fresh": '[t \\in TokIds |-> FALSE]',
    "pend": '{[slot |-> 1, inst |-> CHOOSE x \\in Sessions : TRUE, tok |-> CHOOSE x \\in TokIds : TRUE]}',
    "epoch": 'TsMax',
    "admitted": 'TokIds',
    "accN": '[t \\in TokIds |-> 1]',
    "freeN": '[s \\in Sessions |-> 1]',
    "endedI": 'Sessions',
    "hend": '[r \\in Slots |-> TsMax]',
    "openMax": '[r \\in Slots |-> TsMax]',
    "bornG": '[r \\in Slots |-> TsMax]',
    "gid": '[j \\in GSlots |-> "A"]',
    "gage": '[j \\in GSlots |-> 1]',
    "gnext": 'GoneCap',
    "lastEnd": '[q \\in RoomIds |-> 0]',
    "sreq": '[s \\in Sessions |-> [k |-> "forged", t |-> NoTok, q |-> "A", h |-> "p1", i |-> 1]]',
}
init_block = BASE.split("Init ==", 1)[1].split("\n\n", 1)[0]
for v, val in dirty.items():
    m = re.search(rf"^  /\\ {v} = (.+)$", init_block, re.M)
    J.append((f"I-{v}", ",_host,_replay,_auth", f"Init: {v} starts dirty",
              f"  /\\ {v} = {m.group(1)}\n", f"  /\\ {v} = {val}\n"))

# token table: bind one token id to another token's record (scenario data change)
rows = re.findall(r'^(\s+(?:CASE|\[\]) t = "(\w+)"\s+-> )(T\([^)]*\))', BASE, re.M)
recs = [r[2] for r in rows]
for k, (pre, tid, rec) in enumerate(rows):
    other = next(recs[(k + d) % len(recs)] for d in range(1, len(recs)) if recs[(k + d) % len(recs)] != rec)
    J.append((f"K-{tid}", ",_auth,_replay", f"token {tid} carries another record",
              pre + rec, pre + other))

# rtok corrupted (room bound to another token) in an unrelated step
def act_block(name):
    """The whole action definition text (unique), from its header to the blank line."""
    key = f"\n{name}(" if f"\n{name}(" in BASE else f"\n{name} =="
    body = BASE.split(key, 1)[1].split("\n\n", 1)[0]
    return key[1:] + body


def frame_rewrite(name, fn):
    blk = act_block(name)
    m = re.search(r"  /\\ UNCHANGED <<([^>]*)>>", blk, re.S)
    return blk, blk.replace(m.group(0), fn(m.group(0)))
for name, cfgs in [("JoinTok", ",_auth"), ("JoinOpen", ",_auth"), ("ExpiredRefused", "_replay,_cachefull"),
                   ("CacheFullRefused", "_cachefull"), ("TokenStale", "_replay"), ("Evict", "_replay"),
                   ("ClaimTaken", ",_auth"), ("HostOpenSeen", "_host"), ("HostEnded", "_host,_mix"),
                   ("Claim", ",_auth"), ("CloseMember", ",_auth"), ("CreateRefused", ",_crefuse"), ("EndAlone", ",_auth"),
                   ("EndEmpty", ",_auth"), ("EndLife", ",_auth"), ("ForgedRefused", ",_auth"), ("JoinOpenRefused", ",_auth"),
                   ("JoinTokRefused", ",_auth"), ("ReplayRefused", "_replay,_auth"), ("Second", "_host,_mix"), ("Tick", ",_auth"),
                   ("TransportGone", ",_auth"), ("VerdictFail", ",_auth"), ("VerdictIgnored", ",_auth"), ("VerdictOk", ",_auth"),
                   ("VerifyTimeout", ",_auth")]:
    def f(fr):
        new = (fr.replace("roomVars", "rst, rinst, mem, claim, age, alone, empty, vage, seen, why, born, gid, gage, gnext")
               if "roomVars" in fr else fr.replace("rtok, ", ""))
        return new + ("\n  /\\ rtok' = [r_z \\in Slots |-> IF Occupied(r_z) /\\ \\E x \\in TokIds : x # rtok[r_z]"
                      "\n                            THEN CHOOSE x \\in TokIds : x # rtok[r_z] ELSE rtok[r_z]]")
    old, new = frame_rewrite(name, f)
    J.append((f"T-{name}", cfgs, f"rtok of occupied rooms rebound in {name}", old, new))

# FreeSlot that does not free (state stays ending, identity kept) but counts a free
J.append(("F-405", ",_host", "FreeSlot keeps the room (no state change but counts a free)",
          "  /\\ rst' = [rst EXCEPT ![r] = \"free\"]\n  /\\ freeN' = [freeN EXCEPT ![rinst[r]] = Min(@ + 1, 2)]\n  /\\ rtok' = [rtok EXCEPT ![r] = NoTok]\n  /\\ rinst' = [rinst EXCEPT ![r] = NoSess]\n",
          "  /\\ UNCHANGED <<rst, rtok, rinst>>\n  /\\ freeN' = [freeN EXCEPT ![rinst[r]] = Min(@ + 1, 2)]\n"))

# seen reset in refusal / token steps (reviewer M2a..M2e on the final text)
for name, cfgs in [("ExpiredRefused", "_cachefull"), ("TokenStale", "_cachefull"), ("Evict", "_cachefull"),
                   ("CacheFullRefused", "_cachefull"), ("CreateRefused", "_crefuse")]:
    def f(fr):
        new = (fr.replace("roomVars", "rst, rtok, rinst, mem, claim, age, alone, empty, vage, why, born, gid, gage, gnext")
               if "roomVars" in fr else fr.replace("seen, ", ""))
        return new + "\n  /\\ seen' = [r \\in Slots |-> 0]"
    old, new = frame_rewrite(name, f)
    J.append((f"S-{name}", cfgs, f"seen reset in {name}", old, new))


def classify(out):
    if "violated" in out:
        return "killed", next(l for l in out.splitlines() if "violated" in l).strip()
    if "No error has been found" in out:
        return "SURVIVOR", ""
    if "Parse Error" in out or "Semantic error" in out or "***Parse" in out:
        return "invalid", ""
    return "UNVERIFIED", next((l for l in out.splitlines() if l.startswith("Error")), "?")


def run(job):
    mid, cfgs, what, old, new = job
    if BASE.count(old) != 1:
        return f"{mid} NOT-APPLIED ({BASE.count(old)}x) {what}"
    mut = BASE.replace(old, new)
    assert mut != BASE
    d = os.path.join(HERE, "rc2", mid)
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "MoqtChatRooms.tla"), "w").write(mut)
    env = dict(os.environ, JAVA_TOOL_OPTIONS="-Xmx512m")
    res, why = [], ""
    for c in cfgs.split(","):
        shutil.copy(os.path.join(LOOP, f"MoqtChatRooms{c}.cfg"), os.path.join(d, "MoqtChatRooms.cfg"))
        try:
            out = subprocess.run(["tlc", "-workers", "1", "-deadlock", "-metadir", os.path.join(d, "meta"),
                                  "-config", "MoqtChatRooms.cfg", "MoqtChatRooms.tla"], cwd=d, env=env,
                                 capture_output=True, text=True, timeout=TIMEOUT).stdout
            v, why = classify(out)
        except subprocess.TimeoutExpired:
            out, v = "", "TIMEOUT"
        shutil.rmtree(os.path.join(d, "meta"), ignore_errors=True)
        open(os.path.join(d, f"tlc{c or '_main'}.log"), "w").write(out)
        res.append(f"{c or 'main'}:{v}")
        if v in ("killed", "TIMEOUT"):
            break
    ks = {r.split(":")[1] for r in res}
    verdict = ("killed" if "killed" in ks else "killed(timeout)" if "TIMEOUT" in ks else
               "invalid" if ks == {"invalid"} else "UNVERIFIED" if "UNVERIFIED" in ks else "SURVIVOR")
    return f"{mid:18} {verdict:10} {what} :: {' '.join(res)} :: {why}"


want = set(sys.argv[1:])
jobs = [j for j in J if not want or j[0] in want]
with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
    for line in pool.map(run, jobs):
        print(line, flush=True)
