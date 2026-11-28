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

# (id, cfg suffixes (comma), what, old, new, oracle labels it re-checks)
M = [
 ("R01", ",_limit,_replay", "SlotOf returns any occupied slot",
  "             THEN CHOOSE r \\in Slots : Occupied(r) /\\ RoomId(r) = q", "             THEN CHOOSE r \\in Slots : Occupied(r)", "eq->neq#38"),
 ("R02", ",_full", "Claim by a closing session",
  "  /\\ sst[s] = \"member\" /\\ Active(r) /\\ spid[s] = NoId /\\ claim[r][i] = NoSess\n",
  "  /\\ sst[s] = \"closing\" /\\ Active(r) /\\ spid[s] = NoId /\\ claim[r][i] = NoSess\n", "eq->neq#117"),
 ("R03", ",_full", "ClaimTaken by a closing session",
  "  /\\ sst[s] = \"member\" /\\ Active(r) /\\ spid[s] = NoId\n  /\\ claim[r][i] \\notin",
  "  /\\ sst[s] = \"closing\" /\\ Active(r) /\\ spid[s] = NoId\n  /\\ claim[r][i] \\notin", "eq->neq#124"),
 ("R04", ",_replay", "Create forgets to admit the session",
  "     /\\ Admit(s, r, t, Tok(t).host)\n  /\\ Accept(t)\n  /\\ UNCHANGED <<spid, sreason, fresh, freeN, endedI>>",
  "     /\\ UNCHANGED <<sst, shost, sroom, stok>>\n  /\\ Accept(t)\n  /\\ UNCHANGED <<spid, sreason, fresh, freeN, endedI>>", "and->or#99"),
 ("R05", ",_auth,_replay", "JoinTok forgets to admit the session",
  "     /\\ SetMem(r, mem[r] \\cup {s})\n     /\\ Admit(s, r, t, Tok(t).host)\n",
  "     /\\ SetMem(r, mem[r] \\cup {s})\n     /\\ UNCHANGED <<sst, shost, sroom, stok>>\n", "and->or#115"),
 ("R06", ",_auth,_replay", "JoinTok forgets to consume the token",
  "     /\\ Admit(s, r, t, Tok(t).host)\n  /\\ Accept(t)\n  /\\ UNCHANGED <<rst, rtok, rinst, claim, age, vage, seen, why, spid, sreason,\n                 fresh, pend, freeN, endedI, hend>>",
  "     /\\ Admit(s, r, t, Tok(t).host)\n  /\\ UNCHANGED <<cache, verified, accN>>\n  /\\ UNCHANGED <<rst, rtok, rinst, claim, age, vage, seen, why, spid, sreason,\n                 fresh, pend, freeN, endedI, hend>>", "and->or#113"),
 ("R07", ",_limit", "CreateRefused refuses without consuming the token",
  "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ IsCreate(t) /\\ ~CreateAllowed(t)\n  /\\ Refuse(s) /\\ Accept(t)\n",
  "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ IsCreate(t) /\\ ~CreateAllowed(t)\n  /\\ Refuse(s) /\\ UNCHANGED <<cache, verified, accN>>\n", "and->or#107 (198)"),
 ("R08", ",_limit", "CreateRefused consumes the token but leaves the session idle",
  "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ IsCreate(t) /\\ ~CreateAllowed(t)\n  /\\ Refuse(s) /\\ Accept(t)\n",
  "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ IsCreate(t) /\\ ~CreateAllowed(t)\n  /\\ UNCHANGED sessVars /\\ Accept(t)\n", "and->or#107 (198)"),
 ("R09", ",_auth,_full", "JoinTokRefused refuses without consuming the token",
  "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ ~IsCreate(t) /\\ ~JoinOk(t)\n  /\\ Refuse(s) /\\ Accept(t)\n",
  "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ ~IsCreate(t) /\\ ~JoinOk(t)\n  /\\ Refuse(s) /\\ UNCHANGED <<cache, verified, accN>>\n", "and->or#123 (214)"),
 ("R10", ",_auth,_full", "JoinTokRefused consumes the token but leaves the session idle",
  "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ ~IsCreate(t) /\\ ~JoinOk(t)\n  /\\ Refuse(s) /\\ Accept(t)\n",
  "  /\\ sst[s] = \"idle\" /\\ TokenOk(t) /\\ ~IsCreate(t) /\\ ~JoinOk(t)\n  /\\ UNCHANGED sessVars /\\ Accept(t)\n", "and->or#123 (214)"),
 ("R11", "_limit", "per key/domain check: any differing room blocks (eq->neq#59 at 149) [with tQ]",
  "(Host(r) = Tok(t).pk \\/ Dom(r) = Tok(t).dom)", "(Host(r) # Tok(t).pk \\/ Dom(r) # Tok(t).dom)", "eq->neq#59"),
 ("R12", "_limit", "G03 again with tQ (same key and domain)",
  "  /\\ ~\\E r \\in Slots : Active(r) /\\ (Host(r) = Tok(t).pk \\/ Dom(r) = Tok(t).dom)", "  /\\ TRUE", "-"),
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
        n = base.count(old)
        if n != 1:
            print(f"{mid} NOT-APPLIED (pattern found {n}x) {what}", flush=True); continue
        mut = base.replace(old, new)
        assert mut != base
        d = os.path.join(HERE, "rw", mid); os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "MoqtChatRooms.tla"), "w").write(mut)
        env = dict(os.environ, JAVA_TOOL_OPTIONS="-Xmx768m")
        res = []
        for c in cfg.split(","):
            shutil.copy(os.path.join(LOOP, f"MoqtChatRooms{c}.cfg"), os.path.join(d, "MoqtChatRooms.cfg"))
            try:
                out = subprocess.run(["tlc", "-workers", "2", "-deadlock", "-metadir", os.path.join(d, "meta"),
                                      "-config", "MoqtChatRooms.cfg", "MoqtChatRooms.tla"],
                                     cwd=d, env=env, capture_output=True, text=True, timeout=TIMEOUT).stdout
                verdict, why = classify(out)
            except subprocess.TimeoutExpired:
                out, verdict, why = "", "TIMEOUT", ""
            res.append(f"{c or 'main'}:{verdict}")
            if verdict in ("killed", "TIMEOUT"):
                break
        why = " ".join(res) + " :: " + why
        open(os.path.join(d, "tlc.log"), "w").write(out)
        shutil.rmtree(os.path.join(d, "meta"), ignore_errors=True)
        print(f"{mid} {verdict:10} cfg=MoqtChatRooms{cfg}.cfg guard='{what}' expect={expect} :: {why}", flush=True)

main()
