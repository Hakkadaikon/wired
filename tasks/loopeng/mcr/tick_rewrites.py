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
 ("T01", "", "Tick forgets age (oracle eq->neq#148)",
  "THEN Min(age[r] + 1, Life) ELSE age[r]]", "THEN age[r] ELSE age[r]]", "eq->neq#148"),
 ("T02", "", "Tick forgets alone (eq->neq#149)",
  "THEN Min(alone[r] + 1, Alone) ELSE alone[r]]", "THEN alone[r] ELSE alone[r]]", "eq->neq#149"),
 ("T03", "", "Tick forgets empty (eq->neq#150)",
  "THEN Min(empty[r] + 1, Grace) ELSE empty[r]]", "THEN empty[r] ELSE empty[r]]", "eq->neq#150"),
 ("T04", "", "Tick forgets vage (eq->neq#151)",
  "THEN Min(vage[r] + 1, VerifyTO) ELSE vage[r]]", "THEN vage[r] ELSE vage[r]]", "eq->neq#151"),
 ("T05", "", "vage advances for non-verifying rooms (eq->neq#152)",
  "  /\\ vage' = [r \\in Slots |-> IF rst[r] = \"verifying\"", "  /\\ vage' = [r \\in Slots |-> IF rst[r] # \"verifying\"", "eq->neq#152"),
 ("T06", "_limit", "per key/domain: Dom compare flipped (eq->neq#59) with tR",
  "(Host(r) = Tok(t).pk \\/ Dom(r) = Tok(t).dom)", "(Host(r) = Tok(t).pk \\/ Dom(r) # Tok(t).dom)", "eq->neq#59"),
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
        d = os.path.join(HERE, "rw2", mid); os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "MoqtChatRooms.tla"), "w").write(mut)
        env = dict(os.environ, JAVA_TOOL_OPTIONS="-Xmx768m")
        res = []
        for c in cfg.split(","):
            shutil.copy(os.path.join(LOOP, f"MoqtChatRooms{c}.cfg"), os.path.join(d, "MoqtChatRooms.cfg"))
            try:
                out = subprocess.run(["tlc", "-workers", "1", "-deadlock", "-metadir", os.path.join(d, "meta"),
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
