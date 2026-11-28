#!/usr/bin/env python3
"""Full regex mutation oracle on the FINAL MoqtChatRooms.tla, one TLC at a time.
Uses the plugin oracle's own MUTATIONS / apply_one_mutation / run_mutant.
Per mutant:
  * comment-only change (text equal after stripping comments) -> EQ-comment, not run
  * cascade A over the small/medium cfgs, stop at the first kill / invalid
  * survivors of cascade A on design lines (before the property section) and on
    Due / Fairness / LiveSpec lines get cascade B (big cfgs; _live for Due,
    fairness and temporal lines)
Output: one line per mutant, appended. Resumable: labels already in the output are skipped.
Usage: rx_full.py <out.log>"""
import importlib.util, os, re, shutil, sys

sp = importlib.util.spec_from_file_location("oracle", shutil.which("tla_mutate_oracle.py"))
o = importlib.util.module_from_spec(sp); sp.loader.exec_module(o)
HERE = os.path.dirname(os.path.abspath(__file__))
LOOP = os.path.dirname(HERE)
SPEC = os.path.join(LOOP, "MoqtChatRooms.tla")
src = open(SPEC).read()
lines = src.splitlines()
OUT = sys.argv[1]
done = set(re.findall(r"^\S+\s+(\S+@\d+) ", open(OUT).read(), re.M)) if os.path.exists(OUT) else set()
A = ["", "_auth", "_full", "_slots", "_replay", "_host", "_limit", "_cachefull"]
B = ["_crefuse", "_wide"]
HOSTDEFS = {"HostOpenSeen", "HostEnded", "Second", "Create", "FreeSlot"}
# round 4 (-workers 1): the big cfgs only where their extra scenario matters
CREDEFS = {"Create", "CreateRefused", "CreateAllowed", "IsCreate"}
WIDEDEFS = {"JoinTok", "JoinTokRefused", "JoinOpen", "JoinOpenRefused", "CanJoin", "JoinOk", "JoinKind",
            "Admit", "Refuse", "Claim", "ClaimTaken", "Replace", "SameKey", "Leave", "CloseMember",
            "SetMem", "Release", "TransportGone"}
MIXDEFS = {"HostOpenSeen", "HostEnded", "Second", "FreeSlot"}
# R10: the recently-ended table is exercised by _gone (3 sessions, one slot, two entries)
GONEDEFS = {"Young", "Recently", "NoteGone", "StartEnding", "JoinKind", "JoinTokRefused", "JoinOpenRefused",
            "CreateAllowed", "CreateRefused", "Create", "IsCreate", "Tick"}
def bcfgs(name):
    return (["_gone"] if name in GONEDEFS else []) + ((["_crefuse"] if name in CREDEFS else []) + (["_wide"] if name in WIDEDEFS else [])
            + (["_mix"] if name in MIXDEFS | {"Create"} else []))
TO = int(os.environ.get("MUT_TIMEOUT", "900"))


def strip(t):
    t = re.sub(r"\(\*.*?\*\)", "", t, flags=re.S)
    return re.sub(r"\\\*[^\n]*", "", t)


def line_no(label):
    return o.line_of(src, label)


prop_start = next(i for i, l in enumerate(lines, 1) if l.startswith("(* Safety: invariants *)"))
TEMPORAL = {"LifeEnds", "AloneEnds", "EmptyEnds", "EndedMembersClosed", "EndingFreed", "VerifyResolves", "TimeAdvances"}
def defname(ln):
    for i in range(ln - 1, -1, -1):
        m = re.match(r"^(\w+)(?:\([^)]*\))? ==", lines[i])
        if m:
            return m.group(1)


def region(ln):
    name = None
    for i in range(ln - 1, -1, -1):
        m = re.match(r"^(\w+)(?:\([^)]*\))? ==", lines[i])
        if m:
            name = m.group(1); break
    if name in ("Due", "Fairness", "LiveSpec", "Spec"):
        return "timing"
    if ln >= prop_start:
        return "temporal" if name in TEMPORAL else "property"
    return "design"


def first_bullet(label):
    """and->or on the leading /\\ of the FIRST item of a junction list: the list becomes a
    one-item \\/ list followed by the same /\\ items, i.e. the same formula (or a parse error)."""
    if not label.startswith("and->or"):
        return False
    off = int(label.rsplit("@", 1)[1])
    ls = src.rfind("\n", 0, off) + 1
    if src[ls:off].strip():
        return False
    col = off - ls
    j = src.count("\n", 0, off) - 1
    while j >= 0 and not lines[j].strip():
        j -= 1
    prev = lines[j]
    return not (prev[col:col + 2] in ("/\\", "\\/") and not prev[:col].strip())


# ONLY_LINES=<file>: judge only the sites on these line numbers (a rerun on the lines changed since a full run)
ONLY_LINES = ({int(x) for x in open(os.environ["ONLY_LINES"]).read().split()} if os.environ.get("ONLY_LINES") else None)
muts = [m for n, p, r in o.MUTATIONS for m in o.apply_one_mutation(src, n, p, r)]
base_s = strip(src)
with open(OUT, "a") as out:
    print(f"# {len(muts)} mutants on {SPEC}", file=out, flush=True)
    for label, mut in muts:
        if label in done:
            continue
        ln = line_no(label)
        if ONLY_LINES is not None and ln not in ONLY_LINES:
            continue
        txt = lines[ln - 1].strip()[:70]
        if strip(mut) == base_s:
            print(f"EQ-comment {label} line={ln} :: {txt}", file=out, flush=True)
            continue
        reg = region(ln)
        cfgs = list(A)
        if reg == "timing" and defname(ln) in ("Fairness", "LiveSpec", "Spec"):
            cfgs = []     # fairness only matters for liveness: judged under _live directly
        elif first_bullet(label) or reg in ("property", "temporal"):
            cfgs = [""]   # judged on main only: same formula, or a weakened property text
        res = []
        def run(cs):
            for c in cs:
                k = o.run_mutant(SPEC, mut, os.path.join(LOOP, f"MoqtChatRooms{c}.cfg"), 1, TO)
                res.append(f"{c or 'main'}:{k}")
                if k in ("violation", "timeout", "invalid", "error"):
                    return k
            return None
        k = run(cfgs)
        if k is None and (reg == "design" or (reg == "timing" and cfgs)) and not first_bullet(label):
            k = run(bcfgs(defname(ln)))
        if k is None and reg == "timing":
            k = run(["_live"])
        ks = {r.split(":")[1] for r in res}
        v = ("killed" if "violation" in ks else "TIMEOUT" if "timeout" in ks else "invalid" if "invalid" in ks
             else "UNVERIFIED" if "error" in ks else "SURVIVOR")
        if v == "SURVIVOR" and first_bullet(label):
            v = "EQ-first-bullet"
        elif v == "SURVIVOR" and reg in ("property", "temporal"):
            v = "EQ-property-text"
        print(f"{v:10} {label} line={ln} region={reg} :: {txt} :: {' '.join(res)}", file=out, flush=True)
