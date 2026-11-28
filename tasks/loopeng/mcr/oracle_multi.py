#!/usr/bin/env python3
"""Re-run the survivors / unverified of a tla_mutate_oracle.py pass against
further cfgs. A mutant counts as killed if ANY cfg kills it (each cfg is a
scenario slice of the same spec). Mutants are rebuilt with the oracle's own
MUTATIONS + apply_one_mutation, so labels match the first pass.
Usage: oracle_multi.py <first-pass log> <cfg> [<cfg> ...]"""
import importlib.util, os, re, shutil, sys, concurrent.futures

oracle_path = os.environ.get("TLA_MUTATE_ORACLE") or shutil.which("tla_mutate_oracle.py")
sp = importlib.util.spec_from_file_location("oracle", oracle_path)
o = importlib.util.module_from_spec(sp)
sp.loader.exec_module(o)

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = os.path.join(os.path.dirname(HERE), "MoqtChatRooms.tla")
log, cfgs = sys.argv[1], sys.argv[2:]
pending = re.findall(r"^\s+(SURVIVOR|UNVERIFIED)\s+(\S+)$", open(log).read(), re.M)
src = open(SPEC).read()
mut = dict(m for n, p, r in o.MUTATIONS for m in o.apply_one_mutation(src, n, p, r))
timeout = int(os.environ.get("MUT_TIMEOUT", "300"))


def judge(item):
    first, label = item
    m = mut[label]
    assert m != src, label
    kinds = []
    for c in cfgs:
        k = o.run_mutant(SPEC, m, os.path.abspath(c), 1, timeout)
        kinds.append((os.path.basename(c), k))
        if k in ("violation", "timeout"):
            break
    return label, first, kinds


with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
    for label, first, kinds in pool.map(judge, pending):
        ks = {k for _, k in kinds}
        verdict = ("killed" if "violation" in ks else "killed(timeout)" if "timeout" in ks
                   else "invalid" if ks == {"invalid"} else "UNVERIFIED" if "error" in ks else "SURVIVOR")
        line = o.line_of(src, label)
        print(f"{verdict:16} {label} line={line} first={first} " +
              " ".join(f"{c}:{k}" for c, k in kinds), flush=True)
