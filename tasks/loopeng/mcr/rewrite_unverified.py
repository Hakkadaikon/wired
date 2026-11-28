#!/usr/bin/env python3
"""Meaningful rewrites for the oracle's UNVERIFIED mutants (TLC stopped on
"successor not completely specified" etc.). For each unverified site line:
  * a primed update `v' = e`      -> the update is forgotten: `v' = v`
  * an `UNCHANGED <<...>>` frame  -> one variable at a time is reset to its
                                     Init value instead of being preserved
Each rewrite is run on the cfgs in order until one kills it (any cfg killing
it = killed). Output: one line per rewrite. Sites matching neither rule are
listed as MANUAL for hand classification.
Usage: rewrite_unverified.py <labels-file> <cfg> [<cfg> ...]"""
import importlib.util, os, re, shutil, sys, concurrent.futures

sp = importlib.util.spec_from_file_location("oracle", shutil.which("tla_mutate_oracle.py"))
o = importlib.util.module_from_spec(sp); sp.loader.exec_module(o)
HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = os.path.join(os.path.dirname(HERE), "MoqtChatRooms.tla")
src = open(SPEC).read()
lines = src.splitlines(keepends=True)
labels = [l.split()[0] for l in open(sys.argv[1]) if l.strip()]
cfgs = [os.path.abspath(c) for c in sys.argv[2:]]
timeout = int(os.environ.get("MUT_TIMEOUT", "300"))

init = dict(re.findall(r"^  /\\ (\w+) = (.+)$", src.split("Init ==", 1)[1].split("\n\n", 1)[0], re.M))
# rename bound variables so an Init value can sit inside an action with parameters s/r/t/i
init = {k: re.sub(r"\[(\w) \\in", r"[\1_z \\in", v) for k, v in init.items()}
GHOSTS = set(os.environ.get("GHOSTS", "admitted accN freeN endedI hend openMax bornG lastEnd").split())
groups = {g: [v.strip() for v in body.split(",")] for g, body in
          re.findall(r"^(\w+Vars) == <<(.*?)>>", src, re.M | re.S)}


def expand(names):
    out = []
    for n in names:
        out += expand(groups[n]) if n in groups else [n]
    return out


def frame_span(i):
    """(start, end) line indexes of the UNCHANGED <<...>> starting at line i."""
    j = i
    while ">>" not in lines[j]:
        j += 1
    return i, j


def rewrites(lineno):
    i = lineno - 1
    line = lines[i]
    m = re.search(r"(\w+)' = ", line)
    if m and "UNCHANGED" not in line:
        v = m.group(1)
        # replace the whole conjunct (this line + deeper-indented continuation lines)
        j = i + 1
        ind = len(line) - len(line.lstrip())
        while j < len(lines) and lines[j].strip() and (len(lines[j]) - len(lines[j].lstrip())) > ind \
                and not lines[j].lstrip().startswith(("/\\", "\\/")):
            j += 1
        new = line[: line.index(m.group(0))] + f"{v}' = {v}\n"
        yield f"forget {v}' update", "".join(lines[:i]) + new + "".join(lines[j:])
        return
    if "UNCHANGED <<" in line:
        a, b = frame_span(i)
        text = "".join(lines[a:b + 1])
        names = [n.strip() for n in text.split("<<", 1)[1].split(">>", 1)[0].replace("\n", " ").split(",")]
        flat = expand(names)
        ind = line[: line.index("/\\")] if "/\\" in line else "  "
        for v in flat:
            if v not in init or v in GHOSTS:
                continue
            keep = [x for x in flat if x != v]
            new = f"{ind}/\\ UNCHANGED <<{', '.join(keep)}>>\n{ind}/\\ {v}' = {init[v]}\n"
            yield f"reset {v} to Init", "".join(lines[:a]) + new + "".join(lines[b + 1:])
        return


def run(job):
    label, desc, text = job
    if text == src:
        return label, desc, "NOT-APPLIED", []
    kinds = []
    use = list(reversed(cfgs[:int(os.environ.get("RESET_NCFG", "99"))])) if desc.startswith("reset") else cfgs
    if os.environ.get("COV_MODE"):
        v = desc.split()[1].rstrip("'")
        pick = "_gone3" if v in ("gid", "gage", "gnext", "why", "sreason") else "_wide" if v in ("why", "sreason") else "_auth" if v == "stok" else "_host"
        use = ([os.path.join(os.path.dirname(HERE), "MoqtChatRooms_gone3.cfg")] if pick == "_gone3"
               else [c for c in cfgs if c.endswith(f"MoqtChatRooms{pick}.cfg")])
    for c in use:
        k = o.run_mutant(SPEC, text, c, 1, timeout)
        kinds.append((os.path.basename(c), k))
        if k in ("violation", "timeout"):
            break
    ks = {k for _, k in kinds}
    verdict = ("killed" if "violation" in ks else "killed(timeout)" if "timeout" in ks
               else "invalid" if ks == {"invalid"} else "UNVERIFIED" if "error" in ks else "SURVIVOR")
    return label, desc, verdict, kinds


done = set()
for f in os.environ.get("RESUME", "").split(","):
    if f:
        done |= set(re.findall(r"line=(\d+) rewrite='(.+?)' Moqt", open(f).read()))
jobs, seen = [], {(int(a), b) for a, b in done}
for label in labels:
    ln = o.line_of(src, label)
    rw = list(rewrites(ln) or [])
    if not rw:
        print(f"MANUAL           {label} line={ln} :: {lines[ln - 1].strip()}", flush=True)
        continue
    for desc, text in rw:
        key = (ln, desc)
        if key in seen:
            continue  # several regex sites on one line share the same rewrite
        seen.add(key)
        jobs.append((label, desc, text))

if os.environ.get("ONLY"):
    keep = set(re.findall(r"line=(\d+) rewrite='(.+?)' Moqt", open(os.environ["ONLY"]).read()))
    keep = {(int(a), b) for a, b in keep}
    jobs = [j for j in jobs if (o.line_of(src, j[0]), j[1]) in keep]
    seen_k = set(); jj = []
    for j in jobs:
        k = (o.line_of(src, j[0]), j[1])
        if k not in seen_k:
            seen_k.add(k); jj.append(j)
    jobs = jj
jobs.sort(key=lambda j: j[1].startswith('reset'))
if os.environ.get('DRY'):
    import collections
    print('jobs', len(jobs), collections.Counter(d.split()[0] for _,d,_ in jobs)); sys.exit(0)

with concurrent.futures.ThreadPoolExecutor(max_workers=int(os.environ.get("RW_JOBS", "1"))) as pool:
    for label, desc, verdict, kinds in pool.map(run, jobs):
        ln = o.line_of(src, label)
        print(f"{verdict:16} {label} line={ln} rewrite='{desc}' " +
              " ".join(f"{c}:{k}" for c, k in kinds), flush=True)
