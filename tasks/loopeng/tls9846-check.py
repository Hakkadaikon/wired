#!/usr/bin/env python3
"""Machine check for tasks/loopeng/Tls9846-delta.extract.md.

1. unchecked S-ID rows in the "## 台帳" section
2. S-ID numbering gaps / duplicates
3. every hunk of tasks/specs/rfc8446.8446-9846.diff maps to an S-ID (its
   changed RFC 9846 lines fall inside an S-ID's cited L-range) or to a
   section on the ledger's machine-readable editorial list; hunks whose only
   change is reflow / page furniture are counted as such. A changed word span
   that adds or removes a BCP 14 keyword (MUST/SHALL/SHOULD/MAY/...) must
   fall inside an S-ID's L-range -- the editorial list cannot absorb it.

Usage: python3 -I tasks/loopeng/tls9846-check.py   (from the repo root)
Exit 0 only when all three checks pass.
"""
import difflib
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
LEDGER = ROOT / "tasks/loopeng/Tls9846-delta.extract.md"
DIFF = ROOT / "tasks/specs/rfc8446.8446-9846.diff"
NEW = ROOT / "tasks/specs/rfc9846.txt"

HEAD = re.compile(r"^((?:Appendix )?[0-9A-Z]+(?:\.[0-9]+)*)\.  \S")
FURNITURE = re.compile(
    r"^(Rescorla .*\[Page \d+\]|RFC (8446|9846) .*(August 2018|July 2026))\s*$")
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
EDITORIAL_TAG = "編集のみの節(機械検査用):"
# Sections whose BCP 14 words are not requirements on an implementation:
# 1.2 is the informative change log (each item there has its own S-ID at the
# section it summarizes), 11/11.1 are IANA registry procedures.
NOT_IMPL = {"1.2", "11", "11.1"}
BCP14 = re.compile(r"^\W*(MUST|SHALL|SHOULD|MAY|REQUIRED|RECOMMENDED|OPTIONAL)\W*$")


def ledger_parts(text):
    body = text.split("## 台帳", 1)[1].split("\n## ", 1)[0]
    rows = re.findall(r"^- \[(.)\] S-(\d{3}) (.*)$", body, re.M)
    edit = []
    for line in text.splitlines():
        if line.startswith(EDITORIAL_TAG):
            edit = [s.strip() for s in line[len(EDITORIAL_TAG):].split(",")]
    return rows, set(s for s in edit if s)


def sid_ranges(rows):
    out = []
    for _, sid, first in rows:
        for a, b in re.findall(r"L(\d+)(?:-(\d+))?", first):
            out.append((int(a), int(b or a), "S-" + sid))
    return out


def section_index(lines):
    marks = [(1, "front")]
    for i, line in enumerate(lines, 1):
        m = HEAD.match(line)
        if m and i > 150:
            marks.append((i, m.group(1).replace("Appendix ", "")))
    return marks


def section_of(marks, ln):
    name = "front"
    for start, sec in marks:
        if start > ln:
            break
        name = sec
    return name


def norm(lines):
    keep = [ln for ln in lines if not FURNITURE.match(ln.strip())]
    return " ".join(" ".join(keep).replace("﻿", "").split())


def hunks(diff_lines):
    cur = None
    for line in diff_lines:
        m = HUNK.match(line)
        if m:
            if cur:
                yield cur
            cur = {"at": int(m.group(3)), "old": [], "add": [], "addpos": []}
            continue
        if cur is None or line.startswith(("---", "+++")):
            continue
        tag, text = line[:1], line[1:]
        if tag == "+":
            cur["add"].append(text)
            cur["addpos"].append(cur["at"])
            cur["at"] += 1
        elif tag == "-":
            cur["old"].append(text)
        else:
            cur["at"] += 1
    if cur:
        yield cur


def tokens(lines, pos=None):
    out = []
    for i, ln in enumerate(lines):
        if FURNITURE.match(ln.strip()):
            continue
        for w in ln.replace("\ufeff", "").split():
            out.append((w, pos[i] if pos else 0))
    return out


def changed_lines(h):
    """RFC 9846 line numbers of the words the hunk really changes."""
    # shortcut: line granularity -- a keyword on a line shared by two S-ID
    # ranges (e.g. L3747, S-045/S-046) is covered by either; match on word
    # offsets if two S-IDs ever need to be told apart inside one line.
    a = tokens(h["old"])
    b = tokens(h["add"], h["addpos"])
    if not b:
        return [h["at"]], set()
    sm = difflib.SequenceMatcher(
        None, [w for w, _ in a], [w for w, _ in b], autojunk=False)
    out, norm_lines = set(), set()
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        here = [ln for _, ln in b[j1:j2]] or [b[min(j1, len(b) - 1)][1]]
        out.update(here)
        norm_lines.update(ln for w, ln in b[j1:j2] if BCP14.match(w))
        if any(BCP14.match(w) for w, _ in a[i1:i2]):
            norm_lines.add(here[0])  # a keyword removed: anchor at the span
    return sorted(out), norm_lines


def classify(h, ranges, marks, edit):
    if norm(h["old"]) == norm(h["add"]):
        return "reflow", None
    sids, secs, miss = set(), set(), []
    lines, normative = changed_lines(h)
    for ln in lines:
        hit = [s for a, b, s in ranges if a <= ln <= b]
        sec = section_of(marks, ln)
        if hit:
            sids.update(hit)
        elif ln in normative and sec not in NOT_IMPL:
            miss.append((ln, sec + "(BCP14 word changed, needs an S-ID)"))
        elif sec in edit:
            secs.add(sec)
        else:
            miss.append((ln, sec))
    if miss:
        return "unmapped", miss
    return "mapped", (sorted(sids), sorted(secs))


def main():
    text = LEDGER.read_text(encoding="utf-8")
    rows, edit = ledger_parts(text)
    unchecked = [s for c, s, _ in rows if c != "x"]
    nums = [int(s) for _, s, _ in rows]
    gaps = sorted(set(range(1, max(nums) + 1)) - set(nums)) if nums else []
    dups = sorted({n for n in nums if nums.count(n) > 1})
    marks = section_index(NEW.read_text(encoding="utf-8").splitlines())
    ranges = sid_ranges(rows)
    stats = {"reflow": 0, "mapped": 0, "unmapped": 0}
    unmapped = []
    for i, h in enumerate(hunks(DIFF.read_text(encoding="utf-8").splitlines()), 1):
        kind, info = classify(h, ranges, marks, edit)
        stats[kind] += 1
        if kind == "unmapped":
            unmapped.append((i, info))
    print(f"S-IDs: {len(nums)} (S-001..S-{max(nums):03d})" if nums else "S-IDs: 0")
    print(f"unchecked: {len(unchecked)} {unchecked}")
    print(f"gaps: {gaps}  duplicates: {dups}")
    print(f"editorial sections listed: {len(edit)}")
    print(f"hunks: total {sum(stats.values())}, reflow-only {stats['reflow']}, "
          f"mapped {stats['mapped']}, unmapped {stats['unmapped']}")
    for i, miss in unmapped:
        secs = sorted({s for _, s in miss})
        for ln, sec in miss:
            print(f"  UNMAPPED hunk #{i}: 9846 L{ln} {sec}")
    ok = not unchecked and not gaps and not dups and not unmapped
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
