"""Closure checks for tasks/loopeng/Wt17-delta.extract.md.

Run: python3 -I tasks/loopeng/wt17-check.py   (from the repo root)
Prints: unchecked count in the ledger section, S-ID gap check, and the
-16 -> -17 paragraph-diff hunks each mapped to S-IDs or the editorial list.
Exits 1 if any check fails.
"""

import difflib
import re
import sys

SPECS = "tasks/specs/draft-ietf-webtrans-http3-%s.txt"
LEDGER = "tasks/loopeng/Wt17-delta.extract.md"

# substring found in a hunk's text -> where the ledger accounts for it
RULES = [
    ("draft-ietf-webtrans-http3-17", "editorial: title/date"),
    ("will expire on", "editorial: date"),
    ("Table of Contents", "editorial: TOC"),
    ("1.  Introduction", "editorial: TOC"),
    ("5.4.  Data Limits", "editorial: TOC"),
    ("HTTPS URI", "editorial: §2.2 server identification"),
    ("a server MUST ignore it", "S-002"),
    ("do not ignore SETTINGS_WT_ENABLED", "S-002"),
    ("for each draft version they support", "S-003"),
    ("MUST discard any values", "S-004, S-005"),
    ("WT-Available-Protocols header field in the CONNECT request", "editorial: §3.3 duplicate"),
    ("initiator of a bidirectional stream", "S-006, S-007"),
    ("plus any offset provided", "S-014, S-015"),
    ("in the WT_APPLICATION_ERROR range MUST", "S-016, S-017, S-018"),
    ("Rejecting a buffered stream", "S-019"),
    ("as long as each capsule it sends", "S-022"),
    ("or the corresponding initial value", "S-020"),
    ("or the value of SETTINGS_WT_INITIAL_MAX_DATA", "S-021"),
    ("Draft versions that introduce", "S-008..S-013"),
    ("When flow control is not enabled", "S-023"),
    ("0x20b8933b", "S-001, S-009"),
    ("Specification:  This document", "editorial: §9.2 registration fields"),
    ("Capsule Type:  WT_MAX_STREAMS", "editorial: §9.6 line break"),
    ("webtrans-overview-13", "editorial: reference bump"),
    ("reliable-stream-reset-11", "editorial: reference bump"),
    ("RFC 3986", "editorial: reference removed"),
    ("webtrans-http2-15", "editorial: reference bump"),
    ("WT_DATA_BLOCKED  Section 5.4", "editorial: index"),
]


def paras(path):
    out, cur = [], []
    for line in open(path).read().split("\n"):
        if "\f" in line or re.search(r"\[Page \d+\]$", line):
            continue
        if re.match(r"^Internet-Draft\s", line):
            continue
        if line.strip():
            cur.append(line.strip())
            continue
        if cur:
            out.append(" ".join(cur))
            cur = []
    if cur:
        out.append(" ".join(cur))
    merged = []
    for p in out:
        cont = merged and not re.search(r"[.:)\]]$", merged[-1])
        if cont and re.match(r"^[a-z(]", p):
            merged[-1] += " " + p
        else:
            merged.append(p)
    return merged


def hunks():
    a, b = paras(SPECS % "16"), paras(SPECS % "17")
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op != "equal":
            yield op, i1, j1, " ".join(a[i1:i2] + b[j1:j2])


def map_hunks():
    bad = 0
    for n, (op, i1, j1, text) in enumerate(hunks(), 1):
        hits = sorted({lab for key, lab in RULES if key in text})
        bad += not hits
        print("hunk %2d %-7s -16p%-3d -17p%-3d -> %s" % (
            n, op, i1, j1, "; ".join(hits) or "UNMAPPED"))
    return bad


def ledger_ids():
    text = open(LEDGER).read()
    body = text.split("## 台帳", 1)[1].split("\n## ", 1)[0]
    unchecked = len(re.findall(r"^- \[ \] ", body, re.M))
    ids = [int(x) for x in re.findall(r"^- \[[x ~]\] S-(\d{3})", body, re.M)]
    return unchecked, ids


def main():
    unchecked, ids = ledger_ids()
    want = list(range(1, len(ids) + 1))
    print("unchecked in ## 台帳:", unchecked)
    print("S-IDs:", len(ids), "gap-free:", ids == want)
    unmapped = map_hunks()
    print("unmapped hunks:", unmapped)
    sys.exit(1 if unchecked or ids != want or unmapped else 0)


main()
