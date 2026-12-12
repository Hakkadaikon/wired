#!/usr/bin/env python3
"""Generate the RFC 4518 string-preparation tables of the DirectoryString
comparison (RFC 5280 7.1): src/crypto/pki/encoding/x509/dirstring_table.c.

    python3 scripts/gen_stringprep.py > src/crypto/pki/encoding/x509/dirstring_table.c

Tables (each range table ends with a sentinel past U+10FFFF):
  class  ranges -> 1 map to nothing, 2 map to SPACE (RFC 4518 2.2),
         3 prohibited (2.4: RFC 3454 A.1, C.3, C.4, C.5, C.8, U+FFFD),
         4 combining mark (2.6.1 "SPACE followed by no combining marks")
  ccc    ranges -> canonical combining class (NFKD canonical ordering)
  map    code point -> NFKD(B.2(cp)), every cp that changes; Hangul
         syllables are decomposed in code instead.
NFKC is compared as NFKD: NFKC(a) == NFKC(b) iff NFKD(a) == NFKD(b)
(UAX #15 stability), so no composition table is needed.

Unicode version: 3.2 throughout (unicodedata.ucd_3_2_0, stringprep), the
version RFC 3454 B.2 and A.1 are defined against.
"""

import hashlib
import pathlib
import re
import stringprep
import unicodedata
from itertools import accumulate

UCD = unicodedata.ucd_3_2_0
CPS = range(0x110000)
HANGUL = range(0xAC00, 0xD7A4)
END = 0xFFFFFFFF
IMPL = pathlib.Path(__file__).resolve().parents[1] / (
    "src/crypto/pki/encoding/x509/dirstring_impl.h"
)
# The class values are X509_SP_CLASS_* of dirstring_impl.h.
CLASS = {
    k: int(v)
    for k, v in re.findall(r"#define X509_SP_CLASS_(\w+) (\d+)", IMPL.read_text())
}
# A UniversalString code unit past U+10FFFF is no code point: prohibited,
# up to and including 0xFFFFFFFF, so the sentinel is never a hit.
BEYOND = [(0x110000, END, CLASS["PROHIBITED"]), (END, END, 0)]
# The 3.2-assigned cps whose stringprep B.2 lands outside Unicode 3.2 and
# so stay unmapped (b2), and the SHA-256 of the resulting B.2 map: a
# Python whose stringprep or unicodedata changes fails here, loudly.
B2_KEPT = (
    (0x04C0, 0x04C0),
    (0x10A0, 0x10C5),
    (0x13A0, 0x13F4),
    (0x2132, 0x2132),
    (0x2183, 0x2183),
)
B2_SHA256 = "cd119e62538b502c948eaf4e1df33896c7ed7dcddc4948f863702b35948d2feb"

# RFC 4518 2.2; its "FF00-FE0F" is read as FE00-FE0F (RFC 3454 B.1).
NOTHING = (
    (0x0000, 0x0008), (0x000E, 0x001F), (0x007F, 0x0084), (0x0086, 0x009F),
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x06DD, 0x06DD), (0x070F, 0x070F),
    (0x1806, 0x1806), (0x180B, 0x180E), (0x200B, 0x200F), (0x202A, 0x202E),
    (0x2060, 0x2063), (0x206A, 0x206F), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFC), (0x1D173, 0x1D17A), (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
)  # fmt: skip
SPACE = (
    (0x0009, 0x000D), (0x0085, 0x0085), (0x00A0, 0x00A0), (0x1680, 0x1680),
    (0x2000, 0x200A), (0x2028, 0x2029), (0x202F, 0x202F), (0x205F, 0x205F),
    (0x3000, 0x3000),
)  # fmt: skip
PROHIBIT = (
    stringprep.in_table_a1,
    stringprep.in_table_c3,
    stringprep.in_table_c4,
    stringprep.in_table_c5,
    stringprep.in_table_c8,
)


def within(c, ranges):
    return any(lo <= c <= hi for lo, hi in ranges)


def b2(c):
    """RFC 3454 B.2 of c. stringprep lowercases with the running Unicode,
    so a fold into a cp unassigned in 3.2 (a case pair added later, e.g.
    Georgian U+10A0) is not a 3.2 mapping: c stays."""
    s = stringprep.map_table_b2(chr(c))
    return chr(c) if any(map(stringprep.in_table_a1, s)) else s


def mapped(c):
    """NFKD of the RFC 3454 B.2 case fold of c."""
    return UCD.normalize("NFKD", b2(c))


def prohibited(c):
    s = chr(c)
    return any(f(s) for f in PROHIBIT) or c == 0xFFFD


def nothing(c):
    return within(c, NOTHING) or stringprep.in_table_b1(chr(c))


def mark(c):
    return UCD.category(chr(c)).startswith("M")


def changes(c):
    return mapped(c) != chr(c)


# First match wins: 2.2 maps and 2.3 normalizes before 2.4 prohibits, so a
# prohibited cp that decomposes (U+0340) is not prohibited.
RULES = (
    (nothing, CLASS["NOTHING"]),
    (lambda c: within(c, SPACE), CLASS["SPACE"]),
    (
        lambda c: prohibited(c) and not UCD.decomposition(chr(c)),
        CLASS["PROHIBITED"],
    ),
    (mark, CLASS["MARK"]),
)


def klass(c):
    return next((k for rule, k in RULES if rule(c)), 0)


def runs(values):
    """[(lo, hi, v)] for the runs of equal nonzero v, plus the sentinel."""
    out = []
    for c, v in enumerate(values):
        extend_run(out, c, v)
    return out + [(END, END, 0)]


def continues(out, c, v):
    return bool(out) and out[-1][1:] == (c - 1, v)


def extend_run(out, c, v):
    if continues(out, c, v):
        out[-1] = (out[-1][0], c, v)
    elif v:
        out.append((c, c, v))


def needs_entry(c, classes):
    """NOTHING/SPACE/prohibited and Hangul syllables are handled elsewhere."""
    return classes[c] in (0, CLASS["MARK"]) and c not in HANGUL and changes(c)


def map_entries(classes):
    """[(cp, seq)] for each cp the map step rewrites."""
    return [(c, mapped(c)) for c in CPS if needs_entry(c, classes)]


def outputs(entries):
    return "".join(seq for _, seq in entries)


def check_outputs(entries, classes):
    """A mapped sequence never needs a second map step or a prohibit."""
    bad = [
        c for c in map(ord, outputs(entries)) if classes[c] not in (0, CLASS["MARK"])
    ]
    assert not bad, bad


def pack(items):
    """Bin-pack a braced list's items into 80 columns."""
    lines, line = [], "   "
    for item in items:
        line = pack_one(lines, line, item)
    return "\n".join(lines + [line[:-1]])


def pack_one(lines, line, item):
    if len(line) + len(item) + 2 > 80:
        lines.append(line)
        line = "   "
    return line + " " + item + ","


def array(ctype, name, items):
    body = pack(["0x%04x" % v for v in items])
    return "const %s %s[] = {\n%s};\n" % (ctype, name, body)


def count(name, array_name):
    size = "sizeof(%s) / sizeof(%s[0])" % (array_name, array_name)
    line = "const usz %s = %s;\n" % (name, size)
    return line if len(line) <= 81 else line.replace("= ", "=\n    ", 1)


def range_table(name, triples):
    lo, hi, v = zip(*triples)
    return "".join(
        (
            array("u32", name + "_lo", lo),
            array("u32", name + "_hi", hi),
            array("u8", name + "_v", v),
            count(name + "_n", name + "_hi"),
        )
    )


def map_table(entries):
    keys, seqs = zip(*entries)
    offs = [0, *accumulate(map(len, seqs))]
    return "".join(
        (
            array("u32", "x509_sp_map_key", keys + (END,)),
            array("u16", "x509_sp_map_off", offs),
            array("u32", "x509_sp_map_pool", list(map(ord, "".join(seqs)))),
            count("x509_sp_map_n", "x509_sp_map_key"),
        )
    )


HEAD = """/* generated by scripts/gen_stringprep.py -- do not edit. RFC 4518
 * string-preparation tables, Unicode 3.2 (RFC 3454); layout: see the
 * generator. */
#include "crypto/pki/encoding/x509/dirstring_impl.h"

/* clang-format off */
"""


def kept(c):
    s = stringprep.map_table_b2(chr(c))
    return not stringprep.in_table_a1(chr(c)) and b2(c) != s


def b2_digest():
    pairs = ("%x:%s;" % (c, b2(c)) for c in CPS if b2(c) != chr(c))
    return hashlib.sha256("".join(pairs).encode("utf-8", "surrogatepass")).hexdigest()


def kept_cps():
    return [c for c in CPS if kept(c)]


def pinned_kept_cps():
    return [c for c in CPS if within(c, B2_KEPT)]


def check_b2():
    assert kept_cps() == pinned_kept_cps()
    assert b2_digest() == B2_SHA256, b2_digest()


def main():
    check_b2()
    classes = [klass(c) for c in CPS]
    entries = map_entries(classes)
    check_outputs(entries, classes)
    ccc = runs(UCD.combining(chr(c)) for c in CPS)
    parts = (
        range_table("x509_sp_class", runs(classes)[:-1] + BEYOND),
        range_table("x509_sp_ccc", ccc),
        map_table(entries),
    )
    print(HEAD + "\n".join(parts) + "/* clang-format on */")


if __name__ == "__main__":
    main()
