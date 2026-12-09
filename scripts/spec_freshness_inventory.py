"""Inventory of the specs the SDK follows: docs/features ledgers, the
tasks/specs/*.txt names and the spec citations in src/ examples/ guide/ docs/."""

import collections
import itertools
import re
import subprocess

Spec = collections.namedtuple("Spec", "kind name version sources")

CITED = ("src", "examples", "guide", "docs")
# Drafts the ledgers and code write without the ietf- stream prefix.
SHORT_DRAFT = re.compile(r"^draft-(moq|webtrans|quic)-")


def _draft(m):
    return SHORT_DRAFT.sub(r"draft-ietf-\1-", m[1].lower()), m[2]


def _sp(m):
    rev = f" Rev. {m[2]}" if m[2] else ""
    return f"SP {m[1].upper()}{rev}", m[1].upper() + rev


PATTERNS = [
    ("rfc", r"\bRFC ?(\d{3,5})\b", lambda m: (f"RFC {m[1]}", m[1])),
    ("fips", r"\bFIPS(?: PUB)? ?(\d{3}(?:-\d)?)\b", lambda m: (f"FIPS {m[1]}", m[1])),
    ("sp", r"\bSP ?(800-\d+[A-Z]?)\b(?: Rev\. ?(\d))?", _sp),
    ("draft", r"\b(draft-[a-z0-9-]+?)-(\d{2})\b", _draft),
    ("bip", r"\bBIP-?(\d+)\b", lambda m: (f"BIP-{int(m[1])}", str(int(m[1])))),
    ("nip", r"\bNIP-?(\d+)\b", lambda m: (f"NIP-{int(m[1]):02d}", f"{int(m[1]):02d}")),
    ("sec", r"\bSEC ?(1)\b", lambda m: ("SEC1", m[1])),
]
COMPILED = [(kind, re.compile(rx, re.I), build) for kind, rx, build in PATTERNS]


def citations(text):
    """(kind, name, version) of every spec cited in text, in pattern order."""
    return [
        (kind, *build(m)) for kind, rx, build in COMPILED for m in rx.finditer(text)
    ]


def _ledger(path, text):
    # The stem names the spec; an unversioned stem falls back to the breadcrumb.
    crumb = re.search(r"^.*›.*$", text, re.M)
    return citations(path.stem)[:1] or citations(crumb[0] if crumb else "")[-1:]


def _wanted(path):
    return path.is_file() and "node_modules" not in path.parts


def _open(paths):
    """(path, text) of every file that is not a closed document."""
    for path in paths:
        text = path.read_text(errors="ignore")
        if not text.startswith("closed ("):
            yield path, text


def _tracked(root):
    # Tracked files only: build caches and generated docs repeat citations.
    git = ["git", "-C", str(root), "ls-files", "-z", *CITED]
    out = subprocess.run(git, capture_output=True, text=True, check=True).stdout
    return sorted(root / name for name in out.split("\0") if name)


def _cited(root):
    files = filter(_wanted, _tracked(root))
    return ((path, citations(text)) for path, text in _open(files))


def _ledgers(root):
    paths = sorted((root / "docs/features").glob("*.md"))
    return ((path, _ledger(path, text)) for path, text in _open(paths))


def _names(root):
    # Supplementary: tasks/ is gitignored, docs/features is the authority.
    return (
        (p, citations(p.stem)) for p in sorted((root / "tasks/specs").glob("*.txt"))
    )


def _specs(seen):
    return [Spec(*key, sorted(src)) for key, src in sorted(seen.items())]


def inventory(root):
    """Every spec once per (kind, name, version), with each file citing it."""
    seen = collections.defaultdict(set)
    for path, keys in itertools.chain(_cited(root), _ledgers(root), _names(root)):
        for key in keys:
            seen[key].add(path.relative_to(root).as_posix())
    return _specs(seen)
