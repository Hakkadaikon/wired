"""Report which of the specs the SDK follows are no longer current.

Usage: python3 scripts/spec_freshness.py [root]
Writes tasks/spec-freshness/<YYYY-MM-DD>.md under root and prints its path
and the verdict counts. Read-only otherwise; network only through fetch().
"""

import collections
import datetime
import functools
import pathlib
import sys
import urllib.request

from spec_freshness_inventory import Spec, inventory
from spec_freshness_publishers import Row, check

__all__ = ["Row", "Spec", "fetch", "main", "report"]

ROOT = pathlib.Path(__file__).resolve().parents[1]
# Severity groups, most urgent first; a verdict is grouped by its first word.
GROUPS = (
    ("obsoleted/withdrawn", ("obsoleted", "withdrawn")),
    ("newer-draft/updated/errata", ("newer-draft", "updated", "errata")),
    ("manual/unreachable", ("manual", "unreachable")),
    ("current", ("current",)),
)
SEVERITY = {v: i for i, (_, verdicts) in enumerate(GROUPS) for v in verdicts}


def fetch(url):
    """The only network access: a GET with a generic User-Agent and nothing else."""
    req = urllib.request.Request(url, headers={"User-Agent": "wired-spec-freshness"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def _group(row):
    return SEVERITY[row.verdict.split()[0]]


def counts(rows):
    n = collections.Counter(_group(r) for r in rows)
    parts = [f"{n[i]} {label}" for i, (label, _) in enumerate(GROUPS)]
    return ", ".join(parts) + f" ({len(rows)} specs)"


def _line(r):
    s = r.spec
    return f"| {s.name} | {s.version} | {r.current} | {r.verdict} | {r.evidence} | {len(s.sources)} |"


def report(rows, today):
    rows = sorted(rows, key=lambda r: (_group(r), r.spec.name, r.spec.version))
    head = [
        f"# Spec freshness {today}",
        "",
        counts(rows),
        "",
        "| spec | tracked | current | verdict | evidence | citing files |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    return "\n".join(head + [_line(r) for r in rows]) + "\n"


def main(argv):
    root = pathlib.Path(argv[1]) if len(argv) > 1 else ROOT
    today = datetime.date.today().isoformat()
    cached = functools.cache(lambda u: fetch(u))  # each publisher URL read once
    rows = [check(s, cached) for s in inventory(root)]
    out = root / "tasks/spec-freshness" / f"{today}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report(rows, today))
    print(out)
    print(counts(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
