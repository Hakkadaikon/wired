"""Report which of the specs the SDK follows are no longer current.

Usage: python3 scripts/spec_freshness.py [root]
Writes tasks/spec-freshness/<YYYY-MM-DD>.md under root and prints its path
and the verdict counts. Read-only otherwise; network only through fetch().
"""

import collections
import datetime
import pathlib
import sys
import urllib.request

from spec_freshness_inventory import Spec, inventory
from spec_freshness_publishers import Row, check

__all__ = ["Row", "Spec", "fetch", "main", "memo", "report"]

ROOT = pathlib.Path(__file__).resolve().parents[1]
# Severity groups, most urgent first; a verdict is grouped by its first word.
GROUPS = (
    ("obsoleted", "withdrawn"),
    ("newer-draft", "updated", "errata"),
    ("manual", "unreachable"),
    ("current",),
)
SEVERITY = {v: i for i, group in enumerate(GROUPS) for v in group}


def fetch(url):
    """The only network access: a GET with a generic User-Agent and nothing else."""
    req = urllib.request.Request(url, headers={"User-Agent": "wired-spec-freshness"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def _attempt(get, url):
    try:
        return get(url), None
    except Exception as e:
        return None, e


def memo(get):
    """Each URL is fetched once per run; a failure is remembered as well."""
    seen = {}

    def once(url):
        if url not in seen:
            seen[url] = _attempt(get, url)
        body, err = seen[url]
        if err:
            raise err
        return body

    return once


def _word(row):
    return row.verdict.split()[0]


def _parts(n):
    return [f"{n[v]} {v}" for v in SEVERITY if n[v]]


def counts(rows):
    n = collections.Counter(map(_word, rows))
    return ", ".join(_parts(n)) + f" ({len(rows)} specs)"


def _sources(spec):
    few = len(spec.sources) <= 3
    return ", ".join(spec.sources) if few else f"{len(spec.sources)} files"


def _line(r):
    s = r.spec
    cells = [s.name, s.version, r.current, r.verdict, r.evidence, _sources(s)]
    return "| " + " | ".join(cells) + " |"


def _order(row):
    return SEVERITY[_word(row)], row.verdict, row.spec.name, row.spec.version


def report(rows, today):
    rows = sorted(rows, key=_order)
    head = [
        f"# Spec freshness {today}",
        "",
        counts(rows),
        "",
        "| spec | tracked | current | verdict | evidence | sources |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    return "\n".join(head + [_line(r) for r in rows]) + "\n"


def main(argv):
    root = pathlib.Path(argv[1]) if len(argv) > 1 else ROOT
    today = datetime.date.today().isoformat()
    once = memo(fetch)
    rows = [check(s, once) for s in inventory(root)]
    out = root / "tasks/spec-freshness" / f"{today}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report(rows, today))
    print(out)
    print(counts(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
