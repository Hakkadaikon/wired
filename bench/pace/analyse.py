"""Numbers of one download from picoquic's qlog, and the table of many.

analyse.py one <qlog dir> <client output> <object log> <expected bytes>
    <dropped packets> <server CPU ticks> <network> <repetition> <load> <variant>
analyse.py table <results.jsonl>...
"""

import glob
import json
import re
import statistics
import sys


class Stream:
    """The bytes of a stream that arrived, and how far they reach unbroken."""

    def __init__(self):
        self.seen = bytearray()
        self.prefix = 0
        self.end = None

    def add(self, at, n, fin):
        """Take n bytes at offset at; how many of them are new."""
        if len(self.seen) < at + n:
            self.seen.extend(bytes(at + n - len(self.seen)))
        new = self.seen.count(0, at, at + n)
        self.seen[at : at + n] = b"\1" * n
        hole = self.seen.find(0, self.prefix)
        self.prefix = len(self.seen) if hole < 0 else hole
        if fin:
            self.end = at + n
        return new

    def whole(self):
        return self.end == self.prefix


class Download:
    def __init__(self, trace):
        self.t0 = int(trace["common_fields"]["reference_time"])
        self.streams = {}  # id -> Stream
        self.paths = {}  # requested path -> stream id
        self.start = None
        self.news = []  # time of each packet that brought new bytes, us
        self.new = self.dup = self.packets = 0
        self.rx = {}  # path id -> bytes
        self.reached = {}  # id -> [(time, prefix)]
        self.errors = []
        for t, *path, _, name, data in trace["events"]:
            path = path[0] if path else 0  # there is none without multipath
            getattr(self, "on_" + name, self.skip)(self.t0 + t, path, data)

    def skip(self, t, path, data):
        pass

    def on_message(self, t, path, data):
        m = re.match(r"Preparing GET on stream (\d+) for (\S+)", data["message"])
        if m:
            self.start = self.start or t
            self.paths[m[2]] = int(m[1])

    def on_datagram_received(self, t, path, data):
        self.rx[path] = self.rx.get(path, 0) + data["byte_length"]
        self.packets += 1

    def on_packet_received(self, t, path, data):
        for f in data.get("frames", []):
            self.frame(t, f)

    def frame(self, t, f):
        if f["frame_type"] == "stream":
            self.stream(t, f)
        elif "close" in f["frame_type"] and f.get("error_code"):
            self.errors.append(f)

    def stream(self, t, f):
        s = self.streams.setdefault(f["id"], Stream())
        new = s.add(f["offset"], f["length"], f["fin"])
        self.new += new
        self.dup += f["length"] - new
        if new:
            self.news.append(t)
            self.reached.setdefault(f["id"], []).append((t, s.prefix))

    def longest_gap(self):
        return max((b - a for a, b in zip(self.news, self.news[1:])), default=0)

    def lateness(self, path, end, start_ms):
        """ms from start_ms until path's bytes below end were there."""
        for t, prefix in self.reached.get(self.paths.get(path), []):
            if prefix >= end:
                return t / 1000 - start_ms
        return None


def objects(d, log):
    """Lateness of each object in the server's log: path, end offset, ms."""
    try:
        lines = [x.split() for x in open(log)]
    except FileNotFoundError:
        return []
    return [d.lateness(p, int(end), int(ms)) for p, end, ms in lines]


def quantile(v, q):
    return sorted(v)[min(len(v) - 1, int(len(v) * q))]


def live_numbers(late):
    return {
        "median": statistics.median(late),
        "p95": quantile(late, 0.95),
        "p99": quantile(late, 0.99),
        "max": max(late),
    }


def is_whole(d, late, expected):
    counted = d.new == expected or (late and None not in late)
    return bool(counted and all(s.whole() for s in d.streams.values()))


def load_trace(logs):
    """The client's trace; None unless it wrote one log and finished it."""
    try:
        return json.load(open(logs[0]))["traces"][0] if len(logs) == 1 else None
    except json.JSONDecodeError:
        return None


def one(argv):
    qdir, client, log, expected, drops, cpu, net, rep, load, variant = argv
    row = {"net": net, "rep": int(rep), "load": load, "variant": variant}
    row.update(ok=False, cpu=int(cpu) * 10, drops=int(drops))
    out = open(client).read()
    logs = glob.glob(qdir + "/*.qlog")
    trace = load_trace(logs)
    if trace:
        d = Download(trace)
        fill(row, d, objects(d, log) if load in ("live", "mix") else [], int(expected))
        row["again"] = d.dup + int(drops) * (d.new + d.dup) // max(d.packets, 1)
    row["ok"] = row["ok"] and "Client exit with code = 0\n" in out
    row["verified"] = "verified: 1" in out
    row["ok"] = row["ok"] and row["verified"]
    print(json.dumps(row))


def fill(row, d, late, expected):
    row["ok"] = is_whole(d, late, expected) and not d.errors
    row["rx"] = d.rx
    if d.news:
        row["ms"] = (d.news[-1] - d.start) / 1000
        row["gap"] = d.longest_gap() / 1000
    big = d.reached.get(d.paths.get("/big"))
    if big:
        row["big"] = (big[-1][0] - d.start) / 1000
    late = [x for x in late if x is not None]
    if late:
        row["objects"] = live_numbers(late)


LOST = {
    "dropped packets": lambda r: r["drops"],
    "sent again, kB": lambda r: r["again"] / 1000,
}
VALUES = {
    "completion, ms": lambda r: r["ms"],
    "longest gap, ms": lambda r: r["gap"],
    **LOST,
    "server CPU, ms": lambda r: r["cpu"],
}
LIVE = dict(LOST) | {
    "object " + k: (lambda r, k=k: r["objects"][k])
    for k in ("median", "p95", "p99", "max")
}


MIX = dict(LIVE, **{"big file, ms": lambda r: r["big"]})
COLUMNS = {"big": VALUES, "small": VALUES, "live": LIVE, "mix": MIX}


def cell(rows, value):
    v = [value(r) for r in rows if r["ok"]]
    if not v:
        return "-"
    return f"{statistics.median(v):.0f} ({min(v):.0f}-{max(v):.0f})"


def shares(rows):
    """Percent of the received bytes on each path, median."""
    ids = sorted({p for r in rows for p in r.get("rx", {})})
    pct = [
        [100 * r["rx"].get(p, 0) / sum(r["rx"].values()) for p in ids]
        for r in rows
        if r["ok"]
    ]
    return " / ".join(f"{statistics.median(c):.0f}" for c in zip(*pct)) or "-"


def table(files):
    rows = [json.loads(x) for f in files for x in open(f)]
    groups = {}
    for r in rows:
        groups.setdefault((r["net"], r["load"]), {}).setdefault(
            r["variant"], []
        ).append(r)
    for (net, load), variants in sorted(groups.items()):
        cols = COLUMNS[load]
        print(f"\n### {net}, {load}: median (lowest-highest)\n")
        print("| variant | runs | " + " | ".join(cols) + " | % per path |")
        print("|---" * (len(cols) + 3) + "|")
        for name, rs in sorted(variants.items()):
            good = sum(r["ok"] for r in rs)
            cells = [cell(rs, f) for f in cols.values()]
            print(
                f"| {name} | {good}/{len(rs)} | "
                + " | ".join(cells)
                + f" | {shares(rs)} |"
            )


if __name__ == "__main__":
    {"one": one, "table": table}[sys.argv[1]](sys.argv[2:])
