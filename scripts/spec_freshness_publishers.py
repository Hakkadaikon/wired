"""One freshness check per publisher: datatracker (drafts), rfc-index and
errata (RFCs), CSRC (FIPS, SP); BIP, NIP and SEC are checked by hand."""

import collections
import functools
import json
import re
import xml.etree.ElementTree as ET

Row = collections.namedtuple("Row", "spec current verdict evidence")

RFC_INDEX = "https://www.rfc-editor.org/rfc-index.xml"
ERRATA = "https://www.rfc-editor.org/errata.json"
CSRC = "https://csrc.nist.gov/pubs"
NS = "{https://www.rfc-editor.org/rfc-index}"
TITLE = re.compile(r'name="dcterms\.title" content="([^"]*)"')
# Only "Superseded by" names a successor; "Supersedes" names the predecessor.
SUCCESSOR = re.compile(
    r'Superseded by <span[^>]*>\s*<a href="([^"]*)"[^>]*>([^<]*)</a>'
)


def _sp_path(version):
    # "800-56A Rev. 3" -> "800-56ar3" -> "800/56/a/r3"
    short = version.lower().replace(" rev. ", "r")
    return re.sub(r"-|(?<=\d)(?=[a-z])|(?<=[a-z])(?=r\d)", "/", short)


URLS = {
    "draft": lambda s: f"https://datatracker.ietf.org/doc/{s.name}/doc.json",
    "rfc": lambda s: RFC_INDEX,
    "fips": lambda s: f"{CSRC}/fips/{s.version}/final",
    "sp": lambda s: f"{CSRC}/sp/{_sp_path(s.version)}/final",
    "bip": lambda s: (
        f"https://github.com/bitcoin/bips/blob/master/bip-{int(s.version):04d}.mediawiki"
    ),
    "nip": lambda s: (
        f"https://github.com/nostr-protocol/nips/blob/master/{int(s.version):02d}.md"
    ),
    "sec": lambda s: "https://www.secg.org/sec1-v2.pdf",
}


def url(spec):
    return URLS[spec.kind](spec)


def _draft(spec, fetch, link):
    doc = json.loads(fetch(link))
    if doc["state"] == "RFC":
        return "RFC " + doc["rev_history"][-1]["name"][3:], "obsoleted"
    newer = int(doc["rev"]) > int(spec.version)
    return doc["rev"], ("current", "newer-draft")[newer]


@functools.cache
def _index(fetch):
    root = ET.fromstring(fetch(RFC_INDEX))
    return {e.findtext(NS + "doc-id"): e for e in root.iter(NS + "rfc-entry")}


@functools.cache
def _errata(fetch):
    rows = json.loads(fetch(ERRATA))
    return collections.Counter((e["doc-id"], e["errata_status_code"]) for e in rows)


def _errata_note(fetch, doc):
    counts = _errata(fetch)
    v, h = counts[doc, "Verified"], counts[doc, "Held for Document Update"]
    return [(f"errata({v}/{h})", "errata")] if v + h else []


def _state(entry, verdict):
    ids = [d.text for d in entry.iterfind(f"{NS}{verdict}-by/{NS}doc-id")]
    return [(f"{verdict} by {', '.join(ids)}", verdict)] if ids else []


def _rfc(spec, fetch, link):
    doc = "RFC" + spec.version
    entry = _index(fetch)[doc]
    notes = _state(entry, "obsoleted") + _state(entry, "updated")
    notes += _errata_note(fetch, doc) + [("", "current")]
    return " ".join(n for n, _ in notes).strip(), notes[0][1]


def _withdrawn(spec, page):
    succ = SUCCESSOR.search(page)
    if not succ:
        return "no successor", "withdrawn"
    if succ[2].strip() == spec.name:
        return spec.name, f"current (revised: {succ[1].split('/')[-2]})"
    return f"superseded by {succ[2].strip()}", "withdrawn"


def _csrc(spec, fetch, link):
    page = fetch(link).decode()
    title = TITLE.search(page)
    if not title:
        raise ValueError("no dcterms.title")  # a redesign must not read as current
    if "(Withdrawn)" in title[1]:
        return _withdrawn(spec, page)
    return "live", "current"


def _manual(spec, fetch, link):
    return "see evidence", "manual"


CHECKS = {
    "draft": _draft,
    "rfc": _rfc,
    "fips": _csrc,
    "sp": _csrc,
    "bip": _manual,
    "nip": _manual,
    "sec": _manual,
}


def check(spec, fetch):
    link = url(spec)
    try:
        current, verdict = CHECKS[spec.kind](spec, fetch, link)
    except Exception as e:  # any failure is unreachable, never current
        current, verdict = type(e).__name__, "unreachable"
    return Row(spec, current, verdict, link)
