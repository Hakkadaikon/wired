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
CSRC_HOST = "https://csrc.nist.gov"
CSRC = CSRC_HOST + "/pubs"
NS = "{https://www.rfc-editor.org/rfc-index}"
TITLE = re.compile(r'name="dcterms\.title" content="([^"]*)"')
# Only "Superseded by" names a successor; "Supersedes" names the predecessor.
SUCCESSORS = re.compile(r"Superseded by <span[^>]*>(.*?)</div>", re.S)
LINK = re.compile(r'<a href="([^"]*)"[^>]*>([^<]*)</a>')


def _sp_path(version):
    # "800-56A Rev. 3" -> "800-56ar3" -> "800/56/a/r3"
    short = version.lower().replace(" rev. ", "r")
    return re.sub(r"-|(?<=\d)(?=[a-z])|(?<=[a-z])(?=r\d)", "/", short)


URLS = {
    "draft": lambda s: f"https://datatracker.ietf.org/doc/{s.name}/doc.json",
    "rfc": lambda s: f"https://www.rfc-editor.org/info/rfc{s.version}",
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


def _newer(spec, doc):
    return int(doc["rev"]) > int(spec.version)


def _rfc_numbers(doc):
    return [h["name"][3:] for h in doc["rev_history"] if h["name"].startswith("rfc")]


def _published(spec, doc):
    rfcs = ["(number unknown)"] + _rfc_numbers(doc)
    return "RFC " + rfcs[-1], "obsoleted"


def _active(spec, doc):
    return doc["rev"], ("current", "newer-draft")[_newer(spec, doc)]


def _inactive(spec, doc):
    return f"{doc['state']} (rev {doc['rev']})", "manual"


def _expired(spec, doc):
    if _newer(spec, doc):
        return f"{doc['rev']} (Expired)", "newer-draft"
    return _inactive(spec, doc)


# Replaced, Withdrawn by Submitter/IETF and unknown states are read by hand.
DRAFT_STATES = {"RFC": _published, "Active": _active, "Expired": _expired}


def _draft(spec, fetch, link):
    doc = json.loads(fetch(link))
    return DRAFT_STATES.get(doc["state"], _inactive)(spec, doc)


@functools.cache
def _index(fetch):
    root = ET.fromstring(fetch(RFC_INDEX))
    return {e.findtext(NS + "doc-id"): e for e in root.iter(NS + "rfc-entry")}


@functools.cache
def _errata(fetch):
    rows = json.loads(fetch(ERRATA))
    return collections.Counter((e["doc-id"], e["errata_status_code"]) for e in rows)


def _errata_note(fetch, doc):
    try:
        counts = _errata(fetch)
    except Exception:  # unknown errata never reads as current
        return [("errata(?)", "unreachable")]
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


def _title(spec, page):
    title = TITLE.search(page)
    if not title or not _names(title[1], spec.version):  # a redesign is not current
        raise ValueError("no dcterms.title naming " + spec.version)
    return title[1]


def _names(title, version):
    """The title names exactly this version: not 186-45, not 800-56A Rev. 3."""
    return re.search(re.escape(version) + r"(?![\w-]| Rev)", title) is not None


def _revision(href):
    return href.rstrip("/").split("/")[-2]  # /pubs/fips/180-4/upd1/final -> upd1


def _successors(page):
    box = SUCCESSORS.search(page)
    links = LINK.findall(box[1]) if box else []
    return [(href, name.strip()) for href, name in links]


def _label(spec, href, name):
    # A same-number successor is a revision: name which one.
    return f"{name} ({_revision(href)})" if name == spec.name else name


def _named(spec, successors):
    names = [_label(spec, href, name) for href, name in successors]
    return "superseded by " + ", ".join(names) if names else "no successor"


def _revised(spec, fetch, href):
    page = fetch(CSRC_HOST + href).decode()
    if "(Withdrawn)" in _title(spec, page):
        return _named(spec, _successors(page)), "withdrawn"
    return spec.name, f"current (revised: {_revision(href)})"


def _same_number(spec, successors):
    return [href for href, name in successors if name == spec.name]


def _withdrawn(spec, fetch, page):
    successors = _successors(page)
    same = _same_number(spec, successors)
    if same:
        return _revised(spec, fetch, same[0])
    return _named(spec, successors), "withdrawn"


def _csrc(spec, fetch, link):
    page = fetch(link).decode()
    if "(Withdrawn)" in _title(spec, page):
        return _withdrawn(spec, fetch, page)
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


def _failed(e):
    # A 404 is not an outage: the page the citation maps to does not exist
    # (an SP cited without its revision or part), so retrying cannot help.
    if getattr(e, "code", None) == 404:
        return "HTTP 404", "manual"
    return type(e).__name__, "unreachable"


def check(spec, fetch):
    link = url(spec)
    try:
        current, verdict = CHECKS[spec.kind](spec, fetch, link)
    except Exception as e:  # any failure is manual or unreachable, never current
        current, verdict = _failed(e)
    return Row(spec, current, verdict, link)
