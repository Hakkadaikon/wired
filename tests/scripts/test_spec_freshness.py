"""Tests for scripts/spec_freshness*.py (run: python3 -m unittest discover tests/scripts)."""

import io
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import spec_freshness as sf  # noqa: E402
import spec_freshness_inventory as inv  # noqa: E402
import spec_freshness_publishers as pub  # noqa: E402

FIX = ROOT / "tests/scripts/fixtures/spec_freshness"
CRUMB = "[ドキュメント](../README.md) › [機能](README.md) › "
TREE = {
    "docs/features/rfc9000.md": CRUMB + "RFC 9000\n\n# RFC 9000\n",
    "docs/features/draft-moq-transport.md": CRUMB + "draft-ietf-moq-transport-19\n",
    "docs/features/draft-moq-transport-18.md": CRUMB + "x\n",
    "docs/features/bip340.md": CRUMB + "BIP-340\n",
    "docs/features/FORMAT.md": "# 書式\n\n" + CRUMB + "書式\n",
    "docs/features/old.md": "closed (2026-01-01), successor: x\nRFC 1234\n",
    "src/a/x.c": "/* RFC9000 7.2, draft-ietf-quic-ack-frequency-14,\n"
    " * draft-moq-transport-22, NIST SP 800-56A, SP 800-56A Rev. 3,\n"
    " * sp800-38d, FIPS PUB 186-4, fips180-4, SEC1 2.3 */\n",
    "examples/node_modules/y.js": "// RFC 7777\n",
    "examples/e/main.c": "/* RFC 9000 */\n",
    "guide/z.md": "draft-ietf-webtrans-overview-13\n",
    "tasks/specs/draft-ietf-moq-transport-23.txt": "",
}


def spec(kind, name, version):
    return sf.Spec(kind, name, version, ["src/a/x.c"])


def files(mapping):
    return lambda url: mapping[url]


def fixture(name):
    return (FIX / name).read_bytes()


DT = "https://datatracker.ietf.org/doc/{}/doc.json"
CSRC = "https://csrc.nist.gov/pubs/fips/{}/final"
PAGES = {
    DT.format("draft-ietf-webtrans-http3"): fixture("webtrans-http3.doc.json"),
    DT.format("draft-ietf-quic-transport"): fixture("quic-transport.doc.json"),
    pub.RFC_INDEX: fixture("rfc-index.xml"),
    pub.ERRATA: fixture("errata.json"),
    CSRC.format("186-4"): fixture("fips186-4.html"),
    CSRC.format("186-5"): fixture("fips186-5.html"),
    CSRC.format("180-4"): fixture("fips180-4.html"),
}


def boom(url):
    raise TimeoutError(url)


class InventoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        for rel, text in TREE.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        git = ["git", "-c", "init.defaultBranch=main", "-C", tmp.name]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "-A"], check=True)
        cache = self.root / "examples/f/.next/cache.sst"  # untracked build output
        cache.parent.mkdir(parents=True)
        cache.write_text("NIP-8 RFC 6666\n")
        self.specs = {(s.kind, s.name, s.version): s for s in inv.inventory(self.root)}

    def test_untracked_files_are_not_scanned(self):
        names = {name for _, name, _ in self.specs}
        self.assertNotIn("RFC 6666", names)

    def test_bip_and_nip_numbers_are_normalized(self):
        self.assertEqual(
            inv.citations("BIP-0340 bip340 NIP-8 NIP-08"),
            [("bip", "BIP-340", "340")] * 2 + [("nip", "NIP-08", "08")] * 2,
        )

    def test_code_only_citations_are_reported(self):
        for key in [
            ("draft", "draft-ietf-quic-ack-frequency", "14"),
            ("draft", "draft-ietf-webtrans-overview", "13"),
            ("sp", "SP 800-56A", "800-56A"),
            ("sp", "SP 800-56A Rev. 3", "800-56A Rev. 3"),
            ("sp", "SP 800-38D", "800-38D"),
            ("fips", "FIPS 186-4", "186-4"),
            ("fips", "FIPS 180-4", "180-4"),
            ("sec", "SEC1", "1"),
        ]:
            self.assertIn(key, self.specs)

    def test_ledger_version_from_stem_else_breadcrumb(self):
        for rev in ["18", "19", "22", "23"]:
            self.assertIn(("draft", "draft-ietf-moq-transport", rev), self.specs)
        self.assertIn(("bip", "BIP-340", "340"), self.specs)

    def test_closed_ledgers_and_node_modules_are_skipped(self):
        names = {name for _, name, _ in self.specs}
        self.assertNotIn("RFC 1234", names)
        self.assertNotIn("RFC 7777", names)

    def test_dedupe_keeps_every_citing_file(self):
        self.assertEqual(
            self.specs[("rfc", "RFC 9000", "9000")].sources,
            ["docs/features/rfc9000.md", "examples/e/main.c", "src/a/x.c"],
        )

    def test_draft_name_normalization(self):
        self.assertEqual(
            inv.citations("draft-moq-transport-22 draft-jennings-moq-uri-01"),
            [
                ("draft", "draft-ietf-moq-transport", "22"),
                ("draft", "draft-jennings-moq-uri", "01"),
            ],
        )

    def test_csrc_url_normalization(self):
        cases = {
            ("fips", "186-4"): "/pubs/fips/186-4/final",
            ("sp", "800-38D"): "/pubs/sp/800/38/d/final",
            ("sp", "800-56A Rev. 3"): "/pubs/sp/800/56/a/r3/final",
        }
        for (kind, version), path in cases.items():
            url = pub.url(spec(kind, "x", version))
            self.assertEqual(url, "https://csrc.nist.gov" + path)


class DraftTest(unittest.TestCase):
    def test_newer_rev_is_reported_per_tracked_version(self):
        rows = [
            pub.check(spec("draft", "draft-ietf-webtrans-http3", v), files(PAGES))
            for v in ["15", "16"]
        ]
        self.assertEqual(
            [(r.current, r.verdict) for r in rows], [("17", "newer-draft")] * 2
        )

    def test_latest_rev_is_current(self):
        row = pub.check(spec("draft", "draft-ietf-webtrans-http3", "17"), files(PAGES))
        self.assertEqual((row.current, row.verdict), ("17", "current"))

    def test_published_draft_is_obsoleted_by_its_rfc(self):
        row = pub.check(spec("draft", "draft-ietf-quic-transport", "29"), files(PAGES))
        self.assertEqual((row.current, row.verdict), ("RFC 9000", "obsoleted"))
        self.assertEqual(row.evidence, DT.format("draft-ietf-quic-transport"))


class RfcTest(unittest.TestCase):
    def check(self, number):
        return pub.check(spec("rfc", "RFC " + number, number), files(PAGES))

    def test_updated_by_without_obsoleted_by(self):
        row = self.check("5280")
        self.assertEqual(row.verdict, "updated")
        self.assertTrue(row.current.startswith("updated by RFC6818, RFC8398"))

    def test_obsoleted_by(self):
        self.assertEqual(
            [(r.current, r.verdict) for r in (self.check("8446"), self.check("6125"))],
            [
                ("obsoleted by RFC9846", "obsoleted"),
                ("obsoleted by RFC9525", "obsoleted"),
            ],
        )

    def test_errata_counts_verified_and_held(self):
        row = self.check("9000")
        self.assertEqual((row.current, row.verdict), ("errata(7/7)", "errata"))

    def test_unknown_rfc_is_unreachable(self):
        self.assertEqual(self.check("1").verdict, "unreachable")


class CsrcTest(unittest.TestCase):
    def check(self, version, pages=PAGES):
        return pub.check(spec("fips", "FIPS " + version, version), files(pages))

    def test_withdrawn_with_successor(self):
        row = self.check("186-4")
        self.assertEqual(
            (row.current, row.verdict), ("superseded by FIPS 186-5", "withdrawn")
        )

    def test_live_publication_is_current(self):
        self.assertEqual(self.check("186-5").verdict, "current")

    def test_same_number_successor_is_a_revision(self):
        row = self.check("180-4")
        self.assertEqual(row.verdict, "current (revised: upd1)")

    def test_withdrawn_without_successor(self):
        page = b'<meta name="dcterms.title" content="FIPS 46-3 (Withdrawn), DES" />'
        row = self.check("46-3", {CSRC.format("46-3"): page})
        self.assertEqual((row.current, row.verdict), ("no successor", "withdrawn"))

    def test_page_without_marker_is_unreachable(self):
        row = self.check("197", {CSRC.format("197"): b"<html>redesigned</html>"})
        self.assertEqual(row.verdict, "unreachable")


class OutageTest(unittest.TestCase):
    def test_outage_is_unreachable_never_current(self):
        for kind in ["draft", "rfc", "fips", "sp"]:
            row = pub.check(spec(kind, "x", "800-38D"), boom)
            self.assertEqual(
                (row.current, row.verdict), ("TimeoutError", "unreachable")
            )

    def test_bip_and_nip_are_manual_with_url(self):
        rows = [pub.check(spec("bip", "BIP-340", "340"), boom)]
        rows.append(pub.check(spec("nip", "NIP-01", "01"), boom))
        rows.append(pub.check(spec("sec", "SEC1", "1"), boom))
        self.assertEqual({r.verdict for r in rows}, {"manual"})
        self.assertEqual(
            [r.evidence for r in rows],
            [
                "https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki",
                "https://github.com/nostr-protocol/nips/blob/master/01.md",
                "https://www.secg.org/sec1-v2.pdf",
            ],
        )


class ReportTest(unittest.TestCase):
    def rows(self):
        def row(name, verdict):
            return sf.Row(spec("rfc", name, "1"), "c", verdict, "u")

        return [
            row("A", "current"),
            row("B", "unreachable"),
            row("C", "errata"),
            row("D", "withdrawn"),
            row("E", "current (revised: upd1)"),
            row("F", "obsoleted"),
        ]

    def test_sorted_by_severity_with_counts(self):
        text = sf.report(self.rows(), "2026-12-09")
        self.assertIn("2 obsoleted/withdrawn, 1 newer-draft/updated/errata", text)
        self.assertIn("1 manual/unreachable, 2 current (6 specs)", text)
        order = [
            line.split(" | ")[0] for line in text.splitlines() if line.startswith("| ")
        ]
        self.assertEqual(order[2:], ["| D", "| F", "| C", "| B", "| A", "| E"])

    def test_main_writes_dated_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "src/x.c").write_text("BIP-340\n")
            subprocess.run(["git", "init", "-q", tmp], check=True)
            subprocess.run(["git", "-C", tmp, "add", "-A"], check=True)
            out = io.StringIO()
            with mock.patch.object(sf, "fetch", boom), mock.patch("sys.stdout", out):
                self.assertEqual(sf.main(["spec_freshness.py", tmp]), 0)
            written = list((root / "tasks/spec-freshness").glob("*.md"))
            self.assertEqual(len(written), 1)
            self.assertIn(str(written[0]), out.getvalue())
            self.assertIn("1 manual/unreachable", out.getvalue())


class FetchTest(unittest.TestCase):
    def test_only_the_generic_user_agent_is_sent(self):
        resp = mock.MagicMock()
        resp.__enter__.return_value.read.return_value = b"ok"
        with mock.patch("urllib.request.urlopen", return_value=resp) as urlopen:
            self.assertEqual(sf.fetch("https://example.org/x"), b"ok")
        req = urlopen.call_args.args[0]
        self.assertEqual(req.header_items(), [("User-agent", "wired-spec-freshness")])
        self.assertEqual(
            (req.full_url, req.data, req.get_method()),
            ("https://example.org/x", None, "GET"),
        )
        self.assertNotIn("context", urlopen.call_args.kwargs)


if __name__ == "__main__":
    unittest.main()
