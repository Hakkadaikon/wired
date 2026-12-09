closed (2026-12-09), successor: .claude/skills/spec-freshness/SKILL.md

# Spec freshness skill Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** a repo skill (`.claude/skills/spec-freshness/`) that checks whether every
spec the SDK follows (IETF drafts, RFCs, NIST FIPS/SP, BIP/NIP) is still the
current version. It reports what moved. For a stale spec it drives the update:
new text, delta extraction, ledger update, plan, TDD, review.

**Architecture:** one deterministic Python checker,
`scripts/spec_freshness.py`. It builds the inventory from `docs/features/*.md`
plus spec references grepped from `src/ examples/ guide/ docs/`. It asks each publisher's machine
interface for the current state and writes a dated report. Most of the
skill's prose is the update workflow that the report hands off to. It routes
to the repo's existing processes: loopeng-extract, the `docs/features` ledger
format, writing-plans, SDD and the three-point gate. It reimplements none of
them.

**Tech Stack:** Python 3 stdlib only (urllib, json, re, xml.etree), unittest
in `tests/scripts/`, Markdown skill.

**Spec:** the user's request (2026-12-09): "今参照して使っているdraft仕様/FIPS/SP/RFC
などが最新か確認して更新・差分を実装するためのskillsをこのリポジトリに追加しておいて。それもレビュー
とか挟んでね". Facts probed on 2026-12-09:
- The datatracker `https://datatracker.ietf.org/doc/<draft-name>/doc.json`
  returns `rev`, `state` and `rev_history`. `draft-ietf-webtrans-http3` is at
  rev 17, while the repo cites -15/-16.
- `https://www.rfc-editor.org/rfc-index.xml` (13.8 MB) carries
  obsoleted-by / updated-by.
- `https://www.rfc-editor.org/errata.json` exists.
- CSRC `https://csrc.nist.gov/pubs/fips/186-4/final` (a generic User-Agent is
  needed; urllib's default gets 403) has
  `<meta name="dcterms.title" content="... FIPS 186-4 (Withdrawn) ...">`.
  FIPS 186-5 is final.

## Global Constraints

- Python under `scripts/` obeys `just py-check`: ruff, CCN <= 3, unittest in
  `tests/scripts/`. It also obeys `just halstead-check`. Stdlib only.
- Network access only through one function, `fetch(url) -> bytes`, with a
  fixed generic User-Agent `wired-spec-freshness`. No user name, email or repo
  path goes in any request. Tests never touch the network: they inject
  `fetch`.
- The check is read-only. It writes only its report,
  `tasks/spec-freshness/<YYYY-MM-DD>.md`, which is gitignored and committed
  with `git add -f`. It never edits `docs/features` or `src`.
- Every report row has: spec id, the version the repo tracks, the current
  version or state, verdict (`current` / `newer-draft` / `obsoleted` /
  `updated` / `errata` / `withdrawn` / `manual` / `unreachable`), and evidence
  (the URL read).
  - `unreachable` is never reported as `current`.
  - A publisher that cannot be machine-checked (BIP, NIP) is `manual`, with
    the URL to look at.
- Multi-version specs are reported per tracked version: MoQT keeps several
  drafts at once (`src/app/moqt/ver/moqver.c`), and the WebTransport drafts
  are cited at -15/-16. A newer draft is "add a version", not "replace".
- The skill text is English, like the other repo skills. No ledger IDs or
  method names leak into `src/` or `docs/`.

## Review Focus

1. A spec cited in code but missing from `docs/features` (e.g.
   `draft-ietf-quic-ack-frequency-14`, `draft-ietf-webtrans-overview-13`,
   `SP 800-56A`) must still be reported: inventory test over a fixture tree.
2. A publisher outage must read `unreachable`, never `current`: a test with a
   `fetch` that raises.
3. FIPS 186-4 must come out `withdrawn` with its successor when the page
   names one: a test on a saved CSRC title fixture.
4. An RFC with an `updated-by` but no `obsoleted-by` (RFC 5280: updated by
   6818 and others) must say `updated` with the list, and RFC 8446 must say
   `obsoleted` by RFC 9846: tests on an rfc-index fixture trimmed from the
   real file.
5. A draft that became an RFC must say `obsoleted` with the RFC number, not
   `newer-draft`. The real doc.json of draft-ietf-quic-transport has no `rfc`
   key: it has `state: "RFC"`, `iesg_state: "RFC Published"`, and the RFC as
   the last `rev_history` entry (`{'name': 'rfc9000', ...}`). The fixture
   copies that shape.
6. FIPS 180-4's `/pubs/fips/180-4/final` page says "(Withdrawn) ...
   Superseded by FIPS 180-4" (the current text is `/upd1/final`). A successor
   with the same number is `current (revised: upd1)`, not `withdrawn`. Only
   "Superseded by" is read, never "Supersedes" (186-4's page says "Supersedes:
   FIPS 186-3").

---

### Task 1: checker script + tests

**Files:**
- Create: `scripts/spec_freshness.py`, `scripts/spec_freshness_inventory.py`, `scripts/spec_freshness_publishers.py`, `tests/scripts/test_spec_freshness.py`,
  and small fixtures under `tests/scripts/fixtures/spec_freshness/`
  (trimmed real responses: a doc.json, an rfc-index excerpt, a CSRC title
  line, an errata.json excerpt; the fixtures directory is new). Import the
  way the existing tests do (`sys.path.insert` of `scripts/`).
- Modify: `justfile`. Add the recipe `spec-freshness:` that runs
  `python3 scripts/spec_freshness.py` (network, not part of CI).

**Interfaces (Produces):**
- `inventory(root: Path) -> list[Spec]`, with
  `Spec = (kind, name, version, sources)`. kind is one of draft, rfc, fips,
  sp, bip, nip.
  - Sources:
    - The `docs/features/*.md` ledgers. Ledgers whose first line says
      `closed (` are skipped. The version comes from the file stem, else from
      the breadcrumb: `draft-moq-transport.md` carries "-19".
    - Supplementary only (gitignored, absent on a fresh clone; `docs/features`
      is the authority): the `tasks/specs/*.txt` names, which hold the MoQT drafts 18/19/22/23
      (the code writes them bare as `draft-18`, so the code grep cannot find
      them).
    - Spec citations in `src/ examples/ guide/ docs/`, excluding
      `node_modules/` and closed ledgers (whole file). Patterns, case
      insensitive and with an optional space or `PUB`/`NIST`:
      `RFC ?NNNN`, `FIPS( PUB)? ?NNN(-N)?`, `(NIST )?SP ?800-NN[A-Z]?` with
      an optional `Rev. N`, `sp800-38d`, and `draft-[a-z0-9-]+-NN`.
    - Unknown families (e.g. `SEC1`) are listed as `manual`.
  - Normalize `draft-moq-transport-22` to `draft-ietf-moq-transport` rev 22.
  - CSRC URL normalization (tested): `FIPS 186-4` becomes
    `/pubs/fips/186-4/final`, `SP 800-38D` becomes `/pubs/sp/800/38/d/final`,
    and `SP 800-56A Rev. 3` becomes `/pubs/sp/800/56/a/r3/final`.
  - Deduplicate by (kind, name, version), and keep every file that cites it
    in `sources`.
- `check(spec, fetch) -> Row` per kind. `Row = (spec, current, verdict,
  evidence)`.
  - draft: read `doc.json`. If its rev is greater than the tracked one, the
    verdict is `newer-draft`. If the doc.json marks it
    published (`state == "RFC"`), the verdict is `obsoleted`, and the RFC
    number comes from the last `rev_history` name `rfcNNNN`. Old revs are compared
    per tracked version.
  - rfc: read one parsed rfc-index (fetched once). The verdict is
    `obsoleted` (with the list) when there is an obsoleted-by, `updated`
    (with the list) when there is an updated-by, and otherwise `current`.
    Then errata.json (`doc-id` `"RFC9000"`, `errata_status_code`) gives
    the Verified and Held for Document Update counts. A non-zero count adds
    `errata(v/h)`.
  - fips and sp: read CSRC `https://csrc.nist.gov/pubs/<fips|sp>/<id>/final`.
    The verdict is `withdrawn` when the `dcterms.title` contains
    `(Withdrawn)`. The successor is taken from "Superseded by" only, never
    "Supersedes". A successor with the same number (FIPS 180-4 upd1) gives
    `current (revised)`.
  - bip and nip: `manual`, with the GitHub URL.
  - Any exception: `unreachable`, with the error class.
- `report(rows, today) -> str`. This is a Markdown table sorted by verdict
  severity (obsoleted/withdrawn, then newer-draft/updated/errata, then
  manual/unreachable, then current), plus a header line with counts.
- `main(argv)`. It writes `tasks/spec-freshness/<date>.md` and prints the
  path and the counts.
- File split: Halstead limits each file to volume 8000 and bugs 2. Split it
  up front as `spec_freshness.py` (main, report),
  `spec_freshness_inventory.py` and `spec_freshness_publishers.py`.

- [ ] **Step 1: Failing tests.** Every Review Focus line is a test. Add:
  - an inventory dedupe test;
  - the draft name normalization;
  - the report ordering and its counts line;
  - the doc.json test: rev 17 against tracked 15 and 16 gives two rows, both
    `newer-draft`, current 17;
  - the User-Agent test: the header is set and nothing else identifying is
    sent;
  - a test that a publisher page with no marker gives `unreachable`, not
    `current` (a site redesign must not read as current).
- [ ] **Step 2:** Run `nix develop -c python3 -m unittest
  tests.scripts.test_spec_freshness`. It must fail.
- [ ] **Step 3:** Implement. Keep every function at CCN <= 3, with
  table-driven dispatch per kind.
- [ ] **Step 4:** Run `nix develop -c just py-check` and
  `nix develop -c just halstead-check`. Then do one live run,
  `nix develop -c just spec-freshness`, and keep its report. The live report
  is the first real result. Expected at least:
  - `draft-ietf-webtrans-http3`: newer-draft (17)
  - FIPS 186-4: withdrawn, successor 186-5
  - RFC 8446: obsoleted by 9846
  - RFC 6125: obsoleted by 9525
- [ ] **Step 5:** Commit `feat(scripts): spec freshness checker`. Commit the
  report separately with `git add -f`.

### Task 2: the skill

**Files:**
- Create: `.claude/skills/spec-freshness/SKILL.md`.
- Optionally create `.claude/skills/spec-freshness/references/update-workflow.md`
  if SKILL.md passes about 150 lines.

**Content (decisions):**
- Frontmatter `description`: when to use it. Examples: "is our spec current",
  "仕様が最新か確認", "新しい draft が出た", "RFC が obsolete に", "FIPS 改訂", or
  a periodic check before a release.
- **Check:** run `just spec-freshness`, read the report, and post the
  non-current rows.
- **Triage per verdict:**
  - newer-draft:
    - MoQT: add a version next to the existing ones (moqver table,
      `docs/features/draft-moq-transport-NN.md`), and keep the old drafts
      unless the user drops one.
    - Other drafts: move the citation to the new rev when the delta is
      editorial; otherwise treat it as a delta.
  - obsoleted/withdrawn: a new ledger file for the successor. Close the old
    one with `closed (date), successor: X` at the top. Also remove its COV
    line and its row in `docs/features/README.md` together (a README row for
    a non-ledger fails `just features-check`). Its IDs are never
    renumbered.
  - updated/errata: read each updating RFC and each verified erratum. File
    only the ones that change a requirement the ledger tracks.
  - manual: look at the URL and record the date checked.
  - unreachable: retry, and never mark it current.
- **Update workflow** for each spec that needs a code change:
  1. Fetch the new text to `tasks/specs/<stem>.txt` from the official source
     only. Never disable TLS verification.
  2. Diff it against the old text and keep the diff next to it.
  3. Run loopeng-extract on the delta only:
     `tasks/loopeng/<Stem>-delta.extract.md`. Then the loop-engineering-reviewer
     must pass it.
  4. Update or create `docs/features/<stem>.md` per `docs/features/FORMAT.md`,
     then `just features-check`.
  5. writing-plans → a plan review by a subagent → SDD with TDD (quic-coder for
     `src/`). Each task follows the three-point gate and the rules in
     `.claude/rules/build-and-verify.md`. Each task then gets a review
     (quic-reviewer), and the branch gets `hymme:diff-review` at the end.
  - Wire-format changes stay `[~]` until a test is pinned to the RFC's
     vectors or to a real peer (`.claude/rules/rfc-and-verification-layers.md`).
     Re-run interop (moqt_interop / the interop runner) when the change
     touches the wire.
  - Update `examples/` and `guide/` in the same change (no-compat rule).
     `just guide-verify` goldens change only with a reviewed diff.
  6. Push after each task and check CI.
  7. Security: a change that fixes a vulnerability goes to a draft advisory,
     never a public issue (labeling-issues skill).
- **Report hygiene:**
  - Commit the dated report.
  - The newest report supersedes older ones. Add a `closed (date),
    successor:` line to the previous report.
- **Red flags table:**
  - "unreachable, so assume current"
  - "replace the draft in place" (MoQT multi-draft)
  - "update docs/features IDs"
  - "skip the delta ledger, the diff is small"
  - "curl -k"

- [ ] **Step 1 (baseline):** Ask a fresh subagent, without the skill, to
  plan (not run) "check if our specs are current and update what moved" on
  this repo. Record where its plan goes wrong.
- [ ] **Step 2:** Write SKILL.md so that each recorded failure is covered.
- [ ] **Step 3 (review):** Run utility-reviewing-skills over the skill, plus
  a general-purpose review of the skill against this plan. Fix the findings.
- [ ] **Step 4:** Commit `feat(skills): spec-freshness skill`. Push and check
  CI.

## Progress

`.superpowers/sdd/spec-freshness-plan/progress.md` is the source of truth.
