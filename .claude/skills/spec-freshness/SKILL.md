---
name: spec-freshness
description: >
  Check whether the specs this SDK follows (IETF drafts, RFCs, NIST FIPS and
  SP, SEC, BIP/NIP) are still current, triage what moved, and carry each real
  change through to ledgers, code and tests. Use when asked "are our specs
  current", "仕様が最新か確認", "新しい draft が出た", "RFC が obsolete に",
  "FIPS 改訂", "errata 出てる?", before a release, or when a reviewer cites a
  newer revision than the one docs/features tracks.
---

# spec-freshness

The SDK cites well over a hundred specs. They move: a draft gets a new revision, an RFC is
obsoleted by a -bis (RFC 8446 → 9846), a FIPS is withdrawn (186-4 → 186-5),
errata pile up. `just spec-freshness` finds what moved. This skill decides
what to do about each row and drives the change through the same gates as
any other feature.

## 1. Check

```sh
just spec-freshness   # stdlib python3, network; writes tasks/spec-freshness/<date>.md
```

- Read the whole report, not the counts. Post the non-current rows to the
  user grouped by verdict.
- Commit the report with `git add -f` (tasks/ is gitignored). Add
  `closed (YYYY-MM-DD), successor: tasks/spec-freshness/<new>.md` as the
  first line of the previous report (`.claude/rules/tasks-ledger.md`: one
  entry point).
- The checker finds citations under `src`, `examples`, `guide` and `docs`,
  plus the file names in `tasks/specs/`. A spec cited only under `tests/`
  is not in the report.
- `current` means the published final is live. A NIST draft revision of it
  (e.g. an SP `r1` draft) is not detected; check csrc.nist.gov when a
  revision is rumored.
- The checker is read-only and fail-safe: anything it cannot read is
  `unreachable` or `manual`, never `current`. Keep it that way if you edit
  `scripts/spec_freshness*.py` (test with an injected `fetch`).

## 2. Triage each row

First decide whether the row is load-bearing: a spec with a ledger in
`docs/features/`, or one whose text drives code (check the `sources`
column). A spec mentioned only as history ("FIPS 180-3 was superseded…",
RFC 822 in a date-format note) needs no action — say so in the triage list.
The `sources` column lists up to three citing files; beyond that it is a
count, so `grep -rn '<spec id>' src examples guide docs` to see them.

| Verdict | Action |
|---|---|
| `newer-draft`, MoQT | Each tracked draft is its own row, so 18/19/22 all say "newer-draft → 23". If the newest rev already has a ledger and a `moqver.c` entry, nothing to do. Otherwise **add** a version beside the existing ones: `src/app/moqt/ver/moqver.c`, a new `docs/features/draft-moq-transport-NN.md`, `tasks/specs/draft-ietf-moq-transport-NN.txt`. Old drafts stay unless the user drops one. |
| `newer-draft`, other drafts | Diff the revisions. Editorial only (no change to a MUST/SHOULD/MAY, a wire format, a constant or an error code) → update the citations and the ledger's version line; keep the ledger file name. Otherwise → the update workflow (§3). Drafts tracked at several revs side by side (two WebTransport drafts, for example) follow the MoQT rule. |
| `obsoleted` by a -bis | The successor ledger starts as a copy of the old ledger's rows whose text is unchanged, under the new ledger's own ID prefix, plus the delta from §3. Not a rewrite from scratch. Then close or delete the old ledger (below). |
| `obsoleted` / `withdrawn`, other | New ledger for the successor, then close the old one (below). |
| `updated` / `errata` | Read each updating RFC and each Verified (and Held) erratum. Act only on ones that change a requirement the ledger tracks; list the rest as read, no change. |
| `current (revised: updN)` | The same FIPS number was reissued with an update notice. Read the update page; treat a changed requirement like an erratum. |
| `manual` | Open the URL, compare with what the repo cites, record the date checked in the triage list. `HTTP 404` in the `current` column means the page the citation maps to does not exist: a NIST SP cited without its revision or part (SP 800-56A, SP 800-57). Find the current revision on csrc.nist.gov and, where the text drives code, cite it with the revision. |
| `unreachable` | Retry later. Never record it as current. |

Closing an old ledger (all in one commit):
- First look for citations of the old ledger, outside `tasks/` (scratch,
  not a citation target):
  ```sh
  # ledger IDs: the prefix from FORMAT.md 2.1, then exactly 3 digits
  grep -rnE '<prefix>-[0-9]{3}[a-z]?\b' src tests examples guide docs scripts fuzz
  # spec cited by name in comments (RFC 9001 5.8 style)
  grep -rnE 'RFC <old number>\b|FIPS <old number>\b' src tests examples guide docs scripts fuzz
  ```
  The 3-digit anchor matters: `docs/security/vuln-ledger.md` labels rows
  `S-6125-7.1-1`, which a looser `6125-[0-9]` would count as a citation.
  Hits in the old ledger itself, in history rows of
  `docs/security/vuln-ledger.md`, and in the checker's own tests and
  fixtures (`tests/scripts/`) are not citations.
- If either search hits, the file stays: add
  `closed (YYYY-MM-DD), successor: <new>.md` as its first line (the one
  allowed exception to the no-forwarding-pages rule), and move name
  citations to the successor. If nothing cites it, delete the file
  (`.claude/rules/no-compat.md`) and grep `docs README.md guide` for links
  to its path.
- Remove its coverage line (`**カバレッジ: …**`, see `docs/features/FORMAT.md`)
  and its row in `docs/features/README.md` together — a README row for a
  non-ledger fails features-check, but a coverage line left without a
  README row is not detected, so check both by eye. Then `python3 scripts/check_features.py
  --fix` to recompute the totals, and `just features-check` must pass.
- Never renumber IDs in either ledger.

Append the triage to the report itself as a `## Triage` section: every
non-current row and its decision. Actionable rows go, one line each, into
the live fix ledger — the `tasks/` file that names itself the single entry
point (today `tasks/fix-plan-2026-11-20.md`) — not into a new tracker.
When a later report shows an item done, check its box in that ledger in
the same commit, with the commit and ledger that prove it.

## 3. Update workflow (per spec that needs a change)

1. Fetch the new text to `tasks/specs/<stem>.txt` from the publisher
   (rfc-editor, datatracker, csrc.nist.gov). Never disable TLS verification;
   if it will not fetch, stop and tell the user.
2. Diff old against new; keep the diff beside it
   (`tasks/specs/<stem>.<old>-<new>.diff`).
3. `hymme:loopeng-extract` on the **delta only** →
   `tasks/loopeng/<Stem>-delta.extract.md`. Its IDs and the method names
   stay in `tasks/`; never write them into `src/`, `docs/` or commits. Dispatch
   `hymme:loop-engineering-reviewer` until it passes. Small diffs still get
   the ledger — that is where missed MUSTs are caught.
4. Update or create `docs/features/<stem>.md` per `docs/features/FORMAT.md`;
   `just features-check`.
5. `superpowers:writing-plans` → plan review by a subagent →
   `superpowers:subagent-driven-development` with TDD (`quic-coder` for
   `src/`). Every task: the three-point gate in
   `.claude/rules/build-and-verify.md`, then a `quic-reviewer` pass;
   `hymme:diff-review` over the branch at the end.
   - Wire-format changes stay `[~]` until a test is pinned to the spec's own
     vectors or a real peer (`.claude/rules/rfc-and-verification-layers.md`);
     re-run interop (moqt_interop, the interop runner) when the wire changes.
   - Update `examples/` and `guide/` in the same change (`.claude/rules/no-compat.md`);
     `just guide-verify` goldens change only with a reviewed diff.
6. The coordinator (never a subagent) commits and pushes after each task,
   then watches CI (`gh run list`). Subagents edit only.
7. A delta that fixes a vulnerability (the new text closes an attack the old
   one allowed, an erratum on a security check) never becomes a public
   issue. Ask the user first; with their approval, create a draft security
   advisory as the `labeling-issues` skill describes.

## Red flags

| Thought | Reality |
|---|---|
| "unreachable, so it is probably current" | Unknown is not current. |
| "replace draft-22 with draft-24" | Several drafts stay live. Add a version. |
| "the diff is small, skip the delta ledger" | It is the only place a changed MUST is enumerated. |
| "curl -k / verify=False past the cert error" | Never. Report the fetch failure. |
| "the old IDs look unused, delete the ledger" | Run both searches first. |
