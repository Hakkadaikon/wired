closed (2026-12-10), successor: docs/features/rfc9846.md
# RFC 8446 -> RFC 9846 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Execution is fixed:
> - `quic-coder` implementers for `src/` (TDD).
> - `jp-writer` for the Japanese prose of Tasks 13 and 16.
> - A `quic-reviewer` pass after every code task.
> - The coordinator alone wires `tests/run.c`, commits, pushes and watches CI after each task.

**Goal:** Move the TLS 1.3 stack from RFC 8446 to RFC 9846. That stack is the QUIC server (`sdrv`/`server`) and the TCP client (`tlsc`/`tlsrec`). The work:
- implement every delta row decided "implement"
- open the successor ledger `docs/features/rfc9846.md` and close `rfc8446.md`
- retarget every citation.

**Architecture:** Twelve code tasks, plus one interop re-run (Task 4). Each code task carries one delta decision and its own tests.
- Server ClientHello gates go into the existing gate table `SDRV_CH_GATES` (`sdrv_ch_require.c:233`) and the shape table `SDRV_EXT_SHAPES` (`sdrv_ch_shape.c`).
- TCP-client checks go into the existing parsers.
- The load-time chain policy is one new pure module, `chainpol`, called from both chain load paths.
- Task 13 builds the successor ledger with a generator script.
- Tasks 14-15 retarget citations with a reviewed one-pass table-lookup script.
- Task 16 updates the prose docs.
- Every task runs **sequentially** in number order.

**Tech Stack:** C (libc-free, freestanding), unity test build `tests/run.c`, `just` recipes, `docs/features` ledgers checked by `scripts/check_features.py`, Python 3 stdlib for the two one-shot scripts under `tasks/rfc9846/` (gitignored, not committed).

**Spec:**
- Delta ledger: `tasks/loopeng/Tls9846-delta.extract.md`. All 51 S-IDs are closed. Decisions Q1-Q8, E3-E8 and B1 are binding; do not reopen them.
- Function targets: `tasks/verifiability/Tls9846-delta.md`.
- Spec texts: `tasks/specs/rfc9846.txt`, `tasks/specs/rfc8446.txt`, `tasks/specs/rfc8446.8446-9846.diff`.
- Each implementer reads the S-ID rows named in its task before Step 1.

## Global Constraints

- **Implementers (`quic-coder`):**
  - Edit only the files listed in the task. No `git add`, `commit` or `push`. Do not edit `tests/run.c` or `justfile`.
  - Verify isolated builds in `$TMPDIR`.
  - Emit tool calls as structured calls, never as prose markup.
  - Temporary diagnostics: none expected. Any that are added go in one file and are removed before reporting.
  - Do NOT push. The coordinator checks `git ls-remote origin main` against the local base after collecting each task.
- **New `.c` files:** only `src/crypto/pki/cert/chainpol/chainpol.c` (Task 10), plus `sdrv_group.c` if Task 3 trips the Halstead file limit. For each, the coordinator does three things:
  - the three `tests/run.c` edits (production include, `*_test.c` include, `test_<domain>();` call), checked with `grep -c` and the object==source count check;
  - adds the file to every fuzz harness that includes its sibling (`grep -l '<sibling>.c' fuzz/*.c`). For `sdrv_group.c` that means `fuzz/fuzz_onertt.c`.
- **libc-free:** `src/` includes only `sys/syscall.h` types and `util/*`/project headers. No inline asm, builtins or raw syscalls outside `src/common/arch/`.
- **Complexity per function:**
  - CCN <= 3, nesting <= 2 (`just ccn`), cognitive <= 4 (`just lint`).
  - Halstead: exits <= 4, params <= 7, and per file volume <= 8000 / bugs <= 2 (`just halstead-check`).
  - Every task names the split for each function it pushes past CCN 3. Do not invent a different split without saying so in the report.
- **Unity build:** before adding a name, `grep -rn '<name>' src tests fuzz`. Every new name in this plan grepped empty on 2026-12-10:
  - functions and statics: `chainpol*`, `legacy_ch_version_ok`, `legacy_ver_is_0303`, `chguard_groups_unique`, `chguard_share_groups_unique`, `chguard_u16_mark`, `chguard_group_step`, `chguard_share_step`, `tls_ext_groups_pick`, `tls_groups_known`, `sdrv_ch_take_x25519`, `srvboot_setup_keyed`, `ext16_first`, `tls_ext_key_share_offers`, `sdrv_ch_require_legacy_version`, `sdrv_ch_reject_dup_groups`, `sdrv_ch_require_early_data_empty`, `sdrv_alpn_step`, `sdrv_ch_wanted_group`, `sdrv_ch_group_share`, `sh_after_sid`, `sh_hdr`, `sh_step`, `sh_ext_known`, `tlsc_sni_ok`, `tlsc_no_entry_exts`, `tlsc_list_shape_ok`, `tlsc_user_canceled`, `tlsc_warn_canceled`, `certreload_policy_chain`, `srvboot_draw_share`, `sdrv_discard_ecdhe`;
  - members, macros and enum constants: `SDRV_SHARE_*`, `TLSREC_SEAL_LIMIT`, `psk_selected`, `user_canceled`, `general_error`.
- `SDRV_CH_GATES` is declared with a fixed length at `sdrv_impl.h:188` (`[19]` today). Each task that adds a gate increments it.
- **Commit gate** (every commit, same working tree):
  ```sh
  if just test-fast 2>&1 | grep -q "all tests passed" \
     && just ninja >/dev/null 2>&1 \
     && just ccn; then git commit -m "..."; fi
  ```
  - Also run `[ "$(find src -name '*.c' | wc -l)" = "$(find build/src -name '*.o' | wc -l)" ]`.
  - Run `just features-check` as well: the old ledger stays checked until Task 13. A test that a task renames is renamed in `docs/features/*.md` in the same commit.
  - Never pipe a gate into `tail`/`head` before `&&`. Never `;`-chain a gate and a commit.
  - Any new symbol requires one full `just test` (single TU) before push.
- **Fuzz:** run `just fuzz-smoke` in every task that edits a file included by a fuzz harness. The task lists name the harness:
  - `fuzz_onertt.c` includes `legacy_fields.c`, every `sdrv_*.c` except `sdrv_flight*.c`, `chguard.c`, `ext_algs.c`, `ext_keyshare.c` and `server.c`.
  - `fuzz_tlsc.c` includes `serverhello.c`, `ext_keyshare.c`, `ext_algs.c`, `tlsc*.c`, `tlsrec.c` and `pathvalidate*.c`.
  - `fuzz_tlsmsg.c` includes `legacy_fields.c`, `serverhello.c` and `ext_keyshare.c`.
- **After every task (coordinator):**
  1. `quic-reviewer` on the task diff; fix findings before committing.
  2. Commit via the gate.
  3. Before push, run the checks for each touched file type:
     - `.c/.h` -> `just fmt-check`, `just lint` (pinned toolchain; if the sandbox blocks `nix develop`, say so)
     - `src/**/*.h` -> `just docs`
     - `src/**` -> `just halstead-check`, `just guide-verify`
     - `docs/features/**` -> `python3 scripts/check_features.py --fix`, then `just features-check`, `just py-check`
     - guide `.mdx` -> `cd guide && pnpm lint && pnpm check && pnpm test && pnpm build`
  4. `git ls-remote origin main` against the local base, then push.
  5. Watch `gh run list` / `gh run view --log-failed` until green before starting the next task.
- **Citations:** new comments cite RFC 9846 sections in 9846 numbering (`RFC 9846 4.2.2`), never 8446.
- **Test constants and offsets:** re-derive them by hand from `tasks/specs/rfc9846.txt` and the fixture bytes. Never copy them from a search snippet.
- **Test buffers use production sizes:** `TLSC_RX_CAP`, `TLSC_MSGBUF_CAP`, `TLS_CERT_CHAIN_MAX`, `SRVRUN_OWN_CHAIN_CAP`, and the existing `ch[600]`/`sh[256]`/`fl[2048]` of `sdrv_test.c`.
- **Wire-format rows** (S-001, S-003, S-008, S-009, S-011, S-014) become `[x]` in the new ledger only when one test side is pinned to a real-peer capture or an RFC vector. The pinned fixtures are:
  - `tlsco_*` (OpenSSL, `tests/tlsc_openssl_golden.h`)
  - `ngtcp2_*_golden.h`
  - `r8448_ch` (RFC 8448)
  - the picoquic ClientHello in `sdrv_hrr_test.c`.

  Each such task names its pinned test. Loopback-only rows stay `[~]`.
- **IDs and method names:** never write S-/Q-/E-/K- IDs or method names ("EARS", "loopeng", "TLA+", "verifiability") in `src/`, `tests/`, commit messages, or docs outside `docs/features/`. Existing `8446-NNN` citations in `src/`/`tests/` stay; the closed ledger keeps those IDs.
- **No compatibility layer.** Task 11 removes the write-only member `wired_server.server_priv`. Grep `examples/`, `guide/` and `fuzz/` for it in the same task.
- **`docs/features`:** follow `FORMAT.md`:
  - one-sentence EARS, with `(§x)` after the ID;
  - `- test:` lines are grep-verified;
  - `[~]` uses `- evidence:`; deviations and open work carry `- gap:`;
  - prose in です・ます, requirement sentences in 常体.

  Other docs (`docs/security`, `docs/verification`, `docs/design`) use である調 and describe the present state only, without history narration. Run the yomiyasu skill on all new prose.
- **Commits:**
  - Conventional micro-commits (~30-50 lines). Task 15's citation commits are mechanical and larger by design.
  - Trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`; confirm with `git log -1 --format=%B`.
  - Update the traceability "テスト" column of `tasks/loopeng/Tls9846-delta.extract.md` in the same breath as each commit. `tasks/` is gitignored, so edit it in place.
- **Decisions taken here.** The ledger left these open; record them and do not reopen:
  - (a) The AES-GCM sealing limit is `1ULL << 24` records: below 2^24.5, and no float.
  - (b) Duplicate detection uses an 8 KiB bitmap (`u8 seen[8192]`, one bit per 16-bit code point). Pairwise comparison would be quadratic on a 2^16-byte list.
  - (c) Closing the old ledger is one commit:
    - `rfc8446.md`'s first line becomes `closed (YYYY-MM-DD), successor: rfc9846.md`. `spec_freshness_inventory.py:_open` already skips files that start with that.
    - Its coverage line is deleted, so `check_features.py` no longer treats it as a ledger.
    - Its README row is removed, so the totals do not count it twice.
  - (d) `docs/security/vuln-ledger.md` is an audit record pinned to RFC 8446 (`S-8446-*` source IDs). It is excluded from retargeting.
  - (e) The chain policy runs at `srvrun_own_chain` and at `certreload_decode`. `wired_server_init` gets no per-call check; it documents the contract (coordinator ruling I6).
  - (f) The repo has no release-notes file. The S-014 behaviour change goes into three places:
    - the new ledger row's evidence
    - `docs/security/limitations/crypto.md`
    - the Task 3 commit body
  - (g) `serverhello_out` gains `psk_selected`. The shared parser accepts `pre_shared_key`, which the test QUIC client and the server tests resume with. Only the TCP client, which never offers a PSK, refuses it (coordinator ruling C1).
  - (h) `srvboot` draws the ephemeral X25519 pair per connection and passes it through `wired_server_init_in`. The overwrite of `sdrv.server_priv` after init goes away (coordinator ruling I2).

## Review Focus

1. **Captured peers after the group-preference change (Task 3).** Each capture must keep its current outcome:
   - ngtcp2 lists `[x25519, ...]` with an x25519 share: still one round trip.
   - `nghrrpsk_ch1` lists `[secp384r1, x25519]` with only a secp384r1 share: still an x25519 HRR.
   - picoquic lists `[secp256r1, x25519]` with a secp256r1 share: still a direct secp256r1 ServerHello.

   Task 3 keeps the capture tests green and pins the new orderings. Task 4 re-runs the interop runner.
2. **The second ClientHello after an HRR:**
   - It must pass the new legacy_version and duplicate gates.
   - It must carry the HRR's group (`s->group`). Otherwise it is illegal_parameter.

   Pinned by Task 1 (`nghrrpsk_ch2` with legacy_version 0x0301 -> 70) and Task 3 (CH2 with an x25519 share after a secp256r1 HRR -> 47).
3. **ServerHello parsing on the shared parser (Task 6):**
   - Server tests that parse a resumption ServerHello with pre_shared_key (`server_test.c:684`, `:707`) stay green.
   - The TCP client refuses the same ServerHello.
   - Step 4 greps every `tls_parse_server_hello*` caller.
4. **Operator chains in the wild (Task 10):**
   - Must load: the interop runner's 9-certificate chain, `examples/` certificates, the certreload PEM fixtures, a self-issued root signed with SHA-1 as the LAST entry (exempt from the signature-algorithm allowlist), and a leaf without keyUsage.
   - Must be refused: the SHA-1 and SHA-224 non-anchor cases, including a SHA-1 self-issued certificate at any position other than last (a key-rollover intermediate is checked).
5. **user_canceled edge cases (Task 8):** each of these must fail:
   - a second user_canceled
   - a fatal-level user_canceled
   - a plaintext user_canceled before keys exist.

   close_notify after a user_canceled must end cleanly. The task's table test covers all six ledger rows.

---

### Task 1: ClientHello legacy_version must be 0x0303 (server)

**Ledger rows:** S-001, S-033 (receive side), design memo 3. RFC 9846 §4.2.2 L1250-1255, Appendix E.5.

**Files:**
- Modify: `src/tls/ext/legacy/legacy_fields.c`, `legacy_fields.h` (doc: drop "legacy_version is ignored by a TLS 1.3 server")
- Modify: `src/tls/handshake/core/sdrv/sdrv_ch_decode.c` (gate), `sdrv_impl.h` (declaration; `SDRV_CH_GATES[20]`)
- Modify: `sdrv_ch_require.c`:
  - Add the table row after `sdrv_ch_require_decodable`.
  - Rewrite the L83-87 comment. The offered version is decided from supported_versions (RFC 9846 4.3.1). legacy_version must be 0x0303 (4.2.2).
- Modify: `docs/features/rfc8446.md:59` (test rename, same commit)
- Test: `tests/tls/legacy_fields_test.c`, `tests/tls/sdrv_test.c`, `tests/tls/sdrv_hrr_test.c`
- Fuzz: `fuzz_onertt`, `fuzz_tlsmsg`

**Interfaces:**
- `static int legacy_ver_is_0303(const u8* b, usz n)`: `n >= 2 && b[0] == 3 && b[1] == 3` (CCN 3).
- `int legacy_ch_version_ok(const u8* ch_msg, usz len)`: `b != 0 && legacy_ver_is_0303(b, body_len)` with `b = ch_body(...)` (CCN 2).
- `int sdrv_ch_require_legacy_version(sdrv* s, const u8* ch_msg, usz ch_len)`: `sdrv_ch_reject(s, 70)` when not ok.

- [ ] **Step 1: Failing tests**
  - `legacy_fields_test.c` `test_legacy_ch_version_only_0303`: `legacy_build_ch(buf, v, 0, {0}, 1)` with v = 0x0303 -> 1. With v in {0x0300, 0x0301, 0x0302, 0x0304, 0xffff} -> 0. Truncated to 5 bytes -> 0.
  - `sdrv_test.c`: rename `test_sdrv_ch_legacy_version_ignored` to `test_sdrv_ch_legacy_version_not_0303_rejected`.
    - For each of {0x0300, 0x0301, 0x0302, 0x0304, 0xffff}, `be_put_be16(ch + 4, v)` -> `sdrv_test_ch_error(&s, ch, n) == err_crypto(70)`.
    - Control 0x0303 keeps the old assertions: the flight builds, `sh[4..5] == 03 03`, and supported_versions selects 0x0304.
  - `sdrv_hrr_test.c` `test_sdrv_hrr_ch2_legacy_version_rejected` (pinned: ngtcp2): run `sdrv_hrr_ngtcp2_round1(&s)`, copy `nghrrpsk_ch2`, set bytes [4..5] to 03 01, feed it -> `sdrv_last_error(&s) == err_crypto(70)`.
  - `sdrv_hrr_test.c` `test_sdrv_hrr_real_ch_legacy_version_ok` (pinned):
    - Assert `legacy_ch_version_ok == 1` on `nghrrpsk_ch1`, `nghrrpsk_ch2`, `r8448_ch`, `ngtcp2_aes256_ch` and the picoquic hello.
    - Add `#include "rfc8448_golden.h"` and `#include "ngtcp2_aes256_golden.h"` to `sdrv_hrr_test.c`. Both are include-guarded, and the test-fast shards need the includes.
    - Hoist the picoquic `ch` array of `test_sdrv_hrr_picoquic_client_hello_arms_hrr` to file scope as `sdrv_hrr_picoquic_ch`.
- [ ] **Step 2: Red.** `just test-fast 2>&1 | grep -E 'FAIL|all tests passed'`.
- [ ] **Step 3: Implement.**
  - Comments cite `RFC 9846 4.2.2` and `Appendix E.5`.
  - Run `grep -rn 'be_put_be16(ch + 4' tests` for other builders that write a legacy_version other than 0x0303; report any that goes red.
- [ ] **Step 4: Green.**
  - `just test-fast`, `just features-check`
  - `just ccn src/tls/ext/legacy/legacy_fields.c src/tls/handshake/core/sdrv/sdrv_ch_decode.c src/tls/handshake/core/sdrv/sdrv_ch_require.c`
  - `just fuzz-smoke`
- [ ] **Step 5: Commit (coordinator):** `fix(sdrv): abort on a ClientHello legacy_version other than 0x0303 (RFC 9846 4.2.2)`. Ledger column S-001.

---

### Task 2: Duplicate groups in supported_groups and key_share (server)

**Ledger rows:** S-011, design memo 9. RFC 9846 §4.3.7 L2112-2115, §4.3.8 ("Servers MAY check for violations").

**Files:**
- Modify: `src/tls/handshake/core/tls/chguard.c`, `chguard.h`
- Modify: `src/tls/handshake/core/sdrv/sdrv_ch_shape.c` (gate), `sdrv_impl.h` (`SDRV_CH_GATES[21]`), `sdrv_ch_require.c` (row right after `sdrv_ch_require_ext_shapes`, where framing is already proven)
- Test: `tests/tls/chguard_test.c`, `tests/tls/sdrv_test.c`, `tests/tls/sdrv_hrr_test.c`
- Fuzz: `fuzz_onertt`

**Interfaces:**
- `static int chguard_u16_mark(u8 seen[8192], u16 v)`: 1 if the bit was newly set, 0 if it was already set.
- `static usz chguard_group_step(wired_span d, usz q, u8* seen)`:
  - Returns `q + 2` if the entry fits and is new, else 0.
  - Shape: `if (q + 2 > d.n || !chguard_u16_mark(...)) return 0;` (CCN 3).
- `int chguard_groups_unique(wired_span data)`:
  - `data` is the supported_groups extension_data.
  - Checks the 2-byte list length.
  - Zeroes `seen` with `bytes_memset`.
  - Loops `while (q < end) { q = step; if (q == 0) return 0; }` (CCN 3).
  - An overrunning list -> 0.
- `static usz chguard_share_step(wired_span d, usz q, u8* seen)`: the same shape over `group(2) len(2) key`. Put the entry fit in one predicate `static int chguard_entry_fits(...)` so the step stays at CCN 3.
- `int chguard_share_groups_unique(wired_span data)`: key_share extension_data. An empty client_shares -> 1.
- `int sdrv_ch_reject_dup_groups(sdrv* s, const u8* ch_msg, usz ch_len)`:
  - A two-row table `{EXT_SUPPORTED_GROUPS, chguard_groups_unique}, {EXT_KEY_SHARE, chguard_share_groups_unique}` walked in a `for` loop.
  - An absent extension passes.
  - The extension data is `ext.p + 4, ext.n - 4`.
  - A repeat -> `sdrv_ch_reject(s, 47)`.

- [ ] **Step 1: Failing tests**
  - `chguard_test.c` `test_chguard_groups_unique`:
    - `{0,4, 0,0x1d, 0,0x17}` -> 1
    - `{0,4, 0,0x1d, 0,0x1d}` -> 0
    - `{0,6, 0,0x17, 0,0x1d, 0,0x17}` -> 0 (non-adjacent repeat)
    - `{0,2, 0xff,0xff}` -> 1 (bit 65535 is the bitmap's top byte)
    - a list length past `data` -> 0
  - `chguard_test.c` `test_chguard_share_groups_unique`:
    - `0x001d/32 B` + `0x0017/65 B` -> 1
    - two `0x001d` entries -> 0
    - `{0,0}` -> 1
  - `sdrv_test.c` `test_sdrv_ch_dup_group_rejected`:
    - Take `sdrv_test_ch_setup` and duplicate the supported_groups entry in place.
    - Patch the list, extension, extensions-block and handshake lengths, using `SDRV_TEST_GROUPS_TYPE_OFF`. Expect 47.
    - Do the same for a second x25519 KeyShareEntry (`SDRV_TEST_KEYSHARE_TYPE_OFF`). Expect 47.
  - `sdrv_hrr_test.c` `test_sdrv_hrr_real_ch_groups_unique` (pinned): both functions return 1 on the extension data of `nghrrpsk_ch1`, `nghrrpsk_ch2`, `sdrv_hrr_picoquic_ch`, `ngtcp2_aes256_ch` and `r8448_ch`.
- [ ] **Step 2: Red.** `just test-fast`.
- [ ] **Step 3: Implement.** Comments cite `RFC 9846 4.3.7` and `RFC 9846 4.3.8`.
- [ ] **Step 4: Green.**
  - `just test-fast`
  - `just ccn src/tls/handshake/core/tls/chguard.c src/tls/handshake/core/sdrv/sdrv_ch_shape.c`
  - `just fuzz-smoke`
- [ ] **Step 5: Commit (coordinator):** `feat(sdrv): refuse duplicate groups in supported_groups and key_share (RFC 9846 4.3.7, 4.3.8)`. Ledger column S-011.

---

### Task 3: Select the group in the client's supported_groups order (server)

**Ledger rows:**
- S-014: decision Q2, always on.
- Cost: an extra round trip and no 0-RTT after that HRR.
- The S-014 failure-semantics block.

**RFC 9846:**
- §4.3.8 L2172-2177: group preference.
- §4.3.8.2: an invalid share is illegal_parameter.
- §4.2.4: ClientHello2's share must match the HRR's selected_group.

**Files:**
- Modify: `src/tls/handshake/core/tls/ext_algs.c`, `ext_algs.h`, `ext_keyshare.c`, `ext_keyshare.h`
- Modify: `src/tls/handshake/core/sdrv/sdrv_p256.c`:
  - Change `sdrv_ch_any_keyshare`, `sdrv_ch_keyshare_or_arm_hrr` and `sdrv_ch_may_retry`.
  - Split them into a new `sdrv_group.c` only if `just halstead-check` fails. The coordinator then adds `sdrv_group.c` to `tests/run.c` and `fuzz/fuzz_onertt.c`.
- Modify: `docs/features/rfc8446.md:160` only if a test cited there is renamed.
- Test: `tests/tls/ext_algs_test.c`, `tests/tls/ext_keyshare_test.c`, `tests/tls/sdrv_test.c`, `tests/tls/sdrv_hrr_test.c`
- Fuzz: `fuzz_onertt`, `fuzz_tlsc` (ext_algs, ext_keyshare)

**Interfaces:**
- **`static int tls_groups_known(u16 g)`:** `g == GROUP_X25519 || g == GROUP_SECP256R1`.
- **`static u16 ext16_first(const u8* buf, usz cnt)`:** a `for` loop with one `if` over the entries; returns the first known group or 0.
- **`u16 tls_ext_groups_pick(const u8* buf, usz n)`:**
  - `buf` is the whole supported_groups extension, header included.
  - Body: `if (!ext16_framed(buf, n, EXT_SUPPORTED_GROUPS)) return 0; return (llen & 1) ? 0 : ext16_first(buf, llen / 2);` (CCN 3).
- **`int tls_ext_key_share_offers(const u8* buf, usz n, u16 group)`:**
  - 1 if the key_share extension_data lists an entry for `group`, at any key length.
  - It walks entries with `ks_entry_fits` and keeps it in a predicate so the walk stays at CCN 3.
- **`enum { SDRV_SHARE_BAD = 0, SDRV_SHARE_ABSENT = 1, SDRV_SHARE_TAKEN = 2 };`**
- **`static u16 sdrv_ch_wanted_group(const sdrv* s, const u8* ch, usz n)`:** `s->hrr_sent ? s->group : tls_ext_groups_pick(<supported_groups>)`. 0 means no supported_groups or no common group.
- **`static int sdrv_ch_group_share(sdrv* s, u16 g, const u8* ch, usz n)`** returns an `SDRV_SHARE_*` value:
  - `g == 0` -> ABSENT. The caller's retry check then rejects with 40, or 47 after an HRR.
  - Set `s->group = g`.
  - No entry for `g` (`!tls_ext_key_share_offers`) -> ABSENT. This arms the HRR with `s->group = g`. After an HRR it is 47, through the existing `sdrv_ch_keyshare_reject` path.
  - An entry that is present -> a 2-row take table `{GROUP_X25519, sdrv_ch_take_x25519}, {GROUP_SECP256R1, sdrv_ch_take_p256}`. `sdrv_ch_take_x25519` is a new `static` in `sdrv_p256.c` with the same signature as `sdrv_ch_take_p256`: `return sdrv_take_client_keyshare(ch_msg, ch_len, GROUP_X25519, s->client_pub);` (today's direct take in `sdrv_ch_any_keyshare`, named so the table can hold it):
    - success -> TAKEN
    - failure (wrong length, off-curve) -> BAD
- **`sdrv_ch_any_keyshare`:**
  - The ClientHello has no supported_groups: keep today's path, the configured group then secp256r1 (PSK-only hellos). Map its result to TAKEN or ABSENT.
  - Otherwise: `sdrv_ch_group_share(s, sdrv_ch_wanted_group(...), ...)`.
- **`sdrv_ch_keyshare_or_arm_hrr`** dispatches on the 3-value result through a 3-entry handler table:
  - TAKEN -> `sdrv_ch_share_listed`
  - ABSENT -> today's may-retry / arm-HRR / reject branch
  - BAD -> `s->last_error = err_crypto(47)`, return 0
- **`sdrv_ch_may_retry`:** `!s->hrr_sent && sdrv_ch_wanted_group(...) != 0`.

- [ ] **Step 1: Failing tests**
  - `ext_algs_test.c` `test_ext_groups_pick`. Each input is a whole extension, `00 0a 00 06 00 04` followed by two groups.
    - `0017 001d` -> `0x0017`
    - `0018 001d` -> `0x001d`
    - `0018 0019` -> 0
    - a malformed list length -> 0
    - `11ec 001d` -> `0x001d`
  - `ext_keyshare_test.c` `test_ext_key_share_offers`:
    - a list with `0x0017` holding a 3-byte key, for 0x0017 -> 1 (length not judged)
    - absent group -> 0
    - empty list -> 0
  - `sdrv_test.c` `test_sdrv_ch_group_preference_hrr`: groups `[secp256r1, x25519]` with only an x25519 share.
    - `sdrv_recv_client_hello` returns 0 and `sdrv_hrr_pending(&s) == 1`.
    - The built HRR's selected_group is `0x0017`.
  - `sdrv_test.c` `test_sdrv_ch_group_preference_x25519_first`: groups `[x25519, secp256r1]` with only a secp256r1 share -> an HRR selecting `0x001d`. This is a behaviour change.
  - `sdrv_test.c` `test_sdrv_ch_invalid_share_illegal_parameter`: groups `[secp256r1]` with a 65-byte secp256r1 share whose first byte is `0x05` (not SEC1 uncompressed) -> `err_crypto(47)`, `sdrv_hrr_pending(&s) == 0`.
  - `sdrv_hrr_test.c` `test_sdrv_hrr_p256_retry_accepted`: after the secp256r1 HRR, ClientHello2 with the same groups and a valid secp256r1 share is accepted. Check `s.group == GROUP_SECP256R1` and `s.server_pub[0] == 0x04`.
  - `sdrv_hrr_test.c` `test_sdrv_hrr_retry_wrong_group_rejected`: after the secp256r1 HRR, ClientHello2 that carries only an x25519 share -> `err_crypto(47)`.
  - **Pinned (real peers), kept green and asserted explicitly:**
    - `test_sdrv_hrr_picoquic_client_hello_arms_hrr`: direct secp256r1, no HRR.
    - `test_sdrv_hrr_ngtcp2_psk_resumes`: HRR to x25519.
    - `srvfin_verify_test.c` `test_srvfin_ngtcp2_aes256_trace` and `srvcauth_test.c` `test_srvcauth_ngtcp2_trace`: byte-exact ServerHellos.
    - In `test_sdrv_hrr_real_ch_groups_unique`, add `CHECK(tls_ext_groups_pick(<ngtcp2_aes256_ch groups ext>) == GROUP_X25519)`.
- [ ] **Step 2: Red.** `just test-fast`.
- [ ] **Step 3: Implement.** Comments cite `RFC 9846 4.3.8` (respecting the group preference) and `4.3.8.2` / `4.2.4`. They name the cost: one round trip when the first shared group has no share, and early data is then refused (RFC 9846 4.3.10).
- [ ] **Step 4: Green + Review Focus 1.**
  - `just test-fast`
  - `just ccn src/tls/handshake/core/tls/ext_algs.c src/tls/handshake/core/tls/ext_keyshare.c src/tls/handshake/core/sdrv/sdrv_p256.c`
  - `just halstead-check src/tls/handshake/core/sdrv/sdrv_p256.c`
  - `just fuzz-smoke`
  - Every test file that includes an `ngtcp2_*_golden.h` passes unchanged.
- [ ] **Step 5: Commit (coordinator):** `feat(sdrv): pick the ECDHE group in the client's supported_groups order (RFC 9846 4.3.8)`, with a body naming the behaviour change. Ledger column S-014.

---

### Task 4: Interop re-run after the group change (coordinator)

The group order and the gates of Tasks 1-3 change what real clients see. Follow the existing procedure:
- `interop/README.md`
- `tasks/verify/02_interop_runner.sh`
- `docs/verification/interop.md` (QUIC runner, and chapter 5 for MoQT)

- [ ] **Step 1: QUIC.** Build the image from the working tree (`CONNTABLE_CAP=64 just ninja examples/word_list/wired_server`, `docker build -t wired-interop -f interop/Dockerfile .`). Run `python3 run.py -s wired -c <client> -t handshake,transfer,http3,resumption,zerortt,chacha20,keyupdate,retry` for:
  - ngtcp2
  - quic-go
  - picoquic
  - every other client listed in the last matrix of `docs/verification/interop.md`
- [ ] **Step 2: MoQT.** Build `examples/moqt_interop/wired_server` and `interop/Dockerfile.moqt`. Run moq-interop-runner as in `interop/README.md` "MoQT relay mode".
- [ ] **Step 0: Can it run here?** Check `docker info` and that the runner can pull its client images. If the sandbox blocks docker or the network, write that (with the exact error) to `tasks/rfc9846/interop-<date>.md`, leave every interop-dependent ledger row `[~]`, and never record a PASS. Hand Steps 1-4 to the user to run outside the sandbox.
- [ ] **Step 3: Record.** A PASS needs both a `✓` row and its `logs_*/` directory (rfc-and-verification-layers.md). Any regression against the last recorded matrix blocks Task 5 and goes back to Task 3. Write the result with log paths to `tasks/rfc9846/interop-<date>.md` (gitignored).
- [ ] **Step 4:** After Task 11 (key share now from srvboot), repeat Step 1 for `handshake,resumption,zerortt` only and record it in the same file.

---

### Task 5: Trailing bytes in ALPN, cookie and early_data (server ClientHello)

**Ledger rows:** S-008 (server part), design memo 4. RFC 9846 §4.3 L1562-1566.

Task 4 runs before this task, so its real-client check does not cover these new gates. They rely on the post-Task-11 re-run (Task 4 Step 4, `handshake,resumption,zerortt`). Until that re-run is recorded with logs, S-008 (server) stays `[~]`.

**Files:**
- Modify: `src/tls/handshake/core/sdrv/sdrv_ch_shape.c` (two shape rows, one gate), `sdrv_impl.h` (`SDRV_CH_GATES[22]`), `sdrv_ch_require.c` (row after `sdrv_ch_reject_dup_groups`)
- Modify: `sdrv_psk.c` (comment L36-41). A malformed ALPN extension is refused earlier with decode_error. An absent one, or one naming nothing this server speaks, still ends in no_application_protocol.
- Test: `tests/tls/sdrv_test.c`, `tests/tls/sdrv_hrr_test.c`
- Fuzz: `fuzz_onertt`

**Interfaces:**
- `SDRV_EXT_SHAPES` gains two rows:
  - `{SALPN_EXT_TYPE, 2, sdrv_alpn_step, 1}`: ProtocolNameList, u8-length names of at least 1 byte (RFC 7301 3.1).
  - `{EXT_COOKIE, 2, sdrv_u8_step, 1}`: the existing byte step, so no new name.
- `sdrv_alpn_step(p, q, n)`: `e = sdrv_entry_end(p, q, n, 1)`, then return `e > q + 1 ? e : 0` (CCN 2).
- `int sdrv_ch_require_early_data_empty(sdrv* s, const u8* ch_msg, usz ch_len)`: when `sdrv_find_client_ext(ch_msg, ch_len, SDRV_EARLY_DATA_EXT_TYPE, &ext) && ext.n != 4`, return `sdrv_ch_reject(s, 50)`. CCN 3. `find_client_early_data_ext` is `static` in `sdrv_early.c`; do not export it.
- A cookie with correct framing but the wrong bytes stays illegal_parameter (47) in `sdrv_ch_check_cookie`.

- [ ] **Step 1: Failing tests** (in `sdrv_test.c` unless noted)
  - `test_sdrv_ch_alpn_trailing_is_decode_error`:
    - Append `00 10 00 06 00 03 02 'h' '3' 00` -> 50.
    - `00 10 00 03 00 01 00` (empty name) -> 50.
    - Control `00 10 00 05 00 03 02 'h' '3'` -> the error is not 50.
  - `test_sdrv_ch_early_data_nonempty_is_decode_error`: `00 2a 00 01 00` -> 50; `00 2a 00 00` -> not 50.
  - `sdrv_hrr_test.c` `test_sdrv_hrr_cookie_trailing_is_decode_error`:
    - Echo the cookie with one byte appended inside the extension: the extension length grows by 1, the cookie length does not. Expect 50.
    - The altered-cookie tests (L497/511/526) stay 47. If one of them encodes a length mismatch, change it to 50 and report it.
  - Pinned: `test_sdrv_hrr_real_ch_groups_unique` gains `CHECK(sdrv_ch_require_ext_shapes(&s, ch, n) == 1)` for every capture it lists (all carry ALPN).
- [ ] **Step 2: Red.** `just test-fast`.
- [ ] **Step 3: Implement.** Comments cite `RFC 9846 4.3`.
- [ ] **Step 4: Green.** `just test-fast`; `just ccn src/tls/handshake/core/sdrv/sdrv_ch_shape.c`; `just fuzz-smoke`.
- [ ] **Step 5: Commit (coordinator):** `fix(sdrv): treat trailing bytes in ALPN, cookie and early_data as decode_error (RFC 9846 4.3)`. Ledger column S-008 (server).

---

### Task 6: ServerHello checks in the shared parser and the TCP client

**Ledger rows:** S-003, S-008 (SH key_share, SH extension block), S-009 (ServerHello, decision E3; coordinator ruling C1). RFC 9846 §4.2.3 L1378-1381, §4.3, §6.2 L3988-3994.

**Files:**
- Modify: `src/tls/handshake/core/tls/serverhello.c`, `serverhello.h` (`serverhello_out.psk_selected` + doc)
- Modify: `ext_keyshare.c` (`tls_ext_key_share_parse` only), `ext_keyshare.h` (doc)
- Modify: `src/tls/handshake/roles/tcpclient/tlsc_flight.c` (`tlsc_sh_shape`)
- Test: `tests/tls/serverhello_test.c`, `tests/tls/ext_keyshare_test.c`, `tests/tls/tlsc_test.c`
- Fuzz: `fuzz_tlsc`, `fuzz_tlsmsg`, `fuzz_onertt` (ext_keyshare)

**Interfaces:**
- **`serverhello_out`** gains `u8 psk_selected;`: 1 when a well-formed pre_shared_key extension (`selected_identity`, exactly 2 bytes) was present. `sh_parse` zeroes it.
- **`static usz sh_after_sid(wired_span b)`:** the two length checks of today's `sh_prefix`. Returns the offset of cipher_suite, or 0 (CCN 3).
- **`sh_prefix`:** `p = sh_after_sid(b); if (p == 0 || b.p[p + 2] != 0) return 0;`, then sets `*cipher` and `*exts` (CCN 3).
- **`static int sh_ext_known(unsigned t)`:** t is key_share, supported_versions or pre_shared_key. Written as a 3-entry table `for` loop with one `if`.
- **`static int sh_ext(unsigned t, wired_span d, sh_fields* f)`:** returns 0 for an unknown type and for a pre_shared_key whose `d.n != 2`.
  - Dispatch is a 3-row table of handlers indexed by type, which keeps it at CCN 3.
  - `sh_fields` gains `u8* psk_selected`, pointing at `out->psk_selected`.
- **`static int sh_hdr(wired_span block, usz q, unsigned* t, usz* dlen)`:** 1 iff `q + 4 <= block.n` and `q + 4 + dlen <= block.n` (CCN 3 with one helper read).
- **`static usz sh_step(wired_span block, usz q, sh_fields* f)`:** `if (!sh_hdr(...) || !sh_ext(...)) return 0; return q + 4 + dlen;` (CCN 3).
- **`sh_walk`:** `while (q < block.n) { q = sh_step(...); if (q == 0) return 0; } return f->have_ks;` (CCN 3). A 1-3 byte tail now fails in `sh_hdr`.
- **`tls_ext_key_share_parse`:** require `4 + klen == n` (ServerHello-only parser). `entry_ok` is unchanged, because the ClientHello scan needs `<=`.
- **`tlsc_sh_shape`:** `!hrr_is_hello_retry(...) && tls_parse_server_hello(...) && !sh->psk_selected` (CCN 3). Every 0 becomes `TLSC_ERR`; no alert is sent (the alert is K-1).

- [ ] **Step 1: Failing tests**
  - `serverhello_test.c`, using the file's builder:
    - `test_serverhello_compression_nonzero`: compression byte 1 -> 0.
    - `test_serverhello_unknown_ext`: append `ff 01 00 00` -> 0.
    - `test_serverhello_psk_recorded`:
      - append `00 29 00 02 00 00` -> 1 and `sh.psk_selected == 1`;
      - append `00 29 00 03 00 00 00` -> 0;
      - no pre_shared_key -> `psk_selected == 0`.
    - `test_serverhello_ext_block_tail`: an extensions block length covering 2 bytes past the last extension -> 0.
  - `ext_keyshare_test.c` `test_ext_key_share_parse_trailing`: an x25519 entry with n = 37 -> 0; n = 36 -> 1.
  - `tlsc_test.c` `test_tlsc_sh_9846_checks` (pinned: OpenSSL). Each case starts from the 95-byte first record of `tlsco_p256_srv`, copied to `rec[128]` as `test_tlsc_sh_checks` does.
    - Compression byte `rec[5 + 4 + 37] = 1` -> `TLSC_ERR`.
    - Append `00 29 00 02 00 00` after the last extension -> `TLSC_ERR`. This one needs every length patched:
      - the record length `rec[3..4]`, +6
      - the handshake length `rec[6..8]`, +6
      - the extensions length `rec[5 + 4 + 38 .. 39]`, +6
    - Raise the key_share extension length and the extensions length by 1 and append one byte to the key_share data -> `TLSC_ERR`. This is the trailing byte inside key_share.
    - Raise the extensions length by 2 and append `00 00` -> `TLSC_ERR`. This is the block tail.
    - Control: the unmodified record -> `TLSC_HANDSHAKE`.

    Re-derive every offset from the capture's session_id length and extension order before writing it.
- [ ] **Step 2: Red.** `just test-fast`.
- [ ] **Step 3: Implement.** Comments cite `RFC 9846 4.2.3` (compression), `4.3` (trailing data) and `6.2` (unsupported_extension). In `tlsc_flight.c`, say that the client never offers a PSK.
- [ ] **Step 4: Green + Review Focus 3.**
  - `just test-fast`
  - `just ccn src/tls/handshake/core/tls/serverhello.c src/tls/handshake/core/tls/ext_keyshare.c src/tls/handshake/roles/tcpclient/tlsc_flight.c`
  - `grep -rn 'tls_parse_server_hello' tests fuzz`: every caller is green, including `server_test.c:684`/`:707` (resumption ServerHello).
  - `just fuzz-smoke`
- [ ] **Step 5: Commit (coordinator):**
  - `fix(tls): reject a ServerHello with a non-null compression method (RFC 9846 4.2.3)`
  - `fix(tls): reject unknown ServerHello extensions and trailing bytes (RFC 9846 4.3)`
  - `fix(tlsc): refuse a pre_shared_key the client never offered (RFC 9846 6.2)`

  Ledger column S-003, S-008, S-009.

---

### Task 7: EncryptedExtensions server_name and Certificate entry extensions (TCP client)

**Ledger rows:** S-008 (EE server_name), S-009 (Certificate, decision E3). RFC 9846 §4.3, §6.2; RFC 6066 §3.

**Files:**
- Modify: `src/tls/handshake/roles/tcpclient/tlsc_ee.c`, `tlsc_cert.c`
- Test: `tests/tls/tlsc_test.c`
- Fuzz: `fuzz_tlsc`

**Interfaces:**
- `static int tlsc_sni_ok(wired_span data)`: `data.n == 0`.
- `tlsc_ee_data_ok` becomes a 2-row table `{ALPN_TYPE, tlsc_alpn_ok}, {SNI_TYPE, tlsc_sni_ok}`. The `for` loop matches the type; an unmatched type returns 1 (CCN 3).
- `static int tlsc_no_entry_exts(const tls_cert_entry* e, usz n)`: a `for` loop with one `if` on `e[i].ext_len != 0` (CCN 3).
- `static int tlsc_list_shape_ok(wired_span ctx, const tls_cert_entry* e, usz n)`: `ctx.n == 0 && n > 0 && tlsc_no_entry_exts(e, n)` (CCN 3).
- `tlsc_cert_list` returns `tlsc_list_shape_ok(...)` after `tls_cert_chain`. `tlsc_on_cert` maps a 0 to `TLSC_ERR`. Refusing an extension is not a certificate failure, so it is not `TLSC_ERR_CERT`.

- [ ] **Step 1: Failing tests**
  - `test_tlsc_ee_sni_nonempty` (pinned: OpenSSL EE):
    - Take the captured EncryptedExtensions `tlsct_msg(tlsct_msgs, 0)` after `tlsct_msgs_of(tlsco_p256_srv, ...)`.
    - First walk its extensions and record whether it already carries a server_name (type `0x0000`).
    - None there: append `00 00 00 01 00` (a non-empty server_name) and raise the extensions and handshake lengths by 5.
    - Already there (empty, as RFC 6066 3 requires): rewrite that extension's body to one byte `00` instead of appending, so the message never holds two server_name extensions. Raise the extension, extensions and handshake lengths by 1.
    - Feed it through `tlsct_ee_run` -> `TLSC_ERR`.
    - Control: the unmodified captured EE -> `TLSC_HANDSHAKE`. The synthetic `ok` vector of `test_tlsc_ee_allowed_only` (empty server_name) stays `TLSC_HANDSHAKE`.
  - `test_tlsc_cert_entry_ext_refused` (pinned: OpenSSL chain DER):
    - Build `m[1]` with `tlsct_certmsg` from the capture's DERs, as `test_tlsc_unanchored_prefixes_skipped` does.
    - In a copy, set the leaf entry's 2-byte extensions length to 4 and insert `00 05 00 00` (status_request).
    - Raise the certificate_list length and the handshake length by 4.
    - Expect `TLSC_ERR` (not `TLSC_ERR_CERT`).
    - Control: the unmodified `m[1]` does not end in `TLSC_ERR`.
- [ ] **Step 2: Red.** `just test-fast`.
- [ ] **Step 3: Implement.** Comments cite `RFC 9846 6.2` and `RFC 6066 3`.
- [ ] **Step 4: Green.** `just test-fast`; `just ccn src/tls/handshake/roles/tcpclient/tlsc_ee.c src/tls/handshake/roles/tcpclient/tlsc_cert.c`; `just fuzz-smoke`.
- [ ] **Step 5: Commit (coordinator):**
  - `fix(tlsc): refuse a non-empty server_name in EncryptedExtensions (RFC 6066 3)`
  - `fix(tlsc): refuse Certificate entry extensions the client never offered (RFC 9846 6.2)`

  Ledger column S-008, S-009.

---

### Task 8: user_canceled after the handshake keeps reading until close_notify (TCP client)

**Ledger rows:** S-021 (its six-row table is the test list), decisions Q5 and E4, STRIDE "spoofing". RFC 9846 §6.1 L3836-3850.

**Files:**
- Modify: `src/tls/handshake/roles/tcpclient/tlsc_record.c`, `tlsc.h` (one member)
- Test: `tests/tls/tlsc_test.c`
- Fuzz: `fuzz_tlsc`

**Interfaces:**
- `tlsc` gains the member `u8 user_canceled;`. Its doc says that a warning-level user_canceled arrived after the handshake (RFC 9846 6.1). Write the doc as a preceding `/** */` block if the trailing form does not fit 79 columns.
- `tlsc_start` must leave the member at 0. Confirm it zeroes the struct; if it does not, set the member there.
- `static int tlsc_warn_canceled(wired_span body)`: `body.n == 2 && body.p[0] == 1 && body.p[1] == 90` (CCN 3).
- `static int tlsc_user_canceled(const tlsc* c, wired_span body)`: `c->stage == TLSC_DONE && !c->user_canceled && tlsc_warn_canceled(body)` (CCN 3).
- `tlsc_on_alert` (CCN 3):
  - `if (tlsc_closing)` -> `TLSC_CLOSED`.
  - `else if (tlsc_user_canceled)` -> set the flag and return. The state stays `TLSC_OPEN`.
  - `else` -> `tlsc_fail(c, TLSC_ERR)`.

  No timer: the request deadline (`https.c:56`, `:90-91`) bounds the wait.

- [ ] **Step 1: Failing test.** `test_tlsc_user_canceled_table` has one block per S-021 row. It uses `tlsct_after_open_n` with sealed 2-byte alert bodies `{level, desc}`.
  1. Plaintext `{TLSREC_ALERT,3,3,0,2, 1,90}` after `tlsct_std()` -> `TLSC_ERR`. A protected `{1,90}` in place of EE (`tlsct_reseal1(TLSREC_ALERT, ...)`) -> `TLSC_ERR`.
  2. After open: `{1,90}` then `{1,0}` -> `TLSC_CLOSED`.
  3. After open: `{1,90}` then application data `"x"` -> `TLSC_OPEN`, and the app buffer holds `"x"`.
  4. After open: `{1,90}` `{1,90}` -> `TLSC_ERR`. `{1,90}` `{2,40}` -> `TLSC_ERR`.
  5. After open: `{2,90}` -> `TLSC_ERR`.
  6. No close_notify: covered by the existing request-deadline test in `tests/app/https_test.c` (`WIRED_HTTPS_E_TIMEOUT`, L333). Its name goes into the ledger evidence.

  `test_tlsc_alert` stays green unchanged.
- [ ] **Step 2: Red.** `just test-fast`.
- [ ] **Step 3: Implement.** Comments cite `RFC 9846 6.1` and `RFC 9846 7.3`. A plaintext alert is accepted only before keys exist, so only a protected post-handshake user_canceled is honoured.
- [ ] **Step 4: Green.** `just test-fast`; `just ccn src/tls/handshake/roles/tcpclient/tlsc_record.c`; `just fuzz-smoke`; `just docs`.
- [ ] **Step 5: Commit (coordinator):** `feat(tlsc): keep reading after a post-handshake user_canceled until close_notify (RFC 9846 6.1)`. Ledger column S-021.

---

### Task 9: Stop sealing before the AES-GCM record limit (TCP client write side)

**Ledger rows:** S-025, S-046 (the read side stays untouched), S-045 (no early data is sent). RFC 9846 §5.5 L3743-3748.

**Files:**
- Modify: `src/tls/record/tlsrec.h` (constant, `tlsrec_seal` doc), `tlsrec.c`
- Test: `tests/tls/tlsrec_test.c`
- Fuzz: `fuzz_tlsc`

**Interfaces:**
- Add `#define TLSREC_SEAL_LIMIT (1ULL << 24)` with the rationale from decision (a).
- `tlsrec_seal` returns 0 and writes nothing when `d->seq >= TLSREC_SEAL_LIMIT`. This replaces `d->seq == ~(u64)0`; the condition count stays the same (CCN unchanged).
- `tlsrec_open` is unchanged.
- The caller path does not change: `tlsc_seal` returns 0, so `https_io.c:52` fails the request and the connection closes.

- [ ] **Step 1: Failing tests**
  - `test_tlsrec_seal_limit`: keys as in `test_tlsrec_rfc8448_app_records`.
    - `d.seq = TLSREC_SEAL_LIMIT - 1` -> the seal returns non-0 and `d.seq == TLSREC_SEAL_LIMIT`.
    - The next seal -> 0, with `out.len` and `d.seq` unchanged.
  - `test_tlsrec_open_past_seal_limit` (S-046): a read dir with `d.seq = TLSREC_SEAL_LIMIT + 5`, a record from the file's `tlsrt_forge(&d, 32, rec)`, then `tlsrec_open` -> 1 with type `TLSREC_APPDATA`.
- [ ] **Step 2: Red.** `just test-fast`.
- [ ] **Step 3: Implement.** Comment cites `RFC 9846 5.5`.
- [ ] **Step 4: Green.** `just test-fast`; `just ccn src/tls/record/tlsrec.c`; `just fuzz-smoke`; `just docs`.
- [ ] **Step 5: Commit (coordinator):** `fix(tlsrec): stop sealing before the AES-GCM record limit (RFC 9846 5.5)`. Ledger column S-025, S-046.

---

### Task 10: Load-time chain policy: leaf keyUsage, SHA-256/384/512 and Ed25519 signatures only

**Ledger rows:** S-027 (decision B1), S-029 (decisions Q6 and E8; allowlist sha256/384/512 + Ed25519), S-047 (anchor exception: last entry, self-issued), the S-029 failure-semantics block. RFC 9846 §4.5.1.2 L2921-2926, L2948-2961.

**Files:**
- Create: `src/crypto/pki/cert/chainpol/chainpol.c`, `chainpol.h`
- Modify: `src/crypto/pki/trust/castore/pathvalidate.h`, `pathvalidate_impl.h`. Move the declarations of `castore_cert_self_issued` and `castore_leaf_ku_signs` to the public header, keeping their docs. Check that `pathvalidate_impl.h` includes `pathvalidate.h`.
- Modify: `src/app/http3/server/srvrun/srvrun_own.c` (predicate + one `WIRED_LOG`)
- Modify: `src/app/http3/server/certreload/certreload.c`, `certreload.h` (doc)
- Modify (doc only, ruling I6):
  - `src/tls/handshake/roles/server/server.h` (`wired_server_init_in.chain`)
  - `src/app/http3/server/srvboot/srvboot.h` (`wired_srvboot_id.chain`)

  Both say: "must satisfy `chainpol_ok`; srvrun and certreload enforce it, `wired_server_init` does not check".
- Test: `tests/crypto/chainpol_test.c` (new), `tests/app/srvrun_test.c`, `tests/app/certreload_test.c`
- Coordinator: the three `tests/run.c` edits (`crypto/pki/cert/chainpol/chainpol.c`, `chainpol_test.c`, `test_chainpol();`)
- Fuzz: `fuzz_tlsc` (pathvalidate headers)

**Interfaces:**
- **`static int chainpol_hash_ok(u8 hash_kind)`:** a 4-entry table loop over `X509_HASH_SHA256`, `SHA384`, `SHA512` and `NONE` (Ed25519). SHA-224 is refused.
- **`static int chainpol_cert_ok(wired_span cert)`:** the algorithm check, no exception inside.
  - It needs all of `x509_parse(cert, &c)`, `x509_sigalg_lookup(c.sig_alg_oid, c.sig_alg_params, &a)` and `chainpol_hash_ok(a.hash_kind)`. Split the parse+lookup into `static int chainpol_sigalg(wired_span cert, x509_sigalg* a)` to keep CCN 3.
  - An unparseable certificate is 0.
- **`static int chainpol_tail_ok(wired_span cert)`:** `castore_cert_self_issued(cert) || chainpol_cert_ok(cert)` (CCN 2). S-029 exception: the trust anchor's own signature is never validated (RFC 9846 4.5.1.2), so the LAST certificate with issuer == subject is exempt from the allowlist, SHA-1 included. Only the last position is exempt; a self-issued certificate anywhere else (e.g. a key-rollover intermediate) goes through `chainpol_cert_ok`.
- **`static int chainpol_body_ok(const wired_span* chain, usz n)`:** `chainpol_cert_ok` for `chain[0..n-1]`, a `for` loop with one `if` (CCN 3).
- **`static int chainpol_head_ok(const wired_span* chain, usz n)`:** `castore_leaf_ku_signs(chain[0]) && chainpol_body_ok(chain, n - 1)` (CCN 2).
- **`int chainpol_ok(const wired_span* chain, usz n)`:**
  - `n == 0` -> 1.
  - Otherwise `return chainpol_head_ok(chain, n) && chainpol_tail_ok(chain[n - 1]);` (CCN 3). With `n == 1` the leaf is also the tail, so a self-issued leaf is exempt from the allowlist but still needs keyUsage.
  - Note for the ledger evidence: `castore_leaf_ku_signs` returns 1 for an X25519/X448 SPKI. Such a key cannot sign, so the handshake still fails at CertificateVerify.
- **`static int srvrun_own_chain_ok(const wired_srvboot_id* id)`:** `srvrun_own_chain_len(id) <= SRVRUN_OWN_CHAIN_CAP && chainpol_ok(id->chain, srvrun_own_count(id))`.
  - `srvrun_own_chain` uses it in place of its size check.
  - A policy refusal logs `WIRED_LOG("certificate chain refused: leaf keyUsage lacks digitalSignature, or a signature other than SHA-256/384/512 or Ed25519\n")` once.
- **`static usz certreload_policy_chain(wired_span cert_text, wired_certreload_store* stage)`:** `n = certreload_load_chain(...)`, then `return chainpol_ok(stage->chain, n) ? n : 0;` (CCN 2). `certreload_decode` calls it in place of `certreload_load_chain`, and stays at CCN 3.

- [ ] **Step 1: Failing tests**
  - `chainpol_test.c`
    - `test_chainpol_accepts_real_chains` (pinned: a real CA-issued chain):
      - `{realchain_leaf_der, realchain_int_der, realchain_root_der}` -> 1
      - `{rsachain_rleaf256_der, rsachain_rroot_der}` -> 1
      - the leaf alone -> 1
      - `n == 0` -> 1
    - `test_chainpol_refuses_sha1`:
      - Copy `rsachain_rleaf256_der`. Change the last byte of `2a 86 48 86 f7 0d 01 01 0b` to `05` at both occurrences (TBS and outer) -> 0.
      - The same patch with `7f` (unknown) -> 0.
    - `test_chainpol_refuses_sha224`:
      - Copy the ECDSA-SHA256 non-root certificate `realchain_int_der`; confirm it is ECDSA-SHA256 and not self-issued.
      - Change `2a 86 48 ce 3d 04 03 02` to `... 03 01` (ecdsa-with-SHA224) at both occurrences -> 0.
    - `test_chainpol_anchor_exception`, with `root1` = `rsachain_rroot_der` given the SHA-1 patch above (still self-issued; `CHECK(castore_cert_self_issued(root1) == 1)`):
      - `{rsachain_rleaf256_der, rsachain_rroot_der, root1}`: SHA-1 self-issued as the last entry -> 1.
      - `{rsachain_rleaf256_der, root1, rsachain_rroot_der}`: the same certificate in the middle -> 0.
      - `{rsachain_rleaf256_der, rsachain_rroot_der, leaf1}`, `leaf1` = the SHA-1-patched `rsachain_rleaf256_der` (not self-issued) as the last entry -> 0.
    - `test_chainpol_refuses_leaf_ku`:
      - `pkp_kuka_der` (`castore_path_golden.h`) as the leaf -> 0
      - 16 junk bytes as the leaf -> 0
      - junk as the second certificate -> 0
      - a leaf without a keyUsage extension: find a fixture with `grep`, or use `realchain_leaf_der` if it has none -> 1
  - `srvrun_test.c` `test_srvrun_own_config_refuses_sha1_chain`: set up as in `test_srvrun_own_config_copies`, with the SHA-1 leaf + root -> `srvrun_own_config(...) == 0`. The unpatched chain -> 1.
  - `certreload_test.c` `test_certreload_sha1_chain_keeps_store`, modeled on `test_certreload_failed_reload_keeps_store`:
    - Write a PEM of the SHA-1 leaf to `build/certreload_sha1_test.pem` and unlink it at the end.
    - The load returns 0.
    - The store is byte-identical (`ct_diffn`), and `id.chain`/`id.chain_count` are unchanged.
- [ ] **Step 2: Red.** `just test-fast`. The coordinator wires `run.c` first.
- [ ] **Step 3: Implement.** Comments cite `RFC 9846 4.5.1.2`. The `chainpol.h` doc names the allowlist and the anchor exception (the last certificate, when issuer == subject).
- [ ] **Step 4: Green + Review Focus 4.**
  - `just test-fast`
  - `just ccn src/crypto/pki/cert/chainpol/chainpol.c src/app/http3/server/srvrun/srvrun_own.c src/app/http3/server/certreload/certreload.c`
  - Existing certreload, srvrun, interop-chain (`amplificationlimit`) and examples tests stay green.
  - `just guide-verify`; `just fuzz-smoke`; `just docs`.
- [ ] **Step 5: Commit (coordinator):**
  - `refactor(castore): expose the self-issued and leaf keyUsage predicates`
  - `feat(pki): chain policy for operator certificate chains (RFC 9846 4.5.1.2)`
  - `feat(srvrun): refuse a chain with a weak signature or an unusable leaf at load`
  - `feat(certreload): apply the chain policy before a reload commits`

  Ledger column S-027, S-029.

---

### Task 11: Fresh per-connection key share from srvboot; wipe ECDHE secrets at completion (server)

**Ledger rows:**
- S-012: decision Q3; coordinator ruling I2.
- S-040: decision Q7.
- Design memos 5 and 8.

RFC 9846 §4.3.8 L2190-2191, Appendix F.1 L6505-6520.

**Files:**
- Modify: `src/app/http3/server/srvboot/srvboot.c`:
  - New `static int srvboot_setup_keyed(const wired_srvboot_conn* conn, const wired_srvboot_id* id)`:
    - local `u8 priv[32], pub[32]`; `int ok = srvboot_draw_share(priv, pub);`
    - `if (ok)`: build `in` from the drawn pair and the id, then `srvboot_init_server(conn, id, &in)`.
    - `bytes_wipe(priv, 32)` unconditionally, so the local secret is wiped on every path.
    - `return ok && srvboot_configure(conn, id);` (CCN 3: `if` + `&&`).
  - `srvboot_init` replaces its `in` literal, the `srvboot_init_server` call and the `srvboot_configure` check with one `if (!srvboot_setup_keyed(conn, id)) return 0;`. It keeps two `if`s, so CCN stays 3.
  - Delete `srvboot_fresh_share` (L134-142) and its call in `srvboot_configure`, which loses its `if` and returns `sdrv_set_client_auth(...)` as before.
- Modify: `src/tls/handshake/roles/server/server.h`:
  - Delete the member `server_priv` (L63). It is written only at `server.c:83`.
  - Rewrite the doc at L177. `server_priv_x25519`/`server_pub_x25519` are this connection's ephemeral X25519 pair, copied into the driver. The caller passes a fresh pair per connection; srvboot draws one with `rng_bytes` for every accepted connection (RFC 9846 4.3.8: a key share is never reused). The driver wipes its copy when the handshake completes.
- Modify: `server.c` (drop the L83 copy).
- Modify: `src/tls/handshake/core/sdrv/sdrv_hrr.c` (next to `sdrv_discard_early_keys`), `sdrv.h` (declaration + doc), `src/tls/handshake/roles/server/server_feed.c` (`srv_complete`).
- **Remove the now-dead ECDHE inputs from the boot API** (coordinator ruling, no-compat.md). `wired_srvboot_cert_sha256` hashes the self-signed certificate that `sdrv` builds from `cert_seed`, which is the signing key. The X25519 pair plays no part in that certificate, so nothing needs these members after this task:
  - `src/app/http3/server/srvboot/srvboot.h`: delete `wired_srvboot_id.priv` and `.pub` (L30-31), their `views:` entries (L25), and the L24 sentence that they never key a handshake.
  - `src/app/http3/server/srvboot/srvdemo.h`: delete `wired_srvboot_demo_keys.priv` and `.pub` (L15-16).
  - `srvdemo.c`:
    - Drop the `k->priv` fill, `wired_x25519_base`, and `id->priv`/`id->pub` (L23-30).
    - In `wired_srvboot_cert_sha256`, pass a file-scope `static const u8 srvdemo_no_share[32]` (all zero) as both `server_priv_x25519` and `server_pub_x25519`. Comment why: the certificate depends on `cert_seed` only, and this scratch server never handshakes.
    - Drop the `x25519.h` include if it becomes unused.
  - `src/app/http3/server/srvrun/srvrun_own.c:58-59` and `srvrun_impl_own.h:36-37`: delete the `priv`/`pub` copies and their arrays.
  - `srvboot.c`: the `in` literal now lives in `srvboot_setup_keyed` (above), and the `id->priv` comment goes with `srvboot_fresh_share`.
  - `srvdemo.h:22-23`: rewrite the `wired_srvboot_demo` doc, which still says `priv[i] = base + i` and `pub = X25519(priv)`.
  - Every other user: edit every hit of `grep -rnE '\b[a-z_]*id(\.|->)(priv|pub)\b|k[0-9]?\.(priv|pub)' tests src examples guide` (excluding `node_modules`). Delete the assignments and their now-unused locals; rewrite any assertion that read them. Known hits on 2026-12-10, not a closed list:
    - `src`: `srvboot.c`, `srvdemo.c`, `srvrun_own.c`
    - `tests/app`: `certreload_test.c`, `h3_loopback_test.c`, `srvboot_demo_test.c` (assert `id.cert_seed == k.seed` instead), `srvboot_version_test.c`, `srvrun_test.c`, `srvthreads_datagram_test.c`
    - `tests/tls`: `salpn_raw_test.c`, `sdrv_test.c`, `sni_srv_test.c`
    - The grep must come back empty when the task is done.
  - `examples/` and `guide/`: the grep above had no hit there on 2026-12-10. Any hit found in this task is fixed in the same commit. Run `just guide-verify` and `just ninja` for every example.
  - `just view-check` (the `views:` comment changed), `just docs`.
- Test: `tests/tls/server_test.c`, `tests/app/srvrun_test.c`, `tests/app/srvboot_demo_test.c`
- Fuzz: `fuzz_onertt` (`server.c`, `sdrv_hrr.c`)

**Interfaces:**
- `static int srvboot_draw_share(u8 priv[32], u8 pub[32])`: `rng_bytes(priv, 32) && wired_x25519_base(pub, priv)`. When it fails, `srvboot_setup_keyed` skips `wired_server_init`, still wipes `priv`, and `srvboot_init` returns 0.
- `void sdrv_discard_ecdhe(sdrv* s)`: `bytes_wipe(s->server_priv, 32)` and `bytes_wipe(s->ecdhe_secret, 32)`.
- `srv_complete` calls it right after `sdrv_discard_early_keys`. The only reader, `srv_derive_hs`, runs earlier (memo 8).

- [ ] **Step 1: Failing tests**
  - `server_test.c` `test_server_ecdhe_wiped_on_confirm`, on the `test_server_happy` flow:
    - After `drive_to_flight`, `s.sdrv.ecdhe_secret` and `s.sdrv.server_priv` are not all zero.
    - After the client Finished, with `phase == WIRED_SERVER_HS_CONFIRMED`, both are all zero.
    - `keyset_for_level(..., LEVEL_ONERTT, &k) == 1`.
  - `srvrun_test.c`: `test_srvrun_boot_x25519_share_fresh_per_connection` stays green. It gains one assertion: two connections booted from the same demo id get different `sdrv.server_pub` values. The share is drawn per connection; `id.pub` no longer exists to compare against.
  - Existing resumption, 0-RTT, `test_srvcauth_ngtcp2_trace` and `test_srvfin_ngtcp2_aes256_trace` (fixed key through `in`) stay green.
- [ ] **Step 2: Red.** `just test-fast`.
- [ ] **Step 3: Implement.**
  - Comments cite `RFC 9846 4.3.8` and `RFC 9846 F.1`.
  - Grep `server_priv` across `src tests fuzz examples guide`. Only `sdrv` members and `wired_server_init_in.server_priv_x25519` may remain.
- [ ] **Step 4: Green.**
  - `just test-fast`
  - `just ccn src/app/http3/server/srvboot/srvboot.c src/tls/handshake/roles/server/server_feed.c src/tls/handshake/core/sdrv/sdrv_hrr.c`
  - `just docs`; `just ct-check`; `just fuzz-smoke`
  - Then Task 4 Step 4.
- [ ] **Step 5: Commit (coordinator):**
  - `fix(srvboot): pass a fresh X25519 pair per connection through wired_server_init (RFC 9846 4.3.8)`
  - `refactor(server): drop the write-only server_priv copy`
  - `refactor(srvboot): drop the unused X25519 pair from wired_srvboot_id and the demo keys`
  - `fix(server): wipe the ECDHE private key and shared secret at handshake completion (RFC 9846 F.1)`

  Ledger column S-012, S-040.

---

### Task 12: general_error reason phrase

**Ledger row:** S-022 (decision: add the row). RFC 9846 §6.2 L4012-4015, Appendix B.2.

**Files:**
- Modify: `src/app/http3/server/srvrun/srvrun_raw.c`. Add `{ERR_CRYPTO_BASE + 117, "general error"}` to `srvrun_hs_reasons`, and cite RFC 9846 6 in its comment.
- Test: `tests/app/srvrun_test.c`. Add the 117 row to `test_srvrun_hs_reason_matches_code`.

- [ ] **Steps 1-4:** Add the check, see it red, add the row, see `just test-fast` green.
- [ ] **Step 5: Commit (coordinator):** `feat(srvrun): name the general_error alert (RFC 9846 6.2)`. Ledger column S-022.

---

### Task 13: Successor ledger `docs/features/rfc9846.md`, close `rfc8446.md`

**Inputs:**
- Ledger rows: every S-ID, for the row content.
- The extract's section "旧台帳の行の扱い".
- spec-freshness SKILL §2, "obsoleted by a -bis".

The coordinator writes the script; `jp-writer` writes the prose. Needs the test names from Tasks 1-12.

**Files:**
- Create (gitignored): `tasks/rfc9846/build_ledger.py`, `tasks/rfc9846/idmap.tsv`
- Create: `docs/features/rfc9846.md`
- Modify: `docs/features/rfc8446.md` (close), `docs/features/README.md`, `docs/features/FORMAT.md` (§2.2: one sentence saying a ledger that also covers a client role names it, e.g. 「TCP クライアントは」)

**Interfaces:**
- `build_ledger.py` (stdlib, `python3 -I`) has a `--selftest` that checks the map on five sample rows. It works in these steps:
  1. Read `rfc8446.md`.
  2. Map every `(§x)` and `## §x` through the section table of the extract (8446 -> 9846, single-pass lookup).
  3. Reorder the sections into 9846 order. The transcript hash moves to §4.1.
  4. Renumber `9846-001..` in that order.
  5. Copy the `- test:`/`- evidence:`/`- vuln:` lines verbatim.
  6. Leave a `<!-- REWRITE 8446-NNN -->` placeholder in place of 029, 033, 074, 075, 088, 089, 090, 119 and 132.
  7. Write `idmap.tsv`. The ledger body keeps no trace of the old IDs.
- **Header:** the FORMAT.md §1 skeleton.
  - Title: `# RFC 9846: トランスポート層セキュリティ(TLS)プロトコル バージョン 1.3`.
  - Source line: `仕様の本文(\`tasks/specs/rfc9846.txt\`。git には含まない)から抽出した EARS 形式の要件台帳です。`
  - Scope: the QUIC server (RFC 9001) plus the TCP TLS client used by the HTTPS client (`tlsc`/`tlsrec`). The record layer, alerts and KeyUpdate are in scope for the TCP client only (decision Q1).
- **Delta rows.** Grep every name before writing it; an unresolved name demotes the row to `[~]`. Gaps for open TCP-client work point to `tasks/fix-plan-2026-11-20.md` section K, items K-1 to K-3.

| 9846 § | mark | content | test / evidence / gap |
|---|---|---|---|
| 4.2.2 | [x] | S-001 (beside the copied supported_versions row, which loses its "legacy_version ignored" clause) | `test_sdrv_ch_legacy_version_not_0303_rejected`, `test_sdrv_hrr_ch2_legacy_version_rejected`, `test_sdrv_hrr_real_ch_legacy_version_ok`, `test_legacy_ch_version_only_0303` |
| 4.2.2 / B.3.1 | [~] | S-004 | evidence: `sdrv_ch_decode.c` frames without a lower bound |
| 4.2.3 | [x] | S-002, S-034 (TCP client) | `test_tlsc_tls12_serverhello`, `test_tlsc_sh_checks` |
| 4.2.3 | [x] | S-003 | `test_serverhello_compression_nonzero`, `test_tlsc_sh_9846_checks`; TCP client aborts without sending an alert (fix-plan K-1) |
| 4.3 | [x] | S-008 server | Task 5 tests + `test_sdrv_hrr_real_ch_groups_unique`; post-Task-11 interop logged in tasks/rfc9846/interop-2026-12-10.md Step 4 (no regression) |
| 4.3 | [x] | S-008 TCP client | `test_tlsc_sh_9846_checks`, `test_tlsc_ee_sni_nonempty` (both pinned on OpenSSL bytes), `test_ext_key_share_parse_trailing`, `test_serverhello_ext_block_tail`. `[~]` if either pinned test is absent; TCP client only, no alert sent (K-1); gaps M-1/M-2 in fix-plan |
| 4.3 / 6.2 | [x] | S-009 TCP client (SH, Certificate) | `test_serverhello_unknown_ext`, `test_serverhello_psk_recorded`, `test_tlsc_sh_9846_checks`, `test_tlsc_cert_entry_ext_refused` |
| 4.3.7 | [x] | S-011 | `test_chguard_groups_unique`, `test_chguard_share_groups_unique`, `test_sdrv_ch_dup_group_rejected`, `test_sdrv_hrr_real_ch_groups_unique` |
| 4.3.8 | [x] | S-012 server (replaces 132) | `test_srvrun_boot_x25519_share_fresh_per_connection` |
| 4.3.8 | [~] | S-012 TCP client | evidence: `tlsc.c` draws the key from rng per `tlsc_start`; no test compares two connections |
| 4.3.8 | [~] | S-013 | evidence: no peer key share is recorded or compared |
| 4.3.8 | [x] | S-014 | `test_ext_groups_pick`, `test_ext_key_share_offers`, `test_sdrv_ch_group_preference_hrr`, `test_sdrv_ch_group_preference_x25519_first`, `test_sdrv_ch_invalid_share_illegal_parameter`, `test_sdrv_hrr_p256_retry_accepted`, `test_sdrv_hrr_retry_wrong_group_rejected`, `test_sdrv_hrr_picoquic_client_hello_arms_hrr`; evidence names the cost and the Task 4 interop record |
| 4.4.2 | [~] | S-005 server (builds signature_algorithms) | evidence from 現状 |
| 4.4.2 | [ ] | S-005 TCP client receive (empty CertificateRequest.extensions) | gap: K-3 |
| 4.7.1 | [~] | S-006 | evidence from 現状 |
| 4.5.1.2 | [x] | S-027 server, S-029 (operator chain at load) | Task 10 tests. Evidence names the enforcing entry points, `srvrun_own_config` and `wired_certreload_load`; `wired_server_init` only documents the contract. Also give the X25519 note |
| 4.5.1.2 | [ ] | S-027 TCP client, S-047 TCP client, S-048, S-050 | gap: K-3 (the client sends no certificate yet) |
| 4.5.1.2 | [~] | S-047 server | evidence: one operator chain or the self-signed certificate; SHA-1 refused at load except as the last, self-issued entry (Task 10) |
| 4.5.1.2 | [x] | S-030 (both roles) | `test_tlsc_untrusted_root`, the server's bad_certificate test (grep `srvcauth_test.c`) |
| 4.5.2 | [x] | S-026 (replaces 033: offered schemes only) | grep `certverify_test.c`, `test_tlsc_cv_wrong_key` |
| 4.7.1 | [x] | S-019 | `test_tlsc_nst_ignored` |
| 5.5 | [x] | S-025 | `test_tlsrec_seal_limit` |
| 5.5 | [x] | S-046 | `test_tlsrec_open_past_seal_limit` |
| 6 / 6.2 | [x] | S-022 | `test_srvrun_hs_reason_matches_code` |
| 6.1 | [x] | S-021 | `test_tlsc_user_canceled_table` + `test_https_user_canceled_then_timeout` |
| 6.1 | [~] | S-049 receive (stop reading at close_notify) | `test_tlsc_alert` as evidence |
| 6.1 / 7.3 | [ ] | S-020, S-038, S-049 send side | gap: K-1 |
| 4.7.3 | [ ] | S-023, S-024 | gap: K-2 (KeyUpdate fails the connection today, `test_tlsc_keyupdate_fails`) |
| 7.1 | [x] | S-041 + 074/075/088/089/090 renamed to main/resumption secret, labels byte-for-byte | the copied rows' tests |
| 7.5 | [x] | S-037 (back in scope) | grep exporter tests; `[~]` if none pins empty == absent |
| F.1 | [x] | S-040 server (replaces 119) | `test_server_ecdhe_wiped_on_confirm` |
| F.1 | [~] | S-040 TCP client | evidence: `tlsc_flight.c` wipes the private key and the handshake secrets at completion; no test reads them back |
| 9.3 | [~] | S-039 | evidence: `clienthello.c`, `ext_algs.c` |

- The copied rows already cover these S-IDs, which need only the section map: S-007, S-010, S-015, S-016, S-018, S-031, S-032, S-033, S-035, S-036. S-032 and S-035 also get the new reference names: SP 800-186 D.1 and SP 800-56A cofactor ECDH.
- `## 対象外` lists:
  - the QUIC record layer, alerts and KeyUpdate (RFC 9001);
  - S-017, S-028, S-042, S-043, S-044, S-045, S-051, with the reasons from their rows;
  - F.9 under decision Q8: documentation only, with the operator note in Task 16.

  It drops the stale "exporter not provided" item (memo 7).
- **Closing (decision (c), ruling I8):** the first line of `rfc8446.md` becomes `closed (YYYY-MM-DD), successor: rfc9846.md`, and the breadcrumb moves to line 2. After the H1, one sentence says three things:
  - the ledger is closed;
  - the requirements are tracked in RFC 9846;
  - the IDs stay because code and tests cite them.

  Delete the coverage line. The rows themselves are not changed.
- **README 5.3:** replace the RFC 8446 row with `| [RFC 9846: TLS 1.3](rfc9846.md) | 0/0 | 0 | 0 | 0 |`. Add the plain sentence 閉じた台帳: [RFC 8446](rfc8446.md)(後継は RFC 9846)。 below the table, not as a table row.

- [ ] **Step 1: Generate.** Write `build_ledger.py` and pass `--selftest`. Generate the draft and `idmap.tsv`. Diff the draft against `rfc8446.md` (sections and IDs only), review the diff, and note the review in the progress notes.
- [ ] **Step 2 (jp-writer):** placeholders, delta rows, 対象外, header and the FORMAT.md note; yomiyasu.
- [ ] **Step 3: Checks before commit 1.** `python3 scripts/check_features.py --fix`, `just features-check`, `grep -n '8446-' docs/features/rfc9846.md` empty.
- [ ] **Step 4: Commit 1 (coordinator):** `docs(features): RFC 9846 ledger` (new ledger + the FORMAT.md note). The README does not list it yet; the checker allows a ledger without a row.
- [ ] **Step 5: Commit 2 (coordinator).** In ONE commit (ruling I8): the `rfc8446.md` closed line, sentence and coverage-line removal, plus the README row swap and closed-ledger sentence. Before it: `python3 scripts/check_features.py --fix`, `just features-check`, `just py-check`, and `python3 -I scripts/spec_freshness_inventory.py` (or its offline part), which must not list `rfc8446.md` as a ledger. Subject: `docs(features): close the RFC 8446 ledger`.
- [ ] **Step 6:** Write the new 9846 IDs into the traceability column of the extract.

---

### Task 14: Citation retarget script and reviewed dry run

**Ledger:** "節番号の対応表", plus the counting note (328 files on 2026-12-09) and the warning about chained replacement. Coordinator task; no `src/` edits.

**Files:**
- Create (gitignored): `tasks/rfc9846/retarget.py`, `tasks/rfc9846/retarget.diff`, `tasks/rfc9846/retarget-report.md`

**Interfaces:** `retarget.py [--selftest] [--apply] <paths...>` (stdlib, `python3 -I`).
- **Match:** `RFC` and `8446`, joined by optional spaces or by a line wrap.
  - A line wrap is a newline, then a comment leader (`*`, `//`, `#`, `-`, `>`), then spaces. The 7 known `RFC\n * 8446` sites are listed below.
  - After that comes an optional section run. It starts with `§`, `Section(s)`, `Appendix`, `sec.`, or a bare `[0-9]+(\.[0-9]+)*` or `[A-F](\.[0-9]+)*` token, and it may also follow a line wrap.
  - Inside the run, tokens join with ` / `, `/`, `, `, ` and ` or ` or `.
  - The run ends at a token that is not section-like or that starts with `RFC`.
- **Rewrite:** `8446` becomes `9846`. Each section token goes through one dict lookup built from the ledger table:

  | 8446 | 9846 |
  |---|---|
  | 1.2, 1.3 | 1.3, 1.4 |
  | 4.4.1 | 4.1 |
  | 4.1(.x) | 4.2(.x) |
  | 4.2(.x) | 4.3(.x) |
  | 4.3(.x) | 4.4(.x) |
  | 4.4 | 4.5 |
  | 4.4.2 | 4.5.1 |
  | 4.4.2.1 | 4.5.1.1 |
  | 4.4.2.2, 4.4.2.3 | 4.5.1.2 |
  | 4.4.2.4 | 4.5.1.3 |
  | 4.4.3 | 4.5.2 |
  | 4.4.4 | 4.5.3 |
  | 4.5 | 4.6 |
  | 4.6(.x) | 4.7(.x) |
  | D(.x) | E(.x) |
  | E(.x) | F(.x), except E.8 -> F.10 |

  - Identity sections are listed explicitly. Any other token is an ERROR, and the file is left unchanged.
  - Never re-run the rewrite over its own output.
- **Bare sections near a citation (ruling C2):** after rewriting a citation, scan the whole comment block that holds it, lines before the citation as well as after. That is every contiguous comment line of the block, or for docs the whole paragraph. Report every bare section token there as MANUAL with file:line, e.g. `(4.4.1)`, `4.2.10/`, or `Section 4.6.1` not preceded by an RFC number. The script never rewrites them, because they may cite another RFC.
- **Keep unchanged:**
  - `8446-NNN` IDs
  - hex blobs (the match needs the `RFC` anchor)
  - lines containing `rfc8446.md` (Task 16 repoints them)
  - `docs/features/rfc8446.md`, `docs/features/rfc9846.md`, `docs/security/vuln-ledger.md` (decision (d))
  - `tasks/`, `tests/vectors/`, `tests/scripts/`
- **MANUAL** (reported, not rewritten):
  - Hits on lines matching `RSASSA-PSS|PSS.*MUST|master|legacy_version|SHA-1|sha1|permitted reuse|SHOULD do a key update|close_notify.*level|user_canceled|4\.4\.2\.4`.
  - Every hit in a file that Tasks 1-12 changed.
  - Every bare-section MANUAL from above.
- **Report:**
  - counts per directory: rewritten, kept, MANUAL, ERROR;
  - lists whose rewrite produced duplicates (e.g. `4.4.2.2 / 4.4.2.3`);
  - every line that grew. Only `E.8` -> `F.10` adds a character; check each such line against 79 columns for `fmt-check`.
- **`--selftest` assertions:**
  - Rewrites:
    - `RFC 8446 4.4.1` -> `RFC 9846 4.1`
    - `RFC 8446 4.1.2/4.2.1` -> `RFC 9846 4.2.2/4.3.1`
    - `RFC 8446 4.2 / RFC 9001 4.8` -> only the first section changes
    - `(RFC 8446\n * 4.6.1)` -> `(RFC 9846\n * 4.7.1)`
    - `(RFC\n * 8446 4.1.2)` -> `(RFC\n * 9846 4.2.2)`
    - `RFC 8446 Appendix E.5` -> `RFC 9846 Appendix F.5`
    - `RFC 8446 D.1` -> `E.1`; `RFC 8446 E.8` -> `F.10`; `RFC 8446 B.4` -> `B.4`
    - `RFC 8446 4.1.2.` -> `RFC 9846 4.2.2.`
  - Unchanged: `8446-029`, `0xe8446e`.
  - ERROR: `RFC 8446 9.9`.
  - A bare `(4.4.1)` two lines below a rewritten citation in the same `/* */` block is reported as MANUAL.
  - A bare `(4.4.1)` two lines ABOVE a rewritten citation in the same block is reported as MANUAL too.
  - A second run over rewritten text changes nothing.
- **Known `RFC\n 8446` sites** (2026-12-10):
  - `src/app/http3/server/srvrun/srvrun_boot.c:46`
  - `src/app/http3/server/srvrun/srvrun_closing.c:112`
  - `src/tls/handshake/core/sdrv/sdrv.h:176`
  - `src/tls/handshake/roles/shbuild/shbuild.c:80`
  - `tests/tls/sdrv_test.c:1838`
  - `tests/tls/server_test.c:698`, `:748`

- [ ] **Step 1:** Write the script. `python3 -I tasks/rfc9846/retarget.py --selftest` must pass.
- [ ] **Step 2: Dry run** over `src tests docs guide examples fuzz interop`, writing `tasks/rfc9846/retarget.diff`. Expect about 328 files and 0 ERROR; re-count, since Tasks 1-12 changed some files. All 7 line-wrap sites must appear in the diff.
- [ ] **Step 3: Review.** Use a fresh reviewer (`hymme:code-reviewer`), given only the diff, the section table and `tasks/specs/rfc9846.txt`. It checks:
  - a stratified sample of ≥ 60 hits, at least 5 per mapping row, against the 9846 text;
  - every MANUAL item;
  - every duplicate list;
  - every grown line.

  Fix the script for any systematic error and re-run. Keep the reviewed diff hash in the report.

---

### Task 15: Apply the retarget, commits by directory

Runs after the Task 14 review. It touches comments, docs and guide text only, with no behaviour change. The commits are mechanical and larger than the 30-50 line norm; each commit's scope is one directory group.

**Files:**
- Every file in the reviewed `retarget.diff`.
- The MANUAL items, edited by hand. Cite where the text now lives, for example:
  - RFC 9963 for RSA-PKCS1 in CertificateVerify;
  - `RFC 9846 4.5.1.2` for the moved receiver rule;
  - "main secret" wording beside the unchanged `"res master"` labels;
  - bare sections in the same block remapped by hand.

- [ ] **Step 1: Apply.** `python3 -I tasks/rfc9846/retarget.py --apply <paths>`. Check that `git diff` matches the reviewed diff hash, then apply the MANUAL edits.
- [ ] **Step 2: Check.**
  - The leftover check catches both `RFC ?8446` and the line-wrapped form: `python3 -I tasks/rfc9846/retarget.py <paths>` in dry-run mode must report 0 rewrites, and only reviewed KEEP lines may remain.
  - `just test-fast`, `just ninja`, `just ccn`, `just fmt-check`, `just docs`, `just guide-verify`
  - `sh -n interop/run_endpoint.sh`
  - If guide `.mdx` changed: `cd guide && pnpm lint && pnpm check && pnpm test && pnpm build`
- [ ] **Step 3: Commits (coordinator),** one per directory group, each through the gate:
  - `docs(tls): cite RFC 9846` (src/tls)
  - `docs(crypto): cite RFC 9846`
  - `docs(transport): cite RFC 9846`
  - `docs(app): cite RFC 9846` (src/app, src/common)
  - `test: cite RFC 9846` (tests, fuzz)
  - `docs: cite RFC 9846` (docs/)
  - `docs(guide): cite RFC 9846` (guide, examples, interop)

---

### Task 16: Prose docs: links, IDs, behaviour notes, operator note

`jp-writer` writes the prose in である調, present state only; the coordinator checks. Runs after Tasks 13 and 15.

**Files:**
- `docs/security/limitations/crypto.md`:
  - L10 link -> rfc9846.md.
  - L58, L68, L89: map the IDs through `idmap.tsv`.
  - L97: the 対象外 link.
  - A new subsection: the group follows the client's supported_groups order, so a client whose first shared group carries no share gets an HRR round trip and no 0-RTT (decision (f)).
- `docs/security/limitations/https-client.md`:
  - §3.4: after the handshake, user_canceled waits for close_notify until the request deadline. KeyUpdate and CertificateRequest still fail.
  - The AES-GCM record limit: the request fails after 2^24 records.
  - ServerHello, EncryptedExtensions and Certificate extensions that the client did not offer fail the handshake.
- `docs/security/limitations/scope.md`: L25, L41 and L42 link to rfc9846.md, and the TCP client's record layer is in scope.
- `docs/verification/interop.md`: L113, L126 and L150 get the new link and the IDs from `idmap.tsv`.
- `docs/performance/comparison.md` L156.
- `docs/design/specs.md`: the L34 label, and the L94 row becomes RFC 9846 <https://www.rfc-editor.org/rfc/rfc9846> with "RFC 8446 を廃止する" in the purpose cell.
- `docs/security/pki.md`, or the page `grep -rln '自己署名' docs` finds first. It gets three things:
  - Decision Q8: the default self-signed certificate binds no identity (RFC 9846 F.9); production uses an issued chain.
  - The load-time refusal of Task 10 and its log line.
  - The `wired_server_init` contract (decision (e)).

- [ ] **Step 1:** Make the edits; run yomiyasu.
- [ ] **Step 2: Checks.**
  - `grep -rn 'rfc8446.md' docs guide README.md` lists only `docs/features/README.md` and `rfc8446.md`.
  - `grep -rnE '8446-[0-9]{3}' docs | grep -v 'features/rfc8446.md'` is empty.
  - `python3 scripts/check_features.py --fix`, then `just features-check`, `just vuln-check`, `just py-check`.
  - If a guide page changed: `cd guide && pnpm lint && pnpm check && pnpm test && pnpm build`.
- [ ] **Step 3: Commit (coordinator):**
  - `docs(security): describe the RFC 9846 behaviour of the TLS server and HTTPS client`
  - `docs: point RFC 8446 ledger links at the RFC 9846 ledger`

---

## Execution order

Strictly sequential: 1 -> 2 -> ... -> 16. Each task is committed, pushed and CI-green before the next starts.

After Task 16, the coordinator runs:
- `hymme:diff-review` over the whole range, then fixes its findings.
- Full `just test`, `just ct-check`, `just lint`, `just fmt-check`, `just docs`, `just fuzz-smoke`, `just halstead-check`, `just guide-verify`.
- `python3 scripts/check_features.py --fix`, then `just features-check`, `just vuln-check`, `just py-check`.
- A final push and `gh run list`.

## Coordinator notes

- **Out of scope** (fix-plan section K; do not implement): K-1 sending close_notify, K-2 receiving KeyUpdate, K-3 answering CertificateRequest, K-4 the Tls13Client extraction. Their rows go into the new ledger as `[ ]` gaps (Task 13), never `[x]`.
- **Verifiability ledger:** after Tasks 3, 6, 7, 8, 9 and 10, rewrite `tasks/verifiability/Tls9846-delta.md`.
  - Replace "実装後に記入" with the new judgement functions: `tls_ext_groups_pick`, `sdrv_ch_group_share`, `sh_ext`/`sh_ext_known`, `tlsc_list_shape_ok`, `tlsc_user_canceled`, `tlsrec_seal` and `chainpol_ok`.
  - Re-run its metrics command, then run `hymme:verifiability-reviewer`. The file is gitignored.
- **Working tree:** it holds unrelated uncommitted P-384 and MoQT ledger changes. Stage files by path.
- **`test_sdrv_hrr_picoquic_client_hello_arms_hrr`** is misnamed: it proves that no HRR is sent. Rename it only if Task 3 touches it anyway, and update `rfc8446.md:160` in the same commit.
- **`wired_srvboot_id.priv`/`.pub`:** Task 11 removes them, per the coordinator ruling (no-compat). The certificate hash depends only on `cert_seed`.
