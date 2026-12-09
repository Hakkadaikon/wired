closed (2026-12-10), successor: docs/features/fips186-5.md
# FIPS 186-5 delta Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Execution is fixed: subagent-driven, `quic-coder` implementers for `src/` (TDD), `jp-writer` for the Japanese ledger prose of Task 8, the coordinator alone wires `tests/run.c`, commits and pushes.

**Goal:** Move the SDK from the withdrawn FIPS 186-4 to FIPS 186-5 (+ SP 800-186, SP 800-131A Rev. 2): reject out-of-range ECDSA private keys on every path, wipe signing secrets, bound the PSS salt, floor RSA moduli at 2048 bits, range-check P-384 public coordinates, pin the retired/unsupported algorithms, and replace the features ledger and every citation.

**Architecture:** Nine tasks. 1 adds the d-range gate in the signer and makes its failure reach every caller without changing any public signature; 2 reuses that gate at PEM load so a reload fails before it commits; 3 adds `bytes_wipe` to the functions that own secrets. 4 and 5 both edit `tests/crypto/rsa_pss_test.c` and run serially (4 then 5); 6 and 7 are independent. 8 is the ledger and limitations docs (needs every test name from 1-7) and deletes the FIPS 186-4 ledger. 9 is citation-only and runs last.

**Tech Stack:** C (libc-free, freestanding), unity test build `tests/run.c`, `just` recipes, `docs/features` ledgers checked by `scripts/check_features.py`.

**Spec:** `tasks/loopeng/Fips1865-delta.extract.md` (reviewed, all S-IDs closed; decisions D-S001..D-S029 are binding, do not reopen — except D-S001, superseded by Global Constraints (f)). Spec texts: `tasks/specs/fips186-5.txt`, `tasks/specs/sp800-186.txt`, `tasks/specs/sp800-131Ar2.txt`. Each implementer reads the ledger rows named in its task before Step 1.

## Global Constraints

- Implementers (`quic-coder`): edit only the files listed in their task; no `git add`/`commit`/`push`; do not edit `tests/run.c` or `justfile`; verify isolated builds in `$TMPDIR`. Emit tool calls as structured calls, never as prose markup. Temporary diagnostics: none expected; if added, one file, removed before reporting. Do NOT push; the coordinator checks `git ls-remote origin main` against the local base after collecting each task.
- No new `.c` file is planned (exception: the Task 3 Halstead fallback), so `tests/run.c` normally gets no new includes; the coordinator still greps that each new `test_*` function is called from its file's `test_<domain>()` list.
- libc-free: `src/` includes only `sys/syscall.h` types and `util/*`/project headers; no inline asm/builtins/raw syscalls outside `src/common/arch/`.
- Complexity per function: CCN <= 3, nesting depth <= 2 (`just ccn`), cognitive <= 4 (`just lint`), Halstead exits <= 4, params <= 7, per file volume <= 8000 and bugs <= 2 (`just halstead-check`). Count `&&`, `||`, `?:`, `if`, `for`, `while` before writing; split compound conditions into predicate helpers.
- Unity build: every `static` helper, macro and typedef shares one namespace. Before adding a name, `grep -rn '<name>' src/ tests/` (every name below was grepped empty on 2026-12-09). Non-static internal API carries its module token.
- Commit gate (every commit, same working tree):
  ```sh
  if just test-fast 2>&1 | grep -q "all tests passed" \
     && just ninja >/dev/null 2>&1 \
     && just ccn; then git commit -m "..."; fi
  ```
  plus `[ "$(find src -name '*.c' | wc -l)" = "$(find build/src -name '*.o' | wc -l)" ]`. Never pipe a gate into `tail`/`head` before `&&`; never `;`-chain gate and commit.
- Before push, per touched type: `.c/.h` -> `just fmt-check` and `just lint` (pinned toolchain via nix devShell; if the sandbox blocks `nix develop`, say so and watch the CI run); `src/**/*.h` -> `just docs`; `src/**` -> `just halstead-check`, `just fuzz-smoke` (`fuzz/*.c` include rsa/x509/tls sources), `just guide-verify` (guide snippets link the SDK); signing/field code (Tasks 1, 3) -> `just ct-check`; `docs/features/**` or `docs/security/vuln-ledger.md` -> `python3 scripts/check_features.py --fix` then `just features-check`, `just vuln-check`, `just py-check`. Any new symbol -> one full `just test` (single TU) before push.
- Citations in comments name the primary source and section: `FIPS 186-5 6.4.1`, `SP 800-186 D.1.1.1`, `SP 800-131A Rev. 2 Table 2`. Test constants below were re-derived by hand/python and cross-checked; implementers re-check, never copy from a search snippet.
- Test buffers use production sizes: the self-signed certificate buffer is one shared constant `P256CERT_DER_MAX 512` (Task 1 adds it to `p256cert.h`; `sdrv.cert_buf`, `wired_certcache.der` and the new tests use it), plus the 32-byte scalars, `der[72]` and `msg[200]` of the existing tests.
- No compatibility layer: no public signature changes in this plan (decision below), so `examples/` and `guide/` stay untouched; a hoisted helper replaces the old statics with no alias.
- `docs/features`: follow `docs/features/FORMAT.md` (one-sentence EARS, `(§x)` after the ID, `- test:` lines grep-verified, `[~]` uses `- evidence:`, deviation rows carry a `- gap:` line). Prose in です・ます, requirement sentences in 常体. Run the yomiyasu skill on new prose.
- Never write S-/R-/D- IDs in `src/`, `docs/`, `tests/` or commit messages. Method names ("EARS", "loopeng", "TLA+" ...) are banned in `src/`, `tests/`, commit text and every doc outside `docs/features/`; inside `docs/features/*` the FORMAT.md header wording wins, including "EARS 形式の要件台帳" (ruling, coordinator). Phrase the P-384 change as a range check required by SP 800-186 D.1.1.1, not as a vulnerability.
- Decisions taken here (the ledger did not settle them; record, do not reopen): (a) the d-range failure reaches callers through existing return values only: `p256sign_sign`, `p256cert_build`, `cvecdsa_build` keep their signatures; `wired_certcache_prime` and `wired_server_init` stay `void` — an unbuildable certificate leaves `cert_count == 0` / the cache unprimed, and the handshake then fails closed at Certificate (`certchain_count_ok`) or CertificateVerify. (b) One range predicate `p256sign_priv_ok`, shared by the signer and the PEM loader. (c) The bit-length helper is hoisted to `util/bits.h` and replaces `rsa_pss_verify.c`'s three statics. (d) The P-384 range check lives inside `p384_point_on_curve`, mirroring P-256's `ec_on_curve`/`ec_in_field`. (e) Citation updates cover `tests/**/*.c|h` comments too, excluding `tests/scripts/` fixtures and `tests/vectors/`. (f) Ruling, coordinator: `docs/features/fips186-4.md` is DELETED in Task 8 after its outside citations (`rfc5758.md`, `security/limitations/crypto.md`) are repointed to F1865- IDs — no-compat, as `rfc6125.md` in 097671d23. This supersedes D-S001's "close and keep"; record it in the delta ledger's design memo. (g) Header wording: a refused key makes full handshakes fail; PSK resumption (no Certificate) can still succeed with `cert_count == 0`. (h) One startup log line when the self-signed certificate cannot be built, through the existing `WIRED_LOG`, no new API.
- Commits: conventional micro-commits (~30-50 lines), trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` (confirm with `git log -1 --format=%B`). Update the delta ledger's traceability "テスト" column in the same breath as each commit (tasks/ is gitignored; edit in place).

## Review Focus

1. **Fixed seeds outside [1, n-1].** The new gate turns such a test/demo seed into a server with no certificate. `srvdemo.c` uses `base + 0x40 + i`, the tests `0x40+i`/`0x80+i`; the reviewer audited all fixed seeds as in range. Task 1 Step 6 re-checks with the widened grep.
2. **Certificate reload with an out-of-range key while serving.** The old key and chain must keep serving, never the new chain beside the old key. Task 2 pins it with `test_certreload_out_of_range_key_keeps_store` (byte-identical store and id after the failed load).
3. **External chain + bad `cert_seed`.** With `chain_count != 0` no self-signed certificate is built, so the only stop is CertificateVerify. Task 1 pins `cvecdsa_build(n, ...) == 0` with `*out_len` untouched; `emit_certverify` already returns 0 on that.
4. **PSS certificates whose saltLength equals hLen.** The new sLen <= hLen check must not reject the normal case. Task 4 keeps `test_rsa_pss_valid`, `test_wyc_rsa_pss` green and pins sLen = hLen and sLen = 0 as accepted.
5. **RSA moduli with odd bit lengths (2049, 3071) and the 2041..2047 band.** Accept >= 2048 bits without an even-length rule, reject 2047. Task 5 pins 2047 (`0x7f` top octet, 256 octets) rejected, 2048 and 2049 accepted; `test_rsa_pss_em_too_large` (2049-bit vector) stays green.

---

### Task 1: Private key d in [1, n-1] at the signer, failure reaching every caller

Ledger rows: S-029 (R-036, R-037 first half), D-S029 (1)(3). FIPS 186-5 §6.4.1 input 2 (L1328), App. A.3.3 step 1.1.

**Files:**
- Modify: `src/crypto/asymmetric/ecc/p256sign/sign.c`, `sign.h`
- Modify: `src/crypto/pki/cert/p256cert/p256cert.c` (`pc_sigval` returns int), `p256cert.h` (doc: 0 also when the key is out of range)
- Modify: `src/crypto/asymmetric/ecc/cvecdsa/cvecdsa.c` (`cvec_sign` returns int, `cvecdsa_build` checks it), `cvecdsa.h` (doc)
- Modify: `src/crypto/pki/cert/p256cert/p256cert.h` (add `#define P256CERT_DER_MAX 512` with the sizing rationale that now sits beside `sdrv.cert_buf`), `src/tls/handshake/core/sdrv/sdrv.h` (`cert_buf[P256CERT_DER_MAX]`; doc of `sdrv_init_in.sign_priv` at L387 and of `sdrv_init` at L405: a refused key leaves `cert_count == 0`), `src/app/http3/server/certcache/certcache.h` (`der[P256CERT_DER_MAX]`; prime doc)
- Modify: `src/tls/handshake/core/sdrv/sdrv.c` (`sdrv_build_cert`)
- Modify: `src/app/http3/server/certcache/certcache.c` (`certcache_build` returns int; `wired_certcache_prime` via a predicate)
- Modify: `src/app/http3/server/srvrun/srvrun_pin.c` (startup log line, see Step 4)
- Modify (doc only): `src/app/http3/server/srvboot/srvboot.h` (`wired_srvboot_id.cert_seed`), `src/tls/handshake/roles/server/server.h` (`wired_server_init_in.cert_seed`)
- Test: `tests/crypto/p256sign_test.c`, `tests/crypto/p256cert_test.c`, `tests/crypto/cvecdsa_test.c`, `tests/tls/sdrv_test.c`, `tests/app/certcache_test.c`

**Interfaces:**
- Produces: `int p256sign_priv_ok(const u8 priv[32]);` in `sign.h`/`sign.c` — 1 iff 1 <= d <= n-1 (big-endian). Constant-time: `p256_fp_from_be` + `p256_scalar_in_range`, then `p256_ct_public(&ok, sizeof ok)` on the verdict only (same pattern as `ps_k_in_range` in `rfc6979.c`). Task 2 calls it.
- `p256sign_sign` contract: returns 0 and writes nothing to `r`/`s` when `!p256sign_priv_ok(priv)`; else as today, returns 1. The check sits before `p256sign_k_retry`.
- `p256cert_build`: returns 0 and leaves `out->len` at its input value when signing fails. `cvecdsa_build`: returns 0 and does not write `out`/`*out_len` when signing fails.
- `sdrv_build_cert`: `cert_count = 0` (and `certs[0]` not set) when `p256cert_build` returns 0. `certcache_build` returns 0 without setting `primed`; `wired_certcache_prime` then leaves `id->chain`/`id->chain_count` unchanged. It is at CCN 3 today, so the new branch goes in `static int certcache_ready(wired_certcache* c, const wired_srvboot_id* id)` = `c->primed || certcache_build(c, id)`, and prime becomes `if (id->chain_count != 0 || !certcache_ready(c, id)) return;` split further if lizard counts 4.
- `srvrun_pin.c`: `wired_srvrun_serve_env` is at CCN 3, so the prime call moves into `static void srvrun_prime_cert(wired_srvrun_env* env, wired_srvboot_id* id)` which primes and, when `id->chain_count == 0` afterwards, emits one `WIRED_LOG("self-signed certificate not built: cert_seed outside [1, n-1]; full handshakes will fail\n")` before the existing `"listening"` line.

Values (P-256, big-endian hex; n from SP 800-186 §3.2.1.3):
- `n   = ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551`
- `n-1 = ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550`, `n+1 = ...fc632552`
- `Gx  = 6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296`
- `Gy  = 4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5`
- `p-Gy = b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a` (public key of d = n-1 is (Gx, p-Gy))

- [ ] **Step 1: Write the failing tests**

```c
/* p256sign_test.c. FIPS 186-5 6.4.1: d must lie in [1, n-1]; outside it no
 * signature is produced and r, s stay untouched. */
static void test_p256sign_priv_range(void) {
  u8 d[32], h[32], r[32], s[32], gx[32], gy[32], ngy[32];
  wired_sha256((const u8*)"sample", 6, h);
  /* rejected: 0, n (PS_N), n+1 (PS_N_PLUS_1, both already in this file at
   * L117-122; move them above this test), 2^256-1 -- each with r, s
   * pre-filled 0xaa */
  /*   CHECK(p256sign_sign(d, h, r, s) == 0); CHECK(r[0]==0xaa && r[31]==0xaa && s[0]==0xaa && s[31]==0xaa); */
  /*   CHECK(p256sign_priv_ok(d) == 0); */
  /* accepted: d = 1 verifies under (Gx, Gy); d = n-1 under (Gx, p-Gy) */
  /*   CHECK(p256sign_sign(d, h, r, s) == 1 && ecdsa_p256_verify(gx, gy, r, s, h) == 1); */
}
```
- `p256cert_test.c` `test_p256cert_bad_priv`: key `{n, Gx, Gy, 0, 0}`, `u8 buf[P256CERT_DER_MAX]`, `wired_obuf o = obuf_of(buf, sizeof buf)` -> `p256cert_build(&k, &o) == 0` and `o.len == 0`.
- `cvecdsa_test.c` `test_cvecdsa_bad_priv`: `priv = n`, `out_len = 7` beforehand -> `cvecdsa_build(priv, th32, msg, sizeof msg, &out_len) == 0` and `out_len == 7`; same with `priv = 0`.
- `sdrv_test.c` `test_sdrv_bad_sign_priv_no_cert`: `static sdrv s`, `sdrv_init_in din = {srv_priv, srv_pub, n, 0, 0, 0, 0, 0}` -> `s.cert_count == 0`; the same with the existing `cert_priv` -> `s.cert_count == 1` (control).
- `certcache_test.c` `test_certcache_bad_seed_not_primed`: `id.cert_seed = n` -> after `wired_certcache_prime(&cache, &id)`: `cache.primed == 0`, `id.chain == 0`, `id.chain_count == 0`; then `sdrv_init` from that id's fields gives `cert_count == 0`.
Register each in its file's `test_<domain>()` list.

- [ ] **Step 2: Run, confirm red.** `just test-fast 2>&1 | grep -E 'FAIL|all tests passed'` — all five fail (today `p256sign_sign` always returns 1); `test_p256sign_priv_range` fails to compile until `p256sign_priv_ok` exists, so add its declaration first.

- [ ] **Step 3: Implement** the interfaces above. In `ps_k_suitable` delete the now-identity `p256_fp_reduce_n(d, d)` and its comment (d < n is guaranteed by the gate), keeping CCN <= 3 everywhere. Comments cite `FIPS 186-5 6.4.1` (input d in [1, n-1]) and `App. A.3.3` (int2octets needs d < n). `sign.h` doc: "returns 0, writing nothing, when priv is not in [1, n-1]; otherwise 1" and drop "always succeeds". `cvecdsa.c`/`p256cert.c`: delete the "cannot fail" comments.

- [ ] **Step 4: Header contracts and the startup log.** `srvboot.h` `cert_seed` and `server.h` `cert_seed` doc become: ECDSA P-256 signing scalar: non-null, 32 bytes, big-endian, 1 <= d <= n-1; out of range, no certificate or CertificateVerify is produced and full handshakes fail (PSK resumption, which sends neither, is unaffected). Use a preceding `/** ... */` block if the trailing `/**<` no longer fits 79 columns. Same wording in `sdrv.h` L387 (`sign_priv`) and L405 (`sdrv_init`). `certcache.h`: prime leaves id unchanged when the certificate cannot be built. Add `srvrun_prime_cert` (Interfaces).

- [ ] **Step 5: Green.** `just test-fast`; `just ccn src/crypto/asymmetric/ecc/p256sign/sign.c src/crypto/pki/cert/p256cert/p256cert.c src/crypto/asymmetric/ecc/cvecdsa/cvecdsa.c src/tls/handshake/core/sdrv/sdrv.c src/app/http3/server/certcache/certcache.c src/app/http3/server/srvrun/srvrun_pin.c`; `just ct-check` (the gate must not taint-leak d); `just docs`.

- [ ] **Step 6: Seed audit (Review Focus 1).** `grep -rn 'cert_seed\|sign_priv\|cert_priv\|priv\[' src tests examples fuzz guide/snippets`, including positional `sdrv_init_in`/`wired_server_init_in` initialisers whose third member is the signing key; each fixed value must satisfy 1 <= d <= n-1 (not just "first byte < 0xff"). Report any that does not.

- [ ] **Step 7: Commit (coordinator):** `fix(p256sign): refuse a private key outside [1, n-1] (FIPS 186-5 6.4.1)`, `fix(tls): fail certificate and CertificateVerify builds on a refused key`, `fix(srvrun): log when the self-signed certificate cannot be built`, `docs(srvboot): state the cert_seed contract`. Update ledger test column S-029.

---

### Task 2: Out-of-range key refused at PEM load, reload keeps the old key

Ledger rows: S-029 R-037 second half, D-S029 (2). Runs after Task 1 (uses `p256sign_priv_ok`).

**Files:**
- Modify: `src/crypto/pki/encoding/eckey/eckey.c` (`wired_eckey_p256_priv`), `eckey.h` L32 `@return` (0 also when the scalar is 0 or >= n; "out is unspecified when 0 is returned" — the only guide caller, `guide/snippets/tls-certificates/main.c:36`, returns `fail("bad key")` on 0 and never reads `priv`, checked 2026-12-09)
- Test: `tests/crypto/eckey_test.c`, `tests/app/certreload_test.c`

**Interfaces:**
- Consumes: `int p256sign_priv_ok(const u8 priv[32]);` (Task 1).
- Produces: `wired_eckey_p256_priv` returns 0 for a scalar outside [1, n-1] (signature unchanged). `certreload.c` needs no change: `certreload_load_key` already returns 0 and `certreload_decode` commits nothing.

- [ ] **Step 1: Write the failing tests**
  - `eckey_test.c` `test_eckey_p256_priv_range`: copy `eckey_sec1_der`, overwrite the scalar at bytes 7..38 (`30 77 02 01 01 04 20` precedes it) with 0, n, n+1 -> `wired_eckey_p256_priv(...) == 0`; with 1 and n-1 -> `== 1` and `out` equals the written scalar.
  - `certreload_test.c` `test_certreload_out_of_range_key_keeps_store`, modeled on `test_certreload_failed_reload_keeps_store`: key file is the golden SEC1 key with d = n (base64 computed from `eckey_sec1_der` with bytes 7..38 replaced):
    (PEM body omitted from the plan: build it from `eckey_sec1_der` with the scalar at bytes 7..38 set to n = FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551, base64 it, and embed it the way the existing keys in certreload_test.c are embedded — a C string with `
` line ends.)
    Good load first, then `wired_certreload_load(crt_cert_2_path, <range key path>, &store, &id) == 0`, store byte-identical (`ct_diffn`), `id.chain`, `id.chain_count`, `id.cert_seed` unchanged. New path `build/certreload_rangekey_test.pem`, unlinked at the end.
- [ ] **Step 2: Run, confirm red** (`just test-fast`).
- [ ] **Step 3: Implement**: in `wired_eckey_p256_priv`, after a successful dispatch, return `p256sign_priv_ok(out)`; keep CCN <= 3 (a predicate helper if needed). Comment cites `FIPS 186-5 6.4.1` and says the range check happens before a reload commits.
- [ ] **Step 4: Green + fuzz.** `just test-fast`; `just ccn src/crypto/pki/encoding/eckey/eckey.c`; `just fuzz-smoke` (any harness including `eckey.c` now needs `sign.c`; if one breaks, add the include there); `just guide-verify` (the certificates snippet links `eckey.c`); `just docs`.
- [ ] **Step 5: Commit (coordinator):** `fix(eckey): refuse a P-256 key outside [1, n-1] at load`. Update ledger test column S-029.

---

### Task 3: Wipe signing secrets in the functions that own them

Ledger rows: S-007 (R-008), D-S007 (scope and exclusions binding). Runs after Task 1 (same `sign.c`). No new test: D-S007 forbids reading a returned frame and forbids test hooks; the existing suite must stay green.

**Files:**
- Modify: `src/crypto/asymmetric/ecc/p256sign/sign.c`, `rfc6979.c`
- Modify: `src/crypto/symmetric/hash/hash/hmac.c`
- Modify: `src/crypto/asymmetric/ecc/p256/p256_field_fp.c` (`mont_inv`)
- Modify: `src/crypto/asymmetric/ecc/p256fixed/p256fixed.c`

**Interfaces:**
- Consumes: `bytes_wipe(void* dst, usz n)` (`common/bytes/util/bytes.h`). No signature changes.

Wipe list (each function wipes its own locals with `bytes_wipe` immediately before it returns; nothing else):

| function | locals |
|---|---|
| `p256sign_sign` | `kb` (on the success path; the refused path never filled it) |
| `ps_k_suitable` | `e, eh, d, rd, sum` |
| `ps_compute_r` | `x, y` |
| `ps_compute_s` | `k, kinv` |
| `p256sign_k_retry` | `k, v, hred` |
| `ps_mix` | `msg` |
| `ps_advance` | `msg` |
| `hmac_sha256` | `kb, inner` |
| `feed_pad` | `b` |
| `mont_inv` | `e, acc, tbl` |
| `p256fixed_mul_g` | `acc` |
| `p256fixed_step` | `nxt, tp` |
| `p256fixed_madd` | `z1z1, u2, s2, h, rr, hh, v, t` |
| `p256fixed_select` | `m` (declare it before the loop, wipe after) |
| `p256fixed_to_affine` | `zi, zi2` (the return value is computed into a local first) |

Not wiped (D-S007): `mont_mul`, `mont_sqr4`, `p256_fp_mul_n` and other leaf field helpers, SHA-256's `W[]` and chaining state (`sha256_ctx` in `hmac.c`).

- [ ] **Step 1:** Add the wipes; add `#include "common/bytes/util/bytes.h"` where missing (`sign.c`, `rfc6979.c`, `p256_field_fp.c`, `p256fixed.c`). One comment per file: `FIPS 186-5 6.4.1 step 10: k and k^-1 (and values derived from k or d) are destroyed`.
- [ ] **Step 2: Green + metrics.** `just test-fast`; `just ct-check` (wipes must not disturb the secret-taint harness); `just ccn` and `just halstead-check` on the five files. Function-level fallback: if `p256fixed_madd` exceeds a Halstead limit, move its eight wipes into `static void p256fixed_madd_wipe(p256_fe* t[8])` (grep the name first). File-level fallback (ccn-and-complexity.md): if `p256fixed.c` exceeds volume 8000 / bugs 2, move the point arithmetic (`p256fixed_madd`, `p256fixed_step`, `p256fixed_select`, cmov helpers) to a sibling `src/crypto/asymmetric/ecc/p256fixed/p256fixed_pt.c` with shared declarations in `p256fixed_impl.h` (`p256fixed_` prefix; hot helpers `static inline` there), and the coordinator wires the new file into `tests/run.c` (production block) and any `fuzz/*.c` that includes `p256fixed.c`, then the object-count check. Same fallback shape for any other of the five files.
- [ ] **Step 3: Review check (reviewer).** For each row of the table, open the function and confirm the wipe is the last statement before every return.
- [ ] **Step 4: Commit (coordinator):** `fix(p256sign): wipe k, k^-1 and DRBG state before returning (FIPS 186-5 6.4.1)`, `fix(hmac): wipe the key block and inner digest`, `fix(p256): wipe nonce-derived temporaries in mont_inv and the fixed-base multiply`. Update ledger test column S-007 ("review").

---

### Task 4: RSASSA-PSS verify rejects sLen > hLen

Ledger rows: S-015 (R-019), D-S015. FIPS 186-5 §5.4(g).

**Files:**
- Modify: `src/crypto/asymmetric/rsa/pss.c`, `pss.h` (doc)
- Test: `tests/crypto/rsa_pss_test.c`
- Docs: `docs/features/rfc8017.md` 8017-010 (L55-56)

**Interfaces:**
- Produces: `static int pss_salt_ok(const rsa_pss_cfg* c)` = `c->salt_len <= c->h.len`, called from `pss_room_ok` only (`pss_sizes_bad` is already at CCN 3; `pss_room_ok` goes from 2 to 3). `emsa_pss_verify` signature unchanged.

- [ ] **Step 1: Write the failing tests.** Generalise the synthetic encoder: `static void psse_build_salt(u8* em, const u8* mhash, u8 ps_byte, u8 one_byte, usz slen)` keeps the `ps_byte`/`one_byte` arguments of `psse_build` (salt byte i = `0xa0 + i`, `m[8 + 32 + 33]`, separator at `PSSE_DB - slen - 1`, salt at `PSSE_DB - slen`); H = SHA-256 over M' of exactly `8 + 32 + slen` bytes (not `sizeof m`). `psse_build(em, mhash, ps, one)` becomes a call with slen 32. Verify with a local `rsa_pss_cfg {{wired_sha256, 32}, slen}`. Tests:
  ```c
  /* FIPS 186-5 5.4(g): 0 <= sLen <= hLen, also checked when verifying. */
  static void test_rsa_pss_salt_le_hlen(void) {
    /* slen 32 (= hLen) -> 1; slen 0 -> 1; slen 33 (hLen + 1) -> 0 */
  }

  /* RFC 8017 9.1.2 step 3 still applies when sLen <= hLen: SHA-512,
   * sLen 64, emLen 128 (hLen + sLen + 2 = 130 > 128) is inconsistent. */
  static void test_rsa_pss_room_with_salt_le_hlen(void) {
    /* em[128] zero-filled with em[127] = 0xbc, em_bits 1023, mhash 64
     * bytes, cfg {{sha512, 64}, 64} -> emsa_pss_verify(...) == 0 */
  }
  ```
  The second test is green today and stays green: it pins that the new check did not replace step 3.
- [ ] **Step 2: Run, confirm red** (slen 33 verifies today).
- [ ] **Step 3: Implement** `pss_salt_ok`; comment cites `FIPS 186-5 5.4(g)`; `pss.h` doc adds "salt_len above h.len is rejected".
- [ ] **Step 4: Green.** `just test-fast` (incl. `test_rsa_pss_cfg_bounds`, `test_wyc_rsa_pss`, the four `test_rsa_pss_em_*`); `just ccn src/crypto/asymmetric/rsa/pss.c`.
- [ ] **Step 5: Ledger `rfc8017.md`.** 8017-010: its evidence on `test_rsa_pss_cfg_bounds` (sLen 191 > hLen) is now rejected by the salt bound first, so add `- test:` `tests/crypto/rsa_pss_test.c` — `test_rsa_pss_room_with_salt_le_hlen` and reword the parenthesis of the existing line to say the room bound is shown by the new test. `python3 scripts/check_features.py --fix` then `just features-check`.
- [ ] **Step 6: Commit (coordinator):** `fix(rsa): reject a PSS salt longer than the hash (FIPS 186-5 5.4(g))`, `docs(features): pin RFC 8017 9.1.2 step 3 with a salt within hLen`. Ledger column S-015.

---

### Task 5: RSA modulus floor counted in bits (>= 2048)

Ledger rows: S-017 (R-021, R-022), D-S017. SP 800-131A Rev. 2 Table 2 / §3; FIPS 186-5 §5.1.

**Files:**
- Modify: `src/common/bytes/util/bits.h` (new inline helpers)
- Modify: `src/crypto/asymmetric/rsa/rsa_pss_verify.c` (delete `rsa_byte_bits`, `rsa_first_nonzero`, `rsa_modbits`; call `bits_be_len`)
- Modify: `src/crypto/pki/encoding/x509/rsa_pubkey.c` (`RSA_PUBKEY_MIN_N` -> `RSA_PUBKEY_MIN_BITS 2048`, `rpk_n_valid`), `rsa_pubkey.h` (doc)
- Test: `tests/crypto/rsa_pubkey_test.c`; `tests/crypto/rsa_pss_test.c` (`test_rsa_pss_modbits` L140-141 calls the deleted static `rsa_modbits` -> `bits_be_len`; the test moves its comment to cite the helper)
- Docs: `docs/security/vuln-ledger.md` L762 (V-0613's path:symbol `rsa_pubkey.c:RSA_PUBKEY_MIN_N` -> `rsa_pubkey.c:RSA_PUBKEY_MIN_BITS`; nothing else in the row)
- Runs after Task 4 (both edit `rsa_pss_test.c`).

**Interfaces:**
- Produces in `bits.h`: `static inline usz bits_octet_len(u8 b)` (significant bits of a nonzero octet, 1..8), `static inline usz bits_be_first_nz(const u8* p, usz n)` (index of the first nonzero octet, n if none), `static inline usz bits_be_len(const u8* p, usz n)` (bit length of the big-endian integer, 0 if zero). Bodies are the three deleted statics, renamed.
- `rpk_n_valid(n)` = `bits_be_len(n.p, n.n) >= RSA_PUBKEY_MIN_BITS && rpk_canon_odd(n)`; no even-length rule.

- [ ] **Step 1: Write the failing test** `test_rsa_pubkey_min_bits` (INTEGER contents passed straight to `rpk_key`; low octet `0x01` keeps n odd):
  - 256 octets, top `0x7f`, rest `0xaa` -> 2047 bits -> 0 (red today: 256 octets pass)
  - 256 octets, top `0x01` -> 2041 bits -> 0
  - existing `rpk_padded_n(nv, 256)` (top `0xc1`) -> 2048 bits -> 1
  - 257 octets, top `0x01` -> 2049 bits -> 1
  Update `test_rsa_pubkey_min_n`'s comment to cite SP 800-131A Rev. 2 (its 2040-bit case stays 0).
- [ ] **Step 2: Run, confirm red.**
- [ ] **Step 3: Implement** the hoist and the bit floor. Comment at the define: `SP 800-131A Rev. 2 Table 2: len(n) >= 2048 for verification (1024..2047 is legacy use, not accepted); an even bit length is a key-generation rule (FIPS 186-5 5.1), not checked here.`
- [ ] **Step 4: Green + fuzz.** `just test-fast` (incl. `test_rsa_pss_modbits`, `test_rsa_pss_em_too_large`); `just ccn src/common/bytes/util/bits.h src/crypto/asymmetric/rsa/rsa_pss_verify.c src/crypto/pki/encoding/x509/rsa_pubkey.c`; `just fuzz-smoke`; `just docs`; `grep -rn 'RSA_PUBKEY_MIN_N\|rsa_modbits\|rsa_byte_bits\|rsa_first_nonzero' src tests docs` empty; `just vuln-check`; `just py-check`.
- [ ] **Step 5: Commit (coordinator):** `refactor(bits): hoist the big-endian bit length to util` (with the `rsa_pss_test.c` switch), `fix(x509): floor RSA moduli at 2048 bits, not 256 octets (SP 800-131A Rev. 2)` (with the vuln-ledger path). Ledger column S-017.

---

### Task 6: P-384 public key coordinates in [0, p-1]

Ledger rows: S-010 (R-011, R-012), D-S010. SP 800-186 D.1.1.1 step 2 (L2193-2206); FIPS 186-5 §6.4.2.

**Files:**
- Modify: `src/crypto/asymmetric/ecc/p384/p384_point.c` (`p384_point_on_curve`), `p384_point.h` (doc)
- Test: `tests/crypto/p384_point_test.c`

**Interfaces:**
- Produces: `static int p384pt_in_field(const ec_point384* p)` = both `fp384_lt(x, p384_p)` and `fp384_lt(y, p384_p)`; `p384_point_on_curve` returns `p384pt_in_field(p) && <equation>` for a finite point (as P-256's `ec_on_curve`). `fp384_from_be` loads raw (no reduction), so x = p reaches the check unreduced.

Values (hand-derived, checked with python):
- `p    = fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff`
- `p-1  = ...0000000000000000fffffffe`
- `y0   = c306610fb0ae5a159cf45c06069f22a6c5eb3641c602d42dea2c4b4f75550793406d80d2b91ad54f9048bd487af1ade1` (y0^2 = b, so (0, y0) is on the curve)
- `y1   = 8cdeadbbd04911a3c1931e26df3fa6439dca9c7eb286fbd46fc319f0e2bb780232baf57825fc0c1912ada2fefe84024c` ((p-1, y1) is on the curve)

- [ ] **Step 1: Write the failing test** (new test-local helper `static void pp_hb48(const char* hex, u8 out[48])`, grepped empty; `fp384_from_be` into an `ec_point384` with `inf = 0`):
  ```c
  /* SP 800-186 D.1.1.1: both coordinates of Q lie in [0, p-1]. */
  static void test_p384_on_curve_coord_range(void) {
    /* (0, y0) -> 1; (p, y0) -> 0  (x = p aliases x = 0: red today)      */
    /* (p-1, y1) -> 1                                                    */
    /* (0, p) -> 0  (no P-384 point has y = 0, so this pins, not reds)   */
  }
  ```
- [ ] **Step 2: Run, confirm red** on `(p, y0)`.
- [ ] **Step 3: Implement**; comment cites `SP 800-186 D.1.1.1`; `p384_point.h` doc: "1 if p is infinity, or both coordinates are below p and satisfy the curve equation".
- [ ] **Step 4: Green.** `just test-fast` (incl. `test_ecdsa_p384_*`, `test_p384chain*`, `test_wyc_ecdsa`); `just ccn src/crypto/asymmetric/ecc/p384/p384_point.c`.
- [ ] **Step 5: Commit (coordinator):** `fix(p384): range-check public key coordinates (SP 800-186 D.1.1.1)`. Ledger column S-010.

---

### Task 7: Pin the retired and unsupported signature algorithms

Ledger rows: S-014, S-019, S-021, S-025 (R-039), S-030. Tests only; each is expected GREEN on first run (behavior already holds; the ledger asks for the pin). The implementer confirms each assertion fails if the expected value is flipped, then flips it back.

**Files:**
- Test: `tests/crypto/sigalgoid_test.c`, `tests/tls/certverify_test.c`, `tests/crypto/chainverify_test.c`

- [ ] **Step 1: `sigalgoid_test.c` `test_sigalgoid_retired_algs`** — `x509_sigalg_lookup(oid, sao_none, &a) == 0` for (DER content octets, re-derive each):
  - ecdsa-with-SHA1 1.2.840.10045.4.1: `2a 86 48 ce 3d 04 01`
  - id-dsa-with-sha256 2.16.840.1.101.3.4.3.2: `60 86 48 01 65 03 04 03 02`
  - id-Ed448 1.3.101.113: `2b 65 71`
  - id-RSASSA-PSS-SHAKE128 / -SHAKE256 1.3.6.1.5.5.7.6.30 / .31: `2b 06 01 05 05 07 06 1e` / `... 1f`
  - id-ecdsa-with-shake128 / -shake256 1.3.6.1.5.5.7.6.32 / .33: `... 20` / `... 21`
  (sha1WithRSAEncryption is already pinned in `test_sigalgoid_unknown`.) Comment cites FIPS 186-5 §4 (DSA), §7.1/§7.8 (Ed448), §5.4(b)/§6.4 (SHAKE), SP 800-131A Rev. 2 §9 (SHA-1).
- [ ] **Step 2: `certverify_test.c` `test_certverify_ed25519_shapes`**:
  - scheme `0x0808` (ed448) with `spkialg_ed25519` and the 64-byte `spkialg_cv_ed25519_sig` -> `cv_spkialg(...) == 0`
  - signature of 63 bytes (first 63 of the good one) and 65 bytes (good one + `0x00`) under `TLS_SCHEME_ED25519` -> 0
  - key of 31 and 33 bytes: copy `spkialg_ed25519` (228 B; cert SEQUENCE length at [2] = `0xe1`, TBS length at [5] = `0x89`, SPKI SEQUENCE length at [100] = `0x2a`, BIT STRING length at [109] = `0x21`, key at [111..142]); for 31 drop byte 142 and decrement the four length bytes, for 33 insert `0x00` after byte 142 and increment them -> `cv_spkialg(buf, len, TLS_SCHEME_ED25519, sig, 64) == 0`. Helper `static usz cvt_ed_key_resized(u8 out[230], int grow)`.
  - control: the unmodified pair -> 1.
- [ ] **Step 3: Chain side, `chainverify_test.c` `test_chainverify_ed25519_shape`.** The issuer-key and signature length gate of chain verification is `static int chv_ed25519_shape(const chv_signed* sg, const chv_issuer* is)` (`chainverify.c` L149-157); call it directly, as `p256sign_test.c` calls the static `ps_k_suitable` in the unity TU. Build `chv_issuer is` with `is.key` a span over `{0x00, 32 key bytes}` and `chv_signed sg` with `sg.sig` a 64-byte span: (33, 64) -> 1; key spans of 32 and 34 bytes (31/33-byte keys) -> 0; sig 63 and 65 -> 0; key 33 with leading `0x01` -> 0. A resized issuer certificate is not used: whether `x509_parse` / `x509_public_key` (`issuer_key`) would reject it before this gate was not established, and the direct call pins the gate itself without a new fixture.
- [ ] **Step 4: Green.** `just test-fast`.
- [ ] **Step 5: Commit (coordinator):** `test(x509): pin DSA, Ed448, SHAKE and ecdsa-with-SHA1 as unsupported`, `test(tls): pin Ed25519 key and signature lengths and the ed448 scheme`, `test(castore): pin the Ed25519 issuer key and signature lengths`. Ledger column S-014/019/021/025/030.

---

### Task 8: FIPS 186-5 features ledger, closing FIPS 186-4, limitations

Ledger rows: S-001 (docs part), D-S001 as superseded by Global Constraints (f), every S-ID for the row contents. Implementer `jp-writer` (prose); the coordinator runs the checks. Needs the test names from Tasks 1-7.

F186 ID rule: after this task no file in the repo contains an `F186-` ID. Rows copied from the old ledger get new `F1865-` IDs; outside citations (`rfc5758.md` L30, `security/limitations/crypto.md` §2.3 and §3.7) are repointed to the matching `F1865-` ID; then `fips186-4.md` is deleted (git rm), not closed. Copied and 対象外 text keeps no trace of the old IDs.

**Files:**
- Create: `docs/features/fips186-5.md`
- Delete: `docs/features/fips186-4.md`
- Modify: `docs/features/README.md` (replace the FIPS 186-4 row with `| [FIPS 186-5: ECDSA / EdDSA / DSS](fips186-5.md) | 0/0 | 0 | 0 | 0 |`; `--fix` fills the numbers), `docs/features/FORMAT.md` (stem table: the `| fips186-4 | \`F186\` |` row becomes `| fips186-5 | \`F1865\` |`)
- Ledger (coordinator, gitignored): `tasks/loopeng/Fips1865-delta.extract.md` design memo D-S001 gains one line: superseded (date) — the old ledger is deleted, not closed, after its outside citations moved to F1865 IDs (no-compat, as rfc6125.md).
- Modify: `docs/features/rfc5758.md` (L30: `FIPS 186-5 6.1.1` and the new ID that replaces F186-028; L55: FIPS 186-5), `docs/design/specs.md` (row 136 -> FIPS 186-5 <https://csrc.nist.gov/pubs/fips/186-5/final> with the same purpose sentence minus "まだ組み込まれていない" if no longer true; add rows SP 800-186 <https://csrc.nist.gov/pubs/sp/800/186/final> and SP 800-131A Rev. 2 <https://csrc.nist.gov/pubs/sp/800/131/a/r2/final>)
- Modify: `docs/security/limitations/crypto.md` (the user's "docs/limitations/crypto.md" is this path): §2.3 reference -> fips186-5.md and the new ID; §3.6 "任意のソルト長" -> "ハッシュ長以下のソルト長"; §3.7 rewrite; §3.8 link -> fips186-5.md

`fips186-5.md` skeleton: FORMAT.md §1 header; intro scope = the ledger's 範囲 paragraph (P-256 sign, P-256/384/521 verify, RSA PKCS#1 v1.5/PSS verify, Ed25519 verify, cert algorithm checks, key loading) plus "依存仕様 SP 800-186、SP 800-131A Rev. 2". IDs numbered in spec order, `F1865-001` upward; requirement sentence from the ledger's R text (one sentence, 常体); `- vuln:` lines copied with copied rows.

| order / section | status | content source | test lines |
|---|---|---|---|
| §4 | [x] | S-019 (DSA signatures rejected) | `sigalgoid_test.c` `test_sigalgoid_retired_algs` |
| §5.1 / SP 800-131Ar2 Table 2 | [x] | S-017 | `rsa_pubkey_test.c` `test_rsa_pubkey_min_bits`, `test_rsa_pubkey_min_n` |
| §5.4(c) | [x] | copy F186-025 | as F186-025 |
| §5.4(e) | [x] | S-018 | `rsa_verify_test.c` `test_rsa_e_gate` |
| §5.4(g) | [x] | S-015 (replaces F186-026) | `rsa_pss_test.c` `test_rsa_pss_salt_le_hlen` |
| §5.4(h) | [x] | copy F186-027, cite §5.4(h) | as F186-027 |
| SP 800-131Ar2 §9 | [x] | S-030 | `sigalgoid_test.c` `test_sigalgoid_unknown`, `test_sigalgoid_retired_algs` |
| §5.4(b), §6.4 | [x] | S-014 | `test_sigalgoid_retired_algs` |
| §6.1.1 / SP 800-186 §3.2.1.3-5 | [x] | copy F186-001, -003, -004, -024, -005 | as copied |
| SP 800-186 §3.2.1 | [x] | copy F186-002 | as F186-002 |
| §6.1.1 Table 1 | [x] | S-011 | `chainverify_test.c` `test_chainverify_unknown_curve` |
| §6.2 | [~] | copy F186-006 | evidence as F186-006 |
| §6.4.1 input 2 | [x] | S-029 | `test_p256sign_priv_range`, `test_p256cert_bad_priv`, `test_cvecdsa_bad_priv`, `test_sdrv_bad_sign_priv_no_cert`, `test_certcache_bad_seed_not_primed`, `test_eckey_p256_priv_range`, `test_certreload_out_of_range_key_keeps_store` (each with its file path) |
| §6.3, §6.3.2 | [x] | S-002 (replaces the F186-029 deviation) | `rfc6979_test.c` `test_rfc6979_sample_k`, `p256sign_test.c` `test_p256sign_known_vector` |
| §6.3 | [x] | copy F186-008, F186-009 (cite App. B.1) | as copied |
| §6.3 | [~] | copy F186-010 | evidence as F186-010 |
| App. A.3.3 | [~] | S-003 (same hash as the message) | evidence: both callers hash with SHA-256 (`cvecdsa.c`, `p256cert.c`), named by function |
| App. A.3.3 steps 1-4 | [x] | S-004 | `test_rfc6979_k_in_range_boundaries` |
| §6.4.1 step 10 | [~] | S-007 | evidence: the owning functions wipe with `bytes_wipe`, checked by review; no test reads a returned frame |
| §6.3, §6.4.1 | [~] | S-008 | evidence: no API precomputes k |
| §6 | [~] | S-009 | evidence: constant-time annotations in `sign.c`, `p256_ct_public` harness; no self-verify after signing (server target) |
| §6.4.1 step 11 | [x] + gap | S-005 deviation: redraw per RFC 6979 §3.4 | `test_p256sign_s_zero_candidate_unsuitable`; gap: reason from D-S005 |
| §6.4.1 step 12 | [x] + gap | S-006 deviation: low-S | `test_p256sign_low_s`; gap: reason from D-S006 |
| §6.4.1 / §6.4.2 | [x] | copy F186-011, -012, -013, -014, -015, -016, -017, -019 | as copied |
| §6.4.2 / SP 800-186 D.1.1.1 | [x] | copy F186-018 + S-010 | as F186-018 + `p384_point_test.c` `test_p384_on_curve_coord_range`; keep its P-256 gap line |
| §6.1.1, §6.4 | [x] + gap | copy F186-028 (D-S001: [x], RSA side stays a gap) | as F186-028 |
| §7.1 | [x] | S-020 | rfc8032.md 8032-001/002 test lines |
| §7.1, §7.6 | [x] | S-021 (Ed448 rejected) | `test_sigalgoid_retired_algs`, `certverify_test.c` `test_certverify_ed25519_shapes` |
| §7.2-7.3 | [x] | S-022 | rfc8032.md 8032-006/007 test lines |
| §7.4 | [x] | S-025 R-039 | `test_certverify_ed25519_shapes`, `chainverify_test.c` `test_chainverify_ed25519_shape` |
| §7.5 | [~] | S-028 | evidence: Ed25519 keys come only from SPKI and only reach `ed25519_verify` |
| §7.6 | [x] | S-026 | `bssl_ed25519_test.c` `test_bssl_ed25519` |
| §7.7 | [x] | S-023 | rfc8032.md 8032-013/018 test lines |
| §7.7 / SP 800-186 D.1.3 | [x] + gap | S-024 (stricter than required) | `ed25519_sign_test.c` `test_ed25519_verify_rejects_small_order_key`, `test_ed25519_verify_rejects_small_order_r`; gap: reason from D-S024 |
| SP 800-186 App. G.1.2-G.1.4 | [x] | copy F186-023 | as F186-023 |

対象外 (reasons from the ledger; entries carry no F186 IDs): ECDSA key generation (old F186-007; cite §6.2.1, App. A.2); assurance (old F186-021/022; (§3.1, §3.3, §6.5; SP 800-89); Ed25519 key generation (§7.4, App. A.2.3); HashEdDSA (§7.8); BIP-340 Schnorr over secp256k1 (not one of 186-5's three schemes; SP 800-186 allows secp256k1 only for blockchain use); RSA key generation and App. A.1/B.3/C; App. A.3.1-3.2 random k (not used); §6.1.2/§6.2.2 key management; binary/Koblitz curves (SP 800-186 §3.3 deprecated); SP 800-131Ar2 legacy use (RSA 1024..2047, ECDSA 160..223, SHA-1) not accepted. Drop the 186-4-only items the ledger lists as deleted (X9.31, 1024-bit tables, the nlen=1024 sLen special case).

`crypto.md` §3.7 new title: `### 3.7 ECDSA の署名は FIPS 186-5 の決定的 ECDSA から 2 点で外れる`. 影響: FIPS 186-5 の検証が必要な運用。Body: k は RFC 6979 で導出し、FIPS 186-5 §6.3.2 が承認する方式である。外れる点は 2 つ: r または s が 0 になる k は失敗にせず次の候補を引く(§6.4.1 step 11、到達確率は約 2^-256)、s は min(s, n−s) を出す。SDK は FIPS 186-5 の検証に合格しているとは主張しない。参照: `p256sign_sign`、fips186-5.md の該当 ID.

- [ ] **Step 1:** Write `fips186-5.md`; repoint `rfc5758.md`, `crypto.md` (§2.3, §3.6, §3.7, §3.8), `specs.md`; README row swap; FORMAT stem row. Run the yomiyasu skill on new prose.
- [ ] **Step 2:** `git rm docs/features/fips186-4.md` (coordinator).
- [ ] **Step 3: Checks.** `python3 scripts/check_features.py --fix`, then `just features-check` exits 0; `grep -rn 'F186-\|fips186-4' docs README.md` empty (this covers `fips186-5.md` itself — `F1865-` does not match `F186-`); every `- test:` name grep-resolves; `just py-check`.
- [ ] **Step 4: Commit (coordinator):** `docs(features): FIPS 186-5 ledger` (new ledger + README + FORMAT), `docs: point FIPS 186-4 citations at the FIPS 186-5 ledger` (rfc5758, crypto.md, specs.md), `docs(features): drop the FIPS 186-4 ledger`. Ledger column S-001 (docs part), S-013 ("対象外 in fips186-5.md").

---

### Task 9: Citations FIPS 186-4 -> FIPS 186-5 / SP 800-186 (comments only, last)

Ledger rows: S-001 (code part). No behavior change, no new test. Runs after Tasks 1-8 (they touch the same files).

**Files:** every hit of `grep -rln 'FIPS 186-4' src` (30 files / 41 lines on 2026-12-09) and of `grep -rln '186-4' tests --include='*.c' --include='*.h'` (exclude `tests/scripts/`, `tests/vectors/`).

Section map (read the target section in `tasks/specs/` before each edit):

| 186-4 | becomes |
|---|---|
| D.1.2.3 / D.1.2.4 / D.1.2.5 (curve P-256/384/521) | SP 800-186 3.2.1.3 / 3.2.1.4 / 3.2.1.5 |
| D.2.3 / D.2.4 / D.2.5 (fast reduction) | SP 800-186 G.1.2 / G.1.3 / G.1.4 (curve, not 186-4 subsection, decides the number) |
| 6.1.1 | FIPS 186-5 6.1.1 |
| 6.3 (k generation) | FIPS 186-5 6.3 (6.3.2 where the comment is about the deterministic k) |
| 6.4 (signature generation, leftmost bits) | FIPS 186-5 6.4.1 (generation) / 6.4.2 step 3 (verification) |
| 6.4.2 | FIPS 186-5 6.4.2 |
| B.4.2 (`p256_ecdhe.c/.h`, key-pair rejection sampling) | FIPS 186-5 A.2.2 |

Hits without a section number (e.g. `tests/crypto/rsachain_test.c:55` "FIPS 186-4 leftmost-32 truncation") get `FIPS 186-5 6.4.2 step 3`.

- [ ] **Step 1:** Edit each comment per the map; keep wording otherwise. Watch 79-column wraps (fmt-check).
- [ ] **Step 2: Check.** `grep -rn 'FIPS 186-4' src` empty; `grep -rn '186-4' tests --include='*.c' --include='*.h'` empty; `just test-fast`, `just ninja`, `just ccn`, `just docs`.
- [ ] **Step 3: Commit (coordinator):** `docs(ecc): cite FIPS 186-5 and SP 800-186`, `docs(rsa,x509): cite FIPS 186-5`, `test: cite FIPS 186-5`. Ledger S-001 (code part).

---

## Execution order

1 -> 2 -> 3 (shared `sign.c` / dependency on `p256sign_priv_ok`). 4 -> 5 (both edit `rsa_pss_test.c`). The chains 1-3 and 4-5, and Tasks 6 and 7, run in parallel (disjoint files; the coordinator serialises commits). 8 after 1-7. 9 last. After all: full `just test`, `just ct-check`, `just lint`, `just fmt-check`, `just docs`, `just fuzz-smoke`, `just halstead-check`, `just guide-verify`, `python3 scripts/check_features.py --fix` then `just features-check`, `just vuln-check`, `just py-check`, `git ls-remote origin main` vs local base, then push and watch `gh run list`.

## Coordinator notes (plan review round 2)

- `P256CERT_DER_MAX`: no sizing rationale exists next to `sdrv.cert_buf` today. Task 1 derives it from `p256cert.c` (tbs[512], sv[96], body[640]) and writes the rationale beside the `#define` in `p256cert.h`; `sdrv.h` and `certcache.h` include `p256cert.h`. `certcache.h` is public: keep the array size behind the existing internal name and say in the brief why an unprefixed macro appears there, or move the constant to a `WIRED_`-prefixed public name if the header must expose it.
- `sdrv.h` trailing `/**<` comments may realign when `cert_buf` widens: prefer a preceding `/** */` block for that member (build-and-verify.md) and run the pinned `just fmt-check`.
- The startup log covers the self-signed path only; an external chain with an out-of-range key fails at CertificateVerify without that log, by design.
