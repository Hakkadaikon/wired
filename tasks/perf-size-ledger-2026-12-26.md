closed (2026-12-26), successor: なし
# Size and speed ledger (2026-12-26)

The single entry point for this round. Base: main `9c8b2e1`.
Legend: `[ ]` not started, `[~]` partly done (what is left is on the line), `[x]` done with evidence.

Constraint from the request: size work must not change readability or speed.
Speed work may change code, but not behaviour.

## Measurements

Size (chat server `examples/moqt_chat/server/wired_server`, clean builds, nix clang 22.1.8,
stripped bytes; base 1,143,408):

| variant | stripped | change | verdict |
|---|---|---|---|
| `-ffunction-sections -fdata-sections` + link `--gc-sections` | 1,086,064 | -57,344 (-5.0%) | adopt (Z1) |
| the above + lld `--icf=all` | 1,075,752 | -67,656 (-5.9%) | rejected: needs lld in the flake for 10 KB more |
| ThinLTO / full LTO | 1,409,928 / 1,277,456 | +23% / +12% | rejected: grows |
| `-Os` / `-Oz` (+gc) | 819,824 / 762,480 | -28% / -33% | rejected: changes speed |
| X.509 stringprep tables split BMP/astral | about -24 KB (estimate) | | rejected: two lookups instead of one |
| `p256fixed_table` (60 KB) | | | kept: it is a speed table |

Speed (hosted harnesses, median of 3, Cascade Lake 2.1 GHz):

| item | measured | verdict |
|---|---|---|
| QUIC 1-RTT AEAD + header protection | per-packet key expansion costs 2.4-3.6x, but the server's 1-RTT path already uses the cached `xkeys` (`srvloop/send.c:90`, `recv_onertt.c:37`); only a few Handshake packets per connection take the uncached path | no action |
| P-256 field multiply `p256_fp_mul_p` | 160 ns, of which the Solinas reduction is 140 ns and the 4x4 product 2 ns. ECDSA sign = 976 multiplies (169 us), ECDH = 6,420 (955 us). In a callgrind run of startup and joins, P-256 field code was 84% of all instructions | adopt (P1) |
| QMux: one read per TLS record instead of two | saves about 63 us of CPU per second of call | rejected: about 0.2% of the server's in-call CPU, for a more complex read path |
| Scans over the 20 connection slots per loop step | about 50 ns per step | no action |
| BIP-340 verify per join | 276 us, secp256k1 already uses Montgomery multiplication | no action |
| Server CPU during a 2-person camera call (s22) | 3-4% of one core (30-40 ms/s), from /proc sampling | context |

The in-call CPU could not be broken down: `perf` is not allowed on this machine
(perf_event_paranoid=4), and under valgrind the joins time out.

## Work, in order

- [x] Z1. Link the freestanding binaries with section garbage collection:
  `-ffunction-sections -fdata-sections` in the freestanding compile flags,
  `-Wl,--gc-sections` on the example link. Expected -57 KB on the chat server, no speed change.
  Evidence (stripped bytes, base -> after): chat 1,143,408 -> 1,086,064; moqt_interop
  1,073,776 -> 1,016,432; webtransport_interop 819,816 -> 762,472; word_list 832,112 -> 770,672;
  word_list_debug 1,139,312 -> 774,768. `just guide-verify` ok, `just sh-check` ok, e2e s1 and
  s38 PASS (s37 skips without moq-go). Speed: AES-GCM bench equal within noise with and without the flags.
- [x] P1. Faster P-256 Solinas reduction (`fp_reduce_p256` in
  `src/crypto/asymmetric/ecc/p256/p256_field_p256.c`): same interface, constant time,
  word-level signed accumulation instead of building nine reduced terms.
  Target: reduction well under 140 ns; ECDSA sign and ECDH faster in proportion.
  Evidence (hosted bench, median of 3, identical outputs): `p256_fp_mul_p` 0.144 -> 0.037 us,
  ECDSA sign 186 -> 72 us, ECDH 926 -> 303 us. Tests: edge-operand cross and 0/all-ones word
  pattern differential tests against the generic reducer (both pass on the old code; dropping a
  carry fold fails the pattern test). Gates: test, ninja, ccn, lint, fmt-check, halstead-check,
  ct-check, fuzz-smoke. Two reviews approved (the second after removing `>>` on negative values).
  e2e: s1 and s38 PASS (Chrome verifies the server's ECDSA signature), s29 PASS 4/4 (chain
  verification of openssl-made P-256 certificates) after fixing a race in the s29 test itself.

## Looked at after P1, not adopted

- P-256 variable-base scalar multiply (ECDH 303 us after P1): now about 6,420 field multiplies of
  37 ns; going further needs a windowed ladder with constant-time table lookups. Not adopted:
  browsers negotiate X25519 (70 us), so the server rarely runs P-256 ECDH; ECDSA verify runs only
  for NIP-05 chains and client certificates.
- BIP-340 verify per join (276 us): secp256k1 already uses a CIOS Montgomery multiply with
  128-bit products; the cost is the number of multiplies (no windowing). Not adopted for the same
  reason: once per join, against an in-call server load of 30-40 ms/s.

All items are closed: Z1 and P1 done, the rest measured and rejected with the reason above.
