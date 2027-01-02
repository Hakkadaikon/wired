#include "test.h"

/* Hardware AES-128-GCM (gcmx86) vs the scalar gcm path. Every sub-test is
 * gated on gcmx86_supported(): on a CPU without AES-NI/PCLMULQDQ this
 * whole file is a no-op pass. */

/* Deterministic byte stream (LCG, no libc rand). */
static u32 gcmx86_rng;

static u8 gcmx86_rand(void) {
  gcmx86_rng = gcmx86_rng * 1664525u + 1013904223u;
  return (u8)(gcmx86_rng >> 24);
}

static void gcmx86_fill(u8* p, usz n) {
  for (usz i = 0; i < n; i++) {
    p[i] = gcmx86_rand();
  }
}

/* Parse hex of arbitrary even length into out; returns byte count. */
static usz gcmx86_unhex(const char* hex, u8* out) {
  usz i = 0;
  while (hex[i * 2] != 0) {
    u8 hi = hex[i * 2], lo = hex[i * 2 + 1];
    out[i] = (u8)(((hi <= '9' ? hi - '0' : hi - 'a' + 10) << 4) |
                  (lo <= '9' ? lo - '0' : lo - 'a' + 10));
    i++;
  }
  return i;
}

static void test_gcmx86_align(void) {
  static gcmx86 x;
  CHECK((usz)&x % 16 == 0);
}

/* NIST SP 800-38D test case 4 (AES-128-GCM, 60-byte pt, 20-byte AAD) — the
 * same official vector the scalar gcm_test pins. */
static void test_gcmx86_nist(void) {
  u8     key[16], iv[16], pt[64], aad[32], want_ct[64], want_tag[16];
  u8     out[64 + 16], dec[64];
  gcmx86 x;
  gcmx86_unhex("feffe9928665731c6d6a8f9467308308", key);
  gcmx86_unhex("cafebabefacedbaddecaf888", iv);
  usz pl = gcmx86_unhex(
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d"
      "8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657"
      "ba637b39",
      pt);
  usz al = gcmx86_unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2", aad);
  gcmx86_unhex(
      "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
      "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
      want_ct);
  gcmx86_unhex("5bc94fbc3221a5db94fae95ae7121a47", want_tag);

  gcmx86_init(&x, key);
  CHECK(
      gcmx86_seal(&x, iv, wired_span_of(aad, al), wired_span_of(pt, pl), out) ==
      pl + 16);
  for (usz i = 0; i < pl; i++) {
    CHECK(out[i] == want_ct[i]);
  }
  for (usz i = 0; i < 16; i++) {
    CHECK(out[pl + i] == want_tag[i]);
  }
  CHECK(
      gcmx86_open(
          &x, iv, wired_span_of(aad, al), wired_span_of(out, pl + 16), dec) ==
      pl);
  for (usz i = 0; i < pl; i++) {
    CHECK(dec[i] == pt[i]);
  }
}

/* Scalar gcm_open (gcmx86_cached pinned to 1 by the caller) on the scalar
 * seal ct: round-trip, then a flipped tag bit is rejected with dec untouched
 * (NIST SP 800-38D 7.2 step 8). Restores ct. */
static void gcmx86_scalar_open(const gcm_ctx* g, u8* ct, const u8* pt, usz n) {
  u8 dec[2048];
  CHECK(gcm_open(g, wired_span_of(ct, n + 16), dec) == 1);
  for (usz i = 0; i < n; i++) {
    CHECK(dec[i] == pt[i]);
    dec[i] = 0xCC;
  }
  ct[n] ^= 1;
  CHECK(gcm_open(g, wired_span_of(ct, n + 16), dec) == 0);
  ct[n] ^= 1;
  for (usz i = 0; i < n; i++) {
    CHECK(dec[i] == 0xCC);
  }
}

/* One differential case: scalar seal == x86 seal byte-for-byte,
 * open(seal(x)) == x, corrupted tag rejected without touching out. */
static void gcmx86_diff_one(usz n, usz an) {
  u8     key[16], nonce[12], aad[32];
  u8     pt[2048], want[2048 + 16], got[2048 + 16], dec[2048];
  aes128 a;
  gcmx86 x;
  gcmx86_fill(key, 16);
  gcmx86_fill(nonce, 12);
  gcmx86_fill(aad, an);
  gcmx86_fill(pt, n);

  aes128_init(&a, key);
  gcm_ctx g     = {&a, nonce, {aad, an}};
  gcmx86_cached = 1; /* the oracle must be the scalar path, not gcmx86 */
  CHECK(gcm_seal(&g, wired_span_of(pt, n), want) == n + 16);
  gcmx86_scalar_open(&g, want, pt, n);
  gcmx86_cached = 0;

  gcmx86_init(&x, key);
  CHECK(
      gcmx86_seal(
          &x, nonce, wired_span_of(aad, an), wired_span_of(pt, n), got) ==
      n + 16);
  for (usz i = 0; i < n + 16; i++) {
    CHECK(got[i] == want[i]);
  }

  for (usz i = 0; i < n; i++) {
    dec[i] = 0xCC;
  }
  CHECK(
      gcmx86_open(
          &x, nonce, wired_span_of(aad, an), wired_span_of(got, n + 16), dec) ==
      n);
  for (usz i = 0; i < n; i++) {
    CHECK(dec[i] == pt[i]);
  }

  /* flip one tag bit: must reject and leave the output untouched */
  for (usz i = 0; i < n; i++) {
    dec[i] = 0xCC;
  }
  got[n] ^= 1;
  CHECK(
      gcmx86_open(
          &x, nonce, wired_span_of(aad, an), wired_span_of(got, n + 16), dec) ==
      0);
  for (usz i = 0; i < n; i++) {
    CHECK(dec[i] == 0xCC);
  }
}

/* Lengths cover empty, sub-block, exact block, block+1, the 4-block
 * and 8-block (128-byte) groups on both sides (48/63/64/65, 127/128/129),
 * the QUIC packet sizes, and the largest test buffer. The AAD lengths move
 * where the ciphertext's first block lands inside a GHASH fold
 * (0, 1 and 2 AAD blocks, whole and padded). */
static void test_gcmx86_diff(void) {
  static const usz lens[] = {0,  1,   15,  16,  17,  47,   48,   49,   63,  64,
                             65, 127, 128, 129, 255, 1129, 1200, 1400, 2048};
  static const usz aads[] = {0, 13, 16, 20, 32};
  gcmx86_rng              = 0x77697265; /* deterministic across runs */
  for (usz i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
    for (usz j = 0; j < sizeof(aads) / sizeof(aads[0]); j++) {
      gcmx86_diff_one(lens[i], aads[j]);
    }
  }
}

/* Every length up to three runs of eight blocks, against the scalar path: each
 * way the AAD, the ciphertext and the length block can share a fold. */
static void test_gcmx86_diff_sweep(void) {
  static const usz aads[] = {0, 1, 15, 17, 31};
  gcmx86_rng              = 0x73776570;
  for (usz n = 0; n <= 400; n++) {
    gcmx86_diff_one(n, aads[n % 5]);
  }
}

/* SP 800-38D 6.5: the counter's low 32 bits wrap modulo 2^32 and never
 * carry into the IV part. A 96-bit nonce starts them at 1, so the wrap is
 * reached here by handing gcmx86_ctr a first block one short of it; the
 * keystream is checked block by block against scalar AES. */
static void test_gcmx86_ctr_wraps(void) {
  u8     key[16], j[16], in[300], out[300], blk[16], ks[16];
  aes128 a;
  gcmx86 x;
  gcmx86_rng = 0x77726170;
  gcmx86_fill(key, 16);
  gcmx86_fill(j, 12);
  gcmx86_fill(in, sizeof in);
  be_put_be32(j + 12, 0xffffffffu);
  aes128_init(&a, key);
  gcmx86_init(&x, key);
  gcmx86_ctr(&x, j, wired_span_of(in, sizeof in), out);
  for (usz i = 0; i < sizeof in; i++) {
    if (i % 16 == 0) {
      bytes_memcpy(blk, j, 12);
      be_put_be32(blk + 12, 0xffffffffu + (u32)(i / 16));
      aes128_encrypt(&a, blk, ks);
    }
    CHECK(out[i] == (u8)(in[i] ^ ks[i % 16]));
  }
  CHECK(be_get_be32(j + 12) == 0xffffffffu); /* it is left alone */
}

/* hp[i] is H^(i+1) times x, which a product's reduction takes off again
 * (SP 800-38D 6.3): a block folded with it must equal i + 1 single
 * multiplications by H in the bit-serial code. */
static void test_gcmx86_h_powers(void) {
  u8     key[16]  = {1, 2, 3}, blk[16], want[16], got[16], h[16];
  u8     zero[16] = {0};
  aes128 a;
  gcmx86 x;
  gcmx86_rng = 0x706f7773;
  gcmx86_fill(blk, 16);
  aes128_init(&a, key);
  aes128_encrypt(&a, zero, h);
  gcmx86_init(&x, key);
  bytes_memcpy(want, blk, 16);
  for (usz i = 0; i < 8; i++) {
    gcmx86_acc acc = {{0}, {0}, {0}};
    gcmx86_acc_mul(&acc, gcmx86_load_rev(blk, 16), &x, i);
    gcmx86_store(got, gcmx86_rev(gcmx86_acc_reduce(&acc)));
    gcm_ghash_block(h, want, zero);
    CHECK(bytes_span_eq(wired_span_of(got, 16), wired_span_of(want, 16)));
  }
}

/* A packet is protected where it lies (srtp_protect, tlsrec): the same
 * octets as from another buffer, for each way the runs can end. */
static void test_gcmx86_in_place(void) {
  u8     key[16], nonce[12], aad[12], pt[700], far[716], near[716];
  gcmx86 x;
  gcmx86_rng = 0x696e706c;
  gcmx86_fill(key, 16);
  gcmx86_fill(nonce, 12);
  gcmx86_fill(aad, 12);
  gcmx86_fill(pt, sizeof pt);
  gcmx86_init(&x, key);
  for (usz n = 1; n <= sizeof pt; n += 13) {
    wired_span ad = wired_span_of(aad, 12);
    bytes_memcpy(near, pt, n);
    gcmx86_seal(&x, nonce, ad, wired_span_of(pt, n), far);
    gcmx86_seal(&x, nonce, ad, wired_span_of(near, n), near);
    CHECK(
        bytes_span_eq(wired_span_of(near, n + 16), wired_span_of(far, n + 16)));
    CHECK(gcmx86_open(&x, nonce, ad, wired_span_of(near, n + 16), near) == n);
    CHECK(bytes_span_eq(wired_span_of(near, n), wired_span_of(pt, n)));
  }
}

/* A ciphertext shorter than the tag is rejected before any tag math. */
static void test_gcmx86_short(void) {
  u8     key[16] = {0}, iv[12] = {0}, ct[15] = {0}, dec[16];
  gcmx86 x;
  gcmx86_init(&x, key);
  CHECK(
      gcmx86_open(&x, iv, wired_span_of(ct, 0), wired_span_of(ct, 15), dec) ==
      0);
}

void test_gcmx86(void) {
  if (!gcmx86_supported()) {
    return; /* no AES-NI: nothing to run */
  }
  test_gcmx86_align();
  test_gcmx86_nist();
  test_gcmx86_diff();
  test_gcmx86_diff_sweep();
  test_gcmx86_ctr_wraps();
  test_gcmx86_h_powers();
  test_gcmx86_in_place();
  test_gcmx86_short();
}
