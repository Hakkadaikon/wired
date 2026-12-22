#include "test.h"

/* Parse hex of arbitrary even length into out; returns byte count. */
static usz unhex(const char* hex, u8* out) {
  usz i = 0;
  while (hex[i * 2] != 0) {
    u8 hi = hex[i * 2], lo = hex[i * 2 + 1];
    out[i] = (u8)(((hi <= '9' ? hi - '0' : hi - 'a' + 10) << 4) |
                  (lo <= '9' ? lo - '0' : lo - 'a' + 10));
    i++;
  }
  return i;
}

/* NIST SP 800-38D test case 4 (AES-128-GCM with AAD). */
static void test_gcm_nist(void) {
  u8     key[16], iv[12], pt[64], aad[32], want_ct[64], want_tag[16];
  u8     ct[64 + 16]; /* ciphertext || tag */
  aes128 a;
  u8     ivbuf[16];
  unhex("feffe9928665731c6d6a8f9467308308", key);
  unhex("cafebabefacedbaddecaf888", ivbuf);
  for (usz i = 0; i < 12; i++) {
    iv[i] = ivbuf[i];
  }
  usz pl = unhex(
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d"
      "8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657"
      "ba637b39",
      pt);
  usz al = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2", aad);
  unhex(
      "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
      "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
      want_ct);
  unhex("5bc94fbc3221a5db94fae95ae7121a47", want_tag);

  aes128_init(&a, key);
  gcm_ctx g = {&a, iv, {aad, al}};
  gcm_seal(&g, wired_span_of(pt, pl), ct);
  for (usz i = 0; i < pl; i++) {
    CHECK(ct[i] == want_ct[i]);
  }
  for (usz i = 0; i < 16; i++) {
    CHECK(ct[pl + i] == want_tag[i]);
  }
  /* the same vector through the precomputed key, on the AES-NI path
   * (when present) and on the software path forced by gcmx86_cached = 1 */
  static gcm_key k;
  for (int sw = 0; sw < 2; sw++) {
    gcmx86_cached = sw;
    gcm_key_init(&k, key);
    CHECK(
        gcm_key_seal(
            &k, iv, wired_span_of(aad, al), wired_span_of(pt, pl), ct) ==
        pl + 16);
    CHECK(bytes_span_eq(wired_span_of(ct, pl), wired_span_of(want_ct, pl)));
    CHECK(
        bytes_span_eq(wired_span_of(ct + pl, 16), wired_span_of(want_tag, 16)));
  }
  gcmx86_cached = 0; /* re-probe */
}

/* Round-trip plus tamper detection (prover: AUTH_FAIL leaves pt untouched). */
static void test_gcm_open(void) {
  u8     key[16] = {0}, iv[12] = {0};
  u8     pt[20], ct[36], dec[20]; /* ct = ciphertext || tag */
  aes128 a;
  for (usz i = 0; i < 20; i++) {
    pt[i]  = (u8)i;
    dec[i] = 0xCC;
  }
  aes128_init(&a, key);
  gcm_ctx g = {&a, iv, {(const u8*)"hdr", 3}};
  gcm_seal(&g, wired_span_of(pt, 20), ct);

  CHECK(gcm_open(&g, wired_span_of(ct, 36), dec) == 1);
  for (usz i = 0; i < 20; i++) {
    CHECK(dec[i] == pt[i]);
  }

  /* flip one tag bit: must reject and not overwrite dec */
  for (usz i = 0; i < 20; i++) {
    dec[i] = 0xCC;
  }
  u8 bad[36];
  for (usz i = 0; i < 36; i++) {
    bad[i] = ct[i];
  }
  bad[20] ^= 1;
  CHECK(gcm_open(&g, wired_span_of(bad, 36), dec) == 0);
  for (usz i = 0; i < 20; i++) {
    CHECK(dec[i] == 0xCC);
  }

  /* flip one AAD byte: must reject */
  gcm_ctx g2 = {&a, iv, {(const u8*)"HDR", 3}};
  CHECK(gcm_open(&g2, wired_span_of(ct, 36), dec) == 0);

  /* shorter than the tag: rejected before any tag math */
  CHECK(gcm_open(&g, wired_span_of(ct, 15), dec) == 0);
}

/* Deterministic byte stream (LCG, no libc rand) for the differential check
 * below. */
static u32 gcm_diff_rng;

static u8 gcm_diff_rand(void) {
  gcm_diff_rng = gcm_diff_rng * 1664525u + 1013904223u;
  return (u8)(gcm_diff_rng >> 24);
}

static void gcm_diff_fill(u8* p, usz n) {
  for (usz i = 0; i < n; i++) {
    p[i] = gcm_diff_rand();
  }
}

/* gcm_seal/open dispatch to AES-NI when available (gcm.c). This is the
 * scalar oracle side of that differential: it exercises whichever path
 * gcm_seal/open picks at runtime, for lengths spanning empty, sub-
 * block, exact block, multi-block and the 1129-byte QUIC hot case. On a host
 * without AES-NI this is exactly the scalar path already covered above, so
 * the check still runs (it is not gated on gcmx86_supported()). */
static void gcm_dispatch_one(usz n, usz an) {
  u8     key[16], nonce[12], aad[32];
  u8     pt[2048], ct[2048 + 16], dec[2048];
  aes128 a;
  gcm_diff_fill(key, 16);
  gcm_diff_fill(nonce, 12);
  gcm_diff_fill(aad, an);
  gcm_diff_fill(pt, n);
  aes128_init(&a, key);
  gcm_ctx g = {&a, nonce, {aad, an}};

  CHECK(gcm_seal(&g, wired_span_of(pt, n), ct) == n + 16);
  for (usz i = 0; i < n; i++) {
    dec[i] = 0xCC;
  }
  CHECK(gcm_open(&g, wired_span_of(ct, n + 16), dec) == 1);
  for (usz i = 0; i < n; i++) {
    CHECK(dec[i] == pt[i]);
  }

  /* flip one tag bit: must reject and leave dec untouched */
  for (usz i = 0; i < n; i++) {
    dec[i] = 0xCC;
  }
  ct[n] ^= 1;
  CHECK(gcm_open(&g, wired_span_of(ct, n + 16), dec) == 0);
  for (usz i = 0; i < n; i++) {
    CHECK(dec[i] == 0xCC);
  }
}

static void test_gcm_dispatch(void) {
  static const usz lens[] = {0, 1, 15, 16, 17, 64, 255, 1129, 2048};
  static const usz aads[] = {0, 13, 20};
  gcm_diff_rng            = 0x77697265;
  for (usz i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
    for (usz j = 0; j < sizeof(aads) / sizeof(aads[0]); j++) {
      gcm_dispatch_one(lens[i], aads[j]);
    }
  }
}

/* Pinning: gcm_open (scalar and, when available, gcmx86_open) must reject a
 * tampered tag via the constant-time ct_diff16 compare and never write
 * plaintext on rejection (V-0420/V-0769). */
static void test_gcm_tamper_rejects(void) {
  u8     key[16] = {0}, iv[12] = {0};
  u8     pt[20], ct[36], dec[20];
  aes128 a;
  for (usz i = 0; i < 20; i++) {
    pt[i]  = (u8)(i * 3);
    dec[i] = 0xAA;
  }
  aes128_init(&a, key);
  gcm_ctx g = {&a, iv, {(const u8*)"aad", 3}};
  gcm_seal(&g, wired_span_of(pt, 20), ct);

  ct[35] ^= 0x01; /* flip last tag byte */
  CHECK(gcm_open(&g, wired_span_of(ct, 36), dec) == 0);
  for (usz i = 0; i < 20; i++) {
    CHECK(dec[i] == 0xAA);
  }

  if (!gcmx86_supported()) {
    return;
  }
  gcmx86 x;
  u8     xct[36], xdec[20];
  gcmx86_init(&x, key);
  CHECK(
      gcmx86_seal(
          &x, iv, wired_span_of((const u8*)"aad", 3), wired_span_of(pt, 20),
          xct) == 36);
  for (usz i = 0; i < 20; i++) {
    xdec[i] = 0xAA;
  }
  xct[35] ^= 0x01;
  CHECK(
      gcmx86_open(
          &x, iv, wired_span_of((const u8*)"aad", 3), wired_span_of(xct, 36),
          xdec) == 0);
  for (usz i = 0; i < 20; i++) {
    CHECK(xdec[i] == 0xAA);
  }
}

/* SP 800-38D 7.2 step 1: an input shorter than the 16-octet tag is FAIL
 * for every length 0..15 (gcm_open and gcm256_open), with pt untouched;
 * exactly a tag (empty plaintext) is the boundary that still opens. */
static void test_gcm_open_short_ct_fails(void) {
  u8         key[32] = {0}, iv[12] = {0}, tag[16], tag256[16], pt[1] = {0xCC};
  aes128     a;
  aes256     a256;
  gcm_ctx    g    = {&a, iv, {(const u8*)"hdr", 3}};
  gcm256_ctx g256 = {&a256, iv, {(const u8*)"hdr", 3}};
  aes128_init(&a, key);
  aes256_init(&a256, key);
  CHECK(gcm_seal(&g, wired_span_of(pt, 0), tag) == GCM_TAG);
  CHECK(gcm256_seal(&g256, wired_span_of(pt, 0), tag256) == GCM_TAG);
  for (usz n = 0; n < GCM_TAG; n++) {
    CHECK(gcm_open(&g, wired_span_of(tag, n), pt) == 0);
    CHECK(gcm256_open(&g256, wired_span_of(tag256, n), pt) == 0);
  }
  CHECK(pt[0] == 0xCC);
  CHECK(gcm_open(&g, wired_span_of(tag, GCM_TAG), pt) == 1);
  CHECK(gcm256_open(&g256, wired_span_of(tag256, GCM_TAG), pt) == 1);
}

/* gcm_key seal/open against the per-call gcm_seal oracle, byte for byte;
 * an open writes pt only when the tag verifies (SP 800-38D 7.2). */
static u8 gk_pt[16384], gk_want[16384 + 16], gk_got[16384 + 16], gk_dec[16384];

static void gcm_key_tamper(
    const gcm_key* k, const u8* nonce, wired_span aad, usz n, usz at) {
  bytes_memset(gk_dec, 0xCC, n);
  gk_got[at] ^= 0x80;
  CHECK(
      gcm_key_open(k, nonce, aad, wired_span_of(gk_got, n + 16), gk_dec) == 0);
  gk_got[at] ^= 0x80;
  CHECK(n == 0 || (gk_dec[0] == 0xCC && gk_dec[n - 1] == 0xCC));
}

static void gcm_key_one(usz n, usz an) {
  u8             key[16], nonce[12], aad[32];
  aes128         a;
  static gcm_key k;
  gcm_diff_fill(key, 16);
  gcm_diff_fill(nonce, 12);
  gcm_diff_fill(aad, an);
  gcm_diff_fill(gk_pt, n);
  aes128_init(&a, key);
  gcm_key_init(&k, key);
  wired_span ad = wired_span_of(aad, an);
  CHECK(
      gcm_seal(&(gcm_ctx){&a, nonce, ad}, wired_span_of(gk_pt, n), gk_want) ==
      n + 16);
  CHECK(gcm_key_seal(&k, nonce, ad, wired_span_of(gk_pt, n), gk_got) == n + 16);
  CHECK(bytes_span_eq(
      wired_span_of(gk_got, n + 16), wired_span_of(gk_want, n + 16)));
  CHECK(
      gcm_key_open(&k, nonce, ad, wired_span_of(gk_got, n + 16), gk_dec) == 1);
  CHECK(bytes_span_eq(wired_span_of(gk_dec, n), wired_span_of(gk_pt, n)));
  gcm_key_tamper(&k, nonce, ad, n, n); /* tag byte */
  gcm_key_tamper(&k, nonce, ad, n, 0); /* first ct byte (tag when n == 0) */
  CHECK(gcm_key_open(&k, nonce, ad, wired_span_of(gk_got, 15), gk_dec) == 0);
}

/* Lengths straddle the 4- and 8-block CTR/GHASH groups (64/128 bytes,
 * 213 = 8 + 4 + 1 blocks + 5), the QUIC/TLS sizes and a full record. */
static void gcm_key_sweep(void) {
  static const usz lens[] = {0,   1,   15,  16,  17,  63,   64,   65,
                             127, 128, 129, 213, 255, 1200, 16384};
  static const usz aads[] = {0, 5, 13};
  for (usz i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
    for (usz j = 0; j < sizeof(aads) / sizeof(aads[0]); j++) {
      gcm_key_one(lens[i], aads[j]);
    }
  }
}

/* Both paths: AES-NI when present, and the software path forced through
 * gcmx86_cached = 1 (restored to 0, re-probed, after). */
static void test_gcm_key(void) {
  static gcm_key k;
  u8             key[16] = {0}, nonce[12] = {0}, ct[16 + 16], pt[16] = {0};
  gcm_diff_rng = 0x6b657931;
  gcm_key_sweep();
  gcmx86_cached = 1;
  gcm_key_sweep();
  gcm_key_init(&k, key); /* built without the hardware context */
  gcmx86_cached = 0;
  CHECK(
      gcm_key_seal(
          &k, nonce, wired_span_of(pt, 0), wired_span_of(pt, 16), ct) == 32);
  gcm_key_init(&k, key);
  gcmx86_cached = 1; /* built with it, called without: software path */
  CHECK(
      gcm_key_open(
          &k, nonce, wired_span_of(pt, 0), wired_span_of(ct, 32), pt) == 1);
  gcmx86_cached = 0;
}

void test_gcm(void) {
  test_gcm_key();
  test_gcm_open_short_ct_fails();
  test_gcm_nist();
  test_gcm_open();
  test_gcm_dispatch();
  test_gcm_tamper_rejects();
}
