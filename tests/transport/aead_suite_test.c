#include "test.h"

static void test_aead_suite_nonce(void);

/* RFC 10069 2.4, Figure 3: the IV XOR the path ID (32 bits), two zero bits
 * and the packet number (62 bits). Path 0 leaves RFC 9001's nonce. */
static void test_aead_suite_mp_nonce(void) {
  static const u8 iv[12]    = {0x6b, 0x26, 0x11, 0x4b, 0x9c, 0xba,
                               0x2b, 0x63, 0xa9, 0xe8, 0xdd, 0x4f};
  static const u8 path3[12] = {0x6b, 0x26, 0x11, 0x48, 0x9c, 0xba,
                               0x2b, 0x63, 0xa9, 0xe8, 0x09, 0x7e};
  static const u8 last[12]  = {0x94, 0xd9, 0xee, 0xb4, 0x9c, 0xba,
                               0x2b, 0x63, 0xa9, 0xe8, 0xdd, 0x4f};
  u8              n[12], want[12];
  suite_nonce(iv, 3, 54321, n);
  CHECK(ct_diffn(n, path3, 12) == 0);
  suite_nonce(iv, 0xffffffff, 0, n);
  CHECK(ct_diffn(n, last, 12) == 0);
  suite_nonce(iv, 0, 54321, n);
  protect_nonce(iv, 54321, want);
  CHECK(ct_diffn(n, want, 12) == 0);
}

/* RFC 10069 2.1: a suite with a nonce shorter than 12 bytes cannot be used
 * with multipath. Every suite the server can select uses all 12: each IV byte
 * changes what it seals. */
static void test_aead_suite_mp_iv12(void) {
  static const u8 key[32], pt[4];
  int             suites = 0;
  CHECK(sizeof((initial_keys*)0)->iv == 12);
  for (u32 s = 0; s <= 0xffff; s++) {
    u8 iv[12] = {0}, base[20], ct[20];
    if (!cipher_supported((u16)s)) {
      continue;
    }
    aead_suite_op op = {(u16)s, key, iv, 0, wired_span_of(pt, 1), 0, 0};
    suites++;
    CHECK(aead_suite_seal(&op, wired_span_of(pt, 4), base) == 20);
    for (usz i = 0; i < 12; i++) {
      iv[i] = 1;
      CHECK(aead_suite_seal(&op, wired_span_of(pt, 4), ct) == 20);
      CHECK(ct_diffn(ct, base, 20) != 0);
      iv[i] = 0;
    }
  }
  CHECK(suites == 3);
}

void test_aead_suite(void) {
  test_aead_suite_mp_nonce();
  test_aead_suite_mp_iv12();
  u8 key[32], iv[12], aad[7], pt[20], ct[40], out[20];
  for (usz i = 0; i < 32; i++) {
    key[i] = (u8)(0x40 + i);
  }
  for (usz i = 0; i < 12; i++) {
    iv[i] = (u8)(0x10 + i);
  }
  for (usz i = 0; i < 7; i++) {
    aad[i] = (u8)(0xa0 + i);
  }
  for (usz i = 0; i < 20; i++) {
    pt[i] = (u8)i;
  }

  /* RFC 9001 5.3 AES suite: matches the fixed GCM pipeline directly. */
  aead_suite_op aes = {TLS_AES_128_GCM_SHA256, key, iv, 2,
                       wired_span_of(aad, 7),  0,   0};
  usz           n   = aead_suite_seal(&aes, wired_span_of(pt, 20), ct);
  CHECK(n == 20 + 16);
  aes128 a;
  aes128_init(&a, key);
  u8 nonce[12], want[36]; /* ciphertext || tag */
  for (usz i = 0; i < 12; i++) {
    nonce[i] = iv[i];
  }
  nonce[11] ^= 2;
  gcm_ctx g = {&a, nonce, {aad, 7}};
  gcm_seal(&g, wired_span_of(pt, 20), want);
  for (usz i = 0; i < 36; i++) {
    CHECK(ct[i] == want[i]);
  }

  /* AES seal -> open round-trips. */
  CHECK(aead_suite_open(&aes, wired_span_of(ct, 20), out) == 20);
  for (usz i = 0; i < 20; i++) {
    CHECK(out[i] == pt[i]);
  }

  /* RFC 9001 5.3 AES-256 suite (0x1302): matches AES-256-GCM directly and
   * round-trips. */
  {
    aead_suite_op a256 = {TLS_AES_256_GCM_SHA384, key, iv, 2,
                          wired_span_of(aad, 7),  0,   0};
    aes256        k256;
    aes256_init(&k256, key);
    gcm256_ctx g256 = {&k256, nonce, {aad, 7}};
    gcm256_seal(&g256, wired_span_of(pt, 20), want);
    CHECK(aead_suite_seal(&a256, wired_span_of(pt, 20), ct) == 36);
    for (usz i = 0; i < 36; i++) {
      CHECK(ct[i] == want[i]);
    }
    CHECK(aead_suite_open(&a256, wired_span_of(ct, 20), out) == 20);
    for (usz i = 0; i < 20; i++) {
      CHECK(out[i] == pt[i]);
    }
    /* RFC 5116 2.2: a tampered AES-256-GCM tag fails authentication. */
    ct[20] ^= 0xff;
    CHECK(aead_suite_open(&a256, wired_span_of(ct, 20), out) == 0);
  }

  /* Every suite aead_suite_seal accepts also has an RFC 9001 5.4 header
   * protection mask, so the packet sealers need no HP failure path. */
  {
    static const u16 suites[] = {
        TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
        TLS_CHACHA20_POLY1305_SHA256};
    u8 mask[5];
    for (usz i = 0; i < 3; i++) {
      aead_suite_op op = {suites[i], key, iv, 2, wired_span_of(aad, 7), 0, 0};
      CHECK(aead_suite_seal(&op, wired_span_of(pt, 20), ct) == 36);
      CHECK(hp_suite_mask(suites[i], key, pt, mask) == 1);
    }
  }

  /* RFC 9001 5.3 ChaCha suite: seal -> open round-trips. */
  aead_suite_op cha = {TLS_CHACHA20_POLY1305_SHA256, key, iv, 5,
                       wired_span_of(aad, 7),        0,   0};
  n                 = aead_suite_seal(&cha, wired_span_of(pt, 20), ct);
  CHECK(n == 20 + 16);
  CHECK(aead_suite_open(&cha, wired_span_of(ct, 20), out) == 20);
  for (usz i = 0; i < 20; i++) {
    CHECK(out[i] == pt[i]);
  }

  /* Tampered tag fails authentication. */
  ct[20] ^= 0xff;
  CHECK(aead_suite_open(&cha, wired_span_of(ct, 20), out) == 0);

  /* Unknown suite seals/opens nothing. */
  aead_suite_op bad = {0x0000, key, iv, 2, wired_span_of(aad, 7), 0, 0};
  CHECK(aead_suite_seal(&bad, wired_span_of(pt, 20), ct) == 0);
  CHECK(aead_suite_open(&bad, wired_span_of(ct, 20), out) == 0);

  test_aead_suite_nonce();
}

/* Pinning: RFC 9001 5.3 nonce = iv XOR pn. Two different packet numbers
 * under the same key/iv must derive two different nonces, so ciphertext for
 * the same plaintext differs and a ciphertext sealed under one pn does not
 * open under another (V-0764). */
static void test_aead_suite_nonce(void) {
  u8 key[32], iv[12], pt[16], ct1[32], ct2[32], out[16];
  for (usz i = 0; i < 32; i++) {
    key[i] = (u8)(0x20 + i);
  }
  for (usz i = 0; i < 12; i++) {
    iv[i] = (u8)(0x03 + i);
  }
  for (usz i = 0; i < 16; i++) {
    pt[i] = (u8)(0x55 + i);
  }

  aead_suite_op op1 = {TLS_AES_128_GCM_SHA256,           key, iv, 1,
                       wired_span_of((const u8*)"h", 1), 0,   0};
  aead_suite_op op2 = {TLS_AES_128_GCM_SHA256,           key, iv, 2,
                       wired_span_of((const u8*)"h", 1), 0,   0};

  CHECK(aead_suite_seal(&op1, wired_span_of(pt, 16), ct1) == 32);
  CHECK(aead_suite_seal(&op2, wired_span_of(pt, 16), ct2) == 32);

  int differ = 0;
  for (usz i = 0; i < 32; i++) {
    differ |= (ct1[i] != ct2[i]);
  }
  CHECK(differ);

  /* ciphertext sealed under pn=1 must not open under pn=2's nonce. */
  CHECK(aead_suite_open(&op2, wired_span_of(ct1, 16), out) == 0);
}
