#include "crypto/symmetric/hash/hash/sha1.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* FIPS 180-4 6.1. Every name carries sha1_: the unity build already
 * holds sha256.c's K/H0/ROR/CH/MAJ. */

static u32 sha1_rotl(u32 x, u32 n) { return (x << n) | (x >> (32 - n)); }

/* FIPS 180-4 4.1.1: f_t for t in 0-19, 20-39, 40-59, 60-79. */
static u32 sha1_ch(u32 x, u32 y, u32 z) { return (x & y) ^ (~x & z); }
static u32 sha1_parity(u32 x, u32 y, u32 z) { return x ^ y ^ z; }
static u32 sha1_maj(u32 x, u32 y, u32 z) { return (x & y) ^ (x & z) ^ (y & z); }

static u32 (*const sha1_f[4])(u32, u32, u32) = {
    sha1_ch, sha1_parity, sha1_maj, sha1_parity};

/* FIPS 180-4 4.2.1 */
static const u32 sha1_k[4] = {0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6};

/* FIPS 180-4 6.1.2 step 1: the message schedule. */
static void sha1_schedule(const u8* p, u32 w[80]) {
  for (usz t = 0; t < 16; t++) {
    w[t] = be_get_be32(p + 4 * t);
  }
  for (usz t = 16; t < 80; t++) {
    w[t] = sha1_rotl(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);
  }
}

/* FIPS 180-4 6.1.2 step 3: the 80 rounds over a..e = v[0..4]. */
static void sha1_rounds(u32 v[5], const u32 w[80]) {
  for (usz t = 0; t < 80; t++) {
    u32 tmp = sha1_rotl(v[0], 5) + sha1_f[t / 20](v[1], v[2], v[3]) + v[4] +
              sha1_k[t / 20] + w[t];
    v[4]    = v[3];
    v[3]    = v[2];
    v[2]    = sha1_rotl(v[1], 30);
    v[1]    = v[0];
    v[0]    = tmp;
  }
}

/* FIPS 180-4 6.1.2 steps 1-4 for one 64-byte block. */
static void sha1_block(u32 h[5], const u8* p) {
  u32 w[80], v[5];
  sha1_schedule(p, w);
  for (usz i = 0; i < 5; i++) {
    v[i] = h[i];
  }
  sha1_rounds(v, w);
  for (usz i = 0; i < 5; i++) {
    h[i] += v[i];
  }
}

/* FIPS 180-4 5.1.1: the last rem (< 64) bytes, 0x80, zeros and the
 * 64-bit bit length, in one block or two. */
static void sha1_tail(u32 h[5], const u8* p, usz rem, usz n) {
  u8  buf[128] = {0};
  usz len      = 64 + 64 * (usz)(rem >= 56);
  bytes_memcpy(buf, p, rem);
  buf[rem] = 0x80;
  be_put_be64(buf + len - 8, (u64)n * 8);
  for (usz off = 0; off < len; off += 64) {
    sha1_block(h, buf + off);
  }
}

void sha1_digest(const u8* data, usz n, u8 out[SHA1_DIGEST]) {
  u32 h[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
  usz off  = 0;
  for (; n - off >= 64; off += 64) {
    sha1_block(h, data + off);
  }
  sha1_tail(h, data + off, n - off, n);
  for (usz i = 0; i < 5; i++) {
    be_put_be32(out + 4 * i, h[i]);
  }
}
