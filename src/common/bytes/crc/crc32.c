#include "common/bytes/crc/crc32.h"

/* Reflected CRCs four bits at a time: entry i is the remainder of the
 * nibble i, so 64 bytes of table serve one polynomial. */

/* 0x04C11DB7 reflected = 0xEDB88320 */
static const u32 crc32_ieee_nib[16] = {
    0x00000000, 0x1db71064, 0x3b6e20c8, 0x26d930ac, 0x76dc4190, 0x6b6b51f4,
    0x4db26158, 0x5005713c, 0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c,
    0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c};

/* 0x1EDC6F41 reflected = 0x82F63B78 */
static const u32 crc32c_nib[16] = {
    0x00000000, 0x105ec76f, 0x20bd8ede, 0x30e349b1, 0x417b1dbc, 0x5125dad3,
    0x61c69362, 0x7198540d, 0x82f63b78, 0x92a8fc17, 0xa24bb5a6, 0xb21572c9,
    0xc38d26c4, 0xd3d3e1ab, 0xe330a81a, 0xf36e6f75};

static u32 crc32_run(const u32 nib[16], u32 state, wired_span d) {
  u32 c = ~state;
  for (usz i = 0; i < d.n; i++) {
    c ^= d.p[i];
    c = (c >> 4) ^ nib[c & 15];
    c = (c >> 4) ^ nib[c & 15];
  }
  return ~c;
}

u32 crc32_ieee(wired_span d) { return crc32_run(crc32_ieee_nib, 0, d); }

u32 crc32c_sum(u32 state, wired_span d) {
  return crc32_run(crc32c_nib, state, d);
}
