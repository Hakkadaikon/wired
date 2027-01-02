#include "common/bytes/crc/crc32.h"

#include "test.h"

/* CRC-32 and CRC32c against their published check values and the iSCSI
 * examples (RFC 3720 B.4); CRC-32 also matches Python's zlib.crc32. */

static wired_span crct_cstr(const char* s, usz n) {
  return wired_span_of((const u8*)s, n);
}

/* RFC 1952 8 / RFC 8489 14.7 */
static void test_crc32_ieee_known_values(void) {
  u8 up[32];
  for (usz i = 0; i < sizeof up; i++) {
    up[i] = (u8)i;
  }
  CHECK(crc32_ieee(wired_span_of(0, 0)) == 0);
  CHECK(crc32_ieee(crct_cstr("a", 1)) == 0xe8b7be43);
  CHECK(crc32_ieee(crct_cstr("123456789", 9)) == 0xcbf43926);
  CHECK(crc32_ieee(wired_span_of(up, sizeof up)) == 0x91267e8a);
}

static u32 crct_c32(u8 first, u8 step) {
  u8 b[32];
  for (usz i = 0; i < sizeof b; i++) {
    b[i] = (u8)(first + i * step);
  }
  return crc32c_sum(0, wired_span_of(b, sizeof b));
}

/* RFC 9260 Appendix A; 32 zeros, 32 ones, counting up, counting down. */
static void test_crc32c_known_values(void) {
  CHECK(crc32c_sum(0, wired_span_of(0, 0)) == 0);
  CHECK(crc32c_sum(0, crct_cstr("123456789", 9)) == 0xe3069283);
  CHECK(crct_c32(0, 0) == 0x8a9136aa);
  CHECK(crct_c32(0xff, 0) == 0x62a8ab43);
  CHECK(crct_c32(0, 1) == 0x46dd794e);
  CHECK(crct_c32(31, 0xff) == 0x113fdb5c);
}

/* Cutting the input anywhere does not change the sum. */
static void test_crc32c_streams(void) {
  const char* m = "123456789";
  for (usz cut = 0; cut <= 9; cut++) {
    u32 s = crc32c_sum(0, crct_cstr(m, cut));
    CHECK(crc32c_sum(s, crct_cstr(m + cut, 9 - cut)) == 0xe3069283);
  }
}

void test_crc32(void) {
  test_crc32_ieee_known_values();
  test_crc32c_known_values();
  test_crc32c_streams();
}
