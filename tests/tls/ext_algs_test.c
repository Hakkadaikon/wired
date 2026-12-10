#include "test.h"

static void test_ext_groups_golden(void) {
  u8  buf[16];
  usz w = tls_ext_supported_groups(buf, sizeof(buf));
  /* wire: type 0x000a, ext_data 0x0004, list 0x0002, x25519 0x001d */
  CHECK(w == 8);
  CHECK(buf[0] == 0x00 && buf[1] == 0x0a);
  CHECK(buf[2] == 0x00 && buf[3] == 0x04);
  CHECK(buf[4] == 0x00 && buf[5] == 0x02);
  CHECK(buf[6] == 0x00 && buf[7] == 0x1d);
}

static void test_ext_sig_algs_golden(void) {
  u8  buf[16];
  usz w = tls_ext_sig_algs(buf, sizeof(buf));
  /* wire: type 0x000d, ext_data 0x0008, list 0x0006, then three schemes */
  CHECK(w == 12);
  CHECK(buf[0] == 0x00 && buf[1] == 0x0d);
  CHECK(buf[2] == 0x00 && buf[3] == 0x08);
  CHECK(buf[4] == 0x00 && buf[5] == 0x06);
  CHECK(buf[6] == 0x04 && buf[7] == 0x03);   /* ecdsa_secp256r1_sha256 */
  CHECK(buf[8] == 0x08 && buf[9] == 0x04);   /* rsa_pss_rsae_sha256 */
  CHECK(buf[10] == 0x08 && buf[11] == 0x07); /* ed25519 */
}

static void test_ext_algs_encode_guard(void) {
  u8 g[7];
  u8 s[11];
  CHECK(tls_ext_supported_groups(g, sizeof(g)) == 0);
  CHECK(tls_ext_sig_algs(s, sizeof(s)) == 0);
  /* RFC 9846 4.3.3: fewer than type(2) len(2) list_len(2) is no list */
  CHECK(tls_ext_sig_algs_has(s, 5, 0x0403) == 0);
}

/* RFC 9846 4.3.8: the first group of supported_groups this SDK implements,
 * in the client's order; 0 when none is, or the list is malformed. */
static void test_ext_groups_pick(void) {
  static const u8 g[][10] = {
      {0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x1d},
      {0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x18, 0x00, 0x1d},
      {0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x18, 0x00, 0x19},
      {0x00, 0x0a, 0x00, 0x06, 0x00, 0x05, 0x00, 0x17, 0x00, 0x1d},
      {0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x11, 0xec, 0x00, 0x1d},
  };
  static const u16 want[] = {0x0017, 0x001d, 0, 0, 0x001d};
  /* an odd list length (3) that the extension length still accounts for */
  static const u8 odd[9] = {0x00, 0x0a, 0x00, 0x05, 0x00,
                            0x03, 0x00, 0x17, 0x00};
  for (usz i = 0; i < sizeof want / sizeof want[0]; i++) {
    CHECK(tls_ext_groups_pick(g[i], sizeof g[i]) == want[i]);
  }
  CHECK(tls_ext_groups_pick(odd, sizeof odd) == 0);
}

void test_ext_algs(void) {
  test_ext_groups_pick();
  test_ext_groups_golden();
  test_ext_sig_algs_golden();
  test_ext_algs_encode_guard();
}
