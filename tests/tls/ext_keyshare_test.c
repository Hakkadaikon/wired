#include "common/bytes/util/be.h"
#include "test.h"

/* --- encode: x25519 (32-byte key) ---------------------------------------- */

static void test_ext_key_share_wire_x25519(void) {
  u8 pub[32], buf[96];
  for (usz i = 0; i < 32; i++) {
    pub[i] = (u8)(i + 1);
  }
  usz w = tls_ext_key_share(buf, sizeof(buf), GROUP_X25519, pub, 32);
  CHECK(w == 42);
  /* RFC 9846 4.3.8 header bytes */
  CHECK(buf[0] == 0x00 && buf[1] == 0x33); /* type */
  CHECK(buf[2] == 0x00 && buf[3] == 38);   /* ext_len */
  CHECK(buf[4] == 0x00 && buf[5] == 36);   /* shares_len */
  CHECK(buf[6] == 0x00 && buf[7] == 0x1d); /* x25519 */
  CHECK(buf[8] == 0x00 && buf[9] == 32);   /* key_exchange len */
  CHECK(buf[10] == 1 && buf[41] == 32);    /* key contents */
}

/* --- encode: secp256r1 (65-byte key) ------------------------------------- */

static void test_ext_key_share_wire_secp256r1(void) {
  u8 pub[65], buf[96];
  for (usz i = 0; i < 65; i++) {
    pub[i] = (u8)(i + 1);
  }
  usz w = tls_ext_key_share(buf, sizeof(buf), GROUP_SECP256R1, pub, 65);
  CHECK(w == 75); /* 4 (type+ext_len) + 2 (shares_len) + 4 (entry hdr) + 65 */
  CHECK(buf[0] == 0x00 && buf[1] == 0x33);
  CHECK(buf[2] == 0x00 && buf[3] == 71);   /* ext_len = 2 + 4 + 65 */
  CHECK(buf[4] == 0x00 && buf[5] == 69);   /* shares_len = 4 + 65 */
  CHECK(buf[6] == 0x00 && buf[7] == 0x17); /* secp256r1 */
  CHECK(buf[8] == 0x00 && buf[9] == 65);   /* key_exchange len */
  CHECK(buf[10] == 1 && buf[74] == 65);    /* key contents */
}

static void test_ext_key_share_cap_guard(void) {
  u8 pub[32] = {0}, buf[41];
  CHECK(tls_ext_key_share(buf, sizeof(buf), GROUP_X25519, pub, 32) == 0);
}

/* --- parse: single KeyShareEntry (ServerHello) --------------------------- */

static void test_ext_key_share_parse_x25519(void) {
  u8  pub[32], got[32], buf[96];
  u16 group = 0;
  usz got_len;
  for (usz i = 0; i < 32; i++) {
    pub[i] = (u8)(0xA0 + i);
  }
  tls_ext_key_share(buf, sizeof(buf), GROUP_X25519, pub, 32);
  /* parse the KeyShareEntry that begins at buf+6 (group/ke_len/key) */
  CHECK(tls_ext_key_share_parse(buf + 6, 36, &group, got, &got_len, 32) == 1);
  CHECK(group == GROUP_X25519 && got_len == 32);
  for (usz i = 0; i < 32; i++) {
    CHECK(got[i] == pub[i]);
  }
}

static void test_ext_key_share_parse_secp256r1(void) {
  u8  pub[65], got[65], buf[96];
  u16 group = 0;
  usz got_len;
  for (usz i = 0; i < 65; i++) {
    pub[i] = (u8)(0x30 + i);
  }
  tls_ext_key_share(buf, sizeof(buf), GROUP_SECP256R1, pub, 65);
  CHECK(tls_ext_key_share_parse(buf + 6, 69, &group, got, &got_len, 65) == 1);
  CHECK(group == GROUP_SECP256R1 && got_len == 65);
  for (usz i = 0; i < 65; i++) {
    CHECK(got[i] == pub[i]);
  }
}

static void test_ext_key_share_parse_guards(void) {
  u8  got[65];
  u16 group;
  usz got_len;
  u8  wrong_len_x25519[36]   = {0x00, 0x1d, 0x00, 31}; /* x25519, bad len */
  u8  wrong_len_secp256r1[6] = {0x00, 0x17, 0x00, 64}; /* secp256r1, bad len */
  u8  unknown_group[36]      = {0x12, 0x34, 0x00, 32}; /* unrecognised group */
  CHECK(
      tls_ext_key_share_parse(
          wrong_len_x25519, 36, &group, got, &got_len, 65) == 0);
  CHECK(
      tls_ext_key_share_parse(
          wrong_len_secp256r1, 6, &group, got, &got_len, 65) == 0);
  CHECK(
      tls_ext_key_share_parse(unknown_group, 36, &group, got, &got_len, 65) ==
      0);
  /* truncated: header claims a key but n does not have room for it */
  CHECK(
      tls_ext_key_share_parse(
          wrong_len_x25519, 35, &group, got, &got_len, 65) == 0);
  /* caller's buffer is too small for the entry's key */
  {
    u8 x25519_entry[36] = {0x00, 0x1d, 0x00, 32};
    CHECK(
        tls_ext_key_share_parse(x25519_entry, 36, &group, got, &got_len, 16) ==
        0);
  }
}

/* RFC 9846 4.3: a ServerHello key_share is exactly one KeyShareEntry, so a
 * byte past the x25519 key is trailing data. */
static void test_ext_key_share_parse_trailing(void) {
  u8  entry[37] = {0x00, 0x1d, 0x00, 32}, got[32];
  u16 group;
  usz got_len;
  CHECK(tls_ext_key_share_parse(entry, 37, &group, got, &got_len, 32) == 0);
  CHECK(tls_ext_key_share_parse(entry, 36, &group, got, &got_len, 32) == 1);
}

/* --- scan: ClientHello KeyShareEntry list, filtered by wanted group ------ */

/* RFC 9846 4.3.8: a ClientHello key_share is client_shares<2> then a list of
 * KeyShareEntry. curl/quiche send several groups and x25519 is not always
 * first; scan the list and pull the wanted group's key out from any
 * position. */
static void test_ext_key_share_scan_not_first(void) {
  u8  got[65];
  usz got_len;
  /* shares_len(2)=72 | secp256r1(0x0017) len 32 [32 bytes, deliberately the
   * wrong length so it's skipped as malformed-for-its-group] ... */
  u8 b[2 + 36 + 36];
  b[0] = 0x00;
  b[1] = 72;
  b[2] = 0x00;
  b[3] = 0x99; /* an unrecognised group entry, skipped */
  b[4] = 0x00;
  b[5] = 32;
  for (usz i = 0; i < 32; i++) {
    b[6 + i] = 0xEE;
  }
  b[38] = 0x00;
  b[39] = 0x1d;
  b[40] = 0x00;
  b[41] = 32; /* x25519 entry */
  for (usz i = 0; i < 32; i++) {
    b[42 + i] = (u8)(0x50 + i);
  }
  CHECK(
      tls_ext_key_share_scan(
          b, sizeof(b), GROUP_X25519, got, &got_len, sizeof(got)) == 1);
  CHECK(got_len == 32);
  for (usz i = 0; i < 32; i++) {
    CHECK(got[i] == (u8)(0x50 + i));
  }
}

static void test_ext_key_share_scan_first(void) {
  u8  got[65];
  usz got_len;
  u8  b[2 + 36];
  b[0] = 0x00;
  b[1] = 36;
  b[2] = 0x00;
  b[3] = 0x1d;
  b[4] = 0x00;
  b[5] = 32;
  for (usz i = 0; i < 32; i++) {
    b[6 + i] = (u8)(0x70 + i);
  }
  CHECK(
      tls_ext_key_share_scan(
          b, sizeof(b), GROUP_X25519, got, &got_len, sizeof(got)) == 1);
  CHECK(got_len == 32);
  for (usz i = 0; i < 32; i++) {
    CHECK(got[i] == (u8)(0x70 + i));
  }
}

/* Both x25519 and secp256r1 offered; scanning for either finds it. */
static void test_ext_key_share_scan_both_offered(void) {
  u8  got[65];
  usz got_len;
  u8  b[2 + 36 + 69];
  b[0] = 0x00;
  b[1] = 36 + 69;
  b[2] = 0x00;
  b[3] = 0x1d;
  b[4] = 0x00;
  b[5] = 32;
  for (usz i = 0; i < 32; i++) {
    b[6 + i] = (u8)(0x11 + i);
  }
  b[38] = 0x00;
  b[39] = 0x17;
  b[40] = 0x00;
  b[41] = 65;
  for (usz i = 0; i < 65; i++) {
    b[42 + i] = (u8)(0x22 + i);
  }
  CHECK(
      tls_ext_key_share_scan(
          b, sizeof(b), GROUP_SECP256R1, got, &got_len, sizeof(got)) == 1);
  CHECK(got_len == 65);
  for (usz i = 0; i < 65; i++) {
    CHECK(got[i] == (u8)(0x22 + i));
  }
  CHECK(
      tls_ext_key_share_scan(
          b, sizeof(b), GROUP_X25519, got, &got_len, sizeof(got)) == 1);
  CHECK(got_len == 32);
  for (usz i = 0; i < 32; i++) {
    CHECK(got[i] == (u8)(0x11 + i));
  }
}

static void test_ext_key_share_scan_absent(void) {
  u8  got[65];
  usz got_len;
  u8  b[2 + 36];
  b[0] = 0x00;
  b[1] = 36;
  b[2] = 0x00;
  b[3] = 0x17; /* secp256r1 only */
  b[4] = 0x00;
  b[5] = 32; /* wrong length for secp256r1 anyway */
  for (usz i = 0; i < 32; i++) {
    b[6 + i] = 0xEE;
  }
  CHECK(
      tls_ext_key_share_scan(
          b, sizeof(b), GROUP_X25519, got, &got_len, sizeof(got)) == 0);
}

/* A truncated key_exchange length must fail, not read past n. */
static void test_ext_key_share_scan_oob(void) {
  u8  got[65];
  usz got_len;
  u8  b[2 + 6];
  b[0] = 0x00;
  b[1] = 36; /* claims 36 bytes of entries, only 6 present */
  b[2] = 0x00;
  b[3] = 0x1d;
  b[4] = 0x00;
  b[5] = 32;
  CHECK(
      tls_ext_key_share_scan(
          b, sizeof(b), GROUP_X25519, got, &got_len, sizeof(got)) == 0);
}

/* RFC 9846 4.3.8: a KeyShareEntry needs group(2) + length(2), and
 * client_shares its own 2-byte length. */
static void test_ext_key_share_too_short(void) {
  static const u8 b[3] = {0x00, 0x1d, 0x00};
  u8              got[65];
  u16             group;
  usz             got_len;
  CHECK(tls_ext_key_share_parse(b, 3, &group, got, &got_len, sizeof(got)) == 0);
  CHECK(
      tls_ext_key_share_scan(b, 1, GROUP_X25519, got, &got_len, sizeof(got)) ==
      0);
}

/* RFC 9846 4.3.8: whether client_shares lists an entry for a group, at any
 * key length (whether the key is valid for the group is judged later). */
static void test_ext_key_share_offers(void) {
  static const u8 ks[9]    = {0x00, 0x07, 0x00, 0x17, 0x00,
                              0x03, 0xaa, 0xbb, 0xcc};
  static const u8 empty[2] = {0x00, 0x00};
  CHECK(tls_ext_key_share_offers(ks, sizeof ks, GROUP_SECP256R1) == 1);
  CHECK(tls_ext_key_share_offers(ks, sizeof ks, GROUP_X25519) == 0);
  CHECK(tls_ext_key_share_offers(empty, sizeof empty, GROUP_X25519) == 0);
  /* client_shares claims 7 bytes, only 5 present */
  CHECK(tls_ext_key_share_offers(ks, 7, GROUP_SECP256R1) == 0);
}

/* RFC 9846 4.3.8: a usable share (implemented group, that group's key
 * length) must name a group the supported_groups extension (header
 * included) lists. ks is a whole key_share extension; its extension_data
 * starts at +4. */
static void test_ext_key_share_listed(void) {
  static const u8 both[10]  = {0x00, 0x0a, 0x00, 0x06, 0x00,
                               0x04, 0x00, 0x1d, 0x00, 0x17};
  static const u8 p256[8]   = {0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x17};
  static const u8 x25519[8] = {0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d};
  static const u8 empty2[2] = {0x00, 0x00};
  u8              key[32]   = {0}, ks[42];
  usz             w = tls_ext_key_share(ks, sizeof ks, GROUP_X25519, key, 32);
  CHECK(w == 42);
  CHECK(tls_ext_key_share_listed(ks + 4, w - 4, wired_span_of(both, 10)));
  CHECK(!tls_ext_key_share_listed(ks + 4, w - 4, wired_span_of(p256, 8)));
  CHECK(!tls_ext_key_share_listed(ks + 4, w - 4, wired_span_of(0, 0)));
  /* relabelled secp256r1: 32 bytes is no usable secp256r1 share */
  be_put_be16(ks + 6, GROUP_SECP256R1);
  CHECK(tls_ext_key_share_listed(ks + 4, w - 4, wired_span_of(x25519, 8)));
  /* an empty client_shares holds no share; an overrunning one is left to
   * the shape check (decode_error) */
  CHECK(tls_ext_key_share_listed(empty2, 2, wired_span_of(0, 0)));
  CHECK(tls_ext_key_share_listed(ks + 4, 10, wired_span_of(0, 0)));
}

void test_ext_keyshare(void) {
  test_ext_key_share_listed();
  test_ext_key_share_offers();
  test_ext_key_share_too_short();
  test_ext_key_share_wire_x25519();
  test_ext_key_share_wire_secp256r1();
  test_ext_key_share_cap_guard();
  test_ext_key_share_parse_x25519();
  test_ext_key_share_parse_secp256r1();
  test_ext_key_share_parse_guards();
  test_ext_key_share_parse_trailing();
  test_ext_key_share_scan_not_first();
  test_ext_key_share_scan_first();
  test_ext_key_share_scan_both_offered();
  test_ext_key_share_scan_absent();
  test_ext_key_share_scan_oob();
}
