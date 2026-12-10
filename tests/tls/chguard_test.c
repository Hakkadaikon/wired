#include "test.h"

/* Write one type(2)+len(2)+data TLV at buf+off; returns the new offset. */
static usz chg_put_tlv(u8* buf, usz off, unsigned type, const u8* data, usz n) {
  buf[off]     = (u8)(type >> 8);
  buf[off + 1] = (u8)type;
  buf[off + 2] = (u8)(n >> 8);
  buf[off + 3] = (u8)n;
  for (usz i = 0; i < n; i++) {
    buf[off + 4 + i] = data[i];
  }
  return off + 4 + n;
}

/* RFC 9846 4.3: "There MUST NOT be more than one extension of the same
 * type in a given extension block." Two distinct types pass; a repeated
 * type is rejected. */
static void test_chguard_rejects_duplicate_extension(void) {
  u8  buf[64];
  u8  d1[2] = {0xaa, 0xbb}, d2[1] = {0x01}, d3[1] = {0x02};
  usz w = 0;
  w     = chg_put_tlv(buf, w, 0x000a /* supported_groups */, d1, 2);
  w     = chg_put_tlv(buf, w, 0x000d /* signature_algorithms */, d2, 1);
  CHECK(chguard_no_dup_ext(wired_span_of(buf, w)) == 1);

  usz w2 = chg_put_tlv(buf, w, 0x000a /* repeats the first type */, d3, 1);
  CHECK(chguard_no_dup_ext(wired_span_of(buf, w2)) == 0);
}

/* A TLV whose declared data length overruns the buffer is malformed and
 * rejected outright, distinct from the duplicate-type check above. */
static void test_chguard_rejects_malformed_tlv(void) {
  u8 buf[8];
  buf[0] = 0x00;
  buf[1] = 0x0a;
  buf[2] = 0x00;
  buf[3] = 0x05; /* declares 5 bytes of data */
  buf[4] = 0x01; /* only 2 bytes follow: truncated */
  buf[5] = 0x02;
  CHECK(chguard_no_dup_ext(wired_span_of(buf, 6)) == 0);
  CHECK(chguard_ch_legal_exts(wired_span_of(buf, 6)) == 0);
}

/* RFC 9846 4.3: an extension_type this SDK recognizes but that is not
 * specified for ClientHello (oid_filters, 48) is CH-illegal; every other
 * recognized type is ignored (never rejected here). */
static void test_chguard_rejects_oid_filters_in_ch(void) {
  u8  buf[32];
  u8  d1[2] = {0xaa, 0xbb};
  usz w     = chg_put_tlv(buf, 0, 0x000a /* supported_groups */, d1, 2);
  CHECK(chguard_ch_legal_exts(wired_span_of(buf, w)) == 1);

  usz w2 =
      chg_put_tlv(buf, w, 48 /* oid_filters: CertificateRequest-only */, d1, 2);
  CHECK(chguard_ch_legal_exts(wired_span_of(buf, w2)) == 0);
}

/* An extension_type this SDK does not special-case is skipped by its
 * declared length rather than rejected (RFC 9846 4.3/4.2.2's "ignore
 * unknown extensions"). */
static void test_chguard_unknown_ext_ignored(void) {
  u8  buf[32];
  u8  d1[3] = {1, 2, 3};
  usz w     = chg_put_tlv(buf, 0, 0x1234 /* unassigned type */, d1, 3);
  CHECK(chguard_ch_legal_exts(wired_span_of(buf, w)) == 1);
  CHECK(chguard_no_dup_ext(wired_span_of(buf, w)) == 1);
}

/* RFC 9846 4.3: trailing bytes too short for a type(2)+len(2) header. */
static void test_chguard_short_header(void) {
  static const u8 b[3] = {0x00, 0x10, 0x00};
  CHECK(chguard_no_dup_ext(wired_span_of(b, 3)) == 0);
}

/* RFC 9846 9.2 truth table (has_psk, found_sig_algs, found_groups):
 * without a PSK both extensions are required; with one, neither is here --
 * sig_algs is judged after the PSK decision, the key_share/groups pairing
 * by its own gate. */
static void test_chguard_require_algs_table(void) {
  CHECK(chguard_require_algs(0, 0, 0) == 0);
  CHECK(chguard_require_algs(0, 0, 1) == 0);
  CHECK(chguard_require_algs(0, 1, 0) == 0);
  CHECK(chguard_require_algs(0, 1, 1) == 1);
  CHECK(chguard_require_algs(1, 0, 0) == 1);
  CHECK(chguard_require_algs(1, 0, 1) == 1);
  CHECK(chguard_require_algs(1, 1, 0) == 1);
  CHECK(chguard_require_algs(1, 1, 1) == 1);
}

/* RFC 9846 4.3.9 truth table (has_psk, has_modes): only pre_shared_key
 * WITHOUT the psk_key_exchange_modes extension violates the gate. */
static void test_chguard_psk_modes_ok_table(void) {
  CHECK(chguard_psk_modes_ok(0, 0) == 1);
  CHECK(chguard_psk_modes_ok(0, 1) == 1);
  CHECK(chguard_psk_modes_ok(1, 0) == 0);
  CHECK(chguard_psk_modes_ok(1, 1) == 1);
}

/* RFC 9846 4.3.7: named_group_list MUST NOT repeat an entry. Distinct
 * groups pass; an adjacent or non-adjacent repeat fails; 0xffff (the
 * bitmap's top bit) is in range; a list length past the data fails. */
static void test_chguard_groups_unique(void) {
  static const u8 ok[]   = {0, 4, 0, 0x1d, 0, 0x17};
  static const u8 adj[]  = {0, 4, 0, 0x1d, 0, 0x1d};
  static const u8 far[]  = {0, 6, 0, 0x17, 0, 0x1d, 0, 0x17};
  static const u8 top[]  = {0, 2, 0xff, 0xff};
  static const u8 over[] = {0, 6, 0, 0x1d, 0, 0x17};
  CHECK(chguard_groups_unique(wired_span_of(ok, sizeof ok)) == 1);
  CHECK(chguard_groups_unique(wired_span_of(adj, sizeof adj)) == 0);
  CHECK(chguard_groups_unique(wired_span_of(far, sizeof far)) == 0);
  CHECK(chguard_groups_unique(wired_span_of(top, sizeof top)) == 1);
  CHECK(chguard_groups_unique(wired_span_of(over, sizeof over)) == 0);
}

/* Write one KeyShareEntry group(2) len(2) key(n, zero) at b+q; returns the
 * offset past it. */
static usz chg_put_share(u8* b, usz q, u16 group, usz n) {
  be_put_be16(b + q, group);
  be_put_be16(b + q + 2, (u16)n);
  bytes_memset(b + q + 4, 0, n);
  return q + 4 + n;
}

/* RFC 9846 4.3.8: client_shares MUST NOT carry two entries for one group.
 * x25519 (32 B) + secp256r1 (65 B) pass; two x25519 entries fail; an empty
 * client_shares passes. */
static void test_chguard_share_groups_unique(void) {
  static const u8 empty[] = {0, 0};
  u8              b[2 + 36 + 69];
  usz             q = chg_put_share(b, 2, 0x001d, 32);
  q                 = chg_put_share(b, q, 0x0017, 65);
  be_put_be16(b, (u16)(q - 2));
  CHECK(chguard_share_groups_unique(wired_span_of(b, q)) == 1);
  q = chg_put_share(b, chg_put_share(b, 2, 0x001d, 32), 0x001d, 32);
  be_put_be16(b, (u16)(q - 2));
  CHECK(chguard_share_groups_unique(wired_span_of(b, q)) == 0);
  CHECK(chguard_share_groups_unique(wired_span_of(empty, 2)) == 1);
}

/* An overrun is 0: a KeyShareEntry whose key length runs past client_shares
 * (one x25519 entry claiming 33 key bytes), and a client_shares length past
 * the extension data. */
static void test_chguard_share_groups_overrun(void) {
  u8  b[2 + 36];
  usz q = chg_put_share(b, 2, 0x001d, 32);
  be_put_be16(b, (u16)(q - 2));
  CHECK(chguard_share_groups_unique(wired_span_of(b, q)) == 1);
  be_put_be16(b + 4, 33);
  CHECK(chguard_share_groups_unique(wired_span_of(b, q)) == 0);
  be_put_be16(b + 4, 32);
  be_put_be16(b, (u16)(q - 1));
  CHECK(chguard_share_groups_unique(wired_span_of(b, q)) == 0);
}

void test_chguard(void) {
  test_chguard_groups_unique();
  test_chguard_share_groups_unique();
  test_chguard_share_groups_overrun();
  test_chguard_short_header();
  test_chguard_rejects_duplicate_extension();
  test_chguard_rejects_malformed_tlv();
  test_chguard_rejects_oid_filters_in_ch();
  test_chguard_unknown_ext_ignored();
  test_chguard_require_algs_table();
  test_chguard_psk_modes_ok_table();
}
