#include "transport/packet/frame/frame/mpfr.h"

#include "test.h"
#include "transport/packet/frame/pipeline/framewalk.h"

/* RFC 10069 4.1-4.7. The byte strings were worked out from the RFC's figures
 * by a separate program, not by the codecs under test. */

static int mpfrt_same(const u8* a, const u8* b, usz n) {
  return ct_diffn(a, b, n) == 0;
}

/* f encodes to want[0..n) in exactly n bytes, and want decodes to f; every
 * shorter prefix is refused. */
static void mpfrt_pair(u64 type, u64 v0, u64 v1, const u8* want, usz n) {
  u8        buf[32];
  mpfr_pair f = {type, {v0, v1}}, got;
  CHECK(mpfr_pair_encode(buf, n, &f) == n && mpfrt_same(buf, want, n));
  CHECK(mpfr_pair_encode(buf, n - 1, &f) == 0);
  CHECK(mpfr_pair_decode(want, n, &got) == n);
  CHECK(got.type == type && got.v[0] == v0 && got.v[1] == v1);
  for (usz i = 0; i < n; i++) {
    CHECK(mpfr_pair_decode(want, i, &got) == 0);
  }
}

static void test_mpfr_pairs(void) {
  static const u8 abandon[]   = {0x7e, 0x75, 0x00, 0x00};
  static const u8 unstable[]  = {0x7e, 0x75, 0x01, 0x7e, 0x76};
  static const u8 backup[]    = {0x7e, 0x76, 0x02, 0x05};
  static const u8 available[] = {0x7e, 0x77, 0x02, 0x06};
  static const u8 retire[]    = {0x7e, 0x79, 0x01, 0x00};
  static const u8 max2[]      = {0x7e, 0x7a, 0x02};
  static const u8 max32[]     = {0x7e, 0x7a, 0xc0, 0x00, 0x00,
                                 0x00, 0xff, 0xff, 0xff, 0xff};
  static const u8 blocked[]   = {0x7e, 0x7b, 0x02};
  static const u8 cids[]      = {0x7e, 0x7c, 0x01, 0x02};
  mpfrt_pair(MPFR_PATH_ABANDON, 0, 0, abandon, sizeof abandon);
  mpfrt_pair(MPFR_PATH_ABANDON, 1, 0x3e76, unstable, sizeof unstable);
  mpfrt_pair(MPFR_PATH_STATUS_BACKUP, 2, 5, backup, sizeof backup);
  mpfrt_pair(MPFR_PATH_STATUS_AVAILABLE, 2, 6, available, sizeof available);
  mpfrt_pair(MPFR_PATH_RETIRE_CONNECTION_ID, 1, 0, retire, sizeof retire);
  mpfrt_pair(MPFR_MAX_PATH_ID, 2, 0, max2, sizeof max2);
  mpfrt_pair(MPFR_MAX_PATH_ID, 0xffffffff, 0, max32, sizeof max32);
  mpfrt_pair(MPFR_PATHS_BLOCKED, 2, 0, blocked, sizeof blocked);
  mpfrt_pair(MPFR_PATH_CIDS_BLOCKED, 1, 2, cids, sizeof cids);
}

/* A type that is not a pair, on both sides of the range and inside it, and a
 * value no varint holds. */
static void test_mpfr_pair_refused(void) {
  static const u64 bad[] = {
      0x3e74, MPFR_PATH_NEW_CONNECTION_ID, 0x3e7d, 0x3e, 0x00};
  u8        buf[32];
  mpfr_pair f = {0};
  for (usz i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    usz n  = varint_encode(buf, bad[i]);
    f.type = bad[i];
    bytes_memset(buf + n, 0, 8);
    CHECK(mpfr_pair_decode(buf, n + 8, &f) == 0);
    f.type = bad[i];
    CHECK(mpfr_pair_encode(buf, sizeof buf, &f) == 0);
  }
  f = (mpfr_pair){MPFR_PATH_ABANDON, {0, VARINT_MAX + 1}};
  CHECK(mpfr_pair_encode(buf, sizeof buf, &f) == 0);
}

static const u8 mpfrt_ncid[30] = {
    0x7e, 0x78, 0x01, 0x00, 0x00, 0x08, 0xa0, 0xa1, 0xa2, 0xa3,
    0xa4, 0xa5, 0xa6, 0xa7, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5,
    0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf};

static void test_mpfr_ncid(void) {
  u8         buf[64];
  u64        path = 0;
  ncid_frame f    = {0};
  CHECK(mpfr_ncid_decode(mpfrt_ncid, 30, &path, &f) == 30);
  CHECK(path == 1 && f.seq == 0 && f.retire_prior_to == 0 && f.cid_len == 8);
  CHECK(f.cid[0] == 0xa0 && f.cid[7] == 0xa7);
  CHECK(f.token[0] == 0xb0 && f.token[15] == 0xbf);
  CHECK(mpfr_ncid_encode(buf, 30, 1, &f) == 30);
  CHECK(mpfrt_same(buf, mpfrt_ncid, 30));
  for (usz i = 0; i < 30; i++) {
    CHECK(mpfr_ncid_decode(mpfrt_ncid, i, &path, &f) == 0);
    CHECK(mpfr_ncid_encode(buf, i, 1, &f) == 0);
  }
}

/* RFC 10069 4.4: Connection ID (8..160), so a length of 0 or 21 is malformed;
 * RFC 9000 19.15: so is Retire Prior To above the Sequence Number. */
static void test_mpfr_ncid_refused(void) {
  static const u8 len[] = {0, 21};
  u8              buf[64];
  u64             path;
  ncid_frame      f = {.seq = 1, .retire_prior_to = 2, .cid_len = 8};
  CHECK(mpfr_ncid_encode(buf, sizeof buf, 1, &f) == 0);
  f.retire_prior_to = 0;
  for (usz i = 0; i < 2; i++) {
    bytes_memset(buf, 0, sizeof buf);
    bytes_memcpy(buf, mpfrt_ncid, 30);
    buf[5] = len[i];
    CHECK(mpfr_ncid_decode(buf, sizeof buf, &path, &f) == 0);
    f.cid_len = len[i];
    CHECK(mpfr_ncid_encode(buf, sizeof buf, 1, &f) == 0);
  }
  bytes_memcpy(buf, mpfrt_ncid, 30);
  buf[4] = 1; /* Retire Prior To 1, Sequence Number 0 */
  CHECK(mpfr_ncid_decode(buf, 30, &path, &f) == 0);
  buf[1] = 0x79; /* another type of this extension */
  buf[4] = 0;
  CHECK(mpfr_ncid_decode(buf, 30, &path, &f) == 0);
}

/* want[0..n) decodes to path and f, f encodes to want, prefixes are refused. */
static void mpfrt_ack(u64 path, const ack_frame* f, const u8* want, usz n) {
  u8        buf[64];
  u64       p = 99;
  ack_frame g = {0};
  CHECK(mpfr_ack_encode(buf, n, path, f) == n && mpfrt_same(buf, want, n));
  CHECK(mpfr_ack_decode(want, n, &p, &g) == n);
  CHECK(p == path && g.ack_delay == f->ack_delay && g.n_ranges == f->n_ranges);
  CHECK(g.has_ecn == f->has_ecn && g.ect0 == f->ect0);
  CHECK(g.ect1 == f->ect1 && g.ce == f->ce);
  for (usz i = 0; i < f->n_ranges; i++) {
    CHECK(g.ranges[i].hi == f->ranges[i].hi);
    CHECK(g.ranges[i].lo == f->ranges[i].lo);
  }
  for (usz i = 0; i < n; i++) {
    CHECK(mpfr_ack_decode(want, i, &p, &g) == 0);
    CHECK(mpfr_ack_encode(buf, i, path, f) == 0);
  }
}

static void test_mpfr_ack(void) {
  static const u8  two[] = {0x3e, 0x03, 0x80, 0x00, 0xd4, 0x31,
                            0x00, 0x01, 0x02, 0x01, 0x03};
  static const u8  ecn[] = {0x3f, 0x01, 0x0a, 0x05, 0x00,
                            0x0a, 0x0b, 0x00, 0x02};
  static ack_frame a     = {
      .n_ranges = 2, .ranges = {{54321, 54319}, {54316, 54313}}};
  static ack_frame e = {
      .ack_delay = 5,
      .n_ranges  = 1,
      .ranges    = {{10, 0}},
      .has_ecn   = 1,
      .ect0      = 11,
      .ce        = 2};
  mpfrt_ack(3, &a, two, sizeof two);
  mpfrt_ack(1, &e, ecn, sizeof ecn);
}

static void test_mpfr_ack_refused(void) {
  /* the first range reaches below packet 0; more ranges than bytes; a plain
   * ACK */
  static const u8 below[] = {0x3e, 0x00, 0x01, 0x00, 0x00, 0x02};
  static const u8 count[] = {0x3e, 0x00, 0x05, 0x00, 0x3f, 0x00};
  static const u8 plain[] = {0x02, 0x00, 0x05, 0x00, 0x00, 0x00};
  u8              buf[64];
  u64             path;
  ack_frame       f = {0};
  CHECK(mpfr_ack_decode(below, sizeof below, &path, &f) == 0);
  CHECK(mpfr_ack_decode(count, sizeof count, &path, &f) == 0);
  CHECK(mpfr_ack_decode(plain, sizeof plain, &path, &f) == 0);
  f.n_ranges = 0;
  CHECK(mpfr_ack_encode(buf, sizeof buf, 0, &f) == 0);
}

/* RFC 9000 12.4 / RFC 10069 4: every type of the extension has its kind, the
 * types beside them have none. */
static void test_mpfr_classify(void) {
  static const u8 kind[] = {
      FK_PATH_ABANDON,
      FK_PATH_STATUS_BACKUP,
      FK_PATH_STATUS_AVAILABLE,
      FK_PATH_NEW_CONNECTION_ID,
      FK_PATH_RETIRE_CONNECTION_ID,
      FK_MAX_PATH_ID,
      FK_PATHS_BLOCKED,
      FK_PATH_CIDS_BLOCKED};
  for (usz i = 0; i < sizeof kind; i++) {
    CHECK(frame_classify(MPFR_PATH_ABANDON + i) == (frame_kind)kind[i]);
  }
  CHECK(frame_classify(MPFR_PATH_ACK) == FK_PATH_ACK);
  CHECK(frame_classify(MPFR_PATH_ACK_ECN) == FK_PATH_ACK);
  CHECK(frame_classify(0x32) == FK_UNKNOWN);
  CHECK(frame_classify(0x3d) == FK_UNKNOWN);
  CHECK(frame_classify(0x40) == FK_UNKNOWN);
  CHECK(frame_classify(0x3e74) == FK_UNKNOWN);
  CHECK(frame_classify(0x3e7d) == FK_UNKNOWN);
}

/* RFC 10069 4: "MUST only be sent in 1-RTT packets". */
static void test_mpfr_permitted_1rtt_only(void) {
  for (int k = FK_PATH_ACK; k < FK_KIND_COUNT; k++) {
    CHECK(frame_permitted((frame_kind)k, PKT_1RTT) == 1);
    CHECK(frame_permitted((frame_kind)k, PKT_0RTT) == 0);
    CHECK(frame_permitted((frame_kind)k, PKT_HANDSHAKE) == 0);
    CHECK(frame_permitted((frame_kind)k, PKT_INITIAL) == 0);
  }
}

void test_mpfr(void) {
  test_mpfr_pairs();
  test_mpfr_pair_refused();
  test_mpfr_ncid();
  test_mpfr_ncid_refused();
  test_mpfr_ack();
  test_mpfr_ack_refused();
  test_mpfr_classify();
  test_mpfr_permitted_1rtt_only();
}
