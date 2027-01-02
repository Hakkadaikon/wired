#include "app/sctp_bench.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* Setting up an association: RFC 9260 5, RFC 9653, RFC 8841 9.3. */

static sctpb_end sctpst_was;

static void sctpst_start(int zero) {
  sctpb_init(&sctpb_a, zero);
  sctp_connect(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  sctpb_a.my_tag = sctpb_word(sctpb_sent(1), 0);
  sctpb_a.my_tsn = sctpb_word(sctpb_sent(1), 12);
}

static u32 sctpst_tag_of(usz i) { return be_get_be32(sctpb_a.out[i] + 4); }

static int sctpst_crc_ok(usz i) {
  u32       c = sctpb_crc(wired_span_of(sctpb_a.out[i], sctpb_a.outn[i]));
  const u8* p = sctpb_a.out[i] + 8;
  return p[0] == (u8)c && p[1] == (u8)(c >> 8) && p[2] == (u8)(c >> 16) &&
         p[3] == (u8)(c >> 24);
}

/* Whether the parameter type is in an INIT (ACK) body. */
static int sctpst_has(wired_span b, u16 type, wired_span* v) {
  for (usz at = 16; at + 4 <= b.n;
       at += (be_get_be16(b.p + at + 2) + 3u) & ~3u) {
    if (be_get_be16(b.p + at) == type) {
      *v = wired_span_of(b.p + at + 4, be_get_be16(b.p + at + 2) - 4u);
      return 1;
    }
  }
  return 0;
}

/* 9260-003/005/007/029/033, 3758-001, 8831-008/010, 6525-010, 9653-004,
 * 9653-006, 8261-013, 8841-013/014. */
static void test_sctpst_init_says_what_we_do(void) {
  wired_span b, v;
  u8         t;
  sctpst_start(1);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_COOKIE_WAIT && sctpb_a.nout == 1);
  b = sctpb_at(0, 0, &t);
  CHECK(t == 1 && sctpst_tag_of(0) == 0 && sctpst_crc_ok(0));
  CHECK(be_get_be32(sctpb_a.out[0]) == 0x13881388);
  CHECK(sctpb_word(b, 0) != 0 && sctpb_word(b, 4) == SCTP_RWND);
  CHECK(sctpb_word(b, 8) == 0xffffffff);
  CHECK(sctpst_has(b, 0xc000, &v) && v.n == 0);
  CHECK(sctpst_has(b, 0x8008, &v) && v.n == 2 && v.p[0] == 130);
  CHECK(sctpst_has(b, 0x8001, &v) && v.n == 4 && sctpb_word(v, 0) == 1);
  CHECK(!sctpst_has(b, 5, &v) && !sctpst_has(b, 6, &v));
  CHECK(!sctpst_has(b, 12, &v));
  (void)sctpb_at(0, 1, &t);
  CHECK(t == 0xff);
  sctpst_start(0);
  CHECK(!sctpst_has(sctpb_sent(1), 0x8001, &v));
}

/* 9260-061: another tag and TSN each time. */
static void test_sctpst_tags_are_random(void) {
  u32 tag, tsn;
  sctpst_start(0);
  tag = sctpb_a.my_tag;
  tsn = sctpb_a.my_tsn;
  sctpst_start(0);
  CHECK(tag != sctpb_a.my_tag && tsn != sctpb_a.my_tsn);
}

/* 9260-057/068: the same INIT after 1, 2, 4 .. 60 s, eight times, then
 * the attempt ends. */
static void test_sctpst_init_gives_up(void) {
  static const u32 after[8] = {1, 2, 4, 8, 16, 32, 60, 60};
  sctpst_start(0);
  for (usz i = 0; i < 8; i++) {
    sctpb_tick(after[i] * 1000 - 10);
    CHECK(sctpb_a.nout == i + 1);
    sctpb_tick(10);
    CHECK(sctpb_a.nout == i + 2);
    CHECK(bytes_span_eq(
        wired_span_of(sctpb_a.out[0], sctpb_a.outn[0]),
        wired_span_of(sctpb_a.out[i + 1], sctpb_a.outn[i + 1])));
  }
  CHECK(sctpb_a.downs == 0);
  sctpb_tick(60000);
  CHECK(sctpb_a.nout == 9 && sctpb_a.downs == 1);
  CHECK(sctpb_a.why == SCTP_DOWN_TIMEOUT);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_CLOSED);
}

/* RFC 9653 Figure 1, whose CRC32c is exactly 0: taken with and without
 * the extension (9653-013), and answered (9260-037/062/063). */
static void test_sctpst_crc_zero_vector(void) {
  static const u8 fig1[32] = {
      0x13, 0x89, 0x13, 0x89, 0, 0, 0,    0,    0, 0, 0, 0, 1, 0, 0, 20,
      0xfc, 0xb7, 0x5c, 0xca, 0, 0, 0x05, 0xdc, 0, 1, 0, 1, 0, 0, 0, 0};
  const sctp_cfg cfg = {.local_port = 5001, .remote_port = 5001};
  CHECK(sctpb_crc(wired_span_of(fig1, 32)) == 0);
  sctpb_init(&sctpb_a, 0);
  CHECK(sctp_init(&sctpb_a.s, &cfg));
  sctp_on_packet(&sctpb_a.s, sctpb_a.now, wired_span_of(fig1, 32), &sctpb_ioa);
  CHECK(sctpb_count(2) == 1 && sctpst_tag_of(0) == 0xfcb75cca);
  CHECK(sctpb_word(sctpb_sent(2), 8) == 0x0001ffff); /* 9260-034 */
  CHECK(sctp_state(&sctpb_a.s) == SCTP_CLOSED && sctpb_a.ups == 0);
}

static void sctpst_init_in(u32 tag, u32 rwnd, u16 os, u16 mis) {
  sctpb_pkt(0);
  sctpb_chunk(1, 0);
  sctpb_init_body(tag, rwnd, os, mis, 1000);
}

/* 9260-031/032/038/178: what an INIT is refused for; nothing changes. */
static void test_sctpst_bad_init_aborted(void) {
  static const struct {
    u32 rwnd;
    u16 os, mis, cause;
  } bad[] = {{1499, 1, 1, 7}, {1500, 0, 1, 7}, {1500, 1, 0, 7}};
  for (usz i = 0; i < 3; i++) {
    sctpb_init(&sctpb_a, 0);
    sctpst_init_in(77, bad[i].rwnd, bad[i].os, bad[i].mis);
    sctpb_feed();
    CHECK(sctpb_a.nout == 1 && sctpst_tag_of(0) == 77);
    CHECK(be_get_be16(sctpb_sent(6).p) == bad[i].cause);
    CHECK(sctpb_a.out[0][13] == 0); /* T bit clear */
  }
  sctpb_init(&sctpb_a, 0);
  sctpst_init_in(77, 1500, 1, 1);
  sctpb_u32(0x000b0008);
  sctpb_u32(0x61000000);
  sctpb_feed();
  CHECK(be_get_be16(sctpb_sent(6).p) == 5 && sctpb_count(2) == 0);
}

/* 9260-022/030/174/175, CVE-2026-15422: nothing is answered. */
static void test_sctpst_init_dropped(void) {
  sctpb_init(&sctpb_a, 0);
  sctpst_init_in(0, 1500, 1, 1); /* tag 0 */
  sctpb_feed();
  sctpst_init_in(77, 1500, 1, 1);
  be_put_be32((u8*)sctpb_done().p + 4, 5); /* in a packet with a tag */
  sctpb_feed();
  sctpst_init_in(77, 1500, 1, 1); /* with company */
  sctpb_chunk(11, 0);
  sctpb_feed();
  for (u16 n = 0; n < 20; n++) { /* cut short */
    sctpst_init_in(77, 1500, 1, 1);
    sctpb_len(n);
    sctpb_feed();
  }
  sctpb_pkt(0); /* tag 0 without an INIT */
  sctpb_chunk(4, 0);
  sctpb_u32(0x00010008);
  sctpb_u32(7);
  sctpb_feed();
  CHECK(sctpb_a.nout == 0 && sctp_state(&sctpb_a.s) == SCTP_CLOSED);
}

/* Packets too short for a header and a chunk, other ports, a bad CRC
 * (9260-147, 8261-003). */
static void test_sctpst_runts(void) {
  wired_span p;
  sctpb_init(&sctpb_a, 0);
  sctpst_init_in(77, 1500, 1, 1);
  p = sctpb_done();
  for (usz n = 0; n < p.n; n++) {
    sctp_on_packet(&sctpb_a.s, sctpb_a.now, wired_span_of(p.p, n), &sctpb_ioa);
  }
  for (usz i = 0; i < 12; i++) {
    u8* m = (u8*)sctpb_done().p;
    m[i] ^= 1;
    sctp_on_packet(&sctpb_a.s, sctpb_a.now, wired_span_of(m, p.n), &sctpb_ioa);
    m[i] ^= 1;
  }
  CHECK(sctpb_a.nout == 0);
  sctpb_feed();
  CHECK(sctpb_a.nout == 1);
}

/* 9260-017/018/019: unknown parameters by their two high bits, and
 * Unrecognized Parameter answers (RFC 9260 3.2.1). */
static void test_sctpst_unknown_params(void) {
  static const struct {
    u16 type;
    int goes_on, reported;
  } c[] = {{0x0100, 0, 0}, {0x4100, 0, 1}, {0x8100, 1, 0}, {0xc100, 1, 1}};
  for (usz i = 0; i < 4; i++) {
    wired_span v = wired_span_of(0, 0);
    sctpb_init(&sctpb_a, 0);
    sctpst_init_in(77, 1500, 1, 1);
    sctpb_u16(c[i].type);
    sctpb_u16(5);
    sctpb_u32(0xee000000);
    sctpb_u32(0xc1010004); /* seen only when processing goes on */
    sctpb_feed();
    CHECK(sctpb_count(2) == 1);
    CHECK(sctpst_has(sctpb_sent(2), 8, &v) == (c[i].reported | c[i].goes_on));
    if (c[i].reported) {
      CHECK(v.n == 5 && be_get_be16(v.p) == c[i].type && v.p[4] == 0xee);
    }
  }
}

/* CVE-2026-149956, CVE-2026-98123: a parameter length under 4 or past the
 * chunk ends the walk; the padding of the last one may be missing. */
static void test_sctpst_param_lengths(void) {
  static const u16 len[] = {0, 1, 3, 9, 0xffff};
  wired_span       v;
  for (usz i = 0; i < 5; i++) {
    sctpb_init(&sctpb_a, 0);
    sctpst_init_in(77, 1500, 1, 1);
    sctpb_u16(0xc100);
    sctpb_u16(len[i]);
    sctpb_u32(0);
    sctpb_feed();
    CHECK(sctpb_count(2) == 1 && !sctpst_has(sctpb_sent(2), 8, &v));
  }
  sctpb_init(&sctpb_a, 0);
  sctpst_init_in(77, 1500, 1, 1);
  sctpb_u16(0xc100);
  sctpb_u16(5);
  sctpb_u8(0xab);
  sctpb_feed();
  CHECK(sctpst_has(sctpb_sent(2), 8, &v) && v.n == 5 && v.p[4] == 0xab);
}

/* 9260-076/195: a pile of unknown parameters does not blow up the
 * answer. */
static void test_sctpst_many_unknown_params(void) {
  sctpb_init(&sctpb_a, 0);
  sctpst_init_in(77, 1500, 1, 1);
  for (usz i = 0; i < 250; i++) {
    sctpb_u32(0xc1000004);
  }
  sctpb_feed();
  CHECK(sctpb_count(2) == 1 && sctpb_a.outn[0] <= 420);
}

static void sctpst_init_ack(u32 tag, u32 rwnd, u16 os, u16 mis) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(2, 0);
  sctpb_init_body(tag, rwnd, os, mis, 1000);
}

/* 9260-020/055/064/065/067, 9653-008: the cookie goes back as it came,
 * first in its packet, with a CRC even to a peer that takes 0. */
static void test_sctpst_active_open(void) {
  u8         t, ck[37];
  wired_span b;
  bytes_memset(ck, 0x5a, sizeof ck);
  sctpst_start(1);
  sctpst_init_ack(99, 1500, 3, 2);
  sctpb_u32(0x80010008);
  sctpb_u32(1);
  sctpb_u32(0xc1000004); /* to report */
  sctpb_u16(7);
  sctpb_u16(4 + sizeof ck);
  sctpb_bytes(ck, sizeof ck);
  sctpb_clear(&sctpb_a);
  sctpb_feed();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_COOKIE_ECHOED && sctpb_a.nout == 1);
  b = sctpb_at(0, 0, &t);
  CHECK(t == 10 && bytes_span_eq(b, wired_span_of(ck, sizeof ck)));
  CHECK(sctpst_tag_of(0) == 99 && sctpst_crc_ok(0));
  b = sctpb_at(0, 1, &t);
  CHECK(t == 9 && be_get_be16(b.p) == 8 && sctpb_word(b, 4) == 0xc1000004);
  /* T1-cookie repeats it (9260-058) */
  sctpb_tick(1000);
  CHECK(sctpb_count(10) == 2);
  /* out of place: no second INIT ACK (9260-087) */
  sctpst_was = sctpb_a;
  sctpst_init_ack(98, 1500, 3, 2);
  sctpb_u32(0x00070008);
  sctpb_u32(1);
  sctpb_feed();
  CHECK(sctpb_same(&sctpb_a, &sctpst_was));
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(11, 0);
  sctpb_feed();
  CHECK(sctpb_a.ups == 1);
  /* 9260-072: the peer takes 2 streams */
  CHECK(sctpb_send(1, 4) && !sctpb_send(2, 4));
}

/* 9260-039/040/043/069: INIT ACKs that end the attempt, or not. */
static void test_sctpst_bad_init_ack(void) {
  static const struct {
    u32 tag, rwnd;
    u16 os, mis;
    u32 want_tag;
    int cookie, ends;
    u16 cause;
  } c[] = {
      {0, 1500, 1, 1, 0, 4, 1, 7},   {99, 1500, 0, 1, 99, 4, 1, 7},
      {99, 1500, 1, 0, 99, 4, 1, 7}, {99, 1499, 1, 1, 99, 4, 0, 7},
      {99, 1500, 1, 1, 99, 0, 1, 2}, {99, 1500, 1, 1, 99, 1117, 1, 4},
  };
  for (usz i = 0; i < 6; i++) {
    sctpst_start(0);
    sctpst_init_ack(c[i].tag, c[i].rwnd, c[i].os, c[i].mis);
    if (c[i].cookie) {
      sctpb_u16(7);
      sctpb_u16((u32)c[i].cookie + 4);
      sctpb_fill(1, (usz)c[i].cookie);
    }
    sctpb_clear(&sctpb_a);
    sctpb_feed();
    CHECK(sctpb_a.nout == 1 && sctpb_count(6) == 1);
    CHECK(be_get_be16(sctpb_sent(6).p) == c[i].cause);
    CHECK(sctpst_tag_of(0) == (c[i].tag ? 99 : sctpb_a.my_tag));
    CHECK((sctpb_a.out[0][13] & 1) == !c[i].tag); /* 9260-052 */
    CHECK(sctpb_a.downs == c[i].ends);
    CHECK((sctp_state(&sctpb_a.s) == SCTP_CLOSED) == c[i].ends);
  }
}

/* GHSA-prx9-f2m2-6236: the largest cookie that fits a packet, and a
 * report beside it that does not. */
static void test_sctpst_largest_cookie(void) {
  sctpst_start(0);
  sctpst_init_ack(99, 1500, 1, 1);
  sctpb_u32(0xc1000004);
  sctpb_u16(7);
  sctpb_u16(4 + 1116);
  sctpb_fill(3, 1116);
  sctpb_clear(&sctpb_a);
  sctpb_feed();
  CHECK(sctpb_a.nout == 1 && sctpb_sent(10).n == 1116);
  CHECK(sctpb_a.outn[0] == SCTP_MTU && sctpb_count(9) == 0);
}

/* L-webrtc-0011: a chunk to report in front of the INIT ACK leaves the
 * packet to the largest cookie. */
static void test_sctpst_cookie_after_reported_chunk(void) {
  sctpst_start(0);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(0xc1, 0);
  sctpb_chunk(2, 0);
  sctpb_init_body(99, 1500, 1, 1, 7);
  sctpb_u16(7);
  sctpb_u16(4 + 1116);
  sctpb_fill(3, 1116);
  sctpb_clear(&sctpb_a);
  sctpb_feed();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_COOKIE_ECHOED);
  CHECK(sctpb_a.nout == 1 && sctpb_sent(10).n == 1116);
}

/* 9260-097/098, CVE-2026-52924: a stale cookie starts over, but only while
 * the cookie is out. */
static void test_sctpst_stale_cookie_error(void) {
  sctpst_start(0);
  sctpst_init_ack(99, 1500, 1, 1);
  sctpb_u32(0x00070008);
  sctpb_u32(1);
  sctpb_feed();
  sctpb_clear(&sctpb_a);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(9, 0);
  sctpb_u32(0x00030004); /* the cause without its value */
  sctpb_feed();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_COOKIE_WAIT && sctpb_count(1) == 1);
  CHECK(sctpst_tag_of(0) == 0);
  sctpb_up(0);
  CHECK(sctpb_send(1, 10));
  sctpst_was = sctpb_a;
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(9, 0);
  sctpb_u32(0x00030008);
  sctpb_u32(0);
  sctpb_feed();
  CHECK(sctpb_same(&sctpb_a, &sctpst_was));
}

/* 9260-096: COOKIE ACK while nothing waits for it. */
static void test_sctpst_stray_cookie_ack(void) {
  sctpst_start(0);
  sctpst_was = sctpb_a;
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(11, 0);
  sctpb_feed();
  CHECK(sctpb_same(&sctpb_a, &sctpst_was) && sctpb_a.ups == 0);
}

/* 9260-058: the cookie nobody answers: eight times more, then the end. */
static void test_sctpst_cookie_gives_up(void) {
  sctpst_start(0);
  sctpst_init_ack(99, 1500, 1, 1);
  sctpb_u32(0x00070008);
  sctpb_u32(1);
  sctpb_clear(&sctpb_a);
  sctpb_feed();
  for (usz i = 1; i <= 9; i++) {
    CHECK(sctpb_a.downs == 0 && sctpb_count(10) == i);
    sctpb_a.now = sctpb_a.s.tm[SCTP_T1];
    sctp_tick(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  }
  CHECK(sctpb_a.nout == 9 && sctpb_a.downs == 1);
  CHECK(sctpb_a.why == SCTP_DOWN_TIMEOUT);
}

/* 8261-014, CVE-2019-20503: addresses, whole, cut short or overlong, are
 * passed over; what follows a well-formed one counts. 9260-041: an INIT
 * ACK of more than 1500 bytes. */
static void test_sctpst_addresses_ignored(void) {
  sctpst_start(0);
  sctpst_init_ack(99, 1500, 1, 1);
  sctpb_u32(0x00050008);
  sctpb_u32(0x7f000001);
  for (usz i = 0; i < 100; i++) {
    sctpb_u32(0x00060014);
    sctpb_fill(1, 16);
  }
  sctpb_u32(0x00050006); /* not an address */
  sctpb_u32(0x7f000000);
  sctpb_u32(0x00070008);
  sctpb_u32(1);
  sctpb_clear(&sctpb_a);
  sctpb_feed();
  CHECK(sctpb_count(10) == 1 && sctpb_sent(10).n == 4 && sctpb_a.nout == 1);
  sctpst_start(0);
  sctpst_init_ack(99, 1500, 1, 1);
  sctpb_u32(0x00060014); /* the chunk ends inside it */
  sctpb_u32(0x00070008);
  sctpb_feed();
  CHECK(sctpb_count(10) == 0);
}

void test_sctp_setup(void) {
  test_sctpst_init_says_what_we_do();
  test_sctpst_tags_are_random();
  test_sctpst_init_gives_up();
  test_sctpst_crc_zero_vector();
  test_sctpst_bad_init_aborted();
  test_sctpst_init_dropped();
  test_sctpst_runts();
  test_sctpst_unknown_params();
  test_sctpst_param_lengths();
  test_sctpst_many_unknown_params();
  test_sctpst_active_open();
  test_sctpst_bad_init_ack();
  test_sctpst_largest_cookie();
  test_sctpst_cookie_after_reported_chunk();
  test_sctpst_stale_cookie_error();
  test_sctpst_stray_cookie_ack();
  test_sctpst_cookie_gives_up();
  test_sctpst_addresses_ignored();
}
