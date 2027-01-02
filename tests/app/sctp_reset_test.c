#include "app/sctp_bench.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* Stream reset, RFC 6525, both directions. */

static sctpb_end sctprs_was;

static void sctprs_open(void) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(130, 0xff); /* 6525-002 */
}

/* Outgoing SSN Reset Request from the peer. */
static void sctprs_out(u32 seq, u32 rsp, u32 last, const u16* sid, u16 n) {
  sctpb_u16(13);
  sctpb_u16(16 + 2u * n);
  sctpb_u32(seq);
  sctpb_u32(rsp);
  sctpb_u32(last);
  for (u16 i = 0; i < n; i++) {
    sctpb_u16(sid[i]);
  }
  if (n % 2) {
    sctpb_u16(0);
  }
}

static void sctprs_rsp(u32 seq, u32 result) {
  sctpb_u32(0x0010000c);
  sctpb_u32(seq);
  sctpb_u32(result);
}

/* The request of one stream, in a packet of its own. */
static void sctprs_ask(u32 seq, u32 last, u16 sid) {
  sctprs_open();
  sctprs_out(seq, sctpb_a.my_tsn - 1, last, &sid, 1);
  sctpb_feed();
}

static void sctprs_answer(u32 seq, u32 result) {
  sctprs_open();
  sctprs_rsp(seq, result);
  sctpb_feed();
}

static void sctprs_put(u32 tsn, u16 sid, u16 ssn) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(tsn, sid, ssn, 3, 4);
  sctpb_feed();
}

static int sctprs_said(u32 seq, u32 result) {
  wired_span b = sctpb_sent(130);
  return b.n >= 12 && sctpb_word(b, 0) == 0x0010000c &&
         sctpb_word(b, 4) == seq && sctpb_word(b, 8) == result;
}

static int sctprs_reset(u16 sid) {
  return sctp_reset_out(&sctpb_a.s, sctpb_a.now, sid, &sctpb_ioa);
}

/* 6525-001/005/009/013/016/018: the request on the wire. */
static void test_sctprs_request(void) {
  wired_span b;
  sctpb_up(0);
  CHECK(sctpb_send(5, 10) && sctpb_send(6, 10));
  sctpb_clear(&sctpb_a);
  CHECK(sctprs_reset(5) && sctp_resetting(&sctpb_a.s, 5));
  b = sctpb_sent(130);
  CHECK(b.n == 18 && sctpb_word(b, 0) == 0x000d0012);
  CHECK(sctpb_word(b, 4) == sctpb_a.my_tsn);
  CHECK(sctpb_word(b, 8) == SCTPB_PEER_TSN - 1);
  CHECK(sctpb_word(b, 12) == sctpb_a.my_tsn + 1);
  CHECK(be_get_be16(b.p + 16) == 5);
  CHECK(sctpb_a.s.tm[SCTP_TRST] == sctpb_a.now + 1000);
}

/* 6525-015/036/038: no data meanwhile; SSN 0 afterwards, for that stream
 * alone. */
static void test_sctprs_request_done(void) {
  sctpb_up(0);
  CHECK(sctpb_send(5, 10) && sctpb_send(6, 10) && sctprs_reset(5));
  CHECK(!sctpb_send(5, 10) && sctpb_send(6, 10));
  sctprs_answer(sctpb_a.my_tsn, 1);
  CHECK(!sctp_resetting(&sctpb_a.s, 5) && !sctpb_a.s.tm[SCTP_TRST]);
  sctpb_clear(&sctpb_a);
  CHECK(sctpb_send(5, 10));
  CHECK(sctpb_word(sctpb_sent(0), 4) == 0x00050000);
  sctpb_clear(&sctpb_a);
  CHECK(sctpb_send(6, 10));
  CHECK(sctpb_word(sctpb_sent(0), 4) == 0x00060002);
}

/* 6525-039: refused: the numbers go on. */
static void test_sctprs_request_refused(void) {
  sctpb_up(0);
  CHECK(sctpb_send(5, 10) && sctprs_reset(5));
  sctprs_answer(sctpb_a.my_tsn, 2);
  CHECK(!sctp_resetting(&sctpb_a.s, 5));
  sctpb_clear(&sctpb_a);
  CHECK(sctpb_send(5, 10));
  CHECK(sctpb_word(sctpb_sent(0), 4) == 0x00050001);
}

/* 6525-036, CVE-2026-89476, CVE-2026-68315: answers to nothing, to another
 * request, and a second time. */
static void test_sctprs_stray_answers(void) {
  sctpb_up(0);
  CHECK(sctpb_send(5, 10));
  sctprs_was = sctpb_a;
  sctprs_answer(sctpb_a.my_tsn, 1);
  sctprs_answer(sctpb_a.my_tsn - 1, 1);
  CHECK(sctpb_same(&sctpb_a, &sctprs_was));
  CHECK(sctprs_reset(5));
  sctprs_was = sctpb_a;
  sctprs_answer(sctpb_a.my_tsn + 1, 1);
  CHECK(sctpb_same(&sctpb_a, &sctprs_was));
  sctprs_answer(sctpb_a.my_tsn, 1);
  CHECK(sctpb_send(5, 10));
  sctprs_answer(sctpb_a.my_tsn, 1);
  sctpb_clear(&sctpb_a);
  CHECK(sctpb_send(5, 10));
  CHECK(sctpb_word(sctpb_sent(0), 4) == 0x00050001);
}

/* 6525-012: one in flight; what is wanted meanwhile goes together in the
 * next. */
static void test_sctprs_one_in_flight(void) {
  sctpb_up(0);
  CHECK(sctprs_reset(1) && sctprs_reset(2) && sctprs_reset(3));
  CHECK(sctpb_count(130) == 1);
  sctpb_clear(&sctpb_a);
  sctprs_answer(sctpb_a.my_tsn, 1);
  CHECK(sctpb_count(130) == 1 && sctpb_sent(130).n == 20);
  CHECK(sctpb_word(sctpb_sent(130), 4) == sctpb_a.my_tsn + 1);
  CHECK(sctpb_word(sctpb_sent(130), 16) == 0x00020003);
}

/* 6525-017: what was queued before goes out first. */
static void test_sctprs_waits_for_data(void) {
  sctpb_up(0);
  CHECK(sctpb_send(5, 6000) && sctprs_reset(5));
  CHECK(sctpb_count(130) == 0 && !sctpb_send(5, 1));
  sctpb_clear(&sctpb_a);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_sack(sctpb_a.my_tsn + 3, 1 << 20);
  sctpb_feed();
  sctpb_tick(10);
  CHECK(sctpb_count(0) == 2 && sctpb_count(130) == 1);
  CHECK(sctpb_word(sctpb_sent(130), 12) == sctpb_a.my_tsn + 5);
}

/* 6525-014/037: the same chunk again, doubling, counted unless the peer
 * is at it. */
static void test_sctprs_request_repeated(void) {
  sctpb_up(0);
  CHECK(sctprs_reset(5));
  sctpb_tick(1000);
  CHECK(sctpb_count(130) == 2 && sctpb_a.s.errors == 1);
  CHECK(bytes_span_eq(
      wired_span_of(sctpb_a.out[0], sctpb_a.outn[0]),
      wired_span_of(sctpb_a.out[1], sctpb_a.outn[1])));
  CHECK(sctpb_a.s.rto == 2000);
  for (u32 i = 0; i < 20; i++) {
    sctprs_answer(sctpb_a.my_tsn, 6);
    sctpb_a.now = sctpb_a.s.tm[SCTP_TRST];
    sctp_tick(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  }
  CHECK(sctpb_a.downs == 0 && sctpb_count(130) == 22);
  for (u32 i = 0; i < 11; i++) {
    sctpb_a.now = sctpb_a.s.tm[SCTP_TRST];
    sctp_tick(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  }
  CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_TIMEOUT);
}

/* 6525-011. */
static void test_sctprs_not_supported(void) {
  sctpb_up_ext(0, 0, 1 << 20, SCTPB_PEER_TSN);
  CHECK(!sctprs_reset(5) && sctpb_a.nout == 0);
  sctpb_up(0);
  CHECK(!sctprs_reset(65535));
}

/* 6525-021/022/024/031/032: the peer's stream starts over; others do
 * not. */
static void test_sctprs_incoming(void) {
  sctpb_up(0);
  sctprs_put(1000, 5, 0);
  sctprs_put(1001, 6, 0);
  sctpb_clear(&sctpb_a);
  sctprs_ask(1000, 1001, 5);
  CHECK(sctpb_a.nreset == 1 && sctpb_a.reset[0] == 5);
  CHECK(sctprs_said(1000, 1) && sctpb_sent(130).n == 12);
  CHECK(sctpb_a.nout == 1 && sctpb_count(3) == 1);
  sctprs_put(1002, 5, 0);
  sctprs_put(1003, 6, 0);
  CHECK(sctpb_a.nmsg == 1);
  /* again: the same answer, nothing done (6525-025) */
  sctpb_clear(&sctpb_a);
  sctprs_ask(1000, 1001, 5);
  CHECK(sctprs_said(1000, 1) && sctpb_a.nreset == 0);
  sctprs_put(1004, 5, 1);
  CHECK(sctpb_a.nmsg == 1);
}

/* 6525-031: no list: every stream. */
static void test_sctprs_incoming_all(void) {
  sctpb_up(0);
  sctprs_put(1000, 5, 0);
  sctprs_put(1001, 6, 0);
  sctprs_open();
  sctprs_out(1000, 0, 1001, 0, 0);
  sctpb_feed();
  CHECK(sctpb_a.nreset == 2);
}

/* L-webrtc-0013: a packet full of requests, each to be done for every
 * stream: 16 are done within 100 ms, the next is "in progress" and done
 * when it comes again. */
static void test_sctprs_request_flood(void) {
  sctpb_up(0);
  sctprs_put(1000, 5, 0);
  sctpb_clear(&sctpb_a);
  for (u32 i = 0; i < 17; i++) {
    CHECK(sctpb_a.nreset == i);
    sctpb_a.nout = 0;
    sctprs_ask(1000 + i, 1000, 5);
  }
  CHECK(sctprs_said(1016, 6) && sctpb_a.nreset == 16);
  sctpb_clear(&sctpb_a);
  sctpb_tick(100);
  sctprs_ask(1016, 1000, 5);
  CHECK(sctprs_said(1016, 1) && sctpb_a.nreset == 1);
}

/* 6525-029/030/032: data before the reset point is missing: in progress;
 * data past it waits, and the reset is reported when it happens. */
static void test_sctprs_incoming_deferred(void) {
  sctpb_up(0);
  sctprs_put(1000, 5, 0);
  sctpb_clear(&sctpb_a);
  sctprs_ask(1000, 1002, 5);
  CHECK(sctprs_said(1000, 6) && sctpb_a.nreset == 0);
  sctprs_put(1002, 5, 2);
  sctprs_put(1003, 5, 0); /* of the new life */
  CHECK(sctpb_a.nmsg == 0);
  sctpb_clear(&sctpb_a);
  sctprs_put(1001, 5, 1);
  CHECK(sctpb_a.nmsg == 3 && sctpb_a.nreset == 1);
  CHECK(sctpb_a.msg[2].head[0] == (u8)1003);
  CHECK(sctprs_said(1000, 1));
  sctpb_clear(&sctpb_a);
  sctprs_ask(1000, 1002, 5);
  CHECK(sctprs_said(1000, 1));
}

/* What a reset leaves behind is dropped on that stream only. */
static void test_sctprs_leaves_others(void) {
  sctpb_up(0);
  sctprs_put(1000, 1, 1); /* both wait for their SSN 0 */
  sctprs_put(1001, 2, 1);
  CHECK(sctpb_a.nmsg == 0 && sctpb_a.s.rx_n == 2);
  sctprs_ask(1000, 1001, 2);
  CHECK(sctpb_a.nreset == 1 && sctpb_a.s.rx_n == 1);
  sctprs_put(1002, 1, 0);
  CHECK(sctpb_a.nmsg == 2 && sctpb_a.msg[1].sid == 1);
}

/* The same with FORWARD TSN reaching the reset point. */
static void test_sctprs_deferred_by_skip(void) {
  sctpb_up(0);
  sctprs_put(1000, 5, 0);
  sctprs_ask(1000, 1001, 5);
  CHECK(sctpb_a.nreset == 0);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(192, 0);
  sctpb_u32(1001);
  sctpb_u16(5);
  sctpb_u16(1);
  sctpb_feed();
  CHECK(sctpb_a.nreset == 1);
  sctprs_put(1002, 5, 0);
  CHECK(sctpb_a.nmsg == 2);
}

/* Requests whose turn has not come get "in progress" and work when sent
 * again: pion sends several at once. Others get 5 (6525-026). */
static void test_sctprs_out_of_turn(void) {
  sctpb_up(0);
  sctprs_ask(1001, 999, 6);
  CHECK(sctprs_said(1001, 6) && sctpb_a.nreset == 0);
  sctprs_ask(1000, 999, 5);
  sctpb_clear(&sctpb_a);
  sctprs_ask(1001, 999, 6);
  CHECK(sctprs_said(1001, 1) && sctpb_a.nreset == 1);
  sctpb_clear(&sctpb_a);
  sctprs_ask(1002 + 17, 999, 6);
  CHECK(sctprs_said(1002 + 17, 5));
  sctpb_clear(&sctpb_a);
  sctprs_ask(999, 999, 6);
  CHECK(sctprs_said(999, 5) && sctpb_a.nreset == 0);
  /* a second one while the first is deferred */
  sctprs_ask(1002, 1005, 6);
  sctpb_clear(&sctpb_a);
  sctprs_ask(1003, 1005, 7);
  CHECK(sctprs_said(1003, 6));
}

/* 6525-027/034/035. */
static void test_sctprs_denied(void) {
  static const u32 req[3][2] = {
      {0x000f0008, 2}, {0x0011000c, 3}, {0x0012000c, 3}};
  for (usz i = 0; i < 3; i++) {
    sctpb_up(0);
    sctprs_open();
    sctpb_u32(req[i][0]);
    sctpb_u32(1000);
    if (req[i][1] == 3) {
      sctpb_u32(0x00050000);
    }
    sctpb_feed();
    CHECK(sctprs_said(1000, 2));
  }
}

/* 6525-003/004/008/033, CVE-2014-8613, CVE-2026-52929. */
static void test_sctprs_malformed(void) {
  static const struct {
    u16 type, len;
  } bad[] = {{13, 12}, {13, 17}, {14, 4}, {14, 9}, {15, 12},
             {16, 8},  {16, 24}, {17, 8}, {18, 16}};
  sctpb_up(0);
  sctprs_was = sctpb_a;
  for (usz i = 0; i < 9; i++) {
    sctprs_open();
    sctpb_u16(bad[i].type);
    sctpb_u16(bad[i].len);
    sctpb_fill(0, 20);
    sctpb_len(4u + bad[i].len);
    sctpb_feed();
    CHECK(sctpb_same(&sctpb_a, &sctprs_was));
  }
  sctprs_open(); /* an unknown type stops the reading */
  sctpb_u32(0x00130004);
  sctprs_out(1000, 0, 999, 0, 0);
  sctpb_feed();
  CHECK(sctpb_same(&sctpb_a, &sctprs_was));
  sctprs_open(); /* two requests of a kind */
  sctprs_out(1000, 0, 999, 0, 0);
  sctprs_out(1001, 0, 999, 0, 0);
  sctpb_feed();
  CHECK(be_get_be16(sctpb_sent(9).p) == 13 && sctpb_count(130) == 0);
  sctpb_clear(&sctpb_a);
  sctprs_open(); /* three parameters */
  sctprs_rsp(1, 1);
  sctprs_rsp(2, 1);
  sctprs_rsp(3, 1);
  sctpb_feed();
  CHECK(be_get_be16(sctpb_sent(9).p) == 13);
  sctpb_clear(&sctpb_a);
  sctprs_ask(1000, 999, 65535); /* no such stream */
  CHECK(sctprs_said(1000, 3) && sctpb_a.nreset == 0);
}

/* More streams listed than we track: none is reset (CVE-2026-89477). */
static void test_sctprs_list_too_long(void) {
  u16 sid[SCTP_STREAMS + 1];
  for (u16 i = 0; i <= SCTP_STREAMS; i++) {
    sid[i] = i;
  }
  sctpb_up(0);
  sctprs_put(1000, 300, 0);
  sctpb_clear(&sctpb_a);
  sctprs_open();
  sctprs_out(1000, 0, 1000, sid, SCTP_STREAMS + 1);
  sctpb_feed();
  CHECK(sctprs_said(1000, 2) && sctpb_a.nreset == 0);
  sctprs_put(1001, 300, 1);
  CHECK(sctpb_a.nmsg == 1);
  sctpb_clear(&sctpb_a);
  sctprs_ask(1001, 1001, 300);
  CHECK(sctpb_a.nreset == 1);
}

/* 6525-020/023/028: an answer beside a request, and a request that
 * answers ours. */
static void test_sctprs_crossing(void) {
  const u16 five = 5;
  sctpb_up(0);
  CHECK(sctpb_send(5, 10) && sctprs_reset(5));
  sctpb_clear(&sctpb_a);
  sctprs_open();
  sctprs_rsp(sctpb_a.my_tsn, 1);
  sctprs_out(1000, sctpb_a.my_tsn, 999, &five, 1);
  sctpb_feed();
  CHECK(!sctp_resetting(&sctpb_a.s, 5) && sctpb_a.nreset == 1);
  CHECK(sctpb_count(130) == 1 && sctprs_said(1000, 1));
  sctpb_up(0);
  CHECK(sctpb_send(5, 10) && sctprs_reset(5));
  sctprs_open();
  sctprs_out(1000, sctpb_a.my_tsn, 999, &five, 1);
  sctpb_feed();
  CHECK(!sctp_resetting(&sctpb_a.s, 5));
}

void test_sctp_reset(void) {
  test_sctprs_request();
  test_sctprs_request_done();
  test_sctprs_request_refused();
  test_sctprs_stray_answers();
  test_sctprs_one_in_flight();
  test_sctprs_waits_for_data();
  test_sctprs_request_repeated();
  test_sctprs_not_supported();
  test_sctprs_incoming();
  test_sctprs_incoming_all();
  test_sctprs_request_flood();
  test_sctprs_incoming_deferred();
  test_sctprs_leaves_others();
  test_sctprs_deferred_by_skip();
  test_sctprs_out_of_turn();
  test_sctprs_denied();
  test_sctprs_malformed();
  test_sctprs_list_too_long();
  test_sctprs_crossing();
}
