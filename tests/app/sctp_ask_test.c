#include "app/sctp_bench.h"
#include "app/webrtc/sctp/sctp_impl.h"
#include "common/bytes/util/be.h"
#include "test.h"

/* The peer asks us to reset our outgoing streams: RFC 6525 5.2.3. */

/* Incoming SSN Reset Request (4.2); no stream means all. */
static void sctpqt_ask(u32 seq, const u16* sid, u16 n) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(130, 0);
  sctpb_u16(14);
  sctpb_u16(8 + 2u * n);
  sctpb_u32(seq);
  for (u16 i = 0; i < n; i++) {
    sctpb_u16(sid[i]);
  }
  sctpb_feed();
}

static void sctpqt_ask1(u32 seq, u16 sid) { sctpqt_ask(seq, &sid, 1); }

static void sctpqt_answer(u32 seq, u32 result) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(130, 0);
  sctpb_u32(0x0010000c);
  sctpb_u32(seq);
  sctpb_u32(result);
  sctpb_feed();
}

static void sctpqt_ack(void) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_sack(sctpb_a.s.tx_tsn - 1, 1 << 20);
  sctpb_feed();
}

/* The only thing said about resets is this answer. */
static int sctpqt_said(u32 seq, u32 result) {
  wired_span b = sctpb_sent(130);
  return sctpb_count(130) == 1 && b.n == 12 && sctpb_word(b, 0) == 0x0010000c &&
         sctpb_word(b, 4) == seq && sctpb_word(b, 8) == result;
}

/* Our Outgoing SSN Reset Request number i in answer to the peer's seq, with
 * n streams. */
static int sctpqt_resets(u32 i, u32 seq, u16 n) {
  wired_span b = sctpb_sent(130);
  return sctpb_count(130) == 1 && b.n == 16u + 2 * n &&
         sctpb_word(b, 0) == (0x000d0000u | (16u + 2 * n)) &&
         sctpb_word(b, 4) == sctpb_a.my_tsn + i && sctpb_word(b, 8) == seq &&
         sctpb_word(b, 12) == sctpb_a.s.tx_tsn - 1;
}

/* 6525-019: E3/E4: the answer is our own request, with the number of the
 * peer's (5.1.2 A4) and the streams it listed; then SSN 0. */
static void test_sctpqt_answered(void) {
  static const u16 sid[] = {7, 5};
  sctpb_up(0);
  CHECK(sctpb_send(5, 10) && sctpb_send(7, 10));
  sctpb_clear(&sctpb_a);
  sctpqt_ask(1000, sid, 2);
  CHECK(sctpqt_resets(0, 1000, 2));
  CHECK(sctpb_word(sctpb_sent(130), 16) == 0x00070005);
  CHECK(sctpb_a.nask == 2 && sctpb_a.ask[0] == 5 && sctpb_a.ask[1] == 7);
  CHECK(!sctpb_send(5, 10) && sctpb_send(6, 10));
  sctpqt_answer(sctpb_a.my_tsn, 1);
  sctpb_clear(&sctpb_a);
  CHECK(sctpb_send(5, 10));
  CHECK(sctpb_word(sctpb_sent(0), 4) == 0x00050000);
}

/* What is queued on the stream goes out first (5.1.2 A1); the peer is told
 * to wait (4.4, result 6) each time it repeats the request. */
static void test_sctpqt_drains_first(void) {
  sctpb_up(0);
  CHECK(sctpb_send(5, 30000));
  sctpb_clear(&sctpb_a);
  sctpqt_ask1(1000, 5);
  CHECK(sctpqt_said(1000, 6) && !sctpb_send(5, 10));
  sctpb_clear(&sctpb_a);
  sctpqt_ask1(1000, 5);
  CHECK(sctpqt_said(1000, 6) && sctpb_a.nask == 0);
  for (usz i = 0; i < 20 && sctpb_a.s.ask; i++) {
    sctpb_clear(&sctpb_a);
    sctpqt_ack();
  }
  CHECK(sctpqt_resets(0, 1000, 1) && !sctpb_a.s.ask);
  sctpb_clear(&sctpb_a);
  sctpqt_ask1(1000, 5); /* our request was lost: "performed" */
  CHECK(sctpqt_said(1000, 1));
  sctpb_clear(&sctpb_a);
  sctpb_tick(3000); /* and it is sent again */
  CHECK(sctpb_sent(130).n == 18);
}

/* 5.1.1: one request of ours in flight; the answer has to wait for it. A
 * further request of the peer's waits likewise. */
static void test_sctpqt_in_flight(void) {
  sctpb_up(0);
  CHECK(sctpb_send(5, 10) && sctpb_send(6, 10));
  CHECK(sctp_reset_out(&sctpb_a.s, sctpb_a.now, 6, &sctpb_ioa));
  sctpb_clear(&sctpb_a);
  sctpqt_ask1(1000, 5);
  CHECK(sctpqt_said(1000, 6));
  sctpb_clear(&sctpb_a);
  sctpqt_ask1(1001, 6);
  CHECK(sctpqt_said(1001, 6));
  sctpb_clear(&sctpb_a);
  sctpqt_answer(sctpb_a.my_tsn, 1);
  CHECK(sctpqt_resets(1, 1000, 1));
  sctpb_clear(&sctpb_a);
  sctpqt_ask1(1001, 6); /* at 0 since */
  CHECK(sctpqt_said(1001, 0));
}

/* 4.4: nothing to do; a stream that cannot be (5.2.3 E1); more streams than
 * are kept. Nothing changes then. */
static void test_sctpqt_refused(void) {
  static u16 many[SCTP_STREAMS + 1];
  sctpb_up(0);
  CHECK(sctpb_send(5, 10));
  sctpb_a.s.out_streams = 2000;
  sctpb_clear(&sctpb_a);
  sctpqt_ask1(1000, 6);
  CHECK(sctpqt_said(1000, 0));
  sctpb_clear(&sctpb_a);
  sctpqt_ask1(1001, 2000);
  CHECK(sctpqt_said(1001, 3));
  for (u16 i = 0; i <= SCTP_STREAMS; i++) {
    many[i] = (u16)(i + 5);
  }
  for (u16 over = 0; over < 2; over++) { /* 5 in use, or 1 too many */
    sctpb_clear(&sctpb_a);
    sctpqt_ask(1002u + over, many + 1 - over, SCTP_STREAMS + over);
    CHECK(sctpqt_said(1002 + over, over ? 2 : 0));
  }
  CHECK(sctpb_a.nask == 0 && sctpb_a.s.nstrm == 1);
  CHECK(sctpb_send(5, 10) && !sctp_resetting(&sctpb_a.s, 5));
}

/* No list: all of them (4.2), also one that would be used for the first time
 * meanwhile; and our request has no list either. */
static void test_sctpqt_all(void) {
  sctpb_up(0);
  sctpqt_ask(1000, 0, 0);
  CHECK(sctpqt_said(1000, 0));
  CHECK(sctpb_send(5, 30000) && sctpb_send(6, 10));
  sctpb_clear(&sctpb_a);
  sctpqt_ask(1001, 0, 0);
  CHECK(sctpqt_said(1001, 6) && !sctpb_send(8, 10));
  for (usz i = 0; i < 20 && sctpb_a.s.ask; i++) {
    sctpb_clear(&sctpb_a);
    sctpqt_ack();
  }
  CHECK(sctpqt_resets(0, 1001, 0));
  sctpqt_answer(sctpb_a.my_tsn, 1);
  sctpb_clear(&sctpb_a);
  CHECK(sctpb_send(5, 10) && sctpb_send(8, 10));
  CHECK(sctpb_word(sctpb_sent(0), 4) == 0x00050000);
}

/* A reset we already want ourselves and the peer's request for the same one
 * become one. */
static void test_sctpqt_both_want(void) {
  sctpb_up(0);
  CHECK(sctpb_send(5, 30000));
  CHECK(sctp_reset_out(&sctpb_a.s, sctpb_a.now, 5, &sctpb_ioa));
  sctpb_clear(&sctpb_a);
  sctpqt_ask1(1000, 5);
  CHECK(sctpqt_said(1000, 6));
  for (usz i = 0; i < 20 && sctpb_a.s.ask; i++) {
    sctpb_clear(&sctpb_a);
    sctpqt_ack();
  }
  CHECK(sctpqt_resets(0, 1000, 1));
  sctpb_clear(&sctpb_a);
  sctpqt_answer(sctpb_a.my_tsn, 1);
  sctpb_tick(5000);
  CHECK(sctpb_count(130) == 0 && !sctp_resetting(&sctpb_a.s, 5));
}

static void sctpqt_hook(void) {
  (void)sctpb_send(9, 10);
  CHECK(!sctpb_send(5, 10));
  CHECK(sctp_reset_out(&sctpb_a.s, sctpb_a.now, 5, &sctpb_ioa));
}

/* Calls from inside on_reset_ask: a stream used there for the first time is
 * one of "all", and the answer stays one. */
static void test_sctpqt_reentrant(void) {
  for (u16 n = 0; n < 2; n++) {
    static const u16 sid = 5;
    sctpb_up(0);
    CHECK(sctpb_send(5, 10));
    sctpb_clear(&sctpb_a);
    sctpb_a.hook = sctpqt_hook;
    sctpqt_ask(1000, &sid, n);
    sctpb_a.hook = 0;
    if (n) {
      CHECK(sctpb_sent(130).n == 18 && sctpb_count(0) == 1);
    } else { /* stream 9 first */
      CHECK(sctpqt_said(1000, 6) && sctpb_count(0) == 1);
      sctpb_clear(&sctpb_a);
      sctpb_tick(10);
      CHECK(sctpqt_resets(0, 1000, 0));
    }
    CHECK(sctp_resetting(&sctpb_a.s, 9) == !n);
    CHECK(sctpb_send(9, 10) == n);
  }
}

void test_sctp_ask(void) {
  test_sctpqt_reentrant();
  test_sctpqt_answered();
  test_sctpqt_drains_first();
  test_sctpqt_in_flight();
  test_sctpqt_refused();
  test_sctpqt_all();
  test_sctpqt_both_want();
}
