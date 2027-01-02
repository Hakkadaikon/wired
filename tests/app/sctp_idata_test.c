#include "app/sctp_bench.h"
#include "app/webrtc/sctp/sctp_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* Message interleaving, RFC 8260: I-DATA and I-FORWARD-TSN. */

#define SCTPIT_ONE 3 /* B and E */
#define SCTPIT_UN 4

static sctpb_end sctpit_was;

static void sctpit_up(void) {
  sctpb_offer(0, 1);
  sctpb_up_ext(0, 2, 1 << 20, SCTPB_PEER_TSN);
  sctpb_plain();
}

static void sctpit_put(u32 tsn, u16 sid, u32 mid, u32 word, u8 fl, usz n) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_idata(tsn, sid, mid, word, fl, n);
  sctpb_feed();
}

static int sctpit_send(u16 sid, int un, u16 kind, usz n) {
  const sctp_sendopt o = {
      .sid = sid, .ppid = 51, .unordered = un, .pr_kind = kind};
  return sctpb_send_opt(&o, n);
}

/* ABORT with Protocol Violation (RFC 8260 2.2.3, 2.3.1). */
static int sctpit_violation(void) {
  return sctpb_a.downs == 1 && be_get_be16(sctpb_sent(6).p) == 13;
}

/* RFC 8260 2.2.1, 5: types 64 and 194 in Supported Extensions when we offer
 * them, and only then. */
static void test_sctpit_offer(void) {
  for (int on = 0; on < 2; on++) {
    wired_span b;
    sctpb_offer(0, on);
    sctpb_init(&sctpb_a, 0);
    sctpb_plain();
    sctp_connect(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
    b = sctpb_sent(1);
    CHECK(b.n == 28 && sctpb_word(b, 20) == (on ? 0x80080008 : 0x80080006));
    CHECK(sctpb_word(b, 24) == (on ? 0x82c040c2 : 0x82c00000));
  }
}

/* RFC 8260 2.1: the chunk, field by field; the PPID in the first and the FSN
 * in the others; the reserved field 0. */
static void test_sctpit_wire(void) {
  wired_span b[3];
  u8         t[3];
  sctpit_up();
  CHECK(sctpit_send(5, 0, 0, 10));
  CHECK(sctpb_count(0) == 0 && sctpb_sent(64).n == 26);
  sctpb_clear(&sctpb_a);
  CHECK(sctpit_send(5, 0, 0, 2500));
  for (usz i = 0; i < 3; i++) {
    b[i] = sctpb_at(i, 0, &t[i]);
    CHECK(t[i] == 64 && sctpb_word(b[i], 0) == sctpb_a.my_tsn + 1 + i);
    CHECK(sctpb_word(b[i], 4) == 0x00050000 && sctpb_word(b[i], 8) == 1);
    CHECK(sctpb_word(b[i], 12) == (i ? i : 51));
    CHECK(b[i].p[-3] == (i == 0) * 2 + (i == 2));
  }
  CHECK(b[0].n == 16 + 1084 && b[0].n + b[1].n + b[2].n == 48 + 2500);
}

/* RFC 8260 2.1: ordered and unordered messages have MIDs of their own. */
static void test_sctpit_mids(void) {
  static const u8  un[]  = {0, 1, 1, 0};
  static const u32 mid[] = {0, 0, 1, 1};
  sctpit_up();
  for (usz i = 0; i < 4; i++) {
    sctpb_clear(&sctpb_a);
    CHECK(sctpit_send(5, un[i], 0, 10));
    CHECK(sctpb_word(sctpb_sent(64), 8) == mid[i]);
    CHECK(sctpb_sent(64).p[-3] == (un[i] ? 7 : 3));
  }
  for (u16 i = 0; i < 3; i++) { /* streams without ordered messages */
    sctpb_clear(&sctpb_a);
    CHECK(sctpit_send(6 + i % 2, 1, 0, 10));
    CHECK(sctpb_word(sctpb_sent(64), 8) == i / 2);
  }
}

/* RFC 8260 2.2.1: a peer that does not know I-DATA gets DATA, and may not
 * send I-DATA (2.2.3) or I-FORWARD-TSN (2.3.1). */
static void test_sctpit_fallback(void) {
  for (usz i = 0; i < 2; i++) {
    sctpb_offer(0, 1);
    sctpb_up(0);
    sctpb_plain();
    CHECK(sctpb_send(5, 10) && sctpb_count(0) == 1 && !sctpb_count(64));
    if (i) {
      sctpb_pkt(sctpb_a.my_tag);
      sctpb_chunk(194, 0);
      sctpb_u32(1001);
      sctpb_feed();
    } else {
      sctpit_put(1000, 1, 0, 53, SCTPIT_ONE, 4);
    }
    CHECK(sctpit_violation());
  }
}

/* A peer that offers it to one that does not: the same. */
static void test_sctpit_not_offered(void) {
  sctpb_up_ext(0, 2, 1 << 20, SCTPB_PEER_TSN);
  CHECK(sctpb_send(5, 10) && sctpb_count(0) == 1);
  sctpit_put(1000, 1, 0, 53, SCTPIT_ONE, 4);
  CHECK(sctpit_violation());
}

/* RFC 8260 2.2.3, 2.3.1: no DATA and no FORWARD TSN once I-DATA is
 * negotiated; nor numbers that cannot be. */
static void test_sctpit_violations(void) {
  sctpit_up();
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(1000, 1, 0, SCTPIT_ONE, 4);
  sctpb_feed();
  CHECK(sctpit_violation());
  sctpit_up();
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(192, 0);
  sctpb_u32(1001);
  sctpb_feed();
  CHECK(sctpit_violation());
  sctpit_up();
  sctpit_put(1000, 1, 0, 0, 1, 4); /* FSN 0 is the first chunk's */
  CHECK(sctpit_violation());
  sctpit_up();
  sctpit_put(1001, 1, 0, 2, 0, 4);
  CHECK(!sctpb_a.downs);
  sctpit_put(1002, 1, 0, 2, 0, 4); /* FSN 2 under another TSN */
  CHECK(sctpit_violation());
}

/* RFC 8260 2.1, 2.2.3: messages of two streams, and an unordered one,
 * chunk by chunk in turns; each is whole by MID and FSN. */
static void test_sctpit_interleaved_in(void) {
  sctpit_up();
  sctpit_put(1000, 1, 0, 53, 2, 100);
  sctpit_put(1001, 2, 0, 54, 2, 200);
  sctpit_put(1002, 1, 0, 55, 2 | SCTPIT_UN, 300);
  sctpit_put(1003, 1, 0, 1, 0, 10);
  sctpit_put(1004, 1, 0, 1, 1 | SCTPIT_UN, 1);
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.msg[0].n == 301);
  CHECK(sctpb_a.msg[0].ppid == 55 && sctpb_a.msg[0].sid == 1);
  sctpit_put(1006, 1, 0, 2, 1, 10);
  CHECK(sctpb_a.nmsg == 2 && sctpb_a.msg[1].n == 120);
  CHECK(sctpb_a.msg[1].ppid == 53);
  sctpit_put(1005, 2, 0, 1, 1, 10);
  CHECK(sctpb_a.nmsg == 3 && sctpb_a.msg[2].n == 210);
  CHECK(sctpb_a.msg[2].ppid == 54 && sctpb_a.msg[2].sid == 2);
  CHECK(sctpb_a.s.rx_n == 0 && sctpb_a.s.rx_nfree == SCTP_RX_BLOCKS);
}

/* Order within a stream by MID, over the end of its 32 bits, and not by the
 * 16 of an SSN. */
static void test_sctpit_order(void) {
  sctpit_up();
  sctpit_put(1000, 1, 0, 53, SCTPIT_ONE, 1);
  sctp_stream_find(&sctpb_a.s, 1)->in = 0xffffffff;
  sctpit_put(1001, 1, 1, 53, SCTPIT_ONE, 4);
  sctpit_put(1002, 1, 0, 53, SCTPIT_ONE, 3);
  CHECK(sctpb_a.nmsg == 1);
  sctpit_put(1003, 1, 0xffffffff, 53, SCTPIT_ONE, 2);
  CHECK(sctpb_a.nmsg == 4);
  for (usz i = 0; i < 4; i++) {
    CHECK(sctpb_a.msg[i].n == i + 1);
  }
  sctpit_put(1004, 1, 0x10002, 53, SCTPIT_ONE, 2);
  CHECK(sctpb_a.nmsg == 4);
}

/* RFC 8260 2.3.1: I-FORWARD-TSN out. Each stream once per order, with the U
 * bit and the highest MID. */
static void test_sctpit_forward_out(void) {
  wired_span b;
  sctpit_up();
  CHECK(sctpit_send(5, 0, SCTP_PR_RTX, 10));
  CHECK(sctpit_send(5, 0, SCTP_PR_RTX, 10));
  CHECK(sctpit_send(5, 1, SCTP_PR_RTX, 10));
  CHECK(sctpit_send(6, 1, SCTP_PR_RTX, 10));
  sctpb_clear(&sctpb_a);
  sctpb_tick(1000);
  b = sctpb_sent(194);
  CHECK(sctpb_count(192) == 0 && b.n == 4 + 3 * 8);
  CHECK(sctpb_word(b, 0) == sctpb_a.my_tsn + 3);
  CHECK(sctpb_word(b, 4) == 0x00050000 && sctpb_word(b, 8) == 1);
  CHECK(sctpb_word(b, 12) == 0x00050001 && sctpb_word(b, 16) == 0);
  CHECK(sctpb_word(b, 20) == 0x00060001 && sctpb_word(b, 24) == 0);
}

static void sctpit_fwd(u32 tsn, u16 sid, u16 un, u32 mid) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(194, 0xff);
  sctpb_u32(tsn);
  sctpb_u16(sid);
  sctpb_u16(0xfffe | un); /* reserved bits are ignored */
  sctpb_u32(mid);
  sctpb_feed();
}

/* RFC 8260 2.3.1: I-FORWARD-TSN in: what is skipped is forgotten, in its own
 * order only, and what waited for it is delivered. */
static void test_sctpit_forward_in(void) {
  sctpit_up();
  sctpit_put(1000, 1, 0, 53, 2, 10);             /* ordered 0, begun */
  sctpit_put(1001, 1, 0, 53, 2 | SCTPIT_UN, 10); /* unordered 0, begun */
  sctpit_put(1002, 2, 0, 53, 2, 10);             /* another stream */
  sctpit_put(1004, 1, 2, 53, SCTPIT_ONE, 7);     /* waits */
  CHECK(sctpb_a.nmsg == 0);
  sctpit_fwd(1003, 1, 0, 1);
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.msg[0].n == 7);
  CHECK(sctpb_a.s.rx_n == 2 && sctpb_a.s.rx_cum == 1004);
  sctpit_fwd(1005, 1, 1, 0);
  CHECK(sctpb_a.s.rx_n == 1);
  sctpit_put(1006, 2, 0, 1, 1, 10);
  CHECK(sctpb_a.nmsg == 2 && sctpb_a.msg[1].n == 20 && sctpb_a.s.rx_n == 0);
  sctpit_was = sctpb_a;
  sctpit_fwd(1006 + (1 << 18) + 1, 1, 0, 1); /* out of all proportion */
  CHECK(sctpit_violation() && sctpit_was.downs == 0);
}

/* A message cut off half way while another stream's is interleaved with it:
 * only its own chunks are given up. */
static void test_sctpit_abandon_one(void) {
  sctpit_up();
  sctpb_a.s.cwnd = 3000;
  CHECK(sctpit_send(5, 0, SCTP_PR_RTX, 9000));
  CHECK(sctpit_send(6, 0, SCTP_PR_NONE, 9000));
  CHECK(sctpb_a.s.tx_nxt == 3);
  sctpb_tick(1000);
  for (u32 i = 0; i < 3; i++) {
    const sctp_txent* e = sctp_tx_at(&sctpb_a.s, i);
    CHECK((e->st == SCTP_TX_ABANDONED) == (e->sid == 5));
  }
  CHECK(sctp_stream_find(&sctpb_a.s, 5)->pend == 0);
  CHECK(sctp_stream_find(&sctpb_a.s, 6)->pend > 0);
}

/* The same for an ordered and an unordered message with the same MID. */
static void test_sctpit_abandon_lane(void) {
  sctpit_up();
  CHECK(sctpit_send(5, 1, SCTP_PR_NONE, 10));
  CHECK(sctpit_send(5, 0, SCTP_PR_RTX, 10));
  sctpb_tick(1000);
  CHECK(sctp_tx_at(&sctpb_a.s, 0)->st == SCTP_TX_FLIGHT);
  CHECK(sctp_tx_at(&sctpb_a.s, 1)->st == SCTP_TX_ABANDONED);
}

/* RFC 8260 2.3.2: a reset puts the MIDs of both orders back to 0. */
static void test_sctpit_reset(void) {
  sctpit_up();
  CHECK(sctpit_send(5, 1, 0, 1) && sctpit_send(5, 0, 0, 1));
  CHECK(sctp_reset_out(&sctpb_a.s, sctpb_a.now, 5, &sctpb_ioa));
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(130, 0);
  sctpb_u32(0x0010000c);
  sctpb_u32(sctpb_a.my_tsn);
  sctpb_u32(1);
  sctpb_feed();
  for (int un = 0; un < 2; un++) {
    sctpb_clear(&sctpb_a);
    CHECK(sctpit_send(5, un, 0, 1));
    CHECK(sctpb_word(sctpb_sent(64), 8) == 0);
  }
}

/* Chunks [from, to) of one message of stream 1, 1000 bytes each, none of
 * them the last. */
static void sctpit_span(u32 tsn, u32 mid, u32 from, u32 to, u8 un) {
  for (u32 i = from; i < to; i++) {
    u8 fl = (u8)((i == 0) * 2 | un);
    sctpit_put(tsn + i - from, 1, mid, i ? i : 53, fl, 1000);
  }
}

static int sctpit_sending_same(void) {
  return sctpb_a.s.tx_una == 0 && sctpb_a.s.tx_held == 0;
}

/* RFC 8260 2.1: chunks of one message stay neighbours, whatever MIDs come
 * in between, so that its size is known while it grows. */
static void test_sctpit_far_mid(void) {
  for (u8 un = 0; un <= SCTPIT_UN; un += SCTPIT_UN) {
    sctpit_up();
    sctpit_span(1000, 0, 0, 60, un);
    sctpit_put(1060, 1, 0x80000000, 7, un, 1);
    sctpit_span(1061, 0, 60, 65, un);
    CHECK(!sctpb_a.downs);
    sctpit_put(1066, 1, 0, 65, un, 1000);
    CHECK(sctpit_violation());
    sctpit_fwd(1070, 1, un / SCTPIT_UN, 0x80000001);
    CHECK(sctpb_a.nmsg == 0 && sctpb_a.nparts == 0 && sctpit_sending_same());
  }
}

/* The chunks held, longer than they came: as if arrival had not measured
 * them. */
static void sctpit_stretch(void) {
  for (usz i = 0; i < 60; i++) {
    sctpb_a.s.rxq[i].len = 1024;
  }
}

/* RFC 8841 6.1: the limit holds where a message is put together, too. */
static void test_sctpit_take_limit(void) {
  sctpit_up();
  sctpit_span(1001, 1, 0, 60, 0);
  sctpit_put(1061, 1, 1, 60, 0, 1000);
  sctpit_put(1062, 1, 1, 61, 0, 1000);
  sctpit_put(1063, 1, 1, 62, 0, 1000);
  sctpit_put(1064, 1, 1, 63, 0, 1000);
  sctpit_put(1065, 1, 1, 64, 1, 1000);
  CHECK(sctpb_a.nmsg == 0 && !sctpb_a.downs);
  sctpit_stretch();
  sctpit_put(1000, 1, 0, 53, SCTPIT_ONE, 7);
  CHECK(sctpit_violation() && sctpb_a.nmsg == 1 && sctpit_sending_same());
}

/* RFC 8841 6.1: an FSN no message we take can reach. */
static void test_sctpit_fsn_limit(void) {
  sctpit_up();
  sctpit_put(1000, 1, 0, SCTP_MSG_MAX - 1, 0, 1);
  CHECK(!sctpb_a.downs);
  sctpit_put(1001, 1, 0, SCTP_MSG_MAX, 0, 1);
  CHECK(sctpit_violation());
}

/* A MID whose turn has passed, as after I-FORWARD-TSN when a chunk was still
 * on its way: acknowledged and dropped. What follows is not held up. */
static void test_sctpit_past_mid(void) {
  sctpit_up();
  sctpit_put(1000, 1, 0, 53, SCTPIT_ONE, 1);
  sctpit_put(1001, 1, 0, 53, SCTPIT_ONE, 2);
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.s.rx_n == 0);
  CHECK(sctpb_a.s.rx_cum == 1001 && !sctpb_a.downs);
  sctpit_put(1002, 1, 1, 53, SCTPIT_ONE, 3);
  CHECK(sctpb_a.nmsg == 2 && sctpb_a.msg[1].n == 3);
}

/* Skipped messages over the end of the MIDs, in order. */
static void test_sctpit_skip_wrap(void) {
  sctpit_up();
  sctpit_put(1000, 1, 0, 53, SCTPIT_ONE, 1);
  sctp_stream_find(&sctpb_a.s, 1)->in = 0xfffffffe;
  sctpit_put(1002, 1, 0xffffffff, 53, SCTPIT_ONE, 2);
  sctpit_put(1003, 1, 0, 53, SCTPIT_ONE, 3);
  sctpit_put(1004, 1, 1, 53, 2, 4);
  sctpit_put(1005, 1, 3, 53, SCTPIT_ONE, 5);
  CHECK(sctpb_a.nmsg == 1);
  sctpit_fwd(1006, 1, 0, 2);
  CHECK(sctpb_a.nmsg == 4 && sctpb_a.s.rx_n == 0);
  CHECK(sctpb_a.msg[1].n == 2 && sctpb_a.msg[2].n == 3);
  CHECK(sctpb_a.msg[3].n == 5);
}

/* The first entry of an I-FORWARD-TSN ends the association: the second one
 * delivers nothing any more. */
static void test_sctpit_end_is_end(void) {
  sctpit_up();
  sctpit_span(1001, 1, 0, 65, 0);
  sctpit_put(1066, 1, 1, 65, 1, 1);
  sctpit_put(1067, 2, 1, 53, SCTPIT_ONE, 5);
  CHECK(sctpb_a.nmsg == 0 && sctpb_a.s.rx_n == 67);
  sctpit_stretch();
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(194, 0);
  sctpb_u32(1068);
  for (u32 sid = 1; sid < 3; sid++) {
    sctpb_u32(sid << 16);
    sctpb_u32(1);
  }
  sctpb_feed();
  CHECK(sctpit_violation() && sctpb_a.nmsg == 0 && sctpb_a.s.rx_n == 0);
}

static int sctpit_both(u16 sid, int un, usz n) {
  static u8          b[SCTP_MSG_MAX];
  const sctp_sendopt o = {.sid = sid, .ppid = 51, .unordered = un};
  for (usz i = 0; i < n; i++) {
    b[i] = (u8)(i * 7 + n);
  }
  return sctp_send(
             &sctpb_a.s, sctpb_a.now, &o, wired_span_of(b, n), &sctpb_ioa) &&
         sctp_send(
             &sctpb_b.s, sctpb_b.now, &o, wired_span_of(b, n), &sctpb_iob);
}

/* Both ends over a link that loses and reorders. */
static void test_sctpit_lossy(void) {
  for (u32 seed = 1; seed < 9; seed++) {
    usz sent = 0;
    sctpb_offer(0, 1);
    sctpb_join(0);
    sctpb_plain();
    CHECK(sctpb_a.s.idata && sctpb_b.s.idata);
    sctpb_link(50, 50, seed);
    for (usz i = 0; i < 60; i++) {
      sent += (usz)sctpit_both((u16)(i % 7), i % 3 == 0, 1 + i * 397 % 20000);
      sctpb_run(400);
    }
    sctpb_link(0, 0, seed);
    sctpb_run(60000);
    CHECK(sent > 40 && sctpb_a.nmsg == sent && sctpb_b.nmsg == sent);
    CHECK(sctpb_a.s.rx_n == 0 && sctpb_a.s.tx_held == 0);
    CHECK(sctpb_a.s.tx_nfree == SCTP_TX_BLOCKS);
  }
}

void test_sctp_idata(void) {
  test_sctpit_offer();
  test_sctpit_wire();
  test_sctpit_mids();
  test_sctpit_fallback();
  test_sctpit_not_offered();
  test_sctpit_violations();
  test_sctpit_interleaved_in();
  test_sctpit_order();
  test_sctpit_forward_out();
  test_sctpit_forward_in();
  test_sctpit_abandon_one();
  test_sctpit_abandon_lane();
  test_sctpit_reset();
  test_sctpit_far_mid();
  test_sctpit_take_limit();
  test_sctpit_fsn_limit();
  test_sctpit_past_mid();
  test_sctpit_skip_wrap();
  test_sctpit_end_is_end();
  test_sctpit_lossy();
}
