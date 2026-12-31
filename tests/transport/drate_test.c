#include "transport/recovery/congestion/drate/drate.h"

#include "test.h"

/* draft-ietf-ccwg-bbr-07 4.1. Rates are bytes/s, worked out by hand. */

#define DRATE_T0 1000000u /* start of every test's clock, in us */

/* One step that acknowledges the single packet pn. */
static drate_sample drate_t_ack(
    drate* d, u64 pn, u32 bytes, const drate_snap* p, u64 now) {
  drate_sample rs;
  drate_begin(&rs);
  drate_on_acked(d, &rs, pn, bytes, p, now);
  drate_finish(d, &rs);
  return rs;
}

/* 4.1.2.2, 4.1.2.1.2: the snapshot is C as it stood, with C.inflight
 * including the packet, rounded up to even. */
static void test_drate_snapshot(void) {
  drate      d;
  drate_snap p;
  drate_init(&d, DRATE_T0);
  CHECK(d.min_rtt_us == ~(u64)0);
  drate_on_sent(&d, DRATE_T0, 0, 1201, &p);
  drate_t_ack(&d, 1, 1201, &p, DRATE_T0 + 100);
  drate_on_lost(&d, 77);
  drate_on_sent(&d, DRATE_T0 + 150, 2000, 1201, &p);
  CHECK(p.delivered == 1201);
  CHECK(p.lost == 77);
  CHECK(p.delivered_us == DRATE_T0 + 100);
  CHECK(p.first_sent_us == DRATE_T0);
  CHECK(p.sent_us == DRATE_T0 + 150);
  CHECK(p.tx_inflight == 3202);
}

/* 4.1.2.3: a fresh sample has no RTT, no rate and no data, and a step
 * without an ACK leaves it so. */
static void test_drate_empty_step(void) {
  drate        d;
  drate_sample rs;
  drate_init(&d, DRATE_T0);
  drate_begin(&rs);
  drate_finish(&d, &rs);
  CHECK(rs.has_data == 0 && rs.rate == 0 && rs.newly_acked == 0);
  CHECK(rs.rtt_us == ~(u64)0);
}

/* 4.1.1.2.4: the interval is the longer of the two times. */
static void test_drate_longer_interval(void) {
  drate        d;
  drate_snap   a, b;
  drate_sample rs;
  /* ACK time longer: 2000 bytes over 20 ms, sent within 5 ms. */
  drate_init(&d, DRATE_T0);
  drate_on_sent(&d, DRATE_T0, 0, 1000, &a);
  drate_on_sent(&d, DRATE_T0 + 5000, 1000, 1000, &b);
  drate_begin(&rs);
  drate_on_acked(&d, &rs, 1, 1000, &a, DRATE_T0 + 20000);
  drate_on_acked(&d, &rs, 2, 1000, &b, DRATE_T0 + 20000);
  drate_finish(&d, &rs);
  CHECK(rs.send_elapsed_us == 5000 && rs.ack_elapsed_us == 20000);
  CHECK(rs.delivered == 2000 && rs.newly_acked == 2000);
  CHECK(rs.rate == 100000);
  CHECK(rs.rtt_us == 15000 && d.min_rtt_us == 15000);
  /* Send time longer: 1000 bytes sent over 40 ms, acknowledged in 10 ms. */
  a = (drate_snap){
      .delivered     = 2000,
      .delivered_us  = DRATE_T0 + 60000,
      .first_sent_us = DRATE_T0 + 20000,
      .sent_us       = DRATE_T0 + 60000,
      .tx_inflight   = 1000};
  d.min_rtt_us = 10000;
  rs           = drate_t_ack(&d, 3, 1000, &a, DRATE_T0 + 70000);
  CHECK(rs.send_elapsed_us == 40000 && rs.ack_elapsed_us == 10000);
  CHECK(rs.rate == 25000);
}

/* 4.1.2.3: an interval below C.min_rtt is no reliable rate; one equal to it
 * is. A packet's own snapshot never gives one (delivered_us <= sent_us), so
 * the first is built by hand. */
static void test_drate_below_min_rtt(void) {
  drate        d;
  drate_sample rs;
  drate_snap   p = {
      .delivered_us  = DRATE_T0 + 9000,
      .first_sent_us = DRATE_T0,
      .sent_us       = DRATE_T0,
      .tx_inflight   = 1000};
  drate_init(&d, DRATE_T0);
  rs = drate_t_ack(&d, 1, 1000, &p, DRATE_T0 + 10000);
  CHECK(rs.has_data == 1 && rs.rtt_us == 10000);
  CHECK(rs.ack_elapsed_us == 1000 && rs.delivered == 1000);
  CHECK(rs.rate == 0);
  drate_init(&d, DRATE_T0);
  p.delivered_us = DRATE_T0;
  rs             = drate_t_ack(&d, 1, 1000, &p, DRATE_T0 + 10000);
  CHECK(rs.rate == 100000);
}

/* A zero-length interval never divides. */
static void test_drate_zero_interval(void) {
  drate        d;
  drate_snap   p;
  drate_sample rs;
  drate_init(&d, DRATE_T0);
  drate_on_sent(&d, DRATE_T0, 0, 1000, &p);
  rs = drate_t_ack(&d, 1, 1000, &p, DRATE_T0);
  CHECK(rs.has_data == 1 && rs.delivered == 1000 && rs.rate == 0);
}

/* 4.1.2.3 IsNewestPacket: the newest packet of the step decides, in
 * whatever order the packets come; equal send times go by number. */
static void test_drate_newest_decides(void) {
  drate      d;
  drate_snap p[3];
  for (usz first = 0; first < 3; first++) {
    drate_sample rs;
    drate_init(&d, DRATE_T0);
    drate_on_sent(&d, DRATE_T0, 0, 1000, &p[0]);
    drate_on_sent(&d, DRATE_T0 + 3000, 1000, 1000, &p[1]);
    drate_on_sent(&d, DRATE_T0 + 3000, 2000, 1000, &p[2]);
    drate_begin(&rs);
    for (usz k = 0; k < 3; k++) {
      usz i = (first + k) % 3;
      drate_on_acked(&d, &rs, 10 + i, 1000, &p[i], DRATE_T0 + 10000);
    }
    drate_finish(&d, &rs);
    CHECK(rs.last_pn == 12 && rs.tx_inflight == 3000);
    CHECK(rs.rtt_us == 7000 && rs.last_sent_us == DRATE_T0 + 3000);
    CHECK(d.first_sent_us == DRATE_T0 + 3000);
    CHECK(rs.newly_acked == 3000 && rs.rate == 300000);
  }
}

/* 4.1.2.4, 4.1.2.3: the mark is delivered + inflight, taints the packets
 * sent under it, and clears once delivered passes it, not on reaching it. */
static void test_drate_app_limited(void) {
  drate        d;
  drate_snap   a, b, c;
  drate_sample rs;
  drate_init(&d, DRATE_T0);
  drate_mark_limited(&d, 0);
  CHECK(d.app_limited == 1); /* max(0, 1): 0 would mean not limited */
  drate_init(&d, DRATE_T0);
  drate_on_sent(&d, DRATE_T0, 0, 1000, &a);
  CHECK((a.tx_inflight & 1) == 0);
  drate_mark_limited(&d, 1000);
  drate_on_sent(&d, DRATE_T0 + 10, 1000, 1000, &b);
  CHECK(b.tx_inflight == (2000 | 1));
  rs = drate_t_ack(&d, 1, 1000, &a, DRATE_T0 + 1000);
  CHECK(rs.app_limited == 0);
  CHECK(d.app_limited == 1000); /* reached, not passed */
  rs = drate_t_ack(&d, 2, 1000, &b, DRATE_T0 + 1010);
  CHECK(rs.app_limited == 1 && rs.tx_inflight == 2000);
  CHECK(d.app_limited == 0);
  drate_on_sent(&d, DRATE_T0 + 1010, 0, 1000, &c);
  CHECK((c.tx_inflight & 1) == 0);
}

/* 4.1.2.2: sending into an empty network restarts both clocks, so an idle
 * period is not part of the interval; with data in flight they stay. */
static void test_drate_idle_restarts_clocks(void) {
  drate        d;
  drate_snap   p;
  drate_sample rs;
  drate_init(&d, DRATE_T0);
  drate_on_sent(&d, DRATE_T0 + 50000, 1000, 1000, &p);
  CHECK(p.delivered_us == DRATE_T0 && p.first_sent_us == DRATE_T0);
  drate_on_sent(&d, DRATE_T0 + 900000, 0, 1000, &p);
  CHECK(p.delivered_us == DRATE_T0 + 900000);
  CHECK(p.first_sent_us == DRATE_T0 + 900000);
  rs = drate_t_ack(&d, 1, 1000, &p, DRATE_T0 + 910000);
  CHECK(rs.rate == 100000);
}

/* Packets in flight across drate_init: their snapshot is of the old
 * counters. The bytes count, but there is no sample: no rate, no RTT, no
 * send time for the clock. The next packet samples as usual. */
static void test_drate_init_with_inflight(void) {
  drate        d;
  drate_snap   old, p;
  drate_sample rs;
  drate_init(&d, DRATE_T0);
  d.delivered = 5000000;
  d.lost      = 9000;
  drate_on_sent(&d, DRATE_T0 + 10, 1000, 1000, &old);
  drate_init(&d, DRATE_T0 + 5000);
  CHECK(d.delivered == 0 && d.lost == 0 && d.app_limited == 0);
  CHECK(
      d.delivered_us == DRATE_T0 + 5000 && d.first_sent_us == DRATE_T0 + 5000);
  drate_on_sent(&d, DRATE_T0 + 6000, 1000, 1000, &p);
  rs = drate_t_ack(&d, 1, 1000, &old, DRATE_T0 + 15000);
  CHECK(rs.has_data == 0 && rs.rate == 0 && rs.newly_acked == 1000);
  CHECK(rs.rtt_us == ~(u64)0 && d.min_rtt_us == ~(u64)0);
  CHECK(d.delivered == 1000 && d.first_sent_us == DRATE_T0 + 5000);
  drate_on_acked_bare(&d, &rs, 0, DRATE_T0 + 20, DRATE_T0 + 15000);
  CHECK(d.first_sent_us == DRATE_T0 + 5000);
  rs = drate_t_ack(&d, 2, 1000, &p, DRATE_T0 + 15000);
  CHECK(rs.has_data == 1 && rs.rate == 200000); /* 2000 bytes in 10 ms */
  /* Old counters below the new ones: only the time tells. */
  drate_init(&d, DRATE_T0);
  d.delivered = 500;
  drate_on_sent(&d, DRATE_T0 + 10, 1000, 1000, &old);
  drate_init(&d, DRATE_T0 + 5000);
  rs = drate_t_ack(&d, 1, 1000, &old, DRATE_T0 + 15000);
  CHECK(rs.has_data == 0 && rs.newly_acked == 1000);
  /* Sent in the very microsecond of drate_init: only the counters tell. */
  for (int by_lost = 0; by_lost < 2; by_lost++) {
    drate_init(&d, DRATE_T0);
    d.delivered = by_lost ? 0 : 5000000;
    d.lost      = by_lost ? 9000 : 0;
    drate_on_sent(&d, DRATE_T0 + 9000, 0, 1000, &old);
    drate_init(&d, DRATE_T0 + 9000);
    rs = drate_t_ack(&d, 1, 1000, &old, DRATE_T0 + 19000);
    CHECK(rs.has_data == 0 && rs.rate == 0 && rs.lost == 0);
    CHECK(rs.newly_acked == 1000 && d.delivered == 1000);
  }
}

/* C.min_rtt is the minimum, not the last RTT. */
static void test_drate_min_rtt_keeps_lowest(void) {
  drate      d;
  drate_snap p;
  drate_init(&d, DRATE_T0);
  drate_on_sent(&d, DRATE_T0, 0, 1000, &p);
  drate_t_ack(&d, 1, 1000, &p, DRATE_T0 + 10000);
  drate_on_sent(&d, DRATE_T0 + 10000, 0, 1000, &p);
  CHECK(drate_t_ack(&d, 2, 1000, &p, DRATE_T0 + 30000).rtt_us == 20000);
  CHECK(d.min_rtt_us == 10000);
}

/* RS.is_app_limited is the newest packet's, not that of any packet in the
 * step. Packets 2 and 4 are sent under a mark, 3 is not; each pair is
 * acknowledged in both orders. */
static void test_drate_app_limited_newest(void) {
  for (usz swap = 0; swap < 2; swap++) {
    for (usz lo = 0; lo < 2; lo++) {
      drate        d;
      drate_snap   a, p[3];
      drate_sample rs;
      drate_init(&d, DRATE_T0);
      drate_on_sent(&d, DRATE_T0, 0, 1000, &a);
      drate_mark_limited(&d, 0);
      drate_on_sent(&d, DRATE_T0 + 10, 1000, 1000, &p[0]);
      drate_t_ack(&d, 1, 1000, &a, DRATE_T0 + 1000); /* clears the mark */
      drate_on_sent(&d, DRATE_T0 + 1000, 1000, 1000, &p[1]);
      drate_mark_limited(&d, 2000);
      drate_on_sent(&d, DRATE_T0 + 1010, 2000, 1000, &p[2]);
      drate_begin(&rs);
      drate_on_acked(
          &d, &rs, 2 + lo + swap, 1000, &p[lo + swap], DRATE_T0 + 3000);
      drate_on_acked(
          &d, &rs, 3 + lo - swap, 1000, &p[1 + lo - swap], DRATE_T0 + 3000);
      drate_finish(&d, &rs);
      CHECK(rs.last_pn == 3 + lo && rs.app_limited == (int)lo);
    }
  }
}

/* 4.1.1.2.2 to 4.1.1.2.4: 1000-byte packets sent 1 ms apart. The first ACK
 * is held for 19 ms and the rest come 1 ms later at one instant: ACK time
 * alone would give 19000 bytes per ms, the send rate caps it at 1000. */
static void test_drate_ack_compression(void) {
  drate        d;
  drate_snap   p[20];
  drate_sample rs;
  drate_init(&d, DRATE_T0);
  for (usz i = 0; i < 19; i++) {
    drate_on_sent(&d, DRATE_T0 + i * 1000, i * 1000, 1000, &p[i]);
  }
  drate_t_ack(&d, 0, 1000, &p[0], DRATE_T0 + 19000);
  drate_on_sent(&d, DRATE_T0 + 19000, 18000, 1000, &p[19]);
  for (usz i = 1; i < 20; i++) { /* each its own step, all at one time */
    rs = drate_t_ack(&d, i, 1000, &p[i], DRATE_T0 + 20000);
    CHECK(rs.has_data == 1 && rs.rate > 0 && rs.rate <= 1000000);
  }
  CHECK(rs.ack_elapsed_us == 1000 && rs.delivered == 19000);
  CHECK(rs.rate == 1000000);
}

/* ACKed bytes without a snapshot: delivered and the send clock advance,
 * whichever of the two kinds of ACK comes first in the step. */
static void test_drate_bare(void) {
  drate        d;
  drate_snap   a;
  drate_sample rs;
  for (int bare_first = 0; bare_first < 2; bare_first++) {
    drate_init(&d, DRATE_T0);
    drate_on_sent(&d, DRATE_T0, 0, 1000, &a);
    drate_begin(&rs);
    if (bare_first) {
      drate_on_acked_bare(&d, &rs, 500, DRATE_T0 + 4000, DRATE_T0 + 10000);
    }
    drate_on_acked(&d, &rs, 1, 1000, &a, DRATE_T0 + 10000);
    if (!bare_first) {
      drate_on_acked_bare(&d, &rs, 500, DRATE_T0 + 4000, DRATE_T0 + 10000);
    }
    drate_finish(&d, &rs);
    CHECK(rs.newly_acked == 1500 && d.delivered == 1500);
    CHECK(rs.rate == 150000 && rs.last_pn == 1);
    CHECK(rs.last_sent_us == DRATE_T0 + 4000);
    CHECK(d.first_sent_us == DRATE_T0 + 4000);
  }
  drate_begin(&rs); /* a step with nothing else: no sample */
  drate_on_acked_bare(&d, &rs, 500, DRATE_T0 + 6000, DRATE_T0 + 12000);
  drate_finish(&d, &rs);
  CHECK(rs.has_data == 0 && rs.rate == 0 && rs.newly_acked == 500);
  CHECK(d.delivered_us == DRATE_T0 + 12000);
  CHECK(d.first_sent_us == DRATE_T0 + 6000);
}

/* 4.1.1.2.4 with bare bytes sent after the newest snapshot: they count in
 * delivered, so the send interval reaches their send time. 1000 bytes per
 * ms: packet 20 has the snapshot, 21 to 39 do not. */
static void test_drate_bare_tail(void) {
  drate        d;
  drate_sample rs;
  drate_snap   p = {
      .delivered_us  = DRATE_T0 + 19500,
      .first_sent_us = DRATE_T0,
      .sent_us       = DRATE_T0 + 20000,
      .tx_inflight   = 20000};
  drate_init(&d, DRATE_T0);
  drate_begin(&rs);
  for (u64 i = 1; i < 20; i++) {
    drate_on_acked_bare(&d, &rs, 1000, DRATE_T0 + i * 1000, DRATE_T0 + 40000);
  }
  drate_on_acked(&d, &rs, 20, 1000, &p, DRATE_T0 + 40000);
  for (u64 i = 21; i < 40; i++) {
    drate_on_acked_bare(&d, &rs, 1000, DRATE_T0 + i * 1000, DRATE_T0 + 40000);
  }
  drate_finish(&d, &rs);
  CHECK(rs.delivered == 39000 && rs.ack_elapsed_us == 20500);
  CHECK(rs.send_elapsed_us == 39000 && rs.rate == 1000000);
}

/* RS.lost is C.lost - P.lost, with the losses of the step itself. */
static void test_drate_lost(void) {
  drate        d;
  drate_snap   p;
  drate_sample rs;
  drate_init(&d, DRATE_T0);
  drate_on_lost(&d, 300);
  drate_on_sent(&d, DRATE_T0, 0, 1000, &p);
  drate_on_lost(&d, 20);
  drate_begin(&rs);
  drate_on_acked(&d, &rs, 1, 1000, &p, DRATE_T0 + 1000);
  drate_on_lost(&d, 5);
  drate_finish(&d, &rs);
  CHECK(rs.prior_lost == 300 && rs.lost == 25 && d.lost == 325);
}

/* The 32-bit snapshot read back across 2^32 bytes and 2^32 us. */
static void test_drate_wrap(void) {
  drate        d;
  drate_snap   p;
  drate_sample rs;
  u64          edge = (u64)7 << 32;
  drate_init(&d, 5);
  d.delivered    = edge - 500;
  d.lost         = edge - 10;
  d.delivered_us = d.first_sent_us = edge - 3000;
  drate_on_sent(&d, edge + 1000, 1000, 1000, &p);
  drate_on_lost(&d, 30);
  rs = drate_t_ack(&d, 1, 1000, &p, edge + 7000);
  CHECK(rs.prior_delivered == edge - 500 && rs.delivered == 1000);
  CHECK(rs.prior_lost == edge - 10 && rs.lost == 30);
  CHECK(rs.send_elapsed_us == 4000 && rs.ack_elapsed_us == 10000);
  CHECK(rs.rtt_us == 6000 && rs.last_sent_us == edge + 1000);
  CHECK(d.first_sent_us == edge + 1000 && rs.rate == 100000);
  /* Started and sent before the edge, acknowledged after it. */
  drate_init(&d, edge - 5000);
  drate_on_sent(&d, edge - 1000, 1000, 1000, &p);
  rs = drate_t_ack(&d, 1, 1000, &p, edge + 7000);
  CHECK(rs.has_data == 1 && rs.rtt_us == 8000 && rs.ack_elapsed_us == 12000);
  CHECK(rs.last_sent_us == edge - 1000 && d.first_sent_us == edge - 1000);
  /* All of its times after the edge: still newer than the start. */
  drate_on_sent(&d, edge + 8000, 1000, 1000, &p);
  rs = drate_t_ack(&d, 2, 1000, &p, edge + 17000);
  CHECK(rs.has_data == 1 && rs.rtt_us == 9000 && rs.rate == 100000);
}

void test_drate(void) {
  test_drate_snapshot();
  test_drate_empty_step();
  test_drate_longer_interval();
  test_drate_below_min_rtt();
  test_drate_zero_interval();
  test_drate_newest_decides();
  test_drate_app_limited();
  test_drate_idle_restarts_clocks();
  test_drate_init_with_inflight();
  test_drate_min_rtt_keeps_lowest();
  test_drate_app_limited_newest();
  test_drate_ack_compression();
  test_drate_bare();
  test_drate_bare_tail();
  test_drate_lost();
  test_drate_wrap();
}
