#include "app/webrtc/cc/rcbreak.h"
#include "app/webrtc/cc/rcmath.h"
#include "app/webrtc/cc/rcrate.h"
#include "app/webrtc/cc/rcsent.h"
#include "test.h"

/* The parts of the media rate control. The numbers of the equations were
 * computed with Python from the formulas of the RFCs. */

static int rcct_near(u64 a, u64 b, u64 permille) {
  return a * 1000 >= b * (1000 - permille) && a * 1000 <= b * (1000 + permille);
}

static void test_rcmath(void) {
  CHECK(rcmath_sqrt(0) == 0 && rcmath_sqrt(1) == 1 && rcmath_sqrt(3) == 1);
  CHECK(rcmath_sqrt(1ull << 32) == 65536);
  CHECK(rcmath_sqrt((u64)-1) == 0xffffffff);
  CHECK(rcmath_sqrt(99980001) == 9999 && rcmath_sqrt(99980000) == 9998);
  CHECK(rcmath_exp_neg(0) == 65536);
  CHECK(rcct_near(rcmath_exp_neg(16384), 51039, 1));
  CHECK(rcct_near(rcmath_exp_neg(32768), 39749, 1));
  CHECK(rcct_near(rcmath_exp_neg(65536), 24109, 1));
  CHECK(rcct_near(rcmath_exp_neg(163840), 5379, 2));
  CHECK(rcmath_exp_neg(12 << 16) <= 1 && rcmath_exp_neg(0xffffffff) == 0);
}

/* RFC 5348 3.1 and RFC 8083 4.3. */
static void test_rcmath_tcp(void) {
  CHECK(rcct_near(rcmath_tcp_bps(1100, 50, 655), 1977681, 2));
  CHECK(rcct_near(rcmath_tcp_bps(1100, 150, 3277), 216227, 2));
  CHECK(rcct_near(rcmath_tcp_bps(200, 20, 66), 3059742, 5));
  CHECK(rcct_near(rcmath_tcp_bps(1100, 100, 32768), 3673, 2));
  CHECK(rcct_near(rcmath_tcp_bps(1100, 50, 65536), 723, 3));
  CHECK(rcct_near(rcmath_tcp_simple_bps(1100, 50, 655), 2156143, 2));
  CHECK(rcct_near(rcmath_tcp_simple_bps(1100, 100, 32768), 152421, 2));
  CHECK(rcmath_tcp_bps(1100, 0, 0) == 0xffffffff);
}

/* ---- receiver reports ---- */

static rctfrc rcct_t;

static void rcct_step(u32 expected, u32 lost, u32 bps, int limited) {
  const rctfrc_in in = {{expected, lost, 0}, 1000, 50, 1100, bps, (u8)limited};
  rctfrc_step(&rcct_t, &in);
}

/* RFC 5348 4.3: twice what arrives at most, nothing while there is no more
 * to send, and never outside the bounds. */
static void test_rctfrc_grows(void) {
  rctfrc_init(&rcct_t, 1000000, 150000, 6000000);
  rcct_step(100, 0, 900000, 1);
  CHECK(rcct_t.bps == 1800000);
  rcct_step(200, 0, 1800000, 0);
  CHECK(rcct_t.bps == 1800000);
  for (int i = 0; i < 5; i++) {
    rcct_step(200, 0, rcct_t.bps, 1);
  }
  CHECK(rcct_t.bps == 6000000);
  rctfrc_init(&rcct_t, 1, 150000, 6000000);
  CHECK(rcct_t.bps == 150000);
}

/* RFC 5348 5.4: a loss counts less from the fifth interval on and nothing
 * after the eighth. */
static void test_rctfrc_loss(void) {
  rctfrc_init(&rcct_t, 1000000, 150000, 6000000);
  rcct_step(100, 4, 1000000, 1);
  CHECK(rctfrc_loss(&rcct_t) == 65536 * 4 / 100);
  for (int i = 0; i < 7; i++) {
    u32 was = rctfrc_loss(&rcct_t);
    CHECK(rctfrc_losing(&rcct_t) == (i < 3));
    rcct_step(100, 0, 1000000, 1);
    CHECK(rctfrc_loss(&rcct_t) < was && rctfrc_loss(&rcct_t) > 0);
  }
  CHECK(rctfrc_loss(&rcct_t) == 65536 * 4 / 3000); /* 1 of 30 parts */
  rcct_step(100, 0, 1000000, 1);
  CHECK(rctfrc_loss(&rcct_t) == 0);
}

/* A tenth lost: no more than what arrived. After a loss the rate grows
 * slowly near the one that was too much, and faster away from it. */
static void test_rctfrc_falls(void) {
  rctfrc_init(&rcct_t, 2000000, 150000, 6000000);
  rcct_step(200, 20, 2000000, 1);
  CHECK(rcct_t.bps <= 1800000 && rcct_t.top_bps == 1800000);
  rcct_t.bps = 1000000;
  rcct_step(10000, 0, 1000000, 1);
  CHECK(rcct_t.bps == 1250000);
  rcct_t.bps = 1600000;
  rcct_step(10000, 0, 1600000, 1);
  CHECK(rcct_t.bps == 1680000);
  rcct_step(100, 100, 1600000, 1);
  CHECK(rcct_t.bps == 150000);
}

/* RFC 5348 3.1, 4.3, 5.2: 30 of 1000 lost in 20 round trips are six loss
 * events; the equation gives 2.64 Mbit/s for 0.6%, less than what arrived. */
static void test_rctfrc_equation(void) {
  rctfrc_init(&rcct_t, 5000000, 150000, 6000000);
  rcct_step(1000, 30, 5000000, 1);
  CHECK(rctfrc_loss(&rcct_t) == 393);
  CHECK(rcct_near(rcct_t.bps, 2640000, 10));
}

/* RFC 5348 4.1: the size is the mean "over the last four loss intervals", not
 * that of the last report: voice alone after four reports of video. */
static void test_rctfrc_segment(void) {
  rctfrc_in in = {{100, 4, 0}, 1000, 50, 1000, 5000000, 1};
  rctfrc_init(&rcct_t, 5000000, 150000, 6000000);
  for (int i = 0; i < 4; i++) {
    in.size = i < 3 ? 1000 : 200;
    rctfrc_step(&rcct_t, &in);
  }
  CHECK(rcct_t.bps == rcmath_tcp_bps(800, 50, rctfrc_loss(&rcct_t)));
  rctfrc_step(&rcct_t, &in); /* three of 200 and one of 1000 are four */
  rctfrc_step(&rcct_t, &in);
  CHECK(rcct_t.bps == rcmath_tcp_bps(400, 50, rctfrc_loss(&rcct_t)));
  in.iv.lost = 0; /* without a loss the same four go on */
  rctfrc_step(&rcct_t, &in);
  CHECK(rcct_t.iv[(rcct_t.at + 7) % 8].size == 200 && rcct_t.bps > 0);
}

/* ---- feedback ---- */

static rcnada rcct_n;
static u64    rcct_now;

/* 100 ms of 1.1 Mbit/s with this queuing delay. */
static void rcct_feed(i64 delay_ms, u32 lost, int limited) {
  rcct_now += 100;
  for (int i = 0; i < 13; i++) {
    i64 sent = (i64)rcct_now * 1024 / 1000 + i * 8;
    rcnada_packet(
        &rcct_n, rcct_now, sent, sent - 5000000 + delay_ms * 1024 / 1000, 1100);
  }
  rcnada_lost(&rcct_n, lost);
  rcnada_report(&rcct_n, rcct_now, 50, limited);
}

static void rcct_nada(u32 bps) {
  rcct_now = 1000;
  rcnada_init(&rcct_n, bps, 150000, 20000000);
  for (int i = 0; i < 8; i++) {
    rcct_feed(20, 0, 1);
  }
}

/* RFC 8698 (3), (4): without a queue, gamma = 50 / (50 + 100 + 120) above
 * what arrives: 1144000 * (1 + 0.185). */
static void test_rcnada_ramp(void) {
  rcct_nada(150000);
  CHECK(rcnada_delay(&rcct_n) == 0);
  CHECK(rcct_near(rcct_n.bps, 1355000, 10));
  rcct_n.bps = 500000;
  rcct_feed(20, 0, 0); /* nothing more to send: it stays */
  CHECK(rcct_n.bps == 500000);
}

/* (5)-(7): one report with 40 ms of queue at 2 Mbit/s: x = 40, the offset is
 * 40 - 10 * 3 / 2 = 25, the change 40: 2 M * (1 - 0.5 * 0.2 * 0.05 - 0.08).
 * The first 15 delays must go before the smallest one shows it. */
static void test_rcnada_drift(void) {
  rcct_nada(2000000);
  CHECK(rcct_n.bps == 2000000);
  rcct_feed(60, 0, 1);
  CHECK(rcnada_delay(&rcct_n) == 0 && rcct_n.bps == 2000000);
  rcct_feed(60, 0, 1);
  CHECK(rcnada_delay(&rcct_n) == 40 || rcnada_delay(&rcct_n) == 39);
  CHECK(rcct_near(rcct_n.bps, 1830000, 3));
}

/* (10), (2): a tenth of the packets lost once is 1% smoothed and costs
 * 10 ms; the next report without loss takes most of it back. */
static void test_rcnada_loss(void) {
  u32 after;
  rcct_nada(2000000);
  rcct_feed(20, 2, 1);
  CHECK(rcct_near(rcct_n.p_loss, 65536 * 2 / 15 / 10, 5));
  CHECK(rcct_n.bps < 2000000);
  after = rcct_n.bps;
  rcct_feed(20, 0, 1);
  CHECK(rcct_n.bps > after);
}

/* (1): with loss, 150 ms of queue count as 50 * exp(-0.5 * 100 / 50) = 18.4,
 * and 1.2% of smoothed loss as 10 * 1.2^2 = 14.4 more, in Q8. */
static void test_rcnada_warp(void) {
  rcct_nada(2000000);
  rcct_feed(170, 2, 1);
  rcct_feed(170, 0, 1);
  CHECK(rcnada_delay(&rcct_n) >= 149);
  CHECK(rcct_near((u32)rcct_n.x_prev, 8397, 20));
}

/* RFC 8698 4.2: loss counts for 7 loss intervals, then the delay comes back
 * by a seventh of that time in a straight line. One loss after n packets
 * makes the interval n, 15 * 8 = 120 here. */
static void test_rcnada_loss_expires(void) {
  i64 was = 0;
  int mid = 0;
  rcct_nada(2000000); /* 104 packets */
  rcct_feed(170, 3, 1);
  rcct_feed(170, 0, 1);
  CHECK(rcnada_interval(&rcct_n) == 120);
  while (rcct_n.gap[0] + 13 < 7 * 120) {
    rcct_feed(170, 0, 1);
    CHECK(rcnada_interval(&rcct_n) == 120);
  }
  CHECK(rcnada_delay(&rcct_n) >= 149);
  CHECK(rcct_n.x_prev < 25 << 8); /* 18.4 and what is left of the loss */
  for (int i = 0; i < 1000 && rcct_n.x_prev < 149 << 8; i++) {
    was = rcct_n.x_prev;
    rcct_feed(170, 0, 1);
    mid += rcct_n.x_prev > was && rcct_n.x_prev < 140 << 8;
  }
  CHECK(mid >= 5); /* no step */
  CHECK(rcct_n.x_prev >= 149 << 8);
}

/* RFC 5348 5.4: the mean of two intervals, 104 and 65 packets, the newer one
 * first, and losses within a round trip are one event. */
static void test_rcnada_interval(void) {
  rcct_nada(2000000);
  CHECK(rcnada_interval(&rcct_n) == 0);
  rcct_feed(20, 1, 1); /* 118 */
  for (int i = 0; i < 4; i++) {
    rcct_feed(20, 0, 1);
  }
  rcct_feed(20, 1, 1); /* 66 */
  CHECK(rcct_n.gaps == 2 && rcnada_interval(&rcct_n) == (118 + 66) / 2);
  rcct_now -= 60;
  rcct_feed(20, 1, 1); /* 40 ms later */
  CHECK(rcct_n.gaps == 2 && rcct_n.gap[0] == 14);
}

/* Everything lost, and clocks that jump, keep it within the bounds. */
static void test_rcnada_bounds(void) {
  rcct_nada(2000000);
  for (int i = 0; i < 20; i++) {
    rcnada_lost(&rcct_n, 10000);
    rcnada_report(&rcct_n, rcct_now += 100, 3000, 1);
  }
  CHECK(rcct_n.bps == 150000);
  rcct_feed(-100000000, 0, 1);
  rcct_feed(100000000, 0, 1);
  CHECK(rcct_n.bps >= 150000 && rcct_n.bps <= 20000000);
  CHECK(rcnada_delay(&rcct_n) < 20000);
}

/* RFC 8698 4.3: a delay that jumps does not take the rate below 0.85 of what
 * arrives, loss above PLRREF does. */
static void test_rcnada_floor(void) { /* 1144 kbit/s arrive */
  for (u32 lost = 0; lost <= 20; lost += 20) {
    rcct_nada(2000000);
    for (int i = 0; i < 20; i++) {
      rcct_feed(20, 0, 0);
    }
    for (int i = 0; i < 5; i++) {
      rcct_feed(lost ? 20 : 400, lost, 0);
    }
    CHECK((rcct_n.bps < 1144000 * 8 / 10) == (lost != 0));
  }
}

/* ---- both ---- */

static rcrate rcct_r;

/* RFC 6928 2: ten segments in the first round trip. */
static void test_rcrate_start(void) {
  rcrate_init(&rcct_r);
  CHECK(rcrate_bps(&rcct_r) == 1168000);
  rcrate_rtt(&rcct_r, 40);
  CHECK(rcrate_bps(&rcct_r) == 2920000 && rcct_r.rtt_ms == 40);
  rcrate_rtt(&rcct_r, 1000000);
  CHECK(rcct_r.rtt_ms == (3 * 40 + 3000 + 3) / 4);
}

/* A longer round trip than the one assumed does not lower it, and after a
 * loss none raises it. */
static void test_rcrate_start_far(void) {
  rctfrc_in in = {{100, 20, 0}, 1000, 0, 1100, 1000000, 1};
  u32       bps;
  rcrate_init(&rcct_r);
  rcrate_rtt(&rcct_r, 300);
  CHECK(rcrate_bps(&rcct_r) == 1168000 && rcct_r.rtt_ms == 300);
  rcrate_init(&rcct_r);
  rcrate_interval(&rcct_r, &in);
  bps = rcrate_bps(&rcct_r);
  rcrate_rtt(&rcct_r, 20);
  CHECK(bps < 1168000 && rcrate_bps(&rcct_r) == bps);
}

/* Both controllers stay below what the circuit breaker says; 0 says nothing,
 * and RCRATE_MIN is always left. */
static void test_rcrate_most(void) {
  rcrate_init(&rcct_r);
  rcrate_most(&rcct_r, 0);
  CHECK(rcrate_bps(&rcct_r) == 1168000);
  rcrate_most(&rcct_r, 2000000);
  CHECK(rcrate_bps(&rcct_r) == 1168000);
  rcrate_most(&rcct_r, 900000);
  CHECK(rcct_r.nada.bps == 900000 && rcct_r.tfrc.bps == 900000);
  rcrate_most(&rcct_r, 1000);
  CHECK(rcct_r.nada.bps == RCRATE_MIN && rcct_r.tfrc.bps == RCRATE_MIN);
}

/* RFC 8888 5: one missing feedback packet changes nothing, several in a row
 * halve the rate, and again. */
static void test_rcrate_feedback_lost(void) {
  rcrate_init(&rcct_r);
  rcrate_tick(&rcct_r, 900000); /* no feedback so far, none expected */
  CHECK(rcrate_bps(&rcct_r) == 1168000);
  for (u64 now = 1000; now <= 2000; now += 100) {
    rcrate_feedback(&rcct_r, now, 1);
  }
  rcct_r.nada.bps = 2000000;
  rcrate_tick(&rcct_r, 900000); /* a pause */
  rcrate_sent(&rcct_r, 2000);
  rcrate_sent(&rcct_r, 2200);
  rcrate_tick(&rcct_r, 2250);
  CHECK(rcrate_bps(&rcct_r) == 2000000);
  rcrate_tick(&rcct_r, 2500);
  CHECK(rcrate_bps(&rcct_r) == 1000000);
  rcrate_tick(&rcct_r, 90000); /* nothing was sent since */
  CHECK(rcrate_bps(&rcct_r) == 1000000);
  rcrate_sent(&rcct_r, 2510);
  rcrate_tick(&rcct_r, 3010);
  CHECK(rcrate_bps(&rcct_r) == 500000);
  for (u64 now = 3500; now < 9000; now += 500) {
    rcrate_sent(&rcct_r, now);
    rcrate_tick(&rcct_r, now + 500);
  }
  CHECK(rcrate_bps(&rcct_r) == RCRATE_MIN);
}

/* Receiver reports that go on show that the path works: they set the rate
 * until the feedback is back. So it is when it never was regular. */
static void test_rcrate_feedback_pauses(void) {
  rctfrc_in in = {{100, 0, 0}, 1000, 0, 1100, 1000000, 1};
  rcrate_init(&rcct_r);
  rcrate_feedback(&rcct_r, 1000, 1);
  rcrate_sent(&rcct_r, 1000);
  rcrate_tick(&rcct_r, 2000);
  CHECK(!rcct_r.fed && rcrate_bps(&rcct_r) == 1168000);
  for (u64 now = 3000; now <= 4000; now += 100) {
    rcrate_feedback(&rcct_r, now, 1);
  }
  rcct_r.nada.bps = 900000;
  rcrate_sent(&rcct_r, 4000);
  rcrate_interval(&rcct_r, &in);
  rcrate_tick(&rcct_r, 4600);
  CHECK(!rcct_r.fed && rcrate_bps(&rcct_r) == 900000);
  rcrate_interval(&rcct_r, &in);
  CHECK(rcrate_bps(&rcct_r) > 900000);
  rcrate_feedback(&rcct_r, 9000, 1);
  CHECK(rcct_r.fed);
}

/* A browser's estimate counts when it falls below what arrives. */
static void test_rcrate_remb(void) {
  rcrate_init(&rcct_r);
  rcrate_remb(&rcct_r, 300000, 1000000); /* the first: nothing to compare */
  CHECK(rcrate_bps(&rcct_r) == 1168000);
  rcrate_remb(&rcct_r, 400000, 1000000); /* grows from a quiet time */
  CHECK(rcrate_bps(&rcct_r) == 1168000);
  rcct_r.remb_bps = 1400000;
  rcrate_remb(&rcct_r, 1200000, 1000000);
  CHECK(rcrate_bps(&rcct_r) == 1168000);
  rcrate_remb(&rcct_r, 850000, 1000000);
  CHECK(rcrate_bps(&rcct_r) == 850000);
  rcrate_remb(&rcct_r, 0, 1000000);
  CHECK(rcrate_bps(&rcct_r) == 500000);
}

static void test_rcsent(void) {
  static rcsent s;
  s = (rcsent){0};
  CHECK(rcsent_get(&s, 0) == 0 && rcsent_get(&s, 7) == 0);
  rcsent_put(&s, 0x1fffffff0ull, 65535, 1100);
  rcsent_put(&s, 0x200000010ull, 0, 90);
  CHECK(rcsent_get(&s, 65535)->len == 1100 && !rcsent_get(&s, 65535)->again);
  CHECK(rcsent_when(rcsent_get(&s, 65535), 0x200000020ull) == 0x1fffffff0ull);
  CHECK(rcsent_get(&s, 1) == 0); /* RFC 8888 3.1: never sent */
  rcsent_put(&s, 0x200000010ull, 65535, 1100);
  CHECK(rcsent_get(&s, 65535)->again);
  rcsent_put(&s, 0x200000010ull, 255, 1100);
  CHECK(rcsent_get(&s, 65535) == 0 && !rcsent_get(&s, 255)->again);
  rcsent_get(&s, 255)->state = RCSENT_MISSED;
  rcsent_get(&s, 0)->state   = RCSENT_MISSED;
  CHECK(rcsent_sweep(&s) == 0); /* it may only have been overtaken */
  rcsent_get(&s, 0)->state = RCSENT_GOT;
  CHECK(rcsent_sweep(&s) == 1 && rcsent_get(&s, 255)->state == RCSENT_LOST);
  CHECK(rcsent_sweep(&s) == 0); /* once */
}

/* ---- breaker ---- */

static rcbreak rcct_b;

/* RFC 8083 4.1: 15 s of sending without a report. */
static void test_rcbreak_rtcp(void) {
  rcct_b = (rcbreak){0};
  CHECK(rcbreak_tick(&rcct_b, 50000) == 0); /* nothing sent */
  rcbreak_sent(&rcct_b, 50000);
  rcbreak_sent(&rcct_b, 60000);
  CHECK(rcbreak_tick(&rcct_b, 64999) == 0);
  rcbreak_heard(&rcct_b);
  rcbreak_sent(&rcct_b, 65000);
  CHECK(rcbreak_tick(&rcct_b, 79999) == 0 && !rcbreak_open(&rcct_b, 79999));
  CHECK(rcbreak_tick(&rcct_b, 80000) == 1 && rcbreak_open(&rcct_b, 80000));
  CHECK(rcbreak_tick(&rcct_b, 80001) == 0);
  CHECK(rcbreak_open(&rcct_b, 94999) && !rcbreak_open(&rcct_b, 95000));
}

/* 4.2: five reports in a row without a new number, more when the round trip
 * is longer than their distance. */
static void test_rcbreak_media(void) {
  rcbreak_seq s = {0};
  for (int k = 0; k < 2; k++) {
    CHECK(rcbreak_block(&s, 100 + (u32)k, 1000, 50) == 0);
    for (int i = 0; i < 4; i++) {
      CHECK(rcbreak_block(&s, 100, 1000, 50) == 0);
    }
  }
  CHECK(rcbreak_block(&s, 100, 1000, 50) == 5000);
  s = (rcbreak_seq){0};
  CHECK(rcbreak_block(&s, 0xffffffff, 100, 210) == 0);
  CHECK(rcbreak_block(&s, 5, 100, 50) == 0); /* wraps */
  for (int i = 0; i < 10; i++) {
    CHECK(rcbreak_block(&s, 5, 100, 210) == 0);
  }
  CHECK(rcbreak_block(&s, 5, 100, 50) == 1100); /* ceil(5 * 210 / 100) = 11 */
}

/* 500 packets of 1100 octets per second: 4.4 Mbit/s. */
static int rcct_report(u64 now, u32 loss) {
  const rcbreak_iv v = {1000, 500, 550000, loss, 100};
  return rcbreak_report(&rcct_b, now, &v, 1000);
}

/* 4.3: ten reports of a second. At 100 ms and 5% loss TCP gets 482 kbit/s by
 * the short equation, at 6% 440: ten times that is the limit. */
static void test_rcbreak_congestion(void) {
  rcct_b = (rcbreak){0};
  for (u64 i = 0; i < 30; i++) {
    CHECK(rcct_report(i * 1000, 65536 / 20) == 0);
  }
  rcct_b = (rcbreak){0};
  for (u64 i = 0; i < 9; i++) {
    CHECK(rcct_report(i * 1000, 65536 * 7 / 100) == 0);
  }
  CHECK(rcct_report(9000, 65536 * 7 / 100) == 1);
  CHECK(rcct_b.stop_ms == 10000 && rcbreak_open(&rcct_b, 18999));
  CHECK(rcct_b.most_bps > 0 && rcct_report(15000, 65536 * 7 / 100) == 0);
  CHECK(rcct_b.most_bps == 0);   /* the past says nothing about now */
  for (u64 i = 0; i < 10; i++) { /* again at once: twice as long */
    CHECK(rcct_report(19000 + i * 1000, 65536 * 7 / 100) == (i == 9));
  }
  CHECK(rcct_b.stop_ms == 20000);
  for (int i = 0; i < 5; i++) {
    rcbreak_trip(&rcct_b, 50000, 1000);
  }
  CHECK(rcct_b.stop_ms == RCBREAK_STOP_MAX_MS);
  rcbreak_trip(&rcct_b, 900000, 1000); /* long ago: from the start */
  CHECK(rcct_b.stop_ms == RCBREAK_STOP_MIN_MS);
}

/* 3: the packets of the last four groups of frames give the size. With that
 * of all ten reports this would be more than ten times TCP. */
static void test_rcbreak_size(void) {
  const rcbreak_iv v = {1000, 5000, 550000, 65536 / 20, 100};
  rcct_b             = (rcbreak){0};
  for (u64 i = 0; i < 6; i++) {
    CHECK(rcbreak_report(&rcct_b, i * 1000, &v, 1000) == 0);
  }
  for (u64 i = 6; i < 10; i++) {
    CHECK(rcct_report(i * 1000, 65536 / 20) == 0);
  }
  CHECK(rcbreak_report(&rcct_b, 10000, &v, 1000) == 1);
}

/* 4.3: CB_INTERVAL follows the usual time between reports. One that comes
 * late does not make ten seconds six: 30% of loss in the last 1.8 s are 5%
 * of them. */
static void test_rcbreak_late_report(void) {
  const rcbreak_iv v = {900, 450, 495000, 0, 100};
  const rcbreak_iv l = {1800, 900, 990000, 65536 * 3 / 10, 100};
  rcct_b             = (rcbreak){0};
  for (u64 i = 1; i <= 15; i++) {
    CHECK(rcbreak_report(&rcct_b, i * 900, &v, 1000) == 0);
  }
  CHECK(rcbreak_report(&rcct_b, 15 * 900 + 1800, &l, 1000) == 0);
}

/* 4.3, 4.5: it is for "long-term persistent congestion". A sender that is
 * below the limit by now has given way, whatever it sent before; above it
 * again it is stopped. */
static void test_rcbreak_gave_way(void) {
  const rcbreak_iv less = {1000, 50, 55000, 65536 * 7 / 100, 100};
  rcct_b                = (rcbreak){0};
  for (u64 i = 0; i < 9; i++) {
    CHECK(rcct_report(i * 1000, 65536 * 8 / 100) == 0);
  }
  CHECK(rcbreak_report(&rcct_b, 9000, &less, 1000) == 0);
  CHECK(rcct_report(10000, 65536 * 9 / 100) == 1);
}

/* 4.3: what the rate control should stay below is half of the limit; nothing
 * is said before CB_INTERVAL reports, nor without loss. */
static void test_rcbreak_most(void) {
  rcct_b = (rcbreak){0};
  for (u64 i = 0; i < 9; i++) {
    CHECK(rcct_report(i * 1000, 65536 / 20) == 0 && rcct_b.most_bps == 0);
  }
  CHECK(rcct_report(9000, 65536 / 20) == 0);
  CHECK(rcct_b.most_bps > 2400000 && rcct_b.most_bps < 2420000);
  for (u64 i = 10; i < 20; i++) {
    CHECK(rcct_report(i * 1000, 0) == 0);
  }
  CHECK(rcct_b.most_bps == 0);
}

/* 4.3: fewer packets than one per report say nothing. */
static void test_rcbreak_few(void) {
  const rcbreak_iv v = {1000, 0, 0, 65536, 100};
  rcct_b             = (rcbreak){0};
  for (u64 i = 0; i < 30; i++) {
    CHECK(rcbreak_report(&rcct_b, i * 1000, &v, 1000) == 0);
  }
}

void test_rcctl(void) {
  test_rcmath();
  test_rcmath_tcp();
  test_rctfrc_grows();
  test_rctfrc_loss();
  test_rctfrc_falls();
  test_rctfrc_equation();
  test_rctfrc_segment();
  test_rcnada_ramp();
  test_rcnada_drift();
  test_rcnada_loss();
  test_rcnada_warp();
  test_rcnada_loss_expires();
  test_rcnada_interval();
  test_rcnada_bounds();
  test_rcnada_floor();
  test_rcrate_start();
  test_rcrate_start_far();
  test_rcrate_most();
  test_rcrate_feedback_lost();
  test_rcrate_feedback_pauses();
  test_rcrate_remb();
  test_rcsent();
  test_rcbreak_rtcp();
  test_rcbreak_media();
  test_rcbreak_congestion();
  test_rcbreak_size();
  test_rcbreak_late_report();
  test_rcbreak_gave_way();
  test_rcbreak_most();
  test_rcbreak_few();
}
