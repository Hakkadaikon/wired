#include "app/webrtc/rtp/rtcptm.h"

#include "common/platform/rng/rng.h"
#include "test.h"

/* RTCP timing (RFC 3550 6.3, RFC 4585 3.5). avg_rtcp_size starts at 100
 * octets (72 and the IP and UDP headers) and the bandwidth is 1000 octets
 * per second, so one member's interval is 100 ms per share of it. */

static rtcptm rtcptmt_t;

static void rtcptmt_start(u32 members, u32 senders, int we_sent) {
  rtcptm_init(&rtcptmt_t, 0, 1000, 0, 100 - RTCPTM_IP_UDP);
  rtcptm_members(&rtcptmt_t, 0, members, senders, we_sent);
  rtcptmt_t.pmembers = members;
}

/* 3550-035, 036: the three cases of 6.3.1 step 1. */
static void test_rtcptm_interval(void) {
  rtcptmt_start(2, 1, 1); /* over a quarter send: shared */
  CHECK(rtcptm_interval(&rtcptmt_t) == 200);
  rtcptmt_start(8, 2, 1); /* a sender: 2 senders on 250 octets/s */
  CHECK(rtcptm_interval(&rtcptmt_t) == 800);
  rtcptmt_start(8, 2, 0); /* a receiver: 6 on 750 octets/s */
  CHECK(rtcptm_interval(&rtcptmt_t) == 800);
  rtcptmt_start(11, 2, 0);
  CHECK(rtcptm_interval(&rtcptmt_t) == 1200);
  rtcptm_init(&rtcptmt_t, 0, 0, 0, 100);        /* 3550-038 */
  CHECK(rtcptm_interval(&rtcptmt_t) == 128000); /* 128 octets on 1 */
}

/* RFC 3556 2: RS and RR as given, in octets per second. Senders above their
 * share of the members use both; without RR only senders speak, without RS
 * they count like the others, and with neither nobody does. */
static void test_rtcptm_share(void) {
  rtcptmt_start(8, 2, 1);
  rtcptm_share(&rtcptmt_t, 500, 500);
  CHECK(rtcptm_interval(&rtcptmt_t) == 400); /* 2 senders on 500 */
  rtcptmt_t.we_sent = 0;
  CHECK(rtcptm_interval(&rtcptmt_t) == 1200); /* 6 others on 500 */
  rtcptm_share(&rtcptmt_t, 100, 900); /* a quarter on a tenth: all on 1000 */
  CHECK(rtcptm_interval(&rtcptmt_t) == 800);
  rtcptm_share(&rtcptmt_t, 1000, 0);
  CHECK(rtcptm_interval(&rtcptmt_t) == RTCPTM_NEVER);
  CHECK(rtcptm_timeout(&rtcptmt_t) == 25000);
  CHECK(rtcptm_early(&rtcptmt_t, 0, 1) == RTCPTM_DROP);
  rtcptmt_t.we_sent = 1;
  CHECK(rtcptm_interval(&rtcptmt_t) == 200);
  rtcptm_share(&rtcptmt_t, 0, 1000);
  CHECK(rtcptm_interval(&rtcptmt_t) == 800);
  rtcptm_share(&rtcptmt_t, 0, 0);
  CHECK(rtcptm_interval(&rtcptmt_t) == RTCPTM_NEVER);
  (void)rtcptm_tick(&rtcptmt_t, 100000, 1);
  CHECK(rtcptm_tick(&rtcptmt_t, 100000000, 1) == RTCPTM_NONE);
  rtcptm_share(&rtcptmt_t, 100, 900); /* and again from the next offer on */
  CHECK(rtcptm_tick(&rtcptmt_t, 100000000, 1) != RTCPTM_NONE);
}

/* 3550-040, 041: avg = size / 16 + avg * 15 / 16, headers included. */
static void test_rtcptm_average(void) {
  rtcptmt_start(1, 1, 1);
  CHECK(rtcptmt_t.avg16 == 1600);
  rtcptm_count(&rtcptmt_t, 260 - RTCPTM_IP_UDP);
  CHECK(rtcptmt_t.avg16 == 1760);
}

/* 3550-037, 047, 034: with reconsideration every gap is at least half the
 * interval over 1.21828, and they differ. */
static void test_rtcptm_spread(void) {
  u64 last = 0, lo = (u64)-1, hi = 0;
  rtcptmt_start(2, 1, 1);
  rtcptm_tick(&rtcptmt_t, 10000, 0);
  last = 10000;
  for (u64 now = 10001; now < 110000; now++) {
    if (rtcptm_tick(&rtcptmt_t, now, 0) == RTCPTM_REGULAR) {
      lo   = now - last < lo ? now - last : lo;
      hi   = now - last > hi ? now - last : hi;
      last = now;
    }
  }
  CHECK(lo >= 82 && lo < 120);
  CHECK(hi <= 247 && hi > 200);
}

/* 3550-043: half the members gone halves the wait and the time since. */
static void test_rtcptm_reverse(void) {
  rtcptmt_start(4, 4, 1);
  rtcptmt_t.tp = 1000;
  rtcptmt_t.tn = 1400;
  rtcptm_members(&rtcptmt_t, 1200, 2, 2, 1);
  CHECK(rtcptmt_t.tn == 1300 && rtcptmt_t.tp == 1100);
  rtcptm_members(&rtcptmt_t, 1200, 3, 2, 1); /* growth changes nothing */
  CHECK(rtcptmt_t.tn == 1300 && rtcptmt_t.tp == 1100);
}

/* 4585-009..013: one early packet, then the next regular one is skipped. */
static void test_rtcptm_early(void) {
  rtcptmt_start(2, 1, 1);
  rtcptmt_t.tp = 1000;
  rtcptmt_t.tn = 1200;
  CHECK(rtcptm_early(&rtcptmt_t, 1050, 100) == RTCPTM_SEND);
  CHECK(rtcptmt_t.tn == 1400 && rtcptmt_t.tp == 1200);
  CHECK(rtcptm_early(&rtcptmt_t, 1060, 100) == RTCPTM_DROP);
  CHECK(rtcptm_early(&rtcptmt_t, 1300, 100) == RTCPTM_DROP);
  CHECK(rtcptm_early(&rtcptmt_t, 1301, 100) == RTCPTM_WAIT);
  CHECK(rtcptm_early(&rtcptmt_t, 1400, 0) == RTCPTM_WAIT); /* due anyway */
  rtcptmt_t.tp = 1000;
  CHECK(rtcptm_tick(&rtcptmt_t, 1399, 1) == RTCPTM_NONE);
  CHECK(rtcptm_tick(&rtcptmt_t, 1400, 1) == RTCPTM_REGULAR);
  CHECK(rtcptm_early(&rtcptmt_t, 1400, 100) == RTCPTM_SEND);
}

/* 4585-014: T_rr_interval thins out regular packets, not feedback. */
static void test_rtcptm_rr_interval(void) {
  usz regular = 0, feedback = 0;
  rtcptm_init(&rtcptmt_t, 0, 1000, 1000, 100 - RTCPTM_IP_UDP);
  rtcptm_members(&rtcptmt_t, 0, 2, 1, 1);
  for (u64 now = 0; now < 20000; now++) {
    regular += rtcptm_tick(&rtcptmt_t, now, 0) == RTCPTM_REGULAR;
  }
  CHECK(regular >= 12 && regular <= 30);
  for (u64 now = 20000; now < 40000; now++) {
    feedback += rtcptm_tick(&rtcptmt_t, now, 1) == RTCPTM_FEEDBACK;
  }
  CHECK(feedback > 50);
}

/* 3550-030, 045; 8834-011: never under five times 5 s. */
static void test_rtcptm_timeout(void) {
  rtcptmt_start(2, 1, 1);
  CHECK(rtcptm_timeout(&rtcptmt_t) == 25000);
  rtcptmt_start(200, 2, 1);
  CHECK(rtcptm_timeout(&rtcptmt_t) == 5 * 26400);
}

/* Without random octets the timer still runs. */
static void test_rtcptm_no_random(void) {
  rng_test_fail_after(0);
  rtcptmt_start(2, 1, 1);
  CHECK(rtcptm_tick(&rtcptmt_t, 81, 0) == RTCPTM_NONE);
  CHECK(rtcptm_tick(&rtcptmt_t, 82, 0) == RTCPTM_REGULAR);
  CHECK(rtcptm_tick(&rtcptmt_t, 82 + 81, 0) == RTCPTM_NONE);
  rng_test_fail_after(-1);
}

void test_rtcptm(void) {
  test_rtcptm_interval();
  test_rtcptm_share();
  test_rtcptm_average();
  test_rtcptm_spread();
  test_rtcptm_reverse();
  test_rtcptm_early();
  test_rtcptm_rr_interval();
  test_rtcptm_timeout();
  test_rtcptm_no_random();
}
