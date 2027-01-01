#include "test.h"
#include "transport/recovery/congestion/bbr3/bbr3_impl.h"

/* draft-ietf-ccwg-bbr-07 5.2.1, 5.5.1 to 5.5.9, 5.6. Packets of 1200 bytes,
 * an initial window of 12000; every expected value is worked out by hand. */

#define BBR3_T0 1000000u /* start of every test's clock, in us */

static bbr3 bbr3_t_new(void) {
  bbr3 b;
  bbr3_init(&b, BBR3_T0, 12000, 1200, 7);
  return b;
}

/* A model with 10 MB/s and 10 ms, so a BDP of 100000 bytes, and cwnd at
 * twice that. */
static bbr3 bbr3_t_model(bbr3_state state, int full) {
  bbr3 b            = bbr3_t_new();
  b.state           = (u8)state;
  b.full_bw_reached = (u8)full;
  b.bw = b.max_bw = b.bw_filter[0] = 10000000;
  b.min_rtt_us                     = 10000;
  b.pacing_bps                     = 1000000; /* a quantum below 4 packets */
  b.cwnd                           = 200000;
  return b;
}

/* One sample without an RTT. */
static drate_sample bbr3_t_rs(u64 rate, int limited, u64 prior) {
  return (drate_sample){
      .has_data        = 1,
      .rate            = rate,
      .app_limited     = limited,
      .prior_delivered = prior,
      .rtt_us          = BBR3_INF};
}

/* cwnd after one ACK of acked bytes, long after the start of the flow. */
static u64 bbr3_t_cwnd(bbr3 b, u64 acked) {
  drate        d  = {.delivered = 1000000};
  drate_sample rs = {.newly_acked = acked};
  bbr3_update_control(&b, &d, &rs);
  return bbr3_cwnd(&b);
}

/* 5.2.1: every field, over memory that held something else. */
static void test_bbr3_init(void) {
  bbr3 b;
  for (usz i = 0; i < sizeof b; i++) {
    ((u8*)&b)[i] = 0xff;
  }
  bbr3_init(&b, BBR3_T0, 12000, 1200, 0);
  CHECK(b.state == BBR3_STARTUP && b.undo_state == BBR3_NO_STATE);
  CHECK(b.bw_filter[0] == 0 && b.bw_filter[1] == 0 && b.max_bw == 0);
  CHECK(bbr3_bw(&b) == 0 && bbr3_cwnd(&b) == 12000 && b.prior_cwnd == 0);
  CHECK(b.min_rtt_us == BBR3_INF && b.min_rtt_stamp_us == BBR3_T0);
  CHECK(b.min_rtt_expired == 0 && b.idle_restart == 0);
  CHECK(b.probe_rtt_done_us == 0 && b.probe_rtt_round_done == 0);
  CHECK(b.probe_rtt_cwnd == BBR3_INF && b.inflight_longterm == BBR3_INF);
  CHECK(b.undo_bw_shortterm == 0 && b.undo_inflight_shortterm == 0);
  CHECK(b.undo_inflight_longterm == 0 && b.undo_cwnd == 0);
  CHECK(b.extra_acked_start_us == BBR3_T0 && b.extra_acked_delivered == 0);
  CHECK(b.extra_acked == 0 && b.extra_acked_filter[9] == 0);
  CHECK(b.probe_up_acked_per_inc == BBR3_INF && b.bw_probe_up_acked == 0);
  CHECK(b.bw_probe_up_rounds == 0 && b.rounds_since_probe_up == 0);
  CHECK(b.check_probe_loss == 0 && b.is_bw_probe_stopping == 0);
  CHECK(b.prev_probe_too_high == 0 && b.prev_probe_precautionary == 0);
  CHECK(b.cycle_us == 0 && b.bw_probe_wait_us == 0);
  CHECK(b.is_loss_in_round == 0 && b.loss_events_in_round == 0);
  CHECK(b.bw_latest == 0 && b.inflight_latest == 0);
  CHECK(b.bw_shortterm == BBR3_INF && b.inflight_shortterm == BBR3_INF);
  CHECK(b.next_round_delivered == 0 && b.round_count == 0);
  CHECK(b.round_start == 0 && b.in_recovery == 0 && b.loss_episode == 0);
  CHECK(b.full_bw_reached == 0 && b.full_bw_now == 0);
  CHECK(b.full_bw == 0 && b.full_bw_count == 0);
  CHECK(b.rng != 0); /* 0 is the one word xorshift never leaves */
  /* 5.6.2: 2.77 * 12000 bytes / 1 ms. */
  CHECK(bbr3_pacing_bps(&b) == 33240000);
}

/* 5.5.1 */
static void test_bbr3_rounds(void) {
  bbr3         b  = bbr3_t_new();
  drate        d  = {.delivered = 5000};
  drate_sample rs = bbr3_t_rs(1000, 0, 0);
  bbr3_update_max_bw(&b, &d, &rs);
  CHECK(b.round_start == 1 && b.round_count == 1);
  CHECK(b.next_round_delivered == 5000 && b.rounds_since_probe_up == 1);
  /* Sent one byte before the end of the round. */
  d.delivered = 9000;
  rs          = bbr3_t_rs(1000, 0, 4999);
  bbr3_update_max_bw(&b, &d, &rs);
  CHECK(b.round_start == 0 && b.round_count == 1);
  CHECK(b.next_round_delivered == 5000 && b.rounds_since_probe_up == 1);
  /* Without a reliable rate it is not a round either. */
  rs = bbr3_t_rs(0, 0, 5000);
  bbr3_update_max_bw(&b, &d, &rs);
  CHECK(b.round_start == 0 && b.round_count == 1);
  rs = bbr3_t_rs(1000, 0, 5000);
  bbr3_update_max_bw(&b, &d, &rs);
  CHECK(b.round_start == 1 && b.round_count == 2);
  CHECK(b.next_round_delivered == 9000 && b.rounds_since_probe_up == 2);
}

/* 5.5.4, 5.5.5: which samples count. */
static void test_bbr3_max_bw_samples(void) {
  bbr3         b  = bbr3_t_new();
  drate        d  = {0};
  drate_sample rs = bbr3_t_rs(1000, 0, 0);
  bbr3_update_max_bw(&b, &d, &rs);
  CHECK(b.max_bw == 1000);
  rs = bbr3_t_rs(900, 0, 0);
  bbr3_update_max_bw(&b, &d, &rs);
  CHECK(b.max_bw == 1000);
  /* App-limited at exactly max_bw counts, in the new cycle's slot. */
  bbr3_advance_max_bw(&b);
  rs = bbr3_t_rs(1000, 1, 0);
  bbr3_update_max_bw(&b, &d, &rs);
  CHECK(b.bw_filter[0] == 1000);
  rs = bbr3_t_rs(1200, 1, 0);
  bbr3_update_max_bw(&b, &d, &rs);
  CHECK(b.max_bw == 1200);
  /* App-limited below it does not, and neither does a rate of 0. */
  bbr3_advance_max_bw(&b);
  bbr3_advance_max_bw(&b);
  rs = bbr3_t_rs(1199, 1, 0);
  bbr3_update_max_bw(&b, &d, &rs);
  CHECK(b.max_bw == 1200 && b.bw_filter[0] == 0);
  rs = bbr3_t_rs(0, 0, 0);
  bbr3_update_max_bw(&b, &d, &rs);
  CHECK(b.max_bw == 1200);
}

/* 5.5.5, 5.5.6: the window is this cycle and the previous one. */
static void test_bbr3_max_bw_window(void) {
  bbr3         b  = bbr3_t_new();
  drate        d  = {0};
  drate_sample rs = bbr3_t_rs(1000, 0, 0);
  bbr3_update_max_bw(&b, &d, &rs);
  bbr3_advance_max_bw(&b);
  rs = bbr3_t_rs(500, 0, 0);
  bbr3_update_max_bw(&b, &d, &rs);
  CHECK(b.max_bw == 1000);
  bbr3_advance_max_bw(&b);
  rs = bbr3_t_rs(400, 0, 0);
  bbr3_update_max_bw(&b, &d, &rs);
  CHECK(b.max_bw == 500);
}

/* 5.3.4.3, 5.5.7: the lowest RTT of the last 10 s. */
static void test_bbr3_min_rtt(void) {
  bbr3         b  = bbr3_t_model(BBR3_PROBE_CRUISE, 1);
  drate_sample rs = {.rtt_us = 10001};
  bbr3_update_min_rtt(&b, &rs, BBR3_T0 + 1);
  CHECK(b.min_rtt_us == 10000 && b.min_rtt_stamp_us == BBR3_T0);
  rs.rtt_us = 8000;
  bbr3_update_min_rtt(&b, &rs, BBR3_T0 + 2);
  CHECK(b.min_rtt_us == 8000 && b.min_rtt_stamp_us == BBR3_T0 + 2);
  /* Exactly 10 s old is still valid. */
  rs.rtt_us = 9000;
  bbr3_update_min_rtt(&b, &rs, BBR3_T0 + 10000002);
  CHECK(b.min_rtt_us == 8000 && b.min_rtt_expired == 0);
  CHECK(b.probe_rtt_cwnd == BBR3_INF);
  /* Expired, no RTT in the step: the old value stays. */
  rs.rtt_us = BBR3_INF;
  bbr3_update_min_rtt(&b, &rs, BBR3_T0 + 10000003);
  CHECK(b.min_rtt_us == 8000 && b.min_rtt_expired == 1);
  rs.rtt_us = 0;
  bbr3_update_min_rtt(&b, &rs, BBR3_T0 + 10000003);
  CHECK(b.min_rtt_us == 8000);
  /* Any sample replaces it. The cap for PROBE_RTT is from the RTT before:
   * 0.5 * 10 MB/s * 8 ms. */
  rs.rtt_us = 9000;
  bbr3_update_min_rtt(&b, &rs, BBR3_T0 + 10000004);
  CHECK(b.min_rtt_us == 9000 && b.min_rtt_stamp_us == BBR3_T0 + 10000004);
  CHECK(b.probe_rtt_cwnd == 40000);
}

/* 5.6.2: the first RTT sample sets the initial rate again, once. */
static void test_bbr3_initial_rate(void) {
  bbr3         b  = bbr3_t_new();
  drate_sample rs = {.rtt_us = 0};
  bbr3_update_min_rtt(&b, &rs, BBR3_T0 + 1);
  CHECK(b.min_rtt_us == BBR3_INF && bbr3_pacing_bps(&b) == 33240000);
  rs.rtt_us = 50000;
  bbr3_update_min_rtt(&b, &rs, BBR3_T0 + 50000);
  CHECK(bbr3_pacing_bps(&b) == 664800); /* 2.77 * 12000 / 50 ms */
  rs.rtt_us = 40000;
  bbr3_update_min_rtt(&b, &rs, BBR3_T0 + 90000);
  CHECK(b.min_rtt_us == 40000 && bbr3_pacing_bps(&b) == 664800);
  /* Nor does the sample that replaces an expired minimum. */
  b         = bbr3_t_new();
  rs.rtt_us = 6000;
  bbr3_update_min_rtt(&b, &rs, BBR3_T0);
  CHECK(bbr3_pacing_bps(&b) == 5540000); /* 2.77 * 12000 / 6 ms */
  rs.rtt_us = 60000;
  bbr3_update_min_rtt(&b, &rs, BBR3_T0 + 10000001);
  CHECK(b.min_rtt_us == 60000 && bbr3_pacing_bps(&b) == 5540000);
}

/* 5.6.1, 5.6.2: gain * 10 MB/s, less 1%. */
static void test_bbr3_pacing_gains(void) {
  static const u64 want[] = {
      [BBR3_STARTUP] = 27423000,     [BBR3_DRAIN] = 4950000,
      [BBR3_PROBE_DOWN] = 8910000,   [BBR3_PROBE_CRUISE] = 9900000,
      [BBR3_PROBE_REFILL] = 9900000, [BBR3_PROBE_UP] = 12375000,
      [BBR3_PROBE_RTT] = 9900000};
  for (int s = BBR3_STARTUP; s <= BBR3_PROBE_RTT; s++) {
    bbr3         b  = bbr3_t_model((bbr3_state)s, 1);
    drate        d  = {0};
    drate_sample rs = {0};
    bbr3_update_control(&b, &d, &rs);
    CHECK(bbr3_pacing_bps(&b) == want[s]);
  }
}

/* 5.6.2: the rate only rises until the pipe was full. */
static void test_bbr3_pacing_floor(void) {
  bbr3 b       = bbr3_t_model(BBR3_STARTUP, 0);
  b.pacing_bps = 9900001;
  bbr3_set_pacing(&b, 100);
  CHECK(bbr3_pacing_bps(&b) == 9900001);
  bbr3_set_pacing(&b, 101); /* 10 MB/s * 1.01 * 0.99 */
  CHECK(bbr3_pacing_bps(&b) == 9999000);
  b.full_bw_reached = 1;
  bbr3_set_pacing(&b, 100);
  CHECK(bbr3_pacing_bps(&b) == 9900000);
  /* No bandwidth sample yet: never a rate of 0. */
  b.bw = 0;
  bbr3_set_pacing(&b, 100);
  CHECK(bbr3_pacing_bps(&b) == 9900000);
}

/* 5.6.3: 1 ms of the pacing rate, from 2 packets to 65536 bytes. */
static void test_bbr3_send_quantum(void) {
  bbr3 b       = bbr3_t_new();
  b.pacing_bps = 2399999;
  CHECK(bbr3_send_quantum(&b) == 2400);
  b.pacing_bps = 10000000;
  CHECK(bbr3_send_quantum(&b) == 10000);
  b.pacing_bps = 65535000;
  CHECK(bbr3_send_quantum(&b) == 65535);
  b.pacing_bps = 65537000;
  CHECK(bbr3_send_quantum(&b) == 65536);
}

/* 5.6.4.2, 5.6.4.3 */
static void test_bbr3_inflight(void) {
  bbr3 b = bbr3_t_model(BBR3_PROBE_CRUISE, 1);
  CHECK(bbr3_inflight(&b, b.bw, 100) == 100000);
  CHECK(bbr3_inflight(&b, b.bw, 225) == 225000);
  CHECK(bbr3_inflight(&b, 2 * b.bw, 100) == 200000);
  b.state = BBR3_PROBE_UP; /* two packets more */
  CHECK(bbr3_inflight(&b, b.bw, 100) == 102400);
  b.state = BBR3_PROBE_CRUISE;
  /* 100 kB/s * 10 ms = 1000 bytes: 4 packets, or the offload budget. */
  CHECK(bbr3_inflight(&b, 100000, 100) == 4800);
  b.pacing_bps = 10000000;
  CHECK(bbr3_inflight(&b, 100000, 100) == 10000);
  bbr3_set_mss(&b, 1400);
  b.pacing_bps = 0;
  CHECK(bbr3_inflight(&b, 100000, 100) == 5600);
  /* No RTT sample: the initial window, whatever the gain. */
  b.min_rtt_us = BBR3_INF;
  CHECK(bbr3_inflight(&b, b.bw, 225) == 12000);
}

/* 5.6.4.6 once the pipe was full: up by the acknowledged bytes, at most to
 * max_inflight = 2 * 100000 + extra_acked, 2.25 * 100000 + 2400 in UP. */
static void test_bbr3_cwnd_full(void) {
  bbr3 b = bbr3_t_model(BBR3_PROBE_CRUISE, 1);
  b.cwnd = 100000;
  CHECK(bbr3_t_cwnd(b, 3000) == 103000);
  b.cwnd = 199000;
  CHECK(bbr3_t_cwnd(b, 3000) == 200000);
  b.cwnd = 300000;
  CHECK(bbr3_t_cwnd(b, 3000) == 200000);
  b.extra_acked = 5000;
  CHECK(bbr3_t_cwnd(b, 3000) == 205000);
  b.extra_acked = 0;
  b.state       = BBR3_PROBE_UP;
  CHECK(bbr3_t_cwnd(b, 3000) == 227400);
}

/* 5.6.1: the cwnd gain of each state, without any cap. */
static void test_bbr3_cwnd_gains(void) {
  for (int s = BBR3_STARTUP; s <= BBR3_PROBE_REFILL; s++) {
    bbr3 b = bbr3_t_model((bbr3_state)s, 1);
    b.cwnd = 300000;
    CHECK(bbr3_t_cwnd(b, 0) == 200000);
  }
}

/* 5.6.4.6 before that: never cut, and growth past max_inflight only until
 * the initial window was delivered. */
static void test_bbr3_cwnd_startup(void) {
  bbr3         b  = bbr3_t_model(BBR3_STARTUP, 0);
  drate        d  = {.delivered = 11999};
  drate_sample rs = {.newly_acked = 3000};
  b.cwnd          = 199999;
  CHECK(bbr3_t_cwnd(b, 3000) == 202999);
  b.cwnd = 200000;
  CHECK(bbr3_t_cwnd(b, 3000) == 200000);
  b.cwnd = 300000;
  CHECK(bbr3_t_cwnd(b, 3000) == 300000);
  bbr3_update_control(&b, &d, &rs);
  CHECK(bbr3_cwnd(&b) == 303000);
  d.delivered = 12000;
  bbr3_update_control(&b, &d, &rs);
  CHECK(bbr3_cwnd(&b) == 303000);
}

/* 5.6.4.3, 5.6.4.6, 5.6.4.7: 4 packets whatever the model says. */
static void test_bbr3_cwnd_floor(void) {
  bbr3 b = bbr3_t_model(BBR3_STARTUP, 0);
  b.cwnd = 1000;
  CHECK(bbr3_t_cwnd(b, 100) == 4800);
  b      = bbr3_t_model(BBR3_PROBE_CRUISE, 1);
  b.bw   = 1000;
  b.cwnd = 12000;
  CHECK(bbr3_t_cwnd(b, 100) == 4800);
  b                    = bbr3_t_model(BBR3_PROBE_DOWN, 1);
  b.inflight_shortterm = 1000;
  CHECK(bbr3_t_cwnd(b, 100) == 4800);
}

/* 8000 bytes/s and 1 s, a BDP of 8000 bytes. */
static void test_bbr3_slow_path(void) {
  bbr3         b  = bbr3_t_model(BBR3_PROBE_CRUISE, 1);
  drate        d  = {.delivered = 1000000};
  drate_sample rs = {.newly_acked = 1200};
  b.bw            = 8000;
  b.min_rtt_us    = 1000000;
  b.cwnd          = 15000;
  bbr3_update_control(&b, &d, &rs);
  CHECK(bbr3_pacing_bps(&b) == 7920);
  CHECK(bbr3_cwnd(&b) == 16000);
}

/* 5.6.4.2: extra_acked is added to 2 * BDP before the floors; a floor of
 * 4800 plus 5000 would be 9800. */
static void test_bbr3_extra_before_floor(void) {
  bbr3 b        = bbr3_t_model(BBR3_PROBE_CRUISE, 1);
  b.bw          = 100000; /* * 10 ms = 1000 */
  b.extra_acked = 5000;
  CHECK(bbr3_t_cwnd(b, 0) == 7000);
}

/* 5.2.3: cwnd uses the pacing rate of the same step. The BDP is 1000 bytes,
 * and 1 ms of 9.9 MB/s is 9900. */
static void test_bbr3_pacing_before_cwnd(void) {
  bbr3 b       = bbr3_t_model(BBR3_PROBE_CRUISE, 1);
  b.min_rtt_us = 100;
  CHECK(bbr3_t_cwnd(b, 0) == 9900);
}

/* Every bound counted in packets follows C.SMSS. */
static void test_bbr3_mss(void) {
  bbr3 b = bbr3_t_model(BBR3_PROBE_UP, 1);
  bbr3_set_mss(&b, 1400);
  CHECK(bbr3_inflight(&b, b.bw, 100) == 102800);
  CHECK(bbr3_send_quantum(&b) == 2800);
  b.inflight_longterm = 8000; /* 15% is 1200, less than a packet */
  CHECK(bbr3_headroom(&b) == 6600);
}

/* 5.6.4.7: the cap of each state for inflight_longterm = 50000. PROBE_RTT
 * would allow 0.5 * 100000 without it. */
static void test_bbr3_cwnd_caps(void) {
  static const u64 want[] = {
      [BBR3_STARTUP] = 200000,     [BBR3_DRAIN] = 200000,
      [BBR3_PROBE_DOWN] = 50000,   [BBR3_PROBE_CRUISE] = 42500,
      [BBR3_PROBE_REFILL] = 50000, [BBR3_PROBE_UP] = 50000,
      [BBR3_PROBE_RTT] = 42500};
  for (int s = BBR3_STARTUP; s <= BBR3_PROBE_RTT; s++) {
    bbr3 b              = bbr3_t_model((bbr3_state)s, 1);
    b.inflight_longterm = 50000;
    CHECK(bbr3_t_cwnd(b, 0) == want[s]);
    b.inflight_shortterm = 30000;
    CHECK(bbr3_t_cwnd(b, 1200) == 30000);
  }
}

/* 5.3.3.9: 15% of inflight_longterm or one packet, whichever is more. */
static void test_bbr3_headroom(void) {
  bbr3 b = bbr3_t_new();
  CHECK(bbr3_headroom(&b) == BBR3_INF);
  b.inflight_longterm = 10000;
  CHECK(bbr3_headroom(&b) == 8500);
  b.inflight_longterm = 7000;
  CHECK(bbr3_headroom(&b) == 5800);
  b.inflight_longterm = 5000;
  CHECK(bbr3_headroom(&b) == 4800);
  b.inflight_longterm = 1000; /* below one packet */
  CHECK(bbr3_headroom(&b) == 4800);
}

/* 5.6.4.5 */
static void test_bbr3_probe_rtt_cwnd(void) {
  bbr3         b  = bbr3_t_model(BBR3_PROBE_RTT, 1);
  drate_sample rs = {.rtt_us = BBR3_INF};
  CHECK(bbr3_probe_rtt_cwnd(&b) == 50000);
  CHECK(bbr3_t_cwnd(b, 3000) == 50000);
  b.probe_rtt_cwnd = 20000;
  CHECK(bbr3_probe_rtt_cwnd(&b) == 20000);
  CHECK(bbr3_t_cwnd(b, 3000) == 20000);
  b.probe_rtt_cwnd = 1000;
  CHECK(bbr3_probe_rtt_cwnd(&b) == 4800);
  /* bw, here half of max_bw: 0.5 * 5 MB/s * 10 ms. */
  b    = bbr3_t_model(BBR3_PROBE_RTT, 1);
  b.bw = b.max_bw / 2;
  CHECK(bbr3_probe_rtt_cwnd(&b) == 25000);
  bbr3_update_min_rtt(&b, &rs, BBR3_T0 + 10000001);
  CHECK(b.probe_rtt_cwnd == 25000);
  /* Before the pipe was full nothing else lowers cwnd. */
  b = bbr3_t_model(BBR3_PROBE_RTT, 0);
  CHECK(bbr3_t_cwnd(b, 3000) == 50000);
}

/* 5.6.4.4 */
static void test_bbr3_save_cwnd(void) {
  bbr3 b       = bbr3_t_new();
  b.prior_cwnd = 50000;
  bbr3_save_cwnd(&b);
  CHECK(b.prior_cwnd == 12000);
  b.cwnd = 9000;
  bbr3_restore_cwnd(&b);
  CHECK(bbr3_cwnd(&b) == 12000);
  b.cwnd = 15000;
  bbr3_restore_cwnd(&b);
  CHECK(bbr3_cwnd(&b) == 15000);
  /* In loss recovery and in PROBE_RTT the larger value stays. */
  b.cwnd        = 9000;
  b.in_recovery = 1;
  bbr3_save_cwnd(&b);
  CHECK(b.prior_cwnd == 12000);
  b.in_recovery = 0;
  b.state       = BBR3_PROBE_RTT;
  bbr3_save_cwnd(&b);
  CHECK(b.prior_cwnd == 12000);
  b.cwnd = 13000;
  bbr3_save_cwnd(&b);
  CHECK(b.prior_cwnd == 13000);
}

static u64 bbr3_t_extra(bbr3* b, u64 acked, u64 now_us) {
  drate_sample rs = {.newly_acked = acked};
  bbr3_update_extra_acked(b, &rs, now_us);
  return b->extra_acked;
}

/* 5.5.9 at 1 MB/s, so 1000 bytes expected per ms. */
static void test_bbr3_extra_acked(void) {
  bbr3 b        = bbr3_t_new();
  b.bw          = 1000000;
  b.cwnd        = 100000;
  b.round_start = 1; /* each step its own round: the filter is the sample */
  /* 0 delivered so far, 10000 expected: the interval starts here. */
  CHECK(bbr3_t_extra(&b, 30000, BBR3_T0 + 10000) == 30000);
  CHECK(b.extra_acked_start_us == BBR3_T0 + 10000);
  /* 30000 + 7000 delivered, 5000 expected in 5 ms. */
  CHECK(bbr3_t_extra(&b, 7000, BBR3_T0 + 15000) == 32000);
  CHECK(b.extra_acked_start_us == BBR3_T0 + 10000);
  /* 37000 delivered before this ACK, and exactly 37000 expected. */
  CHECK(bbr3_t_extra(&b, 1000, BBR3_T0 + 47000) == 1000);
  CHECK(b.extra_acked_start_us == BBR3_T0 + 47000);
  CHECK(b.extra_acked_delivered == 1000);
  CHECK(bbr3_t_extra(&b, 200000, BBR3_T0 + 47000) == 100000); /* cwnd */
  /* 10 Gbit/s over 4 hours passes 2^64 byte-microseconds, by just enough
   * to look like 40 bytes: a new interval all the same. */
  b.bw = 1250000000;
  CHECK(bbr3_t_extra(&b, 1000, BBR3_T0 + 14757395259 + 47000) == 1000);
}

/* The first ACK of round r. bw is 0, and every call starts an interval, so
 * the sample is acked. */
static u64 bbr3_t_round(bbr3* b, u32 r, u64 acked) {
  b->round_count           = r;
  b->round_start           = 1;
  b->extra_acked_delivered = 0;
  return bbr3_t_extra(b, acked, BBR3_T0);
}

/* A later ACK of the same round. */
static u64 bbr3_t_same_round(bbr3* b, u64 acked) {
  b->round_start           = 0;
  b->extra_acked_delivered = 0;
  return bbr3_t_extra(b, acked, BBR3_T0);
}

/* 5.5.9: one round before the pipe was full, and none of those rounds is
 * left once it is. */
static void test_bbr3_extra_acked_startup(void) {
  bbr3 b = bbr3_t_new();
  CHECK(bbr3_t_round(&b, 27, 9000) == 9000);
  CHECK(bbr3_t_same_round(&b, 100) == 9000);
  CHECK(bbr3_t_round(&b, 28, 8000) == 8000);
  CHECK(bbr3_t_round(&b, 29, 300) == 300);
  b.full_bw_reached = 1;
  CHECK(bbr3_t_same_round(&b, 100) == 300);
  CHECK(bbr3_t_round(&b, 30, 200) == 300);
}

/* 5.5.9: from then on the largest of 10 rounds. */
static void test_bbr3_extra_acked_window(void) {
  bbr3 b = bbr3_t_new();
  CHECK(bbr3_t_round(&b, 29, 9000) == 9000);
  b.full_bw_reached = 1;
  for (u32 r = 30; r <= 38; r++) {
    CHECK(bbr3_t_round(&b, r, 100) == 9000);
  }
  CHECK(bbr3_t_round(&b, 39, 200) == 200);
  CHECK(bbr3_t_round(&b, 40, 100) == 200);
  /* An undo reopens STARTUP: this round only, at once. */
  b.full_bw_reached = 0;
  CHECK(bbr3_t_same_round(&b, 50) == 100);
}

/* 5.5.10.3 */
static void test_bbr3_bound_bw(void) {
  bbr3 b   = bbr3_t_new();
  b.max_bw = 5000;
  bbr3_bound_bw(&b);
  CHECK(bbr3_bw(&b) == 5000);
  b.bw_shortterm = 3000;
  bbr3_bound_bw(&b);
  CHECK(bbr3_bw(&b) == 3000);
}

/* 10 Gbit/s = 1.25e9 bytes/s and 1 s: a BDP of 1.25e9 bytes. */
static void test_bbr3_fast_long_path(void) {
  bbr3 b       = bbr3_t_model(BBR3_STARTUP, 1);
  b.bw         = 1250000000;
  b.min_rtt_us = 1000000;
  bbr3_set_pacing(&b, 277);
  CHECK(bbr3_pacing_bps(&b) == 3427875000); /* * 2.77 * 0.99 */
  b.state = BBR3_PROBE_UP;
  b.cwnd  = 2812502000;
  CHECK(bbr3_t_cwnd(b, 1200) == 2812502400); /* * 2.25 + 2 packets */
  b.inflight_longterm = 2000000000;
  CHECK(bbr3_headroom(&b) == 1700000000);
}

/* A step whose acknowledged bytes have no snapshot changes neither rounds
 * nor bandwidth nor RTT. */
static void test_bbr3_bare_step(void) {
  bbr3         b = bbr3_t_new();
  drate        d = {.delivered = 1200};
  drate_sample rs;
  drate_begin(&rs);
  rs.newly_acked = 1200;
  bbr3_update_max_bw(&b, &d, &rs);
  bbr3_update_extra_acked(&b, &rs, BBR3_T0 + 5000);
  bbr3_update_min_rtt(&b, &rs, BBR3_T0 + 5000);
  bbr3_bound_bw(&b);
  bbr3_update_control(&b, &d, &rs);
  CHECK(b.round_count == 0 && b.round_start == 0);
  CHECK(bbr3_bw(&b) == 0 && b.min_rtt_us == BBR3_INF);
  CHECK(bbr3_pacing_bps(&b) == 33240000 && bbr3_cwnd(&b) == 13200);
}

void test_bbr3_ctl(void) {
  test_bbr3_init();
  test_bbr3_rounds();
  test_bbr3_max_bw_samples();
  test_bbr3_max_bw_window();
  test_bbr3_min_rtt();
  test_bbr3_initial_rate();
  test_bbr3_pacing_gains();
  test_bbr3_pacing_floor();
  test_bbr3_send_quantum();
  test_bbr3_inflight();
  test_bbr3_cwnd_full();
  test_bbr3_cwnd_gains();
  test_bbr3_cwnd_startup();
  test_bbr3_cwnd_floor();
  test_bbr3_slow_path();
  test_bbr3_extra_before_floor();
  test_bbr3_pacing_before_cwnd();
  test_bbr3_mss();
  test_bbr3_cwnd_caps();
  test_bbr3_headroom();
  test_bbr3_probe_rtt_cwnd();
  test_bbr3_save_cwnd();
  test_bbr3_extra_acked();
  test_bbr3_extra_acked_startup();
  test_bbr3_extra_acked_window();
  test_bbr3_bound_bw();
  test_bbr3_fast_long_path();
  test_bbr3_bare_step();
}
