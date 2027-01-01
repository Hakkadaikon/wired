#include "test.h"
#include "transport/recovery/congestion/bbr3/bbr3_impl.h"

/* draft-ietf-ccwg-bbr-07 5.2.3, 5.3.1, 5.3.2, 5.3.4, 5.4.1, through
 * bbr3_on_ack. Fixtures of bbr3_ctl_test.c and bbr3_loss_test.c. */

#define BBR3_T1 30000000u /* the time of the event under test */

/* bbr3_t_lossy inside a round that ends at 500000 delivered bytes. min_rtt
 * is 5 s old and the cycle 1 s. */
static bbr3 bbr3_t_flow(bbr3_state state) {
  bbr3 b                  = bbr3_t_lossy(state);
  b.next_round_delivered  = 500000;
  b.loss_round_delivered  = 600000;
  b.round_count           = 20;
  b.drain_start_round     = 19;
  b.rounds_since_probe_up = 3;
  b.min_rtt_stamp_us      = BBR3_T1 - 5000000;
  b.extra_acked_start_us  = BBR3_T1 - 20000;
  b.cycle_us              = BBR3_T1 - 1000000;
  b.bw_probe_wait_us      = 2500000;
  return b;
}

/* A sample that ends the round of bbr3_t_flow (round 1), or does not. */
static drate_sample bbr3_t_sample(int round) {
  return (drate_sample){
      .has_data        = 1,
      .rate            = 2000000,
      .rtt_us          = 12000,
      .delivered       = 20000,
      .prior_delivered = 499999 + (u64)round,
      .newly_acked     = 2800,
      .tx_inflight     = 90000,
      .last_sent_us    = BBR3_T1 - 12000};
}

/* Only bytes without a snapshot were acknowledged. */
static drate_sample bbr3_t_bare(void) {
  drate_sample rs;
  drate_begin(&rs);
  rs.newly_acked = 2800;
  return rs;
}

/* One ACK at BBR3_T1 that leaves inflight bytes; the sampler afterwards. */
static drate bbr3_t_feed(bbr3* b, drate_sample rs, u64 inflight) {
  drate    d = {.delivered = 700000};
  bbr3_now n = {.now_us = BBR3_T1, .inflight = inflight};
  bbr3_on_ack(b, &d, &rs, &n);
  return d;
}

/* STARTUP after two rounds without growth from 2 MB/s, and one more ACK. */
static bbr3 bbr3_t_plateau(drate_sample rs, u64 inflight) {
  bbr3 b          = bbr3_t_flow(BBR3_STARTUP);
  b.full_bw       = 2000000;
  b.full_bw_count = 2;
  bbr3_t_feed(&b, rs, inflight);
  return b;
}

/* 5.3.1.2: the third round below 1.25 * 2 MB/s ends STARTUP. */
static void test_bbr3_startup_plateau(void) {
  drate_sample rs = bbr3_t_sample(1);
  rs.rate         = 2499999;
  bbr3 b          = bbr3_t_plateau(rs, 150000);
  CHECK(b.state == BBR3_DRAIN && b.full_bw_reached == 1);
  CHECK(b.full_bw_now == 1 && b.full_bw_count == 3);
  CHECK(b.full_bw == 2000000 && b.drain_start_round == 21);
  /* min(10, 9) MB/s * 0.5 * 0.99, already on this ACK. */
  CHECK(bbr3_pacing_bps(&b) == 4455000);
  rs.rate = 2500000;
  b       = bbr3_t_plateau(rs, 150000);
  CHECK(b.state == BBR3_STARTUP && b.full_bw_reached == 0);
  CHECK(b.full_bw == 2500000 && b.full_bw_count == 0);
  /* The second round is not enough. */
  b               = bbr3_t_flow(BBR3_STARTUP);
  b.full_bw       = 2000000;
  b.full_bw_count = 1;
  bbr3_t_feed(&b, bbr3_t_sample(1), 150000);
  CHECK(b.state == BBR3_STARTUP && b.full_bw_count == 2);
  CHECK(b.full_bw_now == 0);
}

/* 5.3.1.2: what is no round without growth. */
static void test_bbr3_startup_no_plateau(void) {
  drate_sample rs = bbr3_t_sample(0);
  bbr3         b  = bbr3_t_plateau(rs, 150000);
  CHECK(b.state == BBR3_STARTUP && b.full_bw_count == 2);
  rs             = bbr3_t_sample(1);
  rs.app_limited = 1;
  b              = bbr3_t_plateau(rs, 150000);
  CHECK(b.state == BBR3_STARTUP && b.full_bw_count == 2);
  CHECK(b.round_count == 21);
  /* Without a reliable rate there is not even a round. */
  rs      = bbr3_t_sample(1);
  rs.rate = 0;
  b       = bbr3_t_plateau(rs, 150000);
  CHECK(b.state == BBR3_STARTUP && b.full_bw_count == 2);
  CHECK(b.round_count == 20 && b.next_round_delivered == 500000);
  b = bbr3_t_plateau(bbr3_t_bare(), 150000);
  CHECK(b.state == BBR3_STARTUP && b.full_bw_count == 2);
  CHECK(b.round_count == 20 && b.next_round_delivered == 500000);
}

/* full_bw_now stops the estimator until its next reset. */
static void test_bbr3_plateau_found(void) {
  bbr3         b  = bbr3_t_flow(BBR3_PROBE_CRUISE);
  drate_sample rs = bbr3_t_sample(1);
  rs.rate         = 7000000;
  b.full_bw       = 2000000;
  b.full_bw_count = 3;
  b.full_bw_now   = 1;
  bbr3_t_feed(&b, rs, 150000);
  CHECK(b.full_bw == 2000000 && b.full_bw_now == 1);
}

/* 5.3.2: Inflight(1.0) is 8 MB/s * 10 ms. An empty enough pipe goes on to
 * CRUISE on the same ACK. */
static void test_bbr3_drain_inflight(void) {
  bbr3 b = bbr3_t_flow(BBR3_DRAIN);
  bbr3_t_feed(&b, bbr3_t_sample(0), 80001);
  CHECK(b.state == BBR3_DRAIN);
  b = bbr3_t_flow(BBR3_DRAIN);
  bbr3_t_feed(&b, bbr3_t_sample(0), 80000);
  CHECK(b.state == BBR3_PROBE_CRUISE && b.cycle_us == BBR3_T1);
}

/* 5.3.2: more than 3 rounds after drain_start_round, whatever is in
 * flight; round_count may have wrapped. */
static void test_bbr3_drain_rounds(void) {
  bbr3 b              = bbr3_t_flow(BBR3_DRAIN);
  b.drain_start_round = 18;
  bbr3_t_feed(&b, bbr3_t_sample(1), 150000);
  CHECK(b.round_count == 21 && b.state == BBR3_DRAIN);
  b                   = bbr3_t_flow(BBR3_DRAIN);
  b.drain_start_round = 17;
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(b.round_count == 20 && b.state == BBR3_DRAIN);
  bbr3_t_feed(&b, bbr3_t_sample(1), 150000);
  CHECK(b.round_count == 21 && b.state == BBR3_PROBE_DOWN);
  b                   = bbr3_t_flow(BBR3_DRAIN);
  b.round_count       = 1;
  b.drain_start_round = 0xffffffff;
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(b.state == BBR3_DRAIN);
  b.round_count = 3;
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(b.state == BBR3_PROBE_DOWN);
}

/* 5.3.4.3: from every state, and only once min_rtt is over 10 s old. */
static void test_bbr3_probe_rtt_entry(void) {
  for (int s = BBR3_STARTUP; s <= BBR3_PROBE_UP; s++) {
    bbr3 b             = bbr3_t_flow((bbr3_state)s);
    b.min_rtt_stamp_us = BBR3_T1 - 10000000;
    bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
    CHECK(b.state == s);
    b                  = bbr3_t_flow((bbr3_state)s);
    b.min_rtt_stamp_us = BBR3_T1 - 10000001;
    bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
    CHECK(b.state == BBR3_PROBE_RTT);
    b                  = bbr3_t_flow((bbr3_state)s);
    b.min_rtt_stamp_us = BBR3_T1 - 10000001;
    b.idle_restart     = 1;
    bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
    CHECK(b.state == s && b.idle_restart == 0);
  }
}

static void test_bbr3_probe_rtt_entered(void) {
  bbr3 b              = bbr3_t_flow(BBR3_PROBE_CRUISE);
  b.min_rtt_stamp_us  = BBR3_T1 - 10000001;
  b.prior_cwnd        = 250000; /* stays if the state changes too early */
  b.probe_rtt_done_us = 5;
  drate d             = bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(b.prior_cwnd == 200000 && b.probe_rtt_done_us == 0);
  CHECK(b.is_bw_probe_stopping == 1 && b.next_round_delivered == 700000);
  CHECK(d.app_limited == 850000);
  CHECK(b.min_rtt_us == 12000 && b.min_rtt_stamp_us == BBR3_T1);
  /* The bw and the min_rtt from before this ACK: 0.5 * 8 MB/s * 10 ms. */
  CHECK(bbr3_cwnd(&b) == 40000);
  /* Pacing gain 1: 9 MB/s * 0.99. */
  CHECK(bbr3_pacing_bps(&b) == 8910000);
}

/* PROBE_RTT at 0.5 * 8 MB/s * 10 ms = 40000 bytes. */
static bbr3 bbr3_t_probe_rtt(void) {
  bbr3 b           = bbr3_t_flow(BBR3_PROBE_RTT);
  b.probe_rtt_cwnd = 50000;
  b.prior_cwnd     = 130000;
  b.cwnd           = 40000;
  return b;
}

/* The 200 ms start once the pipe is empty enough. */
static void test_bbr3_probe_rtt_hold(void) {
  bbr3 b                 = bbr3_t_probe_rtt();
  b.probe_rtt_round_done = 1;
  drate d                = bbr3_t_feed(&b, bbr3_t_sample(0), 40001);
  CHECK(b.state == BBR3_PROBE_RTT && b.probe_rtt_done_us == 0);
  CHECK(b.next_round_delivered == 500000 && d.app_limited == 740001);
  b                      = bbr3_t_probe_rtt();
  b.probe_rtt_round_done = 1;
  bbr3_t_feed(&b, bbr3_t_sample(0), 40000);
  CHECK(b.probe_rtt_done_us == BBR3_T1 + 200000);
  CHECK(b.probe_rtt_round_done == 0 && b.next_round_delivered == 700000);
  /* Later ACKs do not move the end. */
  b.probe_rtt_done_us = BBR3_T1 + 70;
  bbr3_t_feed(&b, bbr3_t_sample(0), 30000);
  CHECK(b.probe_rtt_done_us == BBR3_T1 + 70);
  /* Nor does a min_rtt that expires meanwhile. */
  b.min_rtt_stamp_us = BBR3_T1 - 10000001;
  bbr3_t_feed(&b, bbr3_t_sample(0), 30000);
  CHECK(b.probe_rtt_done_us == BBR3_T1 + 70);
}

/* PROBE_RTT whose 200 ms end at done, after one ACK. */
static bbr3 bbr3_t_rtt_end(u64 done, int round_done, int round) {
  bbr3 b                 = bbr3_t_probe_rtt();
  b.probe_rtt_done_us    = done;
  b.probe_rtt_round_done = (u8)round_done;
  bbr3_t_feed(&b, bbr3_t_sample(round), 30000);
  return b;
}

/* 5.3.4.3: both the 200 ms and a round, in either order. */
static void test_bbr3_probe_rtt_exit(void) {
  CHECK(bbr3_t_rtt_end(BBR3_T1 - 1, 0, 0).state == BBR3_PROBE_RTT);
  CHECK(bbr3_t_rtt_end(BBR3_T1, 1, 0).state == BBR3_PROBE_RTT);
  CHECK(bbr3_t_rtt_end(BBR3_T1 - 1, 1, 0).state == BBR3_PROBE_CRUISE);
  CHECK(bbr3_t_rtt_end(BBR3_T1 - 1, 0, 1).state == BBR3_PROBE_CRUISE);
  bbr3 b = bbr3_t_rtt_end(BBR3_T1 + 1, 0, 1);
  CHECK(b.state == BBR3_PROBE_RTT && b.probe_rtt_round_done == 1);
  b.probe_rtt_done_us = BBR3_T1 - 1;
  bbr3_t_feed(&b, bbr3_t_sample(0), 30000);
  CHECK(b.state == BBR3_PROBE_CRUISE);
}

/* 5.3.4.4 */
static void test_bbr3_probe_rtt_left(void) {
  bbr3 b                 = bbr3_t_probe_rtt();
  b.probe_rtt_done_us    = BBR3_T1 - 1;
  b.probe_rtt_round_done = 1;
  b.loss_round_delivered = 499999;
  b.rng                  = 1;
  bbr3_t_feed(&b, bbr3_t_sample(0), 30000);
  CHECK(b.min_rtt_stamp_us == BBR3_T1 && b.min_rtt_us == 10000);
  CHECK(b.bw_shortterm == BBR3_INF && b.inflight_shortterm == BBR3_INF);
  CHECK(b.cycle_us == BBR3_T1 && b.bw_probe_wait_us == 2634689);
  CHECK(b.is_bw_probe_stopping == 1);
  /* Back to 130000, plus this ACK; paced at max_bw. */
  CHECK(bbr3_cwnd(&b) == 132800 && bbr3_pacing_bps(&b) == 9900000);
  /* The new loss round starts from this sample, after the reset. */
  CHECK(b.bw_latest == 2000000 && b.inflight_latest == 20000);
  /* The pipe was not full yet. */
  b                      = bbr3_t_probe_rtt();
  b.full_bw_reached      = 0;
  b.probe_rtt_done_us    = BBR3_T1 - 1;
  b.probe_rtt_round_done = 1;
  bbr3_t_feed(&b, bbr3_t_sample(0), 30000);
  CHECK(b.state == BBR3_STARTUP && b.cycle_us == BBR3_T1 - 1000000);
  CHECK(b.bw_shortterm == BBR3_INF && b.min_rtt_stamp_us == BBR3_T1);
}

/* One packet about to leave at BBR3_T1. */
static void bbr3_t_send(bbr3* b, u64 inflight, u64 app_limited) {
  drate    d = {.delivered = 700000, .app_limited = app_limited};
  bbr3_now n = {.now_us = BBR3_T1, .inflight = inflight};
  bbr3_on_send(b, &d, &n);
}

/* 5.4.1: 8 MB/s * 0.99 in the PROBE_BW states, the rate as it was in the
 * others. */
static void test_bbr3_idle_restart(void) {
  for (int s = BBR3_STARTUP; s <= BBR3_PROBE_RTT; s++) {
    bbr3 b       = bbr3_t_flow((bbr3_state)s);
    int  probing = s >= BBR3_PROBE_DOWN && s <= BBR3_PROBE_UP;
    /* Left over from an earlier PROBE_RTT, or still to come. */
    b.probe_rtt_done_us = s == BBR3_PROBE_RTT ? 0 : BBR3_T1 - 1;
    bbr3_t_send(&b, 0, 700000);
    CHECK(b.idle_restart == 1 && b.extra_acked_start_us == BBR3_T1);
    CHECK(bbr3_pacing_bps(&b) == (probing ? 7920000 : 1000000));
    CHECK(b.state == s && bbr3_cwnd(&b) == 200000);
  }
}

/* Data in flight, or a sender that was not idle for lack of data. */
static void test_bbr3_no_idle_restart(void) {
  for (int i = 0; i < 2; i++) {
    bbr3 b = bbr3_t_flow(BBR3_PROBE_CRUISE);
    bbr3_t_send(&b, (u64)i, i ? 700000 : 0);
    CHECK(b.idle_restart == 0 && bbr3_pacing_bps(&b) == 1000000);
    CHECK(b.extra_acked_start_us == BBR3_T1 - 20000);
  }
}

/* 5.4.1: PROBE_RTT that ended during the idle time; the pseudocode asks for
 * the 200 ms only, not for a round. */
static void test_bbr3_idle_probe_rtt(void) {
  const u64 done[] = {0, BBR3_T1, BBR3_T1 - 1};
  for (int i = 0; i < 3; i++) {
    bbr3 b              = bbr3_t_probe_rtt();
    b.probe_rtt_done_us = done[i];
    bbr3_t_send(&b, 0, 700000);
    CHECK(b.state == (i == 2 ? BBR3_PROBE_CRUISE : BBR3_PROBE_RTT));
    CHECK(bbr3_cwnd(&b) == (i == 2 ? 130000 : 40000));
  }
}

/* 5.3.4.3, appendix A.11: min_rtt expired while idle. The first sample
 * renews it, and idle_restart lasts until then. */
static void test_bbr3_idle_skips_probe_rtt(void) {
  bbr3 b             = bbr3_t_flow(BBR3_PROBE_CRUISE);
  b.min_rtt_stamp_us = BBR3_T1 - 11000000;
  bbr3_t_send(&b, 0, 700000);
  bbr3_t_feed(&b, bbr3_t_bare(), 30000);
  CHECK(b.state == BBR3_PROBE_CRUISE && b.idle_restart == 1);
  bbr3_t_feed(&b, bbr3_t_sample(0), 30000);
  CHECK(b.state == BBR3_PROBE_CRUISE && b.idle_restart == 0);
  CHECK(b.min_rtt_us == 12000 && b.min_rtt_stamp_us == BBR3_T1);
  bbr3_t_feed(&b, bbr3_t_sample(0), 30000);
  CHECK(b.state == BBR3_PROBE_CRUISE);
}

/* One packet of bytes, alone on the path: sent at now_us and acknowledged
 * rtt_us later; the application has no more data. */
static void bbr3_t_ping(bbr3* b, drate* d, u64 now_us, u32 bytes, u64 rtt_us) {
  drate_snap   p;
  drate_sample rs;
  bbr3_now     n = {.now_us = now_us};
  bbr3_on_send(b, d, &n);
  drate_on_sent(d, now_us, 0, bytes, &p);
  drate_mark_limited(d, bytes);
  drate_begin(&rs);
  n.now_us += rtt_us;
  drate_on_acked(d, &rs, now_us, bytes, &p, n.now_us);
  drate_finish(d, &rs);
  bbr3_on_ack(b, d, &rs, &n);
}

/* A path opened 11 s before its first packet has no min_rtt to expire, also
 * when it does not count as idle. */
static void test_bbr3_late_first_packet(void) {
  bbr3  b = bbr3_t_new();
  drate d;
  drate_init(&d, BBR3_T0);
  bbr3_t_ping(&b, &d, BBR3_T0 + 11000000, 1200, 10000);
  CHECK(b.state == BBR3_STARTUP && b.min_rtt_us == 10000);
  CHECK(b.min_rtt_stamp_us == BBR3_T0 + 11010000 && b.min_rtt_expired == 0);
  CHECK(b.probe_rtt_cwnd == BBR3_INF);
  bbr3_t_ping(&b, &d, BBR3_T0 + 11020000, 1200, 10000);
  CHECK(b.state == BBR3_STARTUP);
}

/* A voice call: 160 bytes every 20 ms for 30 s, 10 ms RTT. */
static void test_bbr3_voice(void) {
  bbr3  b = bbr3_t_new();
  drate d;
  u64   best = 0;
  int   bad  = 0;
  drate_init(&d, BBR3_T0);
  for (u64 i = 0; i < 1500; i++) {
    /* The first packet is large and gives the best rate. */
    bbr3_t_ping(&b, &d, BBR3_T0 + i * 20000, i ? 160 : 1200, 10000);
    best = u64_max(best, b.max_bw);
    bad += b.state != BBR3_STARTUP || b.full_bw_reached || b.max_bw < best;
  }
  CHECK(bad == 0 && best == 120000 && b.round_count == 1500);
}

/* C.is_cwnd_limited (2.2): the rest of the round and the whole next one. */
static void test_bbr3_cwnd_limited(void) {
  bbr3         b       = bbr3_t_flow(BBR3_PROBE_CRUISE);
  drate_sample next    = bbr3_t_sample(1);
  next.prior_delivered = 700000;
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(b.is_cwnd_limited == 0);
  bbr3_note_cwnd_limited(&b);
  bbr3_note_cwnd_limited(&b);
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(b.is_cwnd_limited != 0);
  bbr3_t_feed(&b, bbr3_t_sample(1), 150000);
  CHECK(b.is_cwnd_limited != 0);
  bbr3_t_feed(&b, next, 150000);
  CHECK(b.is_cwnd_limited == 0);
  /* Noted in two rounds running. */
  bbr3_note_cwnd_limited(&b);
  bbr3_t_feed(&b, next, 150000);
  bbr3_note_cwnd_limited(&b);
  bbr3_t_feed(&b, next, 150000);
  CHECK(b.is_cwnd_limited != 0);
  bbr3_t_feed(&b, next, 150000);
  CHECK(b.is_cwnd_limited == 0);
}

/* 5.2.3: the order of the steps, where one ACK shows it. */
static void test_bbr3_order_state(void) {
  /* Plateau, DRAIN, DOWN and CRUISE on one ACK. */
  bbr3 b = bbr3_t_plateau(bbr3_t_sample(1), 80000);
  CHECK(b.state == BBR3_PROBE_CRUISE && b.drain_start_round == 21);
  /* extra_acked is computed before the pipe counts as full: one round. */
  b                       = bbr3_t_flow(BBR3_STARTUP);
  b.full_bw               = 2000000;
  b.full_bw_count         = 2;
  b.extra_acked_filter[5] = 90000;
  bbr3_t_feed(&b, bbr3_t_sample(1), 150000);
  CHECK(b.state == BBR3_DRAIN && b.extra_acked == 2800);
  /* The cycle still sees min_rtt = 10 ms, so 100000 bytes, not 50000. */
  drate_sample rs = bbr3_t_sample(0);
  rs.rtt_us       = 5000;
  b               = bbr3_t_flow(BBR3_PROBE_DOWN);
  bbr3_t_feed(&b, rs, 90000);
  CHECK(b.state == BBR3_PROBE_CRUISE && b.min_rtt_us == 5000);
}

/* The round that starts takes over its slot of extra_acked at once. */
static void test_bbr3_order_round(void) {
  bbr3 b                  = bbr3_t_flow(BBR3_PROBE_CRUISE);
  b.extra_acked_filter[1] = 90000; /* round 11 */
  bbr3_t_feed(&b, bbr3_t_sample(1), 150000);
  CHECK(b.round_count == 21 && b.extra_acked == 2800);
}

static void test_bbr3_order_control(void) {
  /* cwnd returns to 500000 and is then capped: 170000 * 0.85. */
  bbr3 b        = bbr3_t_flow(BBR3_PROBE_CRUISE);
  b.in_recovery = 1;
  b.recovery_us = BBR3_T1 - 12001;
  b.prior_cwnd  = 500000;
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(b.in_recovery == 0 && bbr3_cwnd(&b) == 144500);
  /* The cycle still sees the cwnd of the recovery: 70000 / 1400 rounds. */
  b                       = bbr3_t_flow(BBR3_PROBE_CRUISE);
  b.in_recovery           = 1;
  b.recovery_us           = BBR3_T1 - 12001;
  b.prior_cwnd            = 500000;
  b.cwnd                  = 70000;
  b.rounds_since_probe_up = 50;
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(b.in_recovery == 0 && b.state == BBR3_PROBE_REFILL);
  /* extra_acked uses the bw before this ACK: 170000 bytes in 20 ms are
   * 10000 above 8 MB/s and below 9 MB/s. */
  b                       = bbr3_t_flow(BBR3_PROBE_CRUISE);
  b.extra_acked_delivered = 170000;
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(b.extra_acked == 12800 && bbr3_bw(&b) == 9000000);
}

/* The bounds of a loss round that ends cap this ACK's bw and cwnd:
 * 0.7 * 9 MB/s = 6.3 MB/s, and 0.7 * 150000 bytes. */
static void test_bbr3_order_bounds(void) {
  bbr3 b                 = bbr3_t_flow(BBR3_PROBE_CRUISE);
  b.loss_round_delivered = 499999;
  b.is_loss_in_round     = 1;
  b.loss_events_in_round = 3;
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(bbr3_bw(&b) == 6300000 && bbr3_pacing_bps(&b) == 6237000);
  CHECK(bbr3_cwnd(&b) == 105000 && b.loss_events_in_round == 0);
  CHECK(b.bw_latest == 2000000 && b.loss_round_delivered == 700000);
  /* The best rate of the round that ended, not of the next. */
  b                      = bbr3_t_flow(BBR3_PROBE_CRUISE);
  b.loss_round_delivered = 499999;
  b.is_loss_in_round     = 1;
  b.bw_latest            = 7000000;
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(bbr3_bw(&b) == 7000000);
  /* A max_bw that falls on this ACK: 0.7 * 4 MB/s, not of 10 MB/s. */
  b                      = bbr3_t_flow(BBR3_PROBE_CRUISE);
  b.loss_round_delivered = 499999;
  b.is_loss_in_round     = 1;
  b.bw_latest            = 0;
  b.bw_shortterm         = BBR3_INF;
  b.bw_filter[0]         = 0;
  b.bw_filter[1]         = 4000000;
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(b.max_bw == 4000000 && b.bw_shortterm == 2800000);
}

void test_bbr3(void) {
  test_bbr3_startup_plateau();
  test_bbr3_startup_no_plateau();
  test_bbr3_plateau_found();
  test_bbr3_drain_inflight();
  test_bbr3_drain_rounds();
  test_bbr3_probe_rtt_entry();
  test_bbr3_probe_rtt_entered();
  test_bbr3_probe_rtt_hold();
  test_bbr3_probe_rtt_exit();
  test_bbr3_probe_rtt_left();
  test_bbr3_idle_restart();
  test_bbr3_no_idle_restart();
  test_bbr3_idle_probe_rtt();
  test_bbr3_idle_skips_probe_rtt();
  test_bbr3_late_first_packet();
  test_bbr3_voice();
  test_bbr3_cwnd_limited();
  test_bbr3_order_state();
  test_bbr3_order_round();
  test_bbr3_order_control();
  test_bbr3_order_bounds();
}
