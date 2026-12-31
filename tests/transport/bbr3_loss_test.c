#include "test.h"
#include "transport/recovery/congestion/bbr3/bbr3_impl.h"

/* draft-ietf-ccwg-bbr-07 5.3.1.3, 5.5.10, 5.5.11.1, 5.6.4.4. Fixtures of
 * bbr3_ctl_test.c, but with packets of 1400 bytes. */

/* Every quantity a loss touches has its own value. BBR.bdp is
 * 8 MB/s * 10 ms = 80000 bytes; cwnd is 200000. */
static bbr3 bbr3_t_lossy(bbr3_state state) {
  bbr3 b = bbr3_t_model(state, state != BBR3_STARTUP);
  bbr3_set_mss(&b, 1400);
  b.bw                 = 8000000; /* max_bw is 10 MB/s */
  b.bw_shortterm       = 9000000;
  b.bw_latest          = 3000000;
  b.inflight_shortterm = 150000;
  b.inflight_longterm  = 170000;
  b.inflight_latest    = 40000;
  return b;
}

/* One lost packet without a snapshot. */
static void bbr3_t_lose(bbr3* b, const drate* d, u64 now_us) {
  bbr3_now n = {.now_us = now_us, .inflight = 60000};
  bbr3_on_lost(b, d, 1400, 0, &n);
}

/* 5.5.10.2, 5.5.11.1, 5.6.4.4 */
static void test_bbr3_loss_begins_recovery(void) {
  bbr3  b        = bbr3_t_lossy(BBR3_PROBE_CRUISE);
  drate d        = {.delivered = 500000, .lost = 1400};
  b.undo_state   = BBR3_PROBE_UP;
  b.episode_ce   = 1;
  b.loss_episode = 4;
  b.prior_cwnd   = 250000; /* stays if in_recovery is set too early */
  bbr3_t_lose(&b, &d, BBR3_T0 + 5);
  CHECK(b.in_recovery == 1 && b.recovery_us == BBR3_T0 + 5);
  CHECK(b.loss_episode == 5 && b.episode_ce == 0);
  CHECK(b.prior_cwnd == 200000 && bbr3_cwnd(&b) == 200000);
  CHECK(b.undo_state == BBR3_NO_STATE && b.undo_bw_shortterm == 9000000);
  CHECK(b.undo_inflight_shortterm == 150000);
  CHECK(b.undo_inflight_longterm == 170000);
  CHECK(b.loss_round_delivered == 500000);
  CHECK(b.is_loss_in_round == 1 && b.loss_events_in_round == 1);
}

/* The state is saved once per recovery, not once per round (5.5.11.1). */
static void test_bbr3_loss_saves_once(void) {
  bbr3  b = bbr3_t_lossy(BBR3_PROBE_CRUISE);
  drate d = {.delivered = 500000, .lost = 1400};
  bbr3_t_lose(&b, &d, BBR3_T0 + 5);
  b.undo_state   = BBR3_PROBE_UP;
  b.episode_ce   = 1;
  b.bw_shortterm = b.inflight_shortterm = b.inflight_longterm = 60000;
  b.cwnd                                                      = 210000;
  d.delivered                                                 = 600000;
  bbr3_t_lose(&b, &d, BBR3_T0 + 6);
  CHECK(b.loss_round_delivered == 500000 && b.loss_events_in_round == 2);
  /* The first loss of the next round. */
  b.is_loss_in_round = 0;
  bbr3_t_lose(&b, &d, BBR3_T0 + 7);
  CHECK(b.loss_round_delivered == 600000 && b.loss_events_in_round == 3);
  CHECK(b.is_loss_in_round == 1);
  CHECK(b.loss_episode == 1 && b.recovery_us == BBR3_T0 + 5);
  CHECK(b.undo_state == BBR3_PROBE_UP && b.episode_ce == 1);
  CHECK(b.undo_bw_shortterm == 9000000 && b.prior_cwnd == 200000);
  CHECK(b.undo_inflight_shortterm == 150000);
  CHECK(b.undo_inflight_longterm == 170000);
}

/* A loss before any ACK, checked as a probe or not. */
static void test_bbr3_loss_before_ack(void) {
  for (int probe = 0; probe <= 1; probe++) {
    bbr3  b            = bbr3_t_new();
    drate d            = {.lost = 1400};
    b.check_probe_loss = (u8)probe;
    bbr3_t_lose(&b, &d, BBR3_T0);
    CHECK(b.in_recovery == 1 && b.loss_events_in_round == 1);
    CHECK(b.check_probe_loss == probe && b.state == BBR3_STARTUP);
    CHECK(bbr3_cwnd(&b) == 12000 && bbr3_pacing_bps(&b) == 33240000);
    CHECK(b.inflight_longterm == BBR3_INF && b.bw_shortterm == BBR3_INF);
    CHECK(b.inflight_shortterm == BBR3_INF);
  }
}

/* 5.5.10.2: more than 2%, not 2%. */
static void test_bbr3_too_high(void) {
  drate_sample rs = {.tx_inflight = 100000, .lost = 2000};
  CHECK(bbr3_too_high(&rs) == 0);
  rs.lost = 2001;
  CHECK(bbr3_too_high(&rs) == 1);
  rs = (drate_sample){0}; /* an ACK without a sample */
  CHECK(bbr3_too_high(&rs) == 0);
}

/* 4% of 1.25 GB, where lost * 100 passes 2^32, and 1.7% of 3 GB, where
 * tx_inflight * 2 does. */
static void test_bbr3_too_high_large(void) {
  drate_sample rs = {.tx_inflight = 1250000000, .lost = 50000000};
  CHECK(bbr3_too_high(&rs) == 1);
  rs.tx_inflight = 3000000000;
  CHECK(bbr3_too_high(&rs) == 0);
}

/* 5.3.3.8: BBR.bdp comes from bw, not from max_bw. */
static void test_bbr3_target_inflight(void) {
  bbr3 b = bbr3_t_lossy(BBR3_PROBE_UP);
  CHECK(bbr3_target_inflight(&b) == 80000);
  b.cwnd = 70000;
  CHECK(bbr3_target_inflight(&b) == 70000);
}

/* A packet of size bytes is lost: tx in flight when it was sent, lost bytes
 * since then with it, 10000 before. */
static bbr3 bbr3_t_probe(bbr3 b, u32 tx, u64 lost, u64 size) {
  drate      d       = {.delivered = 500000, .lost = 10000 + lost};
  drate_snap p       = {.lost = 10000, .tx_inflight = tx};
  bbr3_now   n       = {.now_us = BBR3_T0, .inflight = 60000};
  b.check_probe_loss = 1;
  bbr3_on_lost(&b, &d, size, &p, &n);
  return b;
}

/* 5.5.10.2: the packet's own sample, at 2% of 140000 = 2800. */
static void test_bbr3_probe_threshold(void) {
  bbr3 b = bbr3_t_probe(bbr3_t_lossy(BBR3_PROBE_UP), 140000, 2800, 1400);
  CHECK(b.check_probe_loss == 1 && b.prev_probe_too_high == 0);
  CHECK(b.inflight_longterm == 170000 && b.undo_state == BBR3_NO_STATE);
  CHECK(b.loss_events_in_round == 1);
  b = bbr3_t_probe(bbr3_t_lossy(BBR3_PROBE_UP), 140000, 2801, 1400);
  CHECK(b.check_probe_loss == 0 && b.prev_probe_too_high == 1);
  /* The loss that ends the probe also began the recovery. */
  CHECK(b.undo_state == BBR3_PROBE_UP && b.in_recovery == 1);
  CHECK(b.undo_inflight_longterm == 170000);
}

/* InflightAtLoss: prev + (2 * prev - 100 * lost_prev) / 98. */
static void test_bbr3_inflight_at_loss(void) {
  bbr3 up = bbr3_t_lossy(BBR3_PROBE_UP);
  /* prev 138600, lost_prev 2100: (277200 - 210000) / 98 = 685. */
  bbr3 b = bbr3_t_probe(up, 140000, 3500, 1400);
  CHECK(b.inflight_longterm == 139285);
  /* A burst of 14000: prev 86000, lost_prev 0: 172000 / 98 = 1755. */
  b = bbr3_t_probe(up, 100000, 14000, 14000);
  CHECK(b.inflight_longterm == 87755);
  /* 2% of 138600 is 2772: one byte below, and already above it. */
  b = bbr3_t_probe(up, 140000, 1400 + 2771, 1400);
  CHECK(b.inflight_longterm == 138601);
  b = bbr3_t_probe(up, 140000, 1400 + 5000, 1400);
  CHECK(b.inflight_longterm == 138600);
}

/* 5.5.10.2: not below 0.7 * min(BBR.bdp, cwnd). InflightAtLoss is
 * 40600 + 81200 / 98 = 41428. */
static void test_bbr3_probe_beta(void) {
  bbr3 up = bbr3_t_lossy(BBR3_PROBE_UP);
  bbr3 b  = bbr3_t_probe(up, 42000, 1400, 1400);
  CHECK(b.inflight_longterm == 56000);
  up.cwnd = 70000;
  b       = bbr3_t_probe(up, 42000, 1400, 1400);
  CHECK(b.inflight_longterm == 49000);
}

/* Bit 0 of tx_inflight: app-limited. The probe ends, the bound stays. */
static void test_bbr3_probe_app_limited(void) {
  bbr3 b = bbr3_t_probe(bbr3_t_lossy(BBR3_PROBE_UP), 140001, 3500, 1400);
  CHECK(b.inflight_longterm == 170000);
  CHECK(b.check_probe_loss == 0 && b.prev_probe_too_high == 1);
  CHECK(b.undo_state == BBR3_PROBE_UP);
}

/* One reaction per probe, and none without one. */
static void test_bbr3_probe_once(void) {
  bbr3       b = bbr3_t_probe(bbr3_t_lossy(BBR3_PROBE_UP), 140000, 3500, 1400);
  drate      d = {.delivered = 500000, .lost = 14900};
  drate_snap p = {.lost = 10000, .tx_inflight = 100000};
  bbr3_now   n = {.now_us = BBR3_T0, .inflight = 60000};
  bbr3_on_lost(&b, &d, 1400, &p, &n);
  CHECK(b.inflight_longterm == 139285 && b.loss_events_in_round == 2);
  b = bbr3_t_lossy(BBR3_PROBE_UP);
  bbr3_on_lost(&b, &d, 1400, &p, &n);
  CHECK(b.inflight_longterm == 170000 && b.prev_probe_too_high == 0);
}

/* Only PROBE_UP has a transition to make, and an undo that returns to it. */
static void test_bbr3_probe_states(void) {
  drate_sample rs = {.tx_inflight = 90000, .lost = 5000};
  for (int s = BBR3_PROBE_DOWN; s <= BBR3_PROBE_RTT; s++) {
    bbr3 b  = bbr3_t_lossy((bbr3_state)s);
    int  up = s == BBR3_PROBE_UP;
    CHECK(bbr3_handle_too_high(&b, &rs) == up);
    CHECK(b.undo_state == (up ? BBR3_PROBE_UP : BBR3_NO_STATE));
    CHECK(b.inflight_longterm == 90000 && b.prev_probe_too_high == 1);
  }
}

/* The packets of a probe can be lost before UP begins and after it ended:
 * the bound follows, 138600 + (277200 - 210000) / 98, without an undo. */
static void test_bbr3_probe_outside_up(void) {
  static const bbr3_state states[] = {BBR3_PROBE_DOWN, BBR3_PROBE_REFILL};
  for (int i = 0; i < 2; i++) {
    bbr3 b = bbr3_t_probe(bbr3_t_lossy(states[i]), 140000, 3500, 1400);
    CHECK(b.inflight_longterm == 139285 && b.check_probe_loss == 0);
    CHECK(b.undo_state == BBR3_NO_STATE);
  }
}

/* What bbr3_on_lost learns from the check: PROBE_UP has to end. */
static void test_bbr3_probe_result(void) {
  bbr3       b = bbr3_t_lossy(BBR3_PROBE_UP);
  drate      d = {.lost = 2800};
  drate_snap p = {.tx_inflight = 140000};
  CHECK(bbr3_probe_lost(&b, &d, 1400, &p) == 0);
  d.lost = 3500;
  CHECK(bbr3_probe_lost(&b, &d, 1400, &p) == 1);
}

/* C.lost passed 2 * 2^32 since the packet was sent: 2476 + 1024 = 3500 lost,
 * and the high half does not count. */
static void test_bbr3_probe_wrap(void) {
  bbr3       b = bbr3_t_lossy(BBR3_PROBE_UP);
  drate      d = {.lost = ((u64)2 << 32) + 2476};
  drate_snap p = {.lost = 0xfffffc00, .tx_inflight = 140000};
  CHECK(bbr3_probe_lost(&b, &d, 1400, &p) == 1);
  CHECK(b.inflight_longterm == 139285);
}

/* 5.5.10.3: maxima over the loss round, which ends with a packet sent once
 * loss_round_delivered was delivered. */
static void test_bbr3_latest_signals(void) {
  bbr3         b         = bbr3_t_lossy(BBR3_PROBE_CRUISE);
  drate        d         = {.delivered = 700000};
  drate_sample rs        = bbr3_t_rs(2000000, 0, 499999);
  rs.delivered           = 50000;
  b.loss_round_start     = 1;
  b.loss_round_delivered = 500000;
  bbr3_update_latest(&b, &d, &rs);
  CHECK(b.bw_latest == 3000000 && b.inflight_latest == 50000);
  CHECK(b.loss_round_start == 0 && b.loss_round_delivered == 500000);
  rs           = bbr3_t_rs(4000000, 0, 500000);
  rs.delivered = 30000;
  bbr3_update_latest(&b, &d, &rs);
  CHECK(b.bw_latest == 4000000 && b.inflight_latest == 50000);
  CHECK(b.loss_round_start == 1 && b.loss_round_delivered == 700000);
}

/* A step without a sample ends no loss round, not even the first. */
static void test_bbr3_latest_bare(void) {
  bbr3         b = bbr3_t_new();
  drate        d = {.delivered = 1400};
  drate_sample rs;
  drate_begin(&rs);
  bbr3_update_latest(&b, &d, &rs);
  CHECK(b.loss_round_start == 0 && b.loss_round_delivered == 0);
  CHECK(b.bw_latest == 0 && b.inflight_latest == 0);
}

/* 5.5.10.3: the next loss round starts from the sample that ended this. */
static void test_bbr3_advance_signals(void) {
  bbr3         b         = bbr3_t_lossy(BBR3_PROBE_CRUISE);
  drate_sample rs        = bbr3_t_rs(2000000, 0, 0);
  rs.delivered           = 30000;
  b.loss_events_in_round = 7;
  bbr3_advance_latest(&b, &rs);
  CHECK(b.bw_latest == 3000000 && b.inflight_latest == 40000);
  CHECK(b.loss_events_in_round == 7);
  b.loss_round_start = 1;
  bbr3_advance_latest(&b, &rs);
  CHECK(b.bw_latest == 2000000 && b.inflight_latest == 30000);
  CHECK(b.loss_events_in_round == 0);
}

static void test_bbr3_resets(void) {
  bbr3 b                 = bbr3_t_lossy(BBR3_PROBE_UP);
  b.is_loss_in_round     = 1;
  b.loss_events_in_round = 7;
  b.loss_round_delivered = 500000;
  bbr3_reset_signals(&b);
  CHECK(b.is_loss_in_round == 0 && b.loss_events_in_round == 0);
  CHECK(b.bw_latest == 0 && b.inflight_latest == 0);
  CHECK(b.loss_round_delivered == 500000 && b.bw_shortterm == 9000000);
  bbr3_reset_shortterm(&b);
  CHECK(b.bw_shortterm == BBR3_INF && b.inflight_shortterm == BBR3_INF);
  CHECK(b.inflight_longterm == 170000);
}

/* CRUISE at the end of a loss round with a loss. */
static bbr3 bbr3_t_round_end(void) {
  bbr3 b             = bbr3_t_lossy(BBR3_PROBE_CRUISE);
  b.is_loss_in_round = 1;
  b.loss_round_start = 1;
  return b;
}

/* 5.5.10.3: 0.7 * 9000000 and 0.7 * 150000, once per round. */
static void test_bbr3_bounds_beta(void) {
  bbr3 b = bbr3_t_round_end();
  bbr3_adapt_bounds(&b);
  CHECK(b.bw_shortterm == 6300000 && b.inflight_shortterm == 105000);
  CHECK(b.is_loss_in_round == 0 && b.inflight_longterm == 170000);
  bbr3_adapt_bounds(&b); /* a round without a loss */
  CHECK(b.bw_shortterm == 6300000 && b.inflight_shortterm == 105000);
  b.is_loss_in_round = 1;
  b.loss_round_start = 0; /* not yet the end of the round */
  bbr3_adapt_bounds(&b);
  CHECK(b.bw_shortterm == 6300000 && b.inflight_shortterm == 105000);
  CHECK(b.is_loss_in_round == 1);
  b.loss_round_start = 1;
  bbr3_adapt_bounds(&b); /* 0.7 * 6300000, 0.7 * 105000 */
  CHECK(b.bw_shortterm == 4410000 && b.inflight_shortterm == 73500);
}

/* Never below what the last round delivered; it may even raise a bound. */
static void test_bbr3_bounds_latest(void) {
  bbr3 b            = bbr3_t_round_end();
  b.bw_latest       = 6400000;
  b.inflight_latest = 160000;
  bbr3_adapt_bounds(&b);
  CHECK(b.bw_shortterm == 6400000 && b.inflight_shortterm == 160000);
}

/* The first loss of a cycle: from max_bw, not bw, and from cwnd. */
static void test_bbr3_bounds_first(void) {
  bbr3 b = bbr3_t_round_end();
  bbr3_reset_shortterm(&b);
  bbr3_adapt_bounds(&b);
  CHECK(b.bw_shortterm == 7000000 && b.inflight_shortterm == 140000);
}

/* 1.25 GB and 1.25 GB/s: 0.7 times that passes 2^32 on the way. */
static void test_bbr3_bounds_large(void) {
  bbr3 b         = bbr3_t_round_end();
  b.bw_shortterm = b.inflight_shortterm = 1250000000;
  bbr3_adapt_bounds(&b);
  CHECK(b.bw_shortterm == 875000000 && b.inflight_shortterm == 875000000);
}

/* STARTUP, REFILL and UP probe for bandwidth: no short-term response. */
static void test_bbr3_bounds_states(void) {
  static const u8 probing[] = {
      [BBR3_STARTUP]      = 1,
      [BBR3_PROBE_REFILL] = 1,
      [BBR3_PROBE_UP]     = 1,
      [BBR3_PROBE_RTT]    = 0};
  for (int s = BBR3_STARTUP; s <= BBR3_PROBE_RTT; s++) {
    bbr3 b  = bbr3_t_round_end();
    b.state = (u8)s;
    bbr3_adapt_bounds(&b);
    CHECK(b.bw_shortterm == (probing[s] ? 9000000 : 6300000));
    CHECK(b.inflight_shortterm == (probing[s] ? 150000 : 105000));
    CHECK(b.is_loss_in_round == 0);
  }
}

/* STARTUP at the end of a loss round where every condition of 5.3.1.3
 * holds; the sample of bbr3_t_startup_exit lost 2001 of 100000 bytes. */
static bbr3 bbr3_t_high_loss(void) {
  bbr3 b                 = bbr3_t_lossy(BBR3_STARTUP);
  b.inflight_longterm    = BBR3_INF;
  b.in_recovery          = 1;
  b.loss_round_start     = 1;
  b.loss_events_in_round = 6;
  return b;
}

static int bbr3_t_startup_exit(bbr3 b, u64 lost) {
  drate_sample rs = {.has_data = 1, .tx_inflight = 100000, .lost = lost};
  bbr3_check_startup_loss(&b, &rs);
  CHECK(b.full_bw_reached == b.full_bw_now);
  CHECK(b.undo_state == (b.full_bw_now ? BBR3_STARTUP : BBR3_NO_STATE));
  CHECK((b.inflight_longterm != BBR3_INF) == b.full_bw_now);
  return b.full_bw_now;
}

/* 5.3.1.3: each condition alone keeps the flow in STARTUP. */
static void test_bbr3_startup_loss_conditions(void) {
  bbr3 b = bbr3_t_high_loss();
  CHECK(bbr3_t_startup_exit(b, 2001) == 1);
  CHECK(bbr3_t_startup_exit(b, 2000) == 0);
  b.loss_events_in_round = 5;
  CHECK(bbr3_t_startup_exit(b, 2001) == 0);
  b             = bbr3_t_high_loss();
  b.in_recovery = 0;
  CHECK(bbr3_t_startup_exit(b, 2001) == 0);
  b                  = bbr3_t_high_loss();
  b.loss_round_start = 0;
  CHECK(bbr3_t_startup_exit(b, 2001) == 0);
}

/* Appendix A.2: an app-limited sample counts as well. */
static void test_bbr3_startup_loss_app_limited(void) {
  bbr3         b  = bbr3_t_high_loss();
  drate_sample rs = {
      .has_data = 1, .app_limited = 1, .tx_inflight = 100000, .lost = 2001};
  bbr3_check_startup_loss(&b, &rs);
  CHECK(b.full_bw_reached == 1 && b.undo_state == BBR3_STARTUP);
}

/* PROBE_RTT entered from STARTUP: the pipe was not full yet. */
static void test_bbr3_startup_loss_probe_rtt(void) {
  bbr3 b  = bbr3_t_high_loss();
  b.state = BBR3_PROBE_RTT;
  CHECK(bbr3_t_startup_exit(b, 2001) == 1);
}

/* The pipe was full already: nothing to undo, nothing to set. */
static void test_bbr3_startup_loss_full(void) {
  bbr3         b    = bbr3_t_high_loss();
  drate_sample rs   = {.has_data = 1, .tx_inflight = 100000, .lost = 9000};
  b.full_bw_reached = 1;
  bbr3_check_startup_loss(&b, &rs);
  CHECK(b.undo_state == BBR3_NO_STATE && b.full_bw_now == 0);
  CHECK(b.inflight_longterm == BBR3_INF);
}

/* 5.3.1.3: max(BBR.bdp = 80000, inflight_latest). */
static void test_bbr3_startup_loss_bound(void) {
  bbr3         b  = bbr3_t_high_loss();
  drate_sample rs = {.has_data = 1, .tx_inflight = 100000, .lost = 2001};
  bbr3_check_startup_loss(&b, &rs);
  CHECK(b.inflight_longterm == 80000);
  b                 = bbr3_t_high_loss();
  b.inflight_latest = 90000;
  bbr3_check_startup_loss(&b, &rs);
  CHECK(b.inflight_longterm == 90000);
}

/* RFC 9002 7.3.2, 5.6.4.4: only a packet sent after the recovery began. */
static void test_bbr3_recovery_ends(void) {
  bbr3         b  = bbr3_t_lossy(BBR3_PROBE_CRUISE);
  drate_sample rs = {.last_sent_us = BBR3_T0};
  b.in_recovery   = 1;
  b.recovery_us   = BBR3_T0;
  b.prior_cwnd    = 210000;
  bbr3_end_recovery(&b, &rs);
  CHECK(b.in_recovery == 1 && bbr3_cwnd(&b) == 200000);
  rs.last_sent_us = BBR3_T0 + 1;
  bbr3_end_recovery(&b, &rs);
  CHECK(b.in_recovery == 0 && bbr3_cwnd(&b) == 210000);
  /* Without a recovery there is nothing to restore. */
  b.cwnd = 50000;
  bbr3_end_recovery(&b, &rs);
  CHECK(bbr3_cwnd(&b) == 50000);
}

/* The steps of an ACK in the order of bbr3_impl.h, the loss part only. */
static void bbr3_t_ack(bbr3* b, drate* d, drate_sample* rs) {
  drate_finish(d, rs);
  bbr3_update_latest(b, d, rs);
  bbr3_update_max_bw(b, d, rs);
  bbr3_adapt_bounds(b);
  bbr3_check_startup_loss(b, rs);
  bbr3_update_min_rtt(b, rs, d->delivered_us);
  bbr3_advance_latest(b, rs);
  bbr3_bound_bw(b);
  bbr3_end_recovery(b, rs);
}

/* 20 packets of 1400 bytes sent at now_us; acks them but the first lost
 * ones 10 ms later, in one step. */
static void bbr3_t_flight(bbr3* b, drate* d, u64 now_us, u64 lost) {
  drate_snap   p[20];
  drate_sample rs;
  bbr3_now     n = {.now_us = now_us + 10000};
  for (u64 i = 0; i < 20; i++) {
    drate_on_sent(d, now_us, i * 1400, 1400, &p[i]);
  }
  drate_begin(&rs);
  for (u64 i = lost; i < 20; i++) {
    drate_on_acked(d, &rs, i, 1400, &p[i], n.now_us);
  }
  for (u64 i = 0; i < lost; i++) {
    drate_on_lost(d, 1400);
    bbr3_on_lost(b, d, 1400, &p[i], &n);
  }
  bbr3_t_ack(b, d, &rs);
}

/* 5.3.1.3 with the real sampler. The first lossy flight, 6 of 20 packets,
 * only begins the recovery; the next one, a full round in recovery, ends
 * STARTUP, although its ACK ends the recovery as well. */
static void test_bbr3_startup_loss_rounds(void) {
  bbr3  b = bbr3_t_new();
  drate d;
  drate_init(&d, BBR3_T0);
  bbr3_t_flight(&b, &d, BBR3_T0 + 1, 6);
  CHECK(b.in_recovery == 1 && b.full_bw_reached == 0);
  CHECK(b.loss_events_in_round == 6 && b.loss_round_start == 0);
  bbr3_t_flight(&b, &d, BBR3_T0 + 20000, 6);
  CHECK(b.full_bw_reached == 1 && b.undo_state == BBR3_STARTUP);
  CHECK(b.in_recovery == 0 && b.loss_events_in_round == 0);
  /* 14 * 1400 delivered in 10 ms: BBR.bdp and inflight_latest agree. */
  CHECK(b.inflight_longterm == 19600);
}

void test_bbr3_loss(void) {
  test_bbr3_loss_begins_recovery();
  test_bbr3_loss_saves_once();
  test_bbr3_loss_before_ack();
  test_bbr3_too_high();
  test_bbr3_too_high_large();
  test_bbr3_target_inflight();
  test_bbr3_probe_threshold();
  test_bbr3_inflight_at_loss();
  test_bbr3_probe_beta();
  test_bbr3_probe_app_limited();
  test_bbr3_probe_once();
  test_bbr3_probe_states();
  test_bbr3_probe_outside_up();
  test_bbr3_probe_result();
  test_bbr3_probe_wrap();
  test_bbr3_latest_signals();
  test_bbr3_latest_bare();
  test_bbr3_advance_signals();
  test_bbr3_resets();
  test_bbr3_bounds_beta();
  test_bbr3_bounds_latest();
  test_bbr3_bounds_first();
  test_bbr3_bounds_large();
  test_bbr3_bounds_states();
  test_bbr3_startup_loss_conditions();
  test_bbr3_startup_loss_app_limited();
  test_bbr3_startup_loss_probe_rtt();
  test_bbr3_startup_loss_full();
  test_bbr3_startup_loss_bound();
  test_bbr3_recovery_ends();
  test_bbr3_startup_loss_rounds();
}
