#include "test.h"
#include "transport/recovery/congestion/bbr3/bbr3_impl.h"

/* draft-ietf-ccwg-bbr-07 3.7, 5.5.11.2; RFC 9002 7.6.2. Fixtures of
 * bbr3_test.c and bbr3_loss_test.c: cwnd 200000, bw_shortterm 9 MB/s,
 * inflight_shortterm 150000, inflight_longterm 170000. */

static void bbr3_t_undo(bbr3* b) {
  drate d = {.delivered = 700000};
  bbr3_on_spurious(b, &d);
}

/* A step whose ACKs raised the CE count. */
static void bbr3_t_mark(bbr3* b, drate_sample rs) {
  drate    d = {.delivered = 700000};
  bbr3_now n = {.now_us = BBR3_T1, .inflight = 60000};
  bbr3_on_ce(b, &d, &rs, &n);
}

/* What a loss response leaves behind, and a plateau. */
static void bbr3_t_lower(bbr3* b) {
  b->cwnd               = 50000;
  b->bw_shortterm       = 4000000;
  b->inflight_shortterm = 60000;
  b->inflight_longterm  = 70000;
  b->full_bw            = 2000000;
  b->full_bw_count      = 3;
  b->full_bw_now        = 1;
}

/* One loss in state and the response to it. */
static bbr3 bbr3_t_lowered(bbr3_state state) {
  bbr3  b = bbr3_t_flow(state);
  drate d = {.delivered = 700000, .lost = 1400};
  bbr3_t_lose(&b, &d, BBR3_T1);
  bbr3_t_lower(&b);
  return b;
}

/* An undo that must not happen: everything stays as bbr3_t_lower set it. */
static void bbr3_t_no_undo(bbr3 b) {
  bbr3 was = b;
  bbr3_t_undo(&b);
  CHECK(b.cwnd == 50000 && b.bw_shortterm == 4000000);
  CHECK(b.inflight_shortterm == 60000 && b.inflight_longterm == 70000);
  CHECK(b.full_bw == 2000000 && b.full_bw_count == 3 && b.full_bw_now == 1);
  CHECK(b.state == was.state && b.undo_state == was.undo_state);
  CHECK(b.full_bw_reached == was.full_bw_reached);
  CHECK(b.in_recovery == was.in_recovery);
  CHECK(b.is_loss_in_round == was.is_loss_in_round);
  CHECK(b.loss_events_in_round == was.loss_events_in_round);
}

static void test_bbr3_undo_restores(void) {
  bbr3 b = bbr3_t_lowered(BBR3_PROBE_CRUISE);
  bbr3_t_undo(&b);
  CHECK(bbr3_cwnd(&b) == 200000 && b.bw_shortterm == 9000000);
  CHECK(b.inflight_shortterm == 150000 && b.inflight_longterm == 170000);
  CHECK(b.is_loss_in_round == 0 && b.loss_events_in_round == 0);
  CHECK(b.full_bw == 0 && b.full_bw_count == 0 && b.full_bw_now == 0);
  CHECK(b.in_recovery == 0 && b.state == BBR3_PROBE_CRUISE);
  CHECK(b.full_bw_reached == 1);
}

/* What grew past the saved value stays. */
static void test_bbr3_undo_upward_only(void) {
  bbr3 b               = bbr3_t_lowered(BBR3_PROBE_CRUISE);
  b.cwnd               = 200001;
  b.bw_shortterm       = 9000001;
  b.inflight_shortterm = 150001;
  b.inflight_longterm  = 170001;
  bbr3_t_undo(&b);
  CHECK(bbr3_cwnd(&b) == 200001 && b.bw_shortterm == 9000001);
  CHECK(b.inflight_shortterm == 150001 && b.inflight_longterm == 170001);
}

/* A window saved since then can be larger than the one of the episode. */
static void test_bbr3_undo_larger_prior(void) {
  bbr3 b        = bbr3_t_lowered(BBR3_PROBE_CRUISE);
  b.in_recovery = 0;
  b.prior_cwnd  = 210000;
  bbr3_t_undo(&b);
  CHECK(bbr3_cwnd(&b) == 210000);
}

/* The late ACK often comes after the recovery ended. */
static void test_bbr3_undo_after_recovery(void) {
  bbr3 b        = bbr3_t_lowered(BBR3_PROBE_CRUISE);
  b.in_recovery = 0;
  bbr3_t_undo(&b);
  CHECK(bbr3_cwnd(&b) == 200000 && b.inflight_longterm == 170000);
}

static void test_bbr3_undo_once(void) {
  bbr3 b = bbr3_t_flow(BBR3_PROBE_CRUISE);
  bbr3_t_lower(&b);
  b.prior_cwnd = 200000; /* of an earlier PROBE_RTT */
  bbr3_t_no_undo(b);     /* no episode yet */
  b = bbr3_t_lowered(BBR3_PROBE_CRUISE);
  bbr3_t_undo(&b);
  bbr3_t_lower(&b);
  bbr3_t_no_undo(b);
}

/* state after the undo of a response that had left the state from. */
static bbr3 bbr3_t_return(int state, bbr3_state from) {
  bbr3 b                 = bbr3_t_lowered((bbr3_state)state);
  b.undo_state           = (u8)from;
  b.is_bw_probe_stopping = 1;
  bbr3_t_undo(&b);
  CHECK(b.undo_state == BBR3_NO_STATE && b.inflight_longterm == 170000);
  return b;
}

static void test_bbr3_undo_to_startup(void) {
  for (int s = BBR3_DRAIN; s <= BBR3_PROBE_RTT; s++) {
    bbr3 b = bbr3_t_return(s, BBR3_STARTUP);
    CHECK(b.state == (s == BBR3_PROBE_RTT ? s : BBR3_STARTUP));
    CHECK(b.full_bw_reached == 0 && b.next_round_delivered == 500000);
  }
}

static void test_bbr3_undo_to_refill(void) {
  for (int s = BBR3_PROBE_DOWN; s <= BBR3_PROBE_REFILL; s++) {
    bbr3 b = bbr3_t_return(s, BBR3_PROBE_UP);
    CHECK(b.state == BBR3_PROBE_REFILL && b.is_bw_probe_stopping == 0);
    CHECK(b.next_round_delivered == 700000 && b.full_bw_reached == 1);
    CHECK(b.bw_shortterm == BBR3_INF && b.inflight_shortterm == BBR3_INF);
  }
  /* A later probe runs already, or PROBE_RTT: no new REFILL. */
  for (int s = BBR3_PROBE_UP; s <= BBR3_PROBE_RTT; s++) {
    bbr3 b = bbr3_t_return(s, BBR3_PROBE_UP);
    CHECK(b.state == s && b.next_round_delivered == 500000);
    CHECK(b.bw_shortterm == 9000000 && b.full_bw_reached == 1);
  }
}

/* The loss ended no phase: no transition back either. */
static void test_bbr3_undo_keeps_state(void) {
  for (int s = BBR3_STARTUP; s <= BBR3_PROBE_RTT; s++) {
    bbr3 b = bbr3_t_return(s, BBR3_NO_STATE);
    CHECK(b.state == s && b.next_round_delivered == 500000);
    CHECK(b.full_bw_reached == (s != BBR3_STARTUP));
  }
}

/* PROBE_UP ended by a real loss event, then undone. */
static void test_bbr3_undo_probe_loss(void) {
  bbr3 b = bbr3_t_probe(bbr3_t_flow(BBR3_PROBE_UP), 140000, 3500, 1400);
  CHECK(b.state == BBR3_PROBE_DOWN && b.inflight_longterm == 139285);
  bbr3_t_undo(&b);
  CHECK(b.state == BBR3_PROBE_REFILL && b.inflight_longterm == 170000);
}

/* STARTUP ended by two lossy flights (the real sampler), undone after the
 * recovery: no bound is left and the next flight stays in STARTUP. */
static void test_bbr3_undo_startup_loss(void) {
  bbr3  b = bbr3_t_new();
  drate d;
  drate_init(&d, BBR3_T0);
  bbr3_t_flight(&b, &d, BBR3_T0 + 1, 6);
  bbr3_t_flight(&b, &d, BBR3_T0 + 20000, 6);
  CHECK(b.state == BBR3_DRAIN && b.in_recovery == 0);
  bbr3_t_undo(&b);
  CHECK(b.state == BBR3_STARTUP && b.inflight_longterm == BBR3_INF);
  bbr3_t_flight(&b, &d, BBR3_T0 + 40000, 0);
  CHECK(b.state == BBR3_STARTUP && b.full_bw_reached == 0);
  CHECK(b.full_bw > 0 && b.full_bw_count == 0);
}

/* RFC 9002 7.6.2: the minimum window, 4 packets in BBR. */
static void test_bbr3_persistent(void) {
  bbr3 b = bbr3_t_lowered(BBR3_PROBE_CRUISE);
  bbr3_on_persistent(&b);
  CHECK(bbr3_cwnd(&b) == 5600 && b.loss_episode == 1);
  CHECK(b.state == BBR3_PROBE_CRUISE && b.inflight_longterm == 70000);
  /* The ACK of a packet sent after the first loss does not bring the old
   * window back: it grows by the 2800 bytes acknowledged. */
  bbr3         grown = b;
  drate_sample rs    = bbr3_t_sample(0);
  rs.last_sent_us    = BBR3_T1 + 1;
  bbr3_t_feed(&grown, rs, 1400);
  CHECK(bbr3_cwnd(&grown) == 8400);
  /* RFC 9002 B.8: the next loss begins a new recovery. */
  drate d = {.delivered = 700000, .lost = 2800};
  bbr3_t_lose(&b, &d, BBR3_T1);
  CHECK(bbr3_loss_episode(&b) == 2);
  /* Reduced, never raised. */
  b.cwnd = 5000;
  bbr3_on_persistent(&b);
  CHECK(bbr3_cwnd(&b) == 5000);
}

static void test_bbr3_persistent_undone(void) {
  bbr3 b = bbr3_t_lowered(BBR3_PROBE_CRUISE);
  bbr3_on_persistent(&b);
  bbr3_t_undo(&b);
  CHECK(bbr3_cwnd(&b) == 200000 && b.bw_shortterm == 9000000);
  CHECK(b.inflight_shortterm == 150000 && b.inflight_longterm == 170000);
}

/* One ACK that ends PROBE_RTT. */
static void bbr3_t_leave_probe_rtt(bbr3* b) {
  b->probe_rtt_done_us    = BBR3_T1 - 1;
  b->probe_rtt_round_done = 1;
  bbr3_t_feed(b, bbr3_t_sample(0), 5000);
  CHECK(b->state == BBR3_PROBE_CRUISE);
}

/* In PROBE_RTT: its end does not bring back the 130000 from before. */
static void test_bbr3_persistent_in_probe_rtt(void) {
  bbr3  b = bbr3_t_probe_rtt();
  drate d = {.delivered = 700000, .lost = 1400};
  bbr3_t_lose(&b, &d, BBR3_T1);
  bbr3_on_persistent(&b);
  bbr3_t_leave_probe_rtt(&b);
  CHECK(bbr3_cwnd(&b) == 8400); /* 5600 and this ACK */
  bbr3_t_undo(&b);
  CHECK(bbr3_cwnd(&b) == 130000);
}

/* PROBE_RTT after it saves the small window, which the undo ignores. */
static void test_bbr3_persistent_then_probe_rtt(void) {
  bbr3 b = bbr3_t_lowered(BBR3_PROBE_CRUISE);
  bbr3_on_persistent(&b);
  b.min_rtt_stamp_us = BBR3_T1 - 10000001;
  bbr3_t_feed(&b, bbr3_t_sample(0), 5000);
  CHECK(b.state == BBR3_PROBE_RTT);
  bbr3_t_undo(&b);
  CHECK(b.state == BBR3_PROBE_RTT && bbr3_cwnd(&b) == 200000);
  /* Capped by the next ACK, and back after PROBE_RTT: 170000 less 15%. */
  bbr3_t_feed(&b, bbr3_t_sample(0), 5000);
  CHECK(bbr3_cwnd(&b) < 100000);
  bbr3_t_leave_probe_rtt(&b);
  CHECK(bbr3_cwnd(&b) == 144500);
}

/* The rate from before the outage is no baseline: one that grows by a
 * quarter per round from 1 MB/s is no plateau. */
static void test_bbr3_persistent_startup(void) {
  bbr3         b      = bbr3_t_flow(BBR3_STARTUP);
  drate        d      = {.delivered = 700000, .lost = 1400};
  drate_sample end    = bbr3_t_sample(1);
  end.prior_delivered = 700000;
  end.rate            = 1000000;
  b.full_bw           = 10000000;
  b.full_bw_count     = 2;
  bbr3_t_lose(&b, &d, BBR3_T1);
  bbr3_on_persistent(&b);
  for (int i = 0; i < 6; i++) {
    bbr3_t_feed(&b, end, 5000);
    CHECK(b.state == BBR3_STARTUP && b.full_bw == end.rate);
    end.rate += end.rate / 4 + 1;
  }
  CHECK(b.round_count == 26 && b.full_bw_reached == 0);
}

/* 5.3.1.3: the outage's losses do not count towards the exit from STARTUP,
 * which needs 6 in a loss round that ends with more than 2% lost. */
static void test_bbr3_persistent_startup_loss(void) {
  bbr3         b      = bbr3_t_flow(BBR3_STARTUP);
  drate        d      = {.delivered = 700000, .lost = 1400};
  drate_sample end    = bbr3_t_sample(1);
  end.prior_delivered = 700000;
  end.lost            = 5000; /* of 90000 */
  for (int i = 0; i < 6; i++) {
    bbr3_t_lose(&b, &d, BBR3_T1);
  }
  bbr3_on_persistent(&b);
  bbr3_t_lose(&b, &d, BBR3_T1);
  bbr3_t_feed(&b, end, 5000);
  CHECK(b.loss_round_start == 1 && b.in_recovery == 1);
  CHECK(b.state == BBR3_STARTUP && b.full_bw_reached == 0);
}

/* 3.7, 5.5.10.3: a mark counts as a loss. 0.7 * 9000000, 0.7 * 150000 at
 * the end of the loss round. */
static void test_bbr3_ce_cruise(void) {
  bbr3         b      = bbr3_t_flow(BBR3_PROBE_CRUISE);
  drate_sample end    = bbr3_t_sample(1);
  end.prior_delivered = 700000;
  bbr3_t_mark(&b, bbr3_t_sample(0));
  CHECK(b.in_recovery == 1 && b.recovery_us == BBR3_T1);
  CHECK(b.episode_ce == 1 && bbr3_loss_episode(&b) == 1);
  CHECK(b.loss_events_in_round == 1 && b.inflight_longterm == 170000);
  bbr3_t_feed(&b, end, 150000);
  CHECK(b.bw_shortterm == 6300000 && b.inflight_shortterm == 105000);
  CHECK(b.state == BBR3_PROBE_CRUISE && b.inflight_longterm == 170000);
}

static bbr3 bbr3_t_marked(bbr3_state state, int checked, drate_sample rs) {
  bbr3 b             = bbr3_t_flow(state);
  b.check_probe_loss = (u8)checked;
  bbr3_t_mark(&b, rs);
  CHECK(b.episode_ce == 1 && b.undo_inflight_longterm == 170000);
  CHECK(b.check_probe_loss == 0);
  return b;
}

/* The mark ends the probe like too much loss (5.5.10.2), for good. */
static void test_bbr3_ce_probe_up(void) {
  drate_sample rs = bbr3_t_sample(0); /* 90000 in flight */
  bbr3         b  = bbr3_t_marked(BBR3_PROBE_UP, 1, rs);
  CHECK(b.state == BBR3_PROBE_DOWN && b.inflight_longterm == 90000);
  CHECK(b.prev_probe_too_high == 1 && b.cycle_us == BBR3_T1);
  CHECK(b.next_round_delivered == 700000);
  CHECK(b.undo_state == BBR3_PROBE_UP);
  bbr3_t_undo(&b);
  CHECK(b.state == BBR3_PROBE_DOWN && b.inflight_longterm == 90000);
  /* App-limited: the bound stays. */
  rs.app_limited = 1;
  b              = bbr3_t_marked(BBR3_PROBE_UP, 1, rs);
  CHECK(b.state == BBR3_PROBE_DOWN && b.inflight_longterm == 170000);
  /* No snapshot: 0.7 * BBR.bdp. */
  b = bbr3_t_marked(BBR3_PROBE_UP, 1, bbr3_t_bare());
  CHECK(b.state == BBR3_PROBE_DOWN && b.inflight_longterm == 56000);
}

/* inflight_longterm after an ACK of packets sent with more in flight. */
static u64 bbr3_t_more_inflight(bbr3* b) {
  drate_sample rs = bbr3_t_sample(0);
  rs.tx_inflight  = 180000;
  rs.last_sent_us = BBR3_T1 + 1; /* ends the recovery */
  bbr3_t_feed(b, rs, 150000);
  CHECK(b->in_recovery == 0);
  return b->inflight_longterm;
}

/* The packets in flight at the mark were not lost, but they raise no bound
 * (5.3.3.9) until the recovery ended; without a mark they do. */
static void test_bbr3_ce_bound_stays(void) {
  bbr3 b = bbr3_t_marked(BBR3_PROBE_UP, 1, bbr3_t_sample(0));
  CHECK(bbr3_t_more_inflight(&b) == 90000);
  CHECK(bbr3_t_more_inflight(&b) == 180000);
  b = bbr3_t_lowered(BBR3_PROBE_DOWN);
  CHECK(bbr3_t_more_inflight(&b) == 180000);
}

/* Outside UP the probe's packets lower the bound only, and only while they
 * are checked. */
static void test_bbr3_ce_probe_outside_up(void) {
  static const bbr3_state states[] = {BBR3_PROBE_DOWN, BBR3_PROBE_REFILL};
  for (int i = 0; i < 2; i++) {
    bbr3 b = bbr3_t_marked(states[i], 1, bbr3_t_sample(0));
    CHECK(b.state == states[i] && b.inflight_longterm == 90000);
    b = bbr3_t_marked(states[i], 0, bbr3_t_sample(0));
    CHECK(b.state == states[i] && b.inflight_longterm == 170000);
    CHECK(b.prev_probe_too_high == 0);
  }
}

/* STARTUP takes a mark as one loss event: alone it ends nothing. */
static void test_bbr3_ce_startup(void) {
  bbr3 b = bbr3_t_marked(BBR3_STARTUP, 0, bbr3_t_sample(0));
  CHECK(b.in_recovery == 1 && b.loss_events_in_round == 1);
  CHECK(b.state == BBR3_STARTUP && b.inflight_longterm == 170000);
  CHECK(b.bw_shortterm == 9000000);
}

/* One mark anywhere in the episode bars the undo; the next one is free. */
static void test_bbr3_ce_bars_undo(void) {
  bbr3  b = bbr3_t_lowered(BBR3_PROBE_CRUISE);
  drate d = {.delivered = 700000, .lost = 2800};
  bbr3_t_mark(&b, bbr3_t_sample(0));
  CHECK(bbr3_loss_episode(&b) == 1 && b.loss_events_in_round == 2);
  CHECK(b.undo_inflight_longterm == 170000);
  bbr3_t_no_undo(b);
  b.in_recovery = 0;
  bbr3_t_no_undo(b);
  bbr3_t_lose(&b, &d, BBR3_T1 + 1);
  b.inflight_longterm = 60000;
  bbr3_t_undo(&b);
  CHECK(b.inflight_longterm == 70000);
}

/* An undo ends the recovery, so the next loss begins a new episode. */
static void test_bbr3_loss_episode(void) {
  bbr3  b = bbr3_t_flow(BBR3_PROBE_CRUISE);
  drate d = {.delivered = 700000, .lost = 1400};
  CHECK(bbr3_loss_episode(&b) == 0);
  bbr3_t_lose(&b, &d, BBR3_T1);
  bbr3_t_lose(&b, &d, BBR3_T1);
  CHECK(bbr3_loss_episode(&b) == 1);
  bbr3_t_undo(&b);
  CHECK(bbr3_loss_episode(&b) == 1);
  bbr3_t_lose(&b, &d, BBR3_T1);
  CHECK(bbr3_loss_episode(&b) == 2);
}

void test_bbr3_undo(void) {
  test_bbr3_undo_restores();
  test_bbr3_undo_upward_only();
  test_bbr3_undo_larger_prior();
  test_bbr3_undo_after_recovery();
  test_bbr3_undo_once();
  test_bbr3_undo_to_startup();
  test_bbr3_undo_to_refill();
  test_bbr3_undo_keeps_state();
  test_bbr3_undo_probe_loss();
  test_bbr3_undo_startup_loss();
  test_bbr3_persistent();
  test_bbr3_persistent_undone();
  test_bbr3_persistent_in_probe_rtt();
  test_bbr3_persistent_then_probe_rtt();
  test_bbr3_persistent_startup();
  test_bbr3_persistent_startup_loss();
  test_bbr3_ce_cruise();
  test_bbr3_ce_probe_up();
  test_bbr3_ce_bound_stays();
  test_bbr3_ce_probe_outside_up();
  test_bbr3_ce_startup();
  test_bbr3_ce_bars_undo();
  test_bbr3_loss_episode();
}
