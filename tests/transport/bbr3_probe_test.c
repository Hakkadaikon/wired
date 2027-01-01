#include "test.h"
#include "transport/recovery/congestion/bbr3/bbr3_impl.h"

/* draft-ietf-ccwg-bbr-07 5.3.3, through bbr3_on_ack and bbr3_on_lost.
 * Fixtures of bbr3_test.c: BBR.bdp 80000 bytes (100000 at max_bw), cwnd
 * 200000, inflight_longterm 170000, packets of 1400. */

/* StartProbeBW_DOWN, from a bandwidth plateau. xorshift32 of 1 gives 270369
 * (odd: 1 round) and then 67634689 (2 s + 634689 us). */
static void test_bbr3_down_starts(void) {
  bbr3 b                   = bbr3_t_flow(BBR3_PROBE_UP);
  b.full_bw_now            = 1;
  b.prev_probe_too_high    = 1;
  b.rng                    = 1;
  b.is_loss_in_round       = 1;
  b.loss_events_in_round   = 4;
  b.probe_up_acked_per_inc = 1400;
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(b.state == BBR3_PROBE_DOWN && b.prev_probe_too_high == 0);
  CHECK(b.prev_probe_precautionary == 0);
  CHECK(b.is_loss_in_round == 0 && b.loss_events_in_round == 0);
  CHECK(b.bw_latest == 0 && b.inflight_latest == 0);
  CHECK(b.probe_up_acked_per_inc == BBR3_INF);
  CHECK(b.rounds_since_probe_up == 1 && b.bw_probe_wait_us == 2634689);
  CHECK(b.cycle_us == BBR3_T1 && b.is_bw_probe_stopping == 1);
  CHECK(b.next_round_delivered == 700000);
}

/* 5.3.3.8.2: 0 or 1 round, and 2 s up to 3 s. */
static void test_bbr3_probe_wait(void) {
  bbr3  b     = bbr3_t_flow(BBR3_PROBE_UP);
  drate d     = {0};
  u64   lo    = BBR3_INF;
  u64   hi    = 0;
  u32   ones  = 0;
  int   wrong = 0;
  for (int i = 0; i < 1000; i++) {
    bbr3_start_down(&b, &d, BBR3_T1);
    lo = u64_min(lo, b.bw_probe_wait_us);
    hi = u64_max(hi, b.bw_probe_wait_us);
    ones += b.rounds_since_probe_up;
    wrong += b.rounds_since_probe_up > 1;
  }
  CHECK(wrong == 0 && ones > 400 && ones < 600);
  CHECK(lo >= 2000000 && lo < 2020000 && hi < 3000000 && hi > 2980000);
}

/* The state after an ACK in DOWN with this bound and inflight. */
static int bbr3_t_down(u64 longterm, u64 inflight) {
  bbr3 b              = bbr3_t_flow(BBR3_PROBE_DOWN);
  b.inflight_longterm = longterm;
  bbr3_t_feed(&b, bbr3_t_sample(0), inflight);
  return b.state;
}

/* IsTimeToCruise: below BBR.max_bw's BDP and below the headroom. */
static void test_bbr3_down_to_cruise(void) {
  CHECK(bbr3_t_down(170000, 100000) == BBR3_PROBE_CRUISE);
  CHECK(bbr3_t_down(170000, 100001) == BBR3_PROBE_DOWN);
  /* 100000 less 15%. */
  CHECK(bbr3_t_down(100000, 85000) == BBR3_PROBE_CRUISE);
  CHECK(bbr3_t_down(100000, 85001) == BBR3_PROBE_DOWN);
  CHECK(bbr3_t_down(BBR3_INF, 100000) == BBR3_PROBE_CRUISE);
}

/* The state after an ACK, wait_us after the cycle began. */
static bbr3 bbr3_t_waited(bbr3_state s, u64 waited_us) {
  bbr3 b                     = bbr3_t_flow(s);
  b.cycle_us                 = BBR3_T1 - waited_us;
  b.bw_probe_up_rounds       = 5;
  b.bw_probe_up_acked        = 77;
  b.is_bw_probe_stopping     = 1;
  b.prev_probe_precautionary = 1;
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  return b;
}

/* 5.3.3.8.3: more than bw_probe_wait, from DOWN and CRUISE only. */
static void test_bbr3_refill_by_time(void) {
  for (int s = BBR3_PROBE_DOWN; s <= BBR3_PROBE_CRUISE; s++) {
    CHECK(bbr3_t_waited((bbr3_state)s, 2500000).state == s);
    bbr3 b = bbr3_t_waited((bbr3_state)s, 2500001);
    CHECK(b.state == BBR3_PROBE_REFILL);
    CHECK(b.bw_shortterm == BBR3_INF && b.inflight_shortterm == BBR3_INF);
    CHECK(b.bw_probe_up_rounds == 0 && b.bw_probe_up_acked == 0);
    CHECK(b.prev_probe_precautionary == 0 && b.is_bw_probe_stopping == 0);
    CHECK(b.next_round_delivered == 700000);
  }
  /* Also from a DOWN that could go to CRUISE. */
  bbr3 b     = bbr3_t_flow(BBR3_PROBE_DOWN);
  b.cycle_us = BBR3_T1 - 2500001;
  bbr3_t_feed(&b, bbr3_t_sample(0), 50000);
  CHECK(b.state == BBR3_PROBE_REFILL);
  CHECK(bbr3_t_waited(BBR3_PROBE_REFILL, 9000000).state == BBR3_PROBE_REFILL);
  CHECK(bbr3_t_waited(BBR3_PROBE_UP, 9000000).state == BBR3_PROBE_UP);
}

/* 1 if this many rounds since the last probe start the next one. */
static int bbr3_t_reno(u64 bw, u64 cwnd, u32 rounds) {
  bbr3 b                  = bbr3_t_flow(BBR3_PROBE_CRUISE);
  b.bw                    = bw;
  b.cwnd                  = cwnd;
  b.rounds_since_probe_up = rounds;
  bbr3_t_feed(&b, bbr3_t_sample(0), 50000);
  return b.state == BBR3_PROBE_REFILL;
}

/* 5.3.3.8.3: one round per packet of min(BBR.bdp, cwnd), at most 63. */
static void test_bbr3_refill_by_rounds(void) {
  /* 80000 / 1400 = 57; at max_bw it would be 71. */
  CHECK(!bbr3_t_reno(8000000, 200000, 56) && bbr3_t_reno(8000000, 200000, 57));
  CHECK(!bbr3_t_reno(8000000, 70000, 49) && bbr3_t_reno(8000000, 70000, 50));
  /* 200000 / 1400 = 142. */
  CHECK(!bbr3_t_reno(20000000, 300000, 62));
  CHECK(bbr3_t_reno(20000000, 300000, 63));
  /* A BDP of 1000 bytes: DOWN counts from 0 or 1, and a round has to end. */
  CHECK(!bbr3_t_reno(100000, 200000, 1) && bbr3_t_reno(100000, 200000, 2));
}

/* A probe ends on a path of 100 kB/s * 10 ms = 1000 bytes that now delivers
 * half: DOWN lasts until its round starts, which begins a new cycle for
 * max_bw. Returns the random start of the round count. */
static u32 bbr3_t_tiny_bdp(u32 seed) {
  bbr3         b   = bbr3_t_flow(BBR3_PROBE_UP);
  drate_sample in  = bbr3_t_sample(0);
  drate_sample end = bbr3_t_sample(1);
  in.rate = end.rate  = 50000;
  end.prior_delivered = 700000;
  b.max_bw = b.bw_filter[0] = 100000;
  b.full_bw_now             = 1;
  b.rng                     = seed;
  bbr3_t_feed(&b, in, 9000);
  u32 start = b.rounds_since_probe_up;
  bbr3_t_feed(&b, in, 9000);
  CHECK(b.state == BBR3_PROBE_DOWN && b.bw_filter[1] == 0);
  bbr3_t_feed(&b, end, 9000);
  CHECK(b.bw_filter[1] == 100000);
  /* The next probe takes under 10 rounds, and then the old rate is gone. */
  for (int i = 0; i < 10; i++) {
    bbr3_t_feed(&b, in, 9000);
    bbr3_t_feed(&b, end, 9000);
  }
  CHECK(b.max_bw == 50000);
  return start;
}

static void test_bbr3_tiny_bdp(void) {
  u32 ones = 0;
  for (u32 seed = 1; seed <= 100; seed++) {
    ones += bbr3_t_tiny_bdp(seed);
  }
  CHECK(ones > 0 && ones < 100); /* both starts */
}

/* 5.3.3.3: after one round. */
static void test_bbr3_refill_to_up(void) {
  bbr3 b          = bbr3_t_flow(BBR3_PROBE_REFILL);
  b.full_bw       = 9000000;
  b.full_bw_count = 3;
  b.full_bw_now   = 1;
  bbr3_t_feed(&b, bbr3_t_sample(0), 150000);
  CHECK(b.state == BBR3_PROBE_REFILL && b.check_probe_loss == 0);
  b.cwnd = 160000;
  bbr3_t_feed(&b, bbr3_t_sample(1), 150000);
  CHECK(b.state == BBR3_PROBE_UP && b.check_probe_loss == 1);
  CHECK(b.next_round_delivered == 700000);
  CHECK(b.full_bw == 2000000 && b.full_bw_count == 0 && b.full_bw_now == 0);
  /* The slope starts at one packet per cwnd. */
  CHECK(b.probe_up_acked_per_inc == 160000 && b.bw_probe_up_rounds == 1);
  /* The gain of UP holds at once: 9 MB/s * 1.25 * 0.99. */
  CHECK(bbr3_pacing_bps(&b) == 11137500);
}

/* 5.3.3.9: nothing happens before the pipe was full. */
static void test_bbr3_cycle_needs_full(void) {
  bbr3         b         = bbr3_t_flow(BBR3_PROBE_REFILL);
  drate_sample rs        = bbr3_t_sample(1);
  rs.tx_inflight         = 180000;
  b.full_bw_reached      = 0;
  b.is_bw_probe_stopping = 1;
  bbr3_t_feed(&b, rs, 150000);
  CHECK(b.state == BBR3_PROBE_REFILL && b.inflight_longterm == 170000);
  CHECK(b.is_bw_probe_stopping == 1);
}

/* PROBE_UP after two rounds without growth from 2 MB/s, and a third one. */
static bbr3 bbr3_t_up_plateau(int limited, u64 cwnd, int app_limited) {
  bbr3         b    = bbr3_t_flow(BBR3_PROBE_UP);
  drate_sample rs   = bbr3_t_sample(1);
  rs.app_limited    = app_limited;
  b.full_bw         = 1900000;
  b.full_bw_count   = 2;
  b.cwnd            = cwnd;
  b.is_cwnd_limited = (u8)limited;
  bbr3_t_feed(&b, rs, 90000);
  return b;
}

/* IsTimeToGoDown: a plateau counts unless inflight_longterm holds the flow
 * back. */
static void test_bbr3_up_plateau(void) {
  CHECK(bbr3_t_up_plateau(0, 200000, 0).state == BBR3_PROBE_DOWN);
  CHECK(bbr3_t_up_plateau(1, 169999, 0).state == BBR3_PROBE_DOWN);
  bbr3 b = bbr3_t_up_plateau(1, 170000, 0);
  CHECK(b.state == BBR3_PROBE_UP && b.full_bw_now == 0);
  CHECK(b.full_bw_count == 0 && b.full_bw == 2000000);
  b = bbr3_t_up_plateau(0, 200000, 1);
  CHECK(b.state == BBR3_PROBE_UP && b.full_bw_count == 2);
}

/* Held back by a bound that loss keeps from growing: no plateau either. */
static void test_bbr3_up_plateau_lossy(void) {
  bbr3         b    = bbr3_t_flow(BBR3_PROBE_UP);
  drate_sample rs   = bbr3_t_sample(1);
  rs.lost           = 5000;
  b.full_bw         = 1900000;
  b.full_bw_count   = 2;
  b.is_cwnd_limited = 1;
  bbr3_t_feed(&b, rs, 90000);
  CHECK(b.state == BBR3_PROBE_UP && b.full_bw_count == 0);
  CHECK(b.full_bw == 2000000 && b.inflight_longterm == 170000);
}

/* REFILL with cwnd at inflight_longterm, and no short-term bounds. */
static bbr3 bbr3_t_refill(u64 bound) {
  bbr3 b               = bbr3_t_flow(BBR3_PROBE_REFILL);
  b.bw_shortterm       = BBR3_INF;
  b.inflight_shortterm = BBR3_INF;
  b.inflight_longterm  = bound;
  b.cwnd               = bound;
  return b;
}

/* Rounds of two ACKs at a constant rate until PROBE_UP ends; the window is
 * full in the first limited ones, afterwards only the pacer holds data. */
static int bbr3_t_up_rounds(int limited) {
  bbr3         b      = bbr3_t_refill(170000);
  drate_sample in     = bbr3_t_sample(0);
  drate_sample end    = bbr3_t_sample(1);
  int          rounds = 0;
  end.prior_delivered = 700000;
  bbr3_t_feed(&b, end, 90000);
  while (b.state == BBR3_PROBE_UP && rounds < 20) {
    if (rounds < limited) {
      bbr3_note_cwnd_limited(&b);
    }
    bbr3_t_feed(&b, in, 90000);
    bbr3_t_feed(&b, end, 90000);
    rounds++;
  }
  return rounds;
}

/* 5.3.1.2: three rounds, counted from the last one that was limited. */
static void test_bbr3_up_paced(void) {
  CHECK(bbr3_t_up_rounds(0) == 3);
  CHECK(bbr3_t_up_rounds(1) == 4);
  CHECK(bbr3_t_up_rounds(5) == 8);
}

/* 5.3.3.7, 5.5.10.2: the loss itself ends the probe, and the next lost
 * packet of the pass meets DOWN: it is the first of a new loss round. */
static void test_bbr3_up_loss(void) {
  bbr3       b       = bbr3_t_flow(BBR3_PROBE_UP);
  drate      d       = {.delivered = 700000, .lost = 2800};
  drate_snap p       = {.tx_inflight = 140000};
  bbr3_now   n       = {.now_us = BBR3_T1, .inflight = 90000};
  b.check_probe_loss = 1;
  bbr3_on_lost(&b, &d, 1400, &p, &n);
  CHECK(b.state == BBR3_PROBE_UP && b.loss_events_in_round == 1);
  d.lost = 4200;
  bbr3_on_lost(&b, &d, 1400, 0, &n); /* no snapshot, no verdict */
  CHECK(b.state == BBR3_PROBE_UP);
  bbr3_on_lost(&b, &d, 1400, &p, &n);
  CHECK(b.state == BBR3_PROBE_DOWN && b.prev_probe_too_high == 1);
  CHECK(b.undo_state == BBR3_PROBE_UP && b.cycle_us == BBR3_T1);
  CHECK(b.next_round_delivered == 700000 && b.is_bw_probe_stopping == 1);
  CHECK(b.loss_events_in_round == 0 && b.is_loss_in_round == 0);
  d.lost = 5600;
  bbr3_on_lost(&b, &d, 1400, &p, &n);
  CHECK(b.state == BBR3_PROBE_DOWN && b.loss_events_in_round == 1);
  CHECK(b.undo_state == BBR3_PROBE_UP);
}

/* The ACK of the same step: its packet was sent before the probe ended, so
 * it closes neither the new round nor the probe's samples. */
static void test_bbr3_up_loss_same_step(void) {
  bbr3       b       = bbr3_t_flow(BBR3_PROBE_UP);
  drate      d       = {.delivered = 700000, .lost = 3500};
  drate_snap p       = {.tx_inflight = 140000};
  bbr3_now   n       = {.now_us = BBR3_T1, .inflight = 150000};
  b.check_probe_loss = 1;
  bbr3_on_lost(&b, &d, 1400, &p, &n);
  bbr3_t_feed(&b, bbr3_t_sample(1), 150000);
  CHECK(b.state == BBR3_PROBE_DOWN && b.round_count == 20);
  CHECK(b.is_bw_probe_stopping == 1 && b.bw_filter[1] == 0);
}

/* 5.3.3.6: the loss of one probe makes the next one careful, a whole cycle
 * later. The bound is then 138600 + (277200 - 210000) / 98 = 139285. */
static void test_bbr3_loss_remembered(void) {
  bbr3         b      = bbr3_t_flow(BBR3_PROBE_UP);
  drate        d      = {.delivered = 700000, .lost = 3500};
  drate_snap   p      = {.tx_inflight = 140000};
  bbr3_now     n      = {.now_us = BBR3_T1, .inflight = 150000};
  drate_sample end    = bbr3_t_sample(1);
  end.prior_delivered = 700000;
  b.check_probe_loss  = 1;
  bbr3_on_lost(&b, &d, 1400, &p, &n);
  bbr3_t_feed(&b, end, 150000);
  CHECK(b.state == BBR3_PROBE_DOWN && b.inflight_longterm == 139285);
  b.cycle_us = BBR3_T1 - 3000001; /* the wait is over */
  bbr3_t_feed(&b, bbr3_t_sample(0), 130000);
  CHECK(b.state == BBR3_PROBE_REFILL);
  bbr3_t_feed(&b, end, 130000);
  CHECK(b.state == BBR3_PROBE_UP && b.prev_probe_too_high == 1);
  bbr3_t_feed(&b, bbr3_t_sample(0), 130000);
  CHECK(b.state == BBR3_PROBE_UP);
  bbr3_t_feed(&b, bbr3_t_sample(0), 136000);
  CHECK(b.state == BBR3_PROBE_DOWN && b.prev_probe_precautionary == 1);
}

/* Only PROBE_UP has a phase to end. */
static void test_bbr3_loss_keeps_state(void) {
  for (int s = BBR3_STARTUP; s <= BBR3_PROBE_RTT; s++) {
    bbr3 b     = bbr3_t_flow((bbr3_state)s);
    int  moved = s == BBR3_PROBE_UP;
    b          = bbr3_t_probe(b, 140000, 3500, 1400);
    CHECK(b.state == (moved ? BBR3_PROBE_DOWN : s));
    CHECK((b.cycle_us == BBR3_T1 - 1000000) == !moved);
  }
}

/* PROBE_UP after an ACK of 2800 bytes that leaves inflight. */
static bbr3 bbr3_t_careful(int too_high, u64 longterm, u64 inflight) {
  bbr3 b                = bbr3_t_flow(BBR3_PROBE_UP);
  b.prev_probe_too_high = (u8)too_high;
  b.inflight_longterm   = longterm;
  bbr3_t_feed(&b, bbr3_t_sample(0), inflight);
  return b;
}

/* 5.3.3.6, deceleration: before the ACK inflight had come within a packet
 * of the bound, 165800 + 2800 + 1400 = 170000. */
static void test_bbr3_up_precaution(void) {
  bbr3 b = bbr3_t_careful(1, 170000, 165801);
  CHECK(b.state == BBR3_PROBE_DOWN && b.prev_probe_precautionary == 1);
  CHECK(b.prev_probe_too_high == 0);
  b = bbr3_t_careful(1, 170000, 165800);
  CHECK(b.state == BBR3_PROBE_UP && b.prev_probe_precautionary == 0);
  CHECK(b.prev_probe_too_high == 1);
  CHECK(bbr3_t_careful(0, 170000, 165801).state == BBR3_PROBE_UP);
  CHECK(bbr3_t_careful(1, BBR3_INF, 165801).state == BBR3_PROBE_UP);
}

/* DOWN after a probe, at the end of its round or not. */
static bbr3 bbr3_t_after_probe(int careful, int too_high, int round) {
  bbr3 b                     = bbr3_t_flow(BBR3_PROBE_DOWN);
  b.check_probe_loss         = 1;
  b.is_bw_probe_stopping     = 1;
  b.prev_probe_precautionary = (u8)careful;
  b.prev_probe_too_high      = (u8)too_high;
  bbr3_t_feed(&b, bbr3_t_sample(round), 150000);
  return b;
}

/* 5.3.3.6, acceleration: a careful probe without loss leads straight to
 * the next REFILL. */
static void test_bbr3_precaution_passed(void) {
  bbr3 b = bbr3_t_after_probe(1, 0, 1);
  CHECK(b.state == BBR3_PROBE_REFILL && b.prev_probe_precautionary == 0);
  CHECK(b.check_probe_loss == 0 && b.is_bw_probe_stopping == 0);
  CHECK(b.bw_filter[1] == 10000000 && b.bw_filter[0] == 0);
  CHECK(bbr3_t_after_probe(1, 0, 0).state == BBR3_PROBE_DOWN);
  CHECK(bbr3_t_after_probe(1, 1, 1).state == BBR3_PROBE_DOWN);
  CHECK(bbr3_t_after_probe(0, 0, 1).state == BBR3_PROBE_DOWN);
}

/* AdaptLongTermModel: the round after the probe ends its samples. */
static void test_bbr3_probe_samples_end(void) {
  bbr3 b = bbr3_t_after_probe(0, 0, 0);
  CHECK(b.check_probe_loss == 1 && b.is_bw_probe_stopping == 1);
  CHECK(b.bw_filter[1] == 0);
  b = bbr3_t_after_probe(0, 0, 1);
  CHECK(b.check_probe_loss == 0 && b.is_bw_probe_stopping == 0);
  CHECK(b.bw_filter[1] == 10000000 && b.bw_filter[0] == 0);
  /* Not stopping: no new cycle. */
  b.next_round_delivered = 500000;
  b.check_probe_loss     = 1;
  bbr3_t_feed(&b, bbr3_t_sample(1), 150000);
  CHECK(b.check_probe_loss == 1 && b.bw_filter[1] == 10000000);
}

/* 5.5.6: an app-limited sample or another state starts no new cycle and no
 * REFILL. */
static void test_bbr3_no_new_cycle(void) {
  bbr3         b         = bbr3_t_flow(BBR3_PROBE_DOWN);
  drate_sample rs        = bbr3_t_sample(1);
  rs.app_limited         = 1;
  b.is_bw_probe_stopping = 1;
  bbr3_t_feed(&b, rs, 150000);
  CHECK(b.is_bw_probe_stopping == 0 && b.bw_filter[1] == 0);
  b                          = bbr3_t_probe_rtt();
  b.is_bw_probe_stopping     = 1;
  b.check_probe_loss         = 1;
  b.prev_probe_precautionary = 1;
  bbr3_t_feed(&b, bbr3_t_sample(1), 150000);
  CHECK(b.state == BBR3_PROBE_RTT && b.is_bw_probe_stopping == 0);
  CHECK(b.check_probe_loss == 0 && b.bw_filter[1] == 0);
}

/* inflight_longterm after a sample with tx bytes in flight and lost lost. */
static u64 bbr3_t_longterm(u64 longterm, u64 tx, u64 lost) {
  bbr3         b      = bbr3_t_flow(BBR3_PROBE_CRUISE);
  drate_sample rs     = bbr3_t_sample(0);
  rs.tx_inflight      = tx;
  rs.lost             = lost;
  b.inflight_longterm = longterm;
  bbr3_t_feed(&b, rs, 150000);
  return b.inflight_longterm;
}

/* 5.3.3.9: a volume that was safe, 2% of 180000 being 3600. */
static void test_bbr3_longterm_raised(void) {
  CHECK(bbr3_t_longterm(170000, 180000, 3600) == 180000);
  CHECK(bbr3_t_longterm(170000, 180000, 3601) == 170000);
  CHECK(bbr3_t_longterm(170000, 160000, 0) == 170000);
  CHECK(bbr3_t_longterm(BBR3_INF, 180000, 0) == BBR3_INF);
}

/* A round of two ACKs of half a cwnd each, limited by the window. */
static void bbr3_t_up_round(bbr3* b, u64 acked) {
  drate_sample rs = bbr3_t_sample(0);
  rs.newly_acked  = acked / 2;
  bbr3_note_cwnd_limited(b);
  bbr3_t_feed(b, rs, 90000);
  rs.prior_delivered = 700000;
  bbr3_t_feed(b, rs, 90000);
}

/* 5.3.3.5: from 100 packets, the bound grows by 1, 2, 4 and 8 of them. */
static void test_bbr3_longterm_slope(void) {
  bbr3 b = bbr3_t_refill(140000);
  bbr3_note_cwnd_limited(&b);
  bbr3_t_feed(&b, bbr3_t_sample(1), 90000);
  CHECK(b.state == BBR3_PROBE_UP && b.inflight_longterm == 140000);
  /* 70000 + 70000 of 140000. */
  bbr3_t_up_round(&b, 140000);
  CHECK(b.inflight_longterm == 141400 && bbr3_cwnd(&b) == 141400);
  CHECK(b.probe_up_acked_per_inc == 70000 && b.bw_probe_up_acked == 0);
  /* 70700, then 700 + 70700, of 70000 each. */
  bbr3_t_up_round(&b, 141400);
  CHECK(b.inflight_longterm == 144200 && b.bw_probe_up_acked == 1400);
  /* cwnd was 142800 when the slope rose: per 35700. 73500, 74200. */
  bbr3_t_up_round(&b, 144200);
  CHECK(b.inflight_longterm == 149800 && b.bw_probe_up_acked == 2800);
  /* cwnd was 147000: per 18375. 77700, 79100. */
  bbr3_t_up_round(&b, 149800);
  CHECK(b.inflight_longterm == 161000 && b.bw_probe_up_acked == 5600);
  CHECK(b.state == BBR3_PROBE_UP && b.bw_probe_up_rounds == 5);
}

/* The slope never passes one packet per packet, nor 2^30. */
static void test_bbr3_slope_limits(void) {
  bbr3 b               = bbr3_t_flow(BBR3_PROBE_UP);
  b.is_cwnd_limited    = 1;
  b.bw_probe_up_rounds = 7;
  bbr3_t_feed(&b, bbr3_t_sample(1), 90000);
  /* 200000 / 128 = 1562. */
  CHECK(b.probe_up_acked_per_inc == 1562 && b.bw_probe_up_rounds == 8);
  b                    = bbr3_t_flow(BBR3_PROBE_UP);
  b.is_cwnd_limited    = 1;
  b.bw_probe_up_rounds = 30;
  bbr3_t_feed(&b, bbr3_t_sample(1), 90000);
  CHECK(b.probe_up_acked_per_inc == 1400 && b.bw_probe_up_rounds == 30);
}

/* An ACK of two increments in this state, with this cwnd. */
static bbr3 bbr3_t_growth(bbr3_state s, int limited, u64 cwnd, u64 lost) {
  bbr3         b           = bbr3_t_flow(s);
  drate_sample rs          = bbr3_t_sample(1);
  rs.lost                  = lost;
  b.is_cwnd_limited        = (u8)limited;
  b.cwnd                   = cwnd;
  b.probe_up_acked_per_inc = 1400;
  bbr3_t_feed(&b, rs, 90000);
  return b;
}

/* ProbeInflightLongtermUpward: only at the bound, in UP, without loss; the
 * slope stays then too. */
static void test_bbr3_longterm_not_raised(void) {
  bbr3 b = bbr3_t_growth(BBR3_PROBE_UP, 1, 170000, 1800);
  CHECK(b.inflight_longterm == 172800 && b.bw_probe_up_rounds == 1);
  b = bbr3_t_growth(BBR3_PROBE_UP, 0, 170000, 0);
  CHECK(b.inflight_longterm == 170000 && b.bw_probe_up_rounds == 0);
  b = bbr3_t_growth(BBR3_PROBE_UP, 1, 169999, 0);
  CHECK(b.inflight_longterm == 170000 && b.bw_probe_up_rounds == 0);
  b = bbr3_t_growth(BBR3_PROBE_UP, 1, 170000, 1801);
  CHECK(b.inflight_longterm == 170000 && b.bw_probe_up_rounds == 0);
  b = bbr3_t_growth(BBR3_PROBE_CRUISE, 1, 170000, 0);
  CHECK(b.inflight_longterm == 170000 && b.bw_probe_up_rounds == 0);
}

/* A whole careful cycle: UP reaches the bound that lost data last time,
 * DOWN for one round, REFILL, and UP again without the caution. */
static void test_bbr3_careful_cycle(void) {
  drate_sample end    = bbr3_t_sample(1);
  bbr3         b      = bbr3_t_careful(1, 170000, 168000);
  end.prior_delivered = 700000;
  CHECK(b.state == BBR3_PROBE_DOWN);
  bbr3_t_feed(&b, end, 150000);
  CHECK(b.state == BBR3_PROBE_REFILL);
  bbr3_t_feed(&b, end, 168000);
  CHECK(b.state == BBR3_PROBE_UP);
  bbr3_t_feed(&b, bbr3_t_sample(0), 168000);
  CHECK(b.state == BBR3_PROBE_UP && b.prev_probe_precautionary == 0);
}

void test_bbr3_probe(void) {
  test_bbr3_down_starts();
  test_bbr3_probe_wait();
  test_bbr3_down_to_cruise();
  test_bbr3_refill_by_time();
  test_bbr3_refill_by_rounds();
  test_bbr3_tiny_bdp();
  test_bbr3_refill_to_up();
  test_bbr3_cycle_needs_full();
  test_bbr3_up_plateau();
  test_bbr3_up_plateau_lossy();
  test_bbr3_up_paced();
  test_bbr3_up_loss();
  test_bbr3_up_loss_same_step();
  test_bbr3_loss_remembered();
  test_bbr3_loss_keeps_state();
  test_bbr3_up_precaution();
  test_bbr3_precaution_passed();
  test_bbr3_probe_samples_end();
  test_bbr3_no_new_cycle();
  test_bbr3_longterm_raised();
  test_bbr3_longterm_slope();
  test_bbr3_slope_limits();
  test_bbr3_longterm_not_raised();
  test_bbr3_careful_cycle();
}
