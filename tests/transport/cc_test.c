#include "test.h"

static void test_cc_slow_start(void) {
  cc c;
  cc_init(&c);
  u64 start = c.cwnd;
  cc_on_ack(&c, 1200, 10, 10); /* slow start: +acked */
  CHECK(c.cwnd == start + 1200);
}

/* RFC 9002 7.8: no growth while the window is underutilized. */
static void test_cc_no_grow_app_limited(void) {
  cc c;
  cc_init(&c);
  u64 start     = c.cwnd;
  c.app_limited = 1;
  cc_on_ack(&c, 1200, 10, 10);
  CHECK(c.cwnd == start);
  c.app_limited = 0;
  cc_on_ack(&c, 1200, 11, 11);
  CHECK(c.cwnd == start + 1200);
}

/* Loss halves cwnd but never below the minimum window (most important). */
static void test_cc_loss_halves_floor(void) {
  cc c;
  cc_init(&c);
  cc_on_loss(&c, 5, 100);
  CHECK(c.cwnd == CC_INIT_WINDOW / 2);
  CHECK(c.cwnd >= CC_MIN_WINDOW);
  /* drive it down repeatedly: must clamp at the floor */
  for (usz i = 0; i < 20; i++) {
    cc_on_ack(&c, 999999, 1000 + i, 1000 + i); /* exit recovery */
    cc_on_loss(&c, 2000 + i, 2000 + i);
  }
  CHECK(c.cwnd >= CC_MIN_WINDOW);
}

/* RFC 9002 B.5: a packet sent at the instant the recovery period began is
 * inside it, so its loss starts no new period even after recovery ended. */
static void test_cc_loss_at_recovery_start_ignored(void) {
  cc c;
  cc_init(&c);
  cc_on_loss(&c, 5, 100);        /* period starts at t=100 */
  cc_on_ack(&c, 1200, 101, 101); /* exits recovery */
  u64 w = c.cwnd;
  cc_on_loss(&c, 100, 120);
  CHECK(c.in_recovery == 0 && c.cwnd == w);
  cc_on_loss(&c, 101, 120); /* sent after: a new period */
  CHECK(c.in_recovery == 1 && c.cwnd < w);
}

/* No window growth while in recovery. */
static void test_cc_no_grow_in_recovery(void) {
  cc c;
  cc_init(&c);
  cc_on_loss(&c, 5, 100); /* enter recovery at t=100 */
  u64 w = c.cwnd;
  cc_on_ack(&c, 1200, 50, 50); /* ack of pre-recovery packet */
  CHECK(c.in_recovery == 1 && c.cwnd == w);
}

/* An ack of a packet sent after recovery began exits recovery. */
static void test_cc_recovery_exit(void) {
  cc c;
  cc_init(&c);
  cc_on_loss(&c, 5, 100);
  cc_on_ack(&c, 1200, 200, 200); /* sent after recovery_start=100 */
  CHECK(c.in_recovery == 0);
}

static void test_cc_persistent_collapse(void) {
  cc c;
  cc_init(&c);
  cc_on_persistent(&c);
  CHECK(c.cwnd == CC_MIN_WINDOW);
}

/* RFC 9002 B.8: persistent congestion also clears the recovery period, so
 * the very next ACK grows the collapsed window instead of leaving it frozen
 * at the minimum for another round trip. */
static void test_cc_persistent_ends_recovery(void) {
  cc c;
  cc_init(&c);
  cc_on_loss(&c, 5, 100); /* recovery began at t=100 */
  cc_on_persistent(&c);
  cc_on_ack(&c, 1200, 50, 150); /* packet sent before t=100 */
  CHECK(c.in_recovery == 0);
  CHECK(c.cwnd == CC_MIN_WINDOW + 1200); /* slow start below ssthresh */
  cc_on_loss(&c, 50, 160); /* sent before the old period: a new event */
  CHECK(c.in_recovery == 1 && c.recovery_start == 160);
}

/* RFC 9002 7.3.2 / 7.3.3: an explicitly selected NewReno halves on loss
 * (CUBIC would keep 0.7x) and then grows one MSS per window's worth of
 * acked bytes in congestion avoidance. */
static void test_cc_newreno_avoidance_one_mss_per_window(void) {
  cc c;
  cc_init_algo(&c, CC_ALGO_NEWRENO);
  cc_on_loss(&c, 5, 100);
  CHECK(c.cwnd == CC_INIT_WINDOW / 2);
  u64 w = c.cwnd;
  cc_on_ack(&c, w, 200, 200); /* exits recovery, then avoidance */
  CHECK(c.algo == CC_ALGO_NEWRENO && c.cwnd == w + MAX_DATAGRAM);
}

/* BBR keeps no recovery period (RFC 9002 7.3 leaves the controller's
 * response to it): losses in two separate periods leave cwnd and the
 * period state alone. */
static void test_cc_loss_skips_bbr(void) {
  cc c;
  cc_init_algo(&c, CC_ALGO_BBR);
  cc_on_loss(&c, 5, 100);
  cc_on_loss(&c, 200, 300);
  CHECK(c.cwnd == CC_INIT_WINDOW);
  CHECK(c.in_recovery == 0 && c.recovery_start == 0);
}

/* BBR sizes cwnd from its own model; persistent congestion leaves it. */
static void test_cc_persistent_skips_bbr(void) {
  cc c;
  cc_init_algo(&c, CC_ALGO_BBR);
  cc_on_persistent(&c);
  CHECK(c.cwnd == CC_INIT_WINDOW);
}

/* draft-cardwell-iccrg-bbr 4.2.3: before any bandwidth sample BBR keeps the
 * initial window (no BDP to size from) and does not pace. */
static void test_cc_bbr_no_estimate_yet(void) {
  cc c;
  cc_init_algo(&c, CC_ALGO_BBR);
  cc_bbr_tick(&c, 0, 1);
  CHECK(c.cwnd == CC_INIT_WINDOW);
  CHECK(cc_pacing_ms(&c, 50, 1200) == 0);
}

/* CUBIC mode (RFC 9438): loss shrinks by beta_cubic 0.7 and re-anchors the
 * cubic epoch; acks lift cwnd onto the curve — back at W_max when K elapses
 * (W_max 10 segments, cwnd_epoch 7 -> K = cbrt(7.5e9) ms = 1957), convex past
 * it. Slow start before the first loss grows as usual. */
static void test_cc_cubic_mode(void) {
  cc c;
  cc_init_algo(&c, CC_ALGO_CUBIC);
  CHECK(c.cwnd == CC_INIT_WINDOW);
  cc_on_ack(&c, 1200, 10, 10); /* pre-loss slow start still grows */
  CHECK(c.cwnd == CC_INIT_WINDOW + 1200);
  cc_init_algo(&c, CC_ALGO_CUBIC);
  cc_on_loss(&c, 1000, 1000);
  CHECK(c.cwnd == 8400);        /* 12000 * 0.7 */
  cc_on_ack(&c, 0, 1001, 1000); /* recovery ends, the clock starts */
  cc_on_ack(&c, 8400, 1500, 1000 + 1957);
  CHECK(c.cwnd == 12000); /* the curve reaches W_max at t = K */
  for (int i = 0; i < 5; i++) {
    cc_on_ack(&c, c.cwnd, 1500, 1000 + 1957 + 5000);
  }
  CHECK(c.cwnd == 72000); /* K+5s: 10 + 50 segments, convex growth */
}

/* CUBIC after a loss at 1000 ms with a window of 22 segments: W_max 22,
 * K = cbrt(16.5e9) = 2545 ms, cwnd 18480. Recovery ends at once (an empty
 * ACK), so the curve's clock starts at 1000 ms. */
static void cct_cubic_lost(cc* c) {
  cc_init_algo(c, CC_ALGO_CUBIC);
  c->cwnd = 22 * MAX_DATAGRAM;
  cc_on_loss(c, 500, 1000);
  cc_on_ack(c, 0, 1001, 1000);
  CHECK(c->cwnd == 18480);
}

/* RFC 9438 4.2 / 4.4: cct_cubic_lost, RTT 100 ms, an ACK at t = 100 ms. The
 * target is W(200 ms) = 22 - 0.4 * 2.345^3 = 17 segments, 1920 bytes up; a
 * window's worth of ACKs gets there, one packet adds 1920 * 1200 / 18480. */
static void test_cc_cubic_concave_step(void) {
  cc c;
  cct_cubic_lost(&c);
  c.srtt_ms = 100;
  cc_on_ack(&c, 18480, 1001, 1100);
  CHECK(c.cwnd == 20400);
  cct_cubic_lost(&c);
  c.srtt_ms = 100;
  cc_on_ack(&c, 1200, 1001, 1100);
  CHECK(c.cwnd == 18480 + 124);
}

/* On the curve's convex side: cwnd at W_max and W(K + 2 s) = 22 + 0.4 * 2^3
 * = 25 segments one RTT ahead of the ACK, 3600 bytes up. */
static void cct_cubic_convex(cc* c, u64 cwnd) {
  cct_cubic_lost(c);
  c->srtt_ms = 100;
  c->cwnd    = cwnd;
}

/* RFC 9438 4.2 / 4.5. */
static void test_cc_cubic_convex_step(void) {
  cc c;
  cct_cubic_convex(&c, 26400);
  cc_on_ack(&c, 26400, 1001, 5445);
  CHECK(c.cwnd == 30000);
  cct_cubic_convex(&c, 26400);
  cc_on_ack(&c, 1200, 1001, 5445);
  CHECK(c.cwnd == 26400 + 163);
}

/* One ACK for more than a window counts as a window: it stops at the target
 * (20400, as above) and at the 1.5 x bound (3600 from the minimum window),
 * and W_est grows by one window's worth. */
static void test_cc_cubic_ack_over_one_window(void) {
  cc c;
  cct_cubic_lost(&c);
  c.srtt_ms = 100;
  cc_on_ack(&c, 36960, 1001, 1100);
  CHECK(c.cwnd == 20400 && c.w_est == 18480 + 635);
  cc_init_algo(&c, CC_ALGO_CUBIC);
  c.cwnd = CC_MIN_WINDOW;
  cc_on_loss(&c, 500, 1000);
  c.srtt_ms = 100;
  cc_on_ack(&c, 7200, 9900, 10000);
  CHECK(c.cwnd == 3600);
}

/* RFC 9438 4.2: t counts from the start of congestion avoidance, which is the
 * end of recovery and not the loss. The first ACK after it, for a full
 * window, is at t = 0: W(RTT) is 16, 18 and 19 segments for these RTTs. */
static void test_cc_cubic_clock_starts_after_recovery(void) {
  static const u64 want[3][2] = {{100, 16}, {350, 18}, {600, 19}};
  for (usz i = 0; i < 3; i++) {
    cc c;
    cc_init_algo(&c, CC_ALGO_CUBIC);
    c.cwnd = 22 * MAX_DATAGRAM;
    cc_on_loss(&c, 500, 1000);
    c.srtt_ms = want[i][0];
    cc_on_ack(&c, 18480, 1001, 1001 + c.srtt_ms);
    CHECK(c.cwnd == want[i][1] * MAX_DATAGRAM);
  }
}

/* RFC 9002 7.3.3 with a window of 1250 packets acknowledged one by one: 0.96
 * bytes per ACK add up to one packet per window. */
static void test_cc_newreno_grows_per_packet_acks(void) {
  cc c;
  cc_init(&c);
  c.cwnd = c.ssthresh = 1500000;
  for (int i = 0; i < 1250; i++) {
    cc_on_ack(&c, 1200, 10, 20);
  }
  CHECK(c.cwnd >= 1500000 + 1198 && c.cwnd <= 1500000 + 1200);
}

/* RFC 9438 4.3 with a window of 800 packets acknowledged one by one, the
 * curve far below: W_est grows by 9/17 of a packet per window (635 bytes),
 * and by a whole one once it is back at cwnd_prior. */
static void test_cc_cubic_west_grows_per_packet_acks(void) {
  for (int back = 0; back <= 1; back++) {
    cc  c;
    u64 want = back ? 1200 : 635;
    cct_cubic_lost(&c);
    c.cwnd = c.w_est = 960000;
    c.cwnd_prior     = back ? 960000 : 2000000;
    for (int i = 0; i < 800; i++) {
      cc_on_ack(&c, 1200, 1001, 1100);
    }
    CHECK(c.cwnd == c.w_est);
    CHECK(c.cwnd + 2 >= 960000 + want && c.cwnd <= 960000 + want);
  }
}

/* Carried parts belong to one avoidance stage: a loss, a new curve and a
 * fresh controller start without them. */
static void test_cc_carried_growth_cleared(void) {
  for (int algo = CC_ALGO_CUBIC; algo <= CC_ALGO_NEWRENO; algo += 2) {
    cc c;
    cc_init_algo(&c, algo);
    c.grow_rem = c.west_rem = 7;
    cc_on_loss(&c, 500, 1000);
    CHECK(c.grow_rem == 0 && c.west_rem == 0);
    c.grow_rem = c.west_rem = 7;
    cc_init_algo(&c, algo);
    CHECK(c.grow_rem == 0 && c.west_rem == 0);
  }
  {
    cc c;
    cc_init_algo(&c, CC_ALGO_CUBIC);
    c.ssthresh = c.cwnd; /* avoidance with no curve yet */
    c.grow_rem = c.west_rem = 7;
    cc_on_ack(&c, 0, 10, 20);
    CHECK(c.grow_rem == 0 && c.west_rem == 0);
  }
}

/* 24 bytes short of the target one packet adds 0.96 bytes. The fraction is
 * kept: a window's worth of ACKs adds 24 * (1 - 1/e) = 15 bytes, whether
 * they come per packet or per two packets. */
static void test_cc_cubic_small_steps_add_up(void) {
  for (u64 acked = 1200; acked <= 2400; acked += 1200) {
    cc c;
    cct_cubic_convex(&c, 30000 - 24);
    for (u64 got = 0; got < 30000; got += acked) {
      cc_on_ack(&c, acked, 1001, 5445);
    }
    CHECK(c.cwnd >= 29976 + 14 && c.cwnd <= 29976 + 16);
  }
}

/* While limited neither the window nor the kept fraction moves, and in the
 * Reno-friendly region (see below, W_est 2816) the RTT changes nothing. */
static void test_cc_cubic_step_limits(void) {
  cc c;
  cct_cubic_convex(&c, 26400);
  cc_note_limited(&c, 1, 1000);
  cc_on_ack(&c, 1200, 1001, 5445);
  CHECK(c.cwnd == 26400 && c.grow_rem == 0);
  cc_init_algo(&c, CC_ALGO_CUBIC);
  c.cwnd = 3600;
  cc_on_loss(&c, 1000, 1000);
  c.srtt_ms = 40;
  cc_on_ack(&c, 1177, 1001, 1040);
  CHECK(c.cwnd == 2816);
}

/* RFC 9438 4.7: a loss during the slow start after persistent congestion is
 * still measured against the W_max before it: 10 segments under 22 leave
 * W_max at 0.85 * 10 = 8. */
static void test_cc_cubic_fast_convergence_after_persistent(void) {
  cc c;
  cct_cubic_lost(&c);
  cc_on_persistent(&c);
  cc_on_ack(&c, 9600, 1400, 1500);
  CHECK(c.cwnd == 12000);
  cc_on_loss(&c, 2000, 2100);
  CHECK(c.w_max_seg == 8);
}

/* RFC 9438 4.2: however far the curve is ahead (100 s here), a window's worth
 * of acked bytes lifts cwnd to 1.5 times itself at most, and one packet by
 * half its size. */
static void test_cc_cubic_growth_capped_per_window(void) {
  cc c;
  cc_init_algo(&c, CC_ALGO_CUBIC);
  cc_on_loss(&c, 1000, 1000);
  cc_on_ack(&c, 0, 1001, 1000);
  cc_on_ack(&c, 8400, 1500, 101000);
  CHECK(c.cwnd == 12600);
  cc_on_ack(&c, 1200, 1500, 101000);
  CHECK(c.cwnd == 13200);
}

/* RFC 9438 4.3 (Reno-friendly region): after a loss at a small window the
 * cubic curve needs K = 1.3 s to regain one segment; W_est grows per ACK
 * like an AIMD sender (alpha 9/17, then 1 once back at the window the loss
 * cut), and cwnd follows it. Without it a 2% loss link pins the window at
 * two to three packets (seen against xquic, interop transfercorruption). */
static void test_cc_cubic_reno_friendly_region(void) {
  cc c;
  cc_init_algo(&c, CC_ALGO_CUBIC);
  c.cwnd = 3600;
  cc_on_loss(&c, 1000, 1000);
  CHECK(c.cwnd == 2520 && c.w_est == 2520 && c.cwnd_prior == 3600);
  /* 40 ms later the curve is still at 2 segments (2400): W_est leads */
  cc_on_ack(&c, 1177, 1001, 1040);
  CHECK(c.cwnd == 2816); /* 2520 + (1200 * 1177 / 2520) * 9 / 17 */
  for (u64 t = 1080; c.w_est < c.cwnd_prior; t += 40) {
    cc_on_ack(&c, 1177, t - 30, t);
  }
  CHECK(c.cwnd >= 3600); /* back at the prior window within a few RTTs */
  {
    u64 before = c.cwnd;
    cc_on_ack(&c, 1177, 2000, 2030);
    CHECK(c.cwnd == before + MAX_DATAGRAM * 1177 / before); /* alpha = 1 */
  }
}

/* RFC 9002 7.2 / 7.3.3: the window grows by the path's maximum datagram
 * size per window acknowledged, not by the 1200-byte floor, once DPLPMTUD
 * has validated a larger one; a smaller request keeps the floor. */
static void test_cc_mss_scales_avoidance_growth(void) {
  cc c;
  cc_init(&c);
  c.cwnd     = 14000;
  c.ssthresh = 7000; /* congestion avoidance */
  cc_on_ack(&c, 1400, 10, 20);
  CHECK(c.cwnd == 14000 + 1200 * 1400 / 14000);
  cc_set_mss(&c, 1400);
  c.cwnd = 14000;
  cc_on_ack(&c, 1400, 30, 40);
  CHECK(c.cwnd == 14000 + 1400 * 1400 / 14000);
  cc_set_mss(&c, 500);
  CHECK(c.mss == MAX_DATAGRAM);
}

/* BBR mode: acks feed the delivery-rate sampler; once a round closes, cwnd
 * becomes cwnd_gain x BDP (btl_bw x rtprop) and pacing follows
 * pacing_gain x btl_bw. The drain handoff needs the caller's inflight. */
static void test_cc_bbr_mode(void) {
  cc c;
  cc_init_algo(&c, CC_ALGO_BBR);
  CHECK(c.cwnd == CC_INIT_WINDOW);
  /* one round: 60000 bytes acked over 50ms -> bw 1200 B/ms, rtprop 50 */
  cc_on_ack(&c, 60000, 0, 50);
  cc_bbr_tick(&c, 0, 51);      /* round (>= rtprop) elapsed: sample taken */
  CHECK(c.bbr.btl_bw == 1176); /* 60000 / 51ms */
  CHECK(c.bbr.rtprop_ms == 50);
  /* STARTUP cwnd = 289% x BDP = 2.89 x 1176 x 50 = 169932 */
  CHECK(c.cwnd == 169932);
  /* BBR pacing: mtu x 100 / (gain x btl_bw) = 1200x100/(289x1176) = 0ms
   * floor -> at least 1ms interval when bw known */
  CHECK(cc_pacing_ms(&c, 999, 1200) == 1);
  /* NewReno/CUBIC path unchanged: srtt-based interval */
  {
    cc n;
    cc_init(&n);
    CHECK(cc_pacing_ms(&n, 100, 1200) == 12);
  }
}

/* A large cwnd (post-slow-start) with a real RTT sample makes
 * 5*mtu*srtt/(4*cwnd) truncate below 1ms -- srvrun_pump_sess's per-step
 * drain loop then never re-checks pacing within the step, bursting an
 * entire log's worth of packets at once (observed: 17 packets in ~2.7ms
 * against a real quic-go client, overflowing the network simulator's queue
 * and losing 7 of them). Once an RTT sample exists, the interval must floor
 * at 1ms so the step boundary itself paces sends. */
static void test_cc_pacing_floors_at_1ms_once_rtt_known(void) {
  cc c;
  cc_init(&c);
  c.cwnd = 71055; /* real value observed mid-transfer: 5*1200*40/(4*71055)
                     truncates to 0 unfloored */
  CHECK(pacing_interval(40, c.cwnd, 1200) == 0);
  CHECK(cc_pacing_ms(&c, 40, 1200) == 1);
}

/* No RTT sample yet (srtt_ms == 0): srvrun_pace_ok's own !c->srtt_ms check
 * already bypasses pacing entirely, so the interval must stay 0, not be
 * floored -- flooring here would just be dead weight the caller ignores. */
static void test_cc_pacing_zero_srtt_stays_unfloored(void) {
  cc c;
  cc_init(&c);
  c.cwnd = 71055;
  CHECK(cc_pacing_ms(&c, 0, 1200) == 0);
}

/* A starved round -- far fewer bytes delivered than the window would carry
 * (loss-stalled, idle, or app-limited) -- proves nothing about the
 * bottleneck: it may only RAISE the estimate, never enter the max filter
 * where it would age the real peak out within BBR_BW_WIN rounds and
 * spiral cwnd to the floor (the observed BBR transfer death spiral). */
static void test_cc_bbr_starved_round_cannot_lower_btl_bw(void) {
  cc  c;
  u64 t = 51;
  cc_init_algo(&c, CC_ALGO_BBR);
  cc_on_ack(&c, 60000, 0, 50); /* healthy round: 1176 B/ms */
  cc_bbr_tick(&c, 0, t);
  CHECK(c.bbr.btl_bw == 1176);
  for (int i = 0; i < BBR_BW_WIN + 1; i++) { /* enough to age it out */
    cc_on_ack(&c, 1200, t, t + 51);          /* one packet per round: starved */
    t += 51;
    cc_bbr_tick(&c, 0, t);
  }
  CHECK(c.bbr.btl_bw == 1176); /* the peak survives the starved stretch */
}

/* draft-cardwell-iccrg-bbr BBRMinPipeCwnd: the cwnd floor is 4 packets --
 * at 2 packets a delayed-ACK peer measures rtt ~2x rtprop and the tiny
 * bandwidth estimate becomes self-consistent (the observed 2400-byte
 * fixed point that never recovered). */
static void test_cc_bbr_cwnd_floor_four_packets(void) {
  cc c;
  cc_init_algo(&c, CC_ALGO_BBR);
  cc_on_ack(&c, 1200, 0, 50); /* tiny first sample: 23 B/ms */
  cc_bbr_tick(&c, 0, 51);
  /* BDP = 23 x 50 = 1150; 289% = 3323 -> floored at 4 packets */
  CHECK(c.cwnd == 4 * MAX_DATAGRAM);
}

/* The PROBE_BW gain cycle advances once per CLOSED ROUND (~rtprop), never
 * per tick -- srvrun ticks every received datagram (~ms), which spun the
 * 8-phase cycle in ~8ms and reduced the probe/drain pattern to noise. */
static void test_cc_bbr_cycle_advances_per_round_not_per_tick(void) {
  cc c;
  cc_init_algo(&c, CC_ALGO_BBR);
  c.bbr.phase       = BBR_PROBE_BW;
  c.bbr.have_rtprop = 1;
  c.bbr.rtprop_ms   = 50;
  c.bbr.btl_bw      = 1000;
  cc_bbr_tick(&c, 0, 1); /* no bytes: no round closes */
  cc_bbr_tick(&c, 0, 2);
  CHECK(c.bbr.cycle_idx == 0);
  c.round_bytes = 60000; /* a real round's worth */
  cc_bbr_tick(&c, 0, 60);
  CHECK(c.bbr.cycle_idx == 1); /* exactly one advance per closed round */
}

/* CVE-2025-4821 class: an acked-bytes value at the maximum a peer's ACK
 * range can encode (a QUIC varint, <= 2^62-1) must grow cwnd by exactly that
 * amount in slow start, never wrapping u64 downward. Manipulated ACK ranges
 * cannot exceed the varint domain (see srvrun_cc_range/wired_sendsess_peek_ack
 * gating the acked-bytes argument to genuinely-sent bytes), so this is the
 * true worst case grow() ever sees. */
static void test_cc_on_ack_grow_bounded_no_overflow(void) {
  cc  c;
  u64 huge = ((u64)1 << 62) - 1; /* VARINT_MAX */
  cc_init(&c);
  u64 before = c.cwnd;
  CHECK(before < c.ssthresh); /* slow start: grow() adds acked directly */
  cc_on_ack(&c, huge, 10, 10);
  CHECK(c.cwnd == before + huge); /* exact sum, no wraparound */
  CHECK(c.cwnd > before);         /* strictly grew, did not wrap small */
}

/* RFC 9438 4.2: the curve's elapsed time excludes the application-limited
 * time. 15 s of it, with or without ACKs (a silent connection), then 50 ms
 * of use: the curve is at t = 50 ms, 22 - 0.4 * 2.495^3 = 16 segments (19200);
 * counting the 15 s it would be 804. */
static void test_cc_cubic_limited_time_not_counted(void) {
  for (u64 step = 100; step <= 15000; step += 14900) {
    cc c;
    cct_cubic_lost(&c);
    cc_note_limited(&c, 1, 1000);
    for (u64 t = 1000 + step; t < 16000; t += step) {
      cc_on_ack(&c, 1200, t - 10, t);
      cc_note_limited(&c, 1, t);
    }
    CHECK(c.cwnd == 18480); /* limited all the time: unchanged */
    cc_note_limited(&c, 0, 16000);
    cc_on_ack(&c, c.cwnd, 16000, 16050);
    CHECK(c.cwnd == 19200);
  }
}

/* Several limited periods in one epoch: 1000 + 500 + 500 ms were used, so
 * t = 2000 ms and the curve is 22 - 0.4 * 0.545^3 = 22 segments. */
static void test_cc_cubic_limited_periods_add_up(void) {
  cc c;
  cct_cubic_lost(&c);
  cc_note_limited(&c, 0, 1000);
  cc_note_limited(&c, 1, 2000);
  cc_note_limited(&c, 0, 7000);
  cc_note_limited(&c, 1, 7500);
  cc_note_limited(&c, 0, 17500);
  CHECK(c.epoch_ms == 16000);
  cc_on_ack(&c, c.cwnd, 17900, 18000);
  cc_on_ack(&c, c.cwnd, 17900, 18000);
  CHECK(c.cwnd == 26400);
}

/* Recovery ends inside a limited period: the clock starts there, and neither
 * the loss nor the limited time before it counts. Persistent congestion there
 * leaves the window at the minimum until it is used. */
static void test_cc_cubic_loss_while_limited(void) {
  cc c;
  cc_init_algo(&c, CC_ALGO_CUBIC);
  c.cwnd = 22 * MAX_DATAGRAM;
  cc_note_limited(&c, 1, 100);
  cc_on_loss(&c, 4000, 5000);
  cc_on_ack(&c, 1200, 5001, 5010);
  CHECK(c.cwnd == 18480 && c.epoch_ms == 5010);
  cc_note_limited(&c, 0, 5020);
  CHECK(c.epoch_ms == 5020);
  cc_note_limited(&c, 1, 5030);
  cc_on_persistent(&c);
  cc_on_ack(&c, 1200, 6000, 6100);
  cc_note_limited(&c, 0, 9030);
  CHECK(c.cwnd == CC_MIN_WINDOW && c.epoch_ms == 9020);
}

/* One 1200-byte ACK at `now` moves cwnd to `want`. */
static void cct_ack_to(cc* c, u64 now, u64 want) {
  cc_on_ack(c, 1200, now - 10, now);
  CHECK(c->cwnd == want);
}

/* cct_cubic_lost, then persistent congestion and slow start by whole packets
 * from 2400 past ssthresh (18480); the last ACK at 1500 ms. */
static void cct_cubic_restarted(cc* c) {
  cct_cubic_lost(c);
  cc_on_persistent(c);
  CHECK(c->cwnd == CC_MIN_WINDOW && c->ssthresh == 18480);
  for (u64 w = 3600; w <= 19200; w += 1200) {
    cct_ack_to(c, 1500, w);
  }
}

/* RFC 9438 4.8: after persistent congestion CUBIC slow-starts to ssthresh and
 * leaves the old curve behind. The first avoidance ACK starts a new one there:
 * K = 0 and W_max = 16 segments, so 2 s later it is at 16 + 0.4 * 2^3 = 19.
 * W_est starts from the same window. */
static void test_cc_cubic_persistent_restarts_curve(void) {
  cc c;
  cct_cubic_restarted(&c);
  cct_ack_to(&c, 5000, 19239); /* W_est: + (1200 * 1200 / 19200) * 9 / 17 */
  cc_on_ack(&c, c.cwnd, 6990, 7000);
  CHECK(c.cwnd == 22800);
}

/* Persistent congestion again, first from a window of three packets, then
 * from the minimum: ssthresh follows the smaller window (never below two
 * packets) and the curve starts from there. */
static void test_cc_cubic_persistent_twice(void) {
  cc c;
  cct_cubic_lost(&c);
  cc_on_persistent(&c);
  cct_ack_to(&c, 1500, 3600);
  cc_on_loss(&c, 2000, 2100);
  cc_on_persistent(&c);
  CHECK(c.cwnd == CC_MIN_WINDOW && c.ssthresh == 2520);
  cct_ack_to(&c, 2200, 3600);
  cct_ack_to(&c, 2300, 4000); /* avoidance, back at cwnd_prior: alpha = 1 */
  cct_cubic_lost(&c);
  cc_on_persistent(&c);
  cc_on_loss(&c, 2000, 2100);
  cc_on_persistent(&c);
  CHECK(c.cwnd == CC_MIN_WINDOW && c.ssthresh == CC_MIN_WINDOW);
  cct_ack_to(&c, 2200, 3000);
  cc_on_ack(&c, c.cwnd, 4190, 4200);
  cc_on_ack(&c, c.cwnd, 4190, 4200);
  CHECK(c.cwnd == 6000); /* 2 + 0.4 * 2^3 = 5 segments */
}

/* Limited time after persistent congestion: slow start holds the window, and
 * in the avoidance that follows it stays off the new curve's clock. */
static void test_cc_cubic_persistent_then_limited(void) {
  cc c;
  cct_cubic_lost(&c);
  cc_on_persistent(&c);
  cc_note_limited(&c, 1, 1100);
  cct_ack_to(&c, 30000, CC_MIN_WINDOW);
  cc_note_limited(&c, 0, 60000);
  cct_ack_to(&c, 60050, 3600);
  cct_cubic_restarted(&c);
  cc_note_limited(&c, 0, 4000);
  cct_ack_to(&c, 5000, 19239);
  cc_note_limited(&c, 1, 6000);
  cc_note_limited(&c, 0, 26000);
  cc_on_ack(&c, c.cwnd, 26990, 27000); /* 2 s used */
  CHECK(c.cwnd == 22800);
}

/* RFC 9438 4.2 / 4.7: after fast convergence (W_max 100, loss at 22) W_max is
 * 18 segments but cwnd_epoch still 0.7 * 22: K = cbrt((21600 - 18480) / 1200
 * / 0.4) = 1.866 s, when the curve is back at 18 segments. */
static void test_cc_cubic_k_after_fast_convergence(void) {
  cc c;
  cc_init_algo(&c, CC_ALGO_CUBIC);
  c.cwnd      = 22 * MAX_DATAGRAM;
  c.w_max_seg = 100;
  cc_on_loss(&c, 500, 1000);
  CHECK(c.w_max_seg == 18 && c.k_ms == 1866);
  c.w_max_seg = 100;
  c.cwnd      = 2 * MAX_DATAGRAM; /* W_max 1, cwnd_epoch 2 */
  cc_on_loss(&c, 2000, 3000);
  CHECK(c.w_max_seg == 1 && c.k_ms == 0);
}

/* Noted limited and not at one time stamp: no time passed, no clock moved. */
static void test_cc_cubic_limited_and_back_at_once(void) {
  cc c;
  cct_cubic_lost(&c);
  cc_note_limited(&c, 1, 2000);
  cc_note_limited(&c, 0, 2000);
  cc_note_limited(&c, 1, 3000);
  cc_note_limited(&c, 0, 3000);
  CHECK(c.epoch_ms == 1000 && !c.app_limited);
}

/* RTTs of 100 ms that `left` bytes sent at *t take; the window is limited for
 * the rest of the 2 s to the next burst. */
static int cct_burst(cc* c, u64* t, u64 left) {
  int rtts = 0;
  u64 end  = *t + 2000;
  cc_note_limited(c, 0, *t);
  while (left) {
    u64 n = left < c->cwnd ? left : c->cwnd;
    cc_note_limited(c, n < c->cwnd, *t);
    *t += 100;
    cc_on_ack(c, n, *t - 100, *t);
    left -= n;
    rtts++;
  }
  cc_note_limited(c, 1, *t);
  *t = end;
  return rtts;
}

/* 60 kB bursts every 2 s after 10 s of little use: the first takes four
 * RTTs from the window the loss left, and the window still grows, so that
 * the eighth takes three. */
static void test_cc_cubic_grows_over_bursts(void) {
  cc  c;
  u64 t = 11000;
  cct_cubic_lost(&c);
  cc_note_limited(&c, 1, 1000);
  CHECK(cct_burst(&c, &t, 60000) == 4);
  for (int i = 0; i < 6; i++) {
    (void)cct_burst(&c, &t, 60000);
  }
  CHECK(cct_burst(&c, &t, 60000) <= 3);
  CHECK(c.cwnd > 22 * MAX_DATAGRAM);
}

/* RFC 9438 4.10: a slow start ended without a loss (HyStart++) enters
 * avoidance the same way: 10 segments, 2 s later 13. */
static void test_cc_cubic_curve_after_hystart_exit(void) {
  cc c;
  cc_init_algo(&c, CC_ALGO_CUBIC);
  c.ssthresh = c.cwnd;
  cct_ack_to(&c, 5000, CC_INIT_WINDOW + 120);
  cc_on_ack(&c, c.cwnd, 6990, 7000);
  CHECK(c.cwnd == 13 * MAX_DATAGRAM);
}

/* A clock that steps back neither wraps the epoch nor lifts the window. */
static void test_cc_cubic_limited_clock_steps_back(void) {
  cc c;
  cct_cubic_lost(&c);
  cc_note_limited(&c, 1, 5000);
  cc_note_limited(&c, 1, 4000);
  cc_note_limited(&c, 0, 6000);
  CHECK(c.epoch_ms == 2000);
  cct_cubic_lost(&c);
  cc_note_limited(&c, 1, 1000);
  cc_note_limited(&c, 0, 900);
  cc_on_ack(&c, 1200, 1001, 950);
  CHECK(c.cwnd <= 22 * MAX_DATAGRAM);
}

/* RFC 9002 7.8 in slow start, before any loss (no epoch yet): CUBIC and
 * NewReno hold the window while limited, then add only what is acked. */
static void test_cc_slow_start_limited_then_grows(void) {
  for (int algo = CC_ALGO_CUBIC; algo <= CC_ALGO_NEWRENO; algo += 2) {
    cc c;
    cc_init_algo(&c, algo);
    cc_note_limited(&c, 1, 0);
    for (u64 t = 100; t < 60000; t += 100) {
      cc_on_ack(&c, 1200, t - 10, t);
      cc_note_limited(&c, 1, t);
    }
    CHECK(c.cwnd == CC_INIT_WINDOW);
    cc_note_limited(&c, 0, 60000);
    cc_on_ack(&c, 1200, 60000, 60050);
    CHECK(c.cwnd == CC_INIT_WINDOW + 1200);
  }
}

/* A sender that always fills the window stays on the curve the epoch gives. */
static void test_cc_cubic_never_limited_unchanged(void) {
  cc a, b;
  cct_cubic_lost(&a);
  cct_cubic_lost(&b);
  for (u64 t = 1050; t < 15000; t += 50) {
    cc_on_ack(&a, a.cwnd, t - 40, t);
    cc_on_ack(&b, b.cwnd, t - 40, t);
    cc_note_limited(&b, 0, t);
    CHECK(a.cwnd == b.cwnd);
  }
  CHECK(b.epoch_ms == 1000 && b.cwnd > 22 * MAX_DATAGRAM);
}

void test_cc(void) {
  test_cc_cubic_concave_step();
  test_cc_cubic_convex_step();
  test_cc_cubic_ack_over_one_window();
  test_cc_cubic_clock_starts_after_recovery();
  test_cc_newreno_grows_per_packet_acks();
  test_cc_cubic_west_grows_per_packet_acks();
  test_cc_carried_growth_cleared();
  test_cc_cubic_small_steps_add_up();
  test_cc_cubic_step_limits();
  test_cc_cubic_fast_convergence_after_persistent();
  test_cc_cubic_limited_time_not_counted();
  test_cc_cubic_growth_capped_per_window();
  test_cc_cubic_limited_periods_add_up();
  test_cc_cubic_loss_while_limited();
  test_cc_cubic_limited_clock_steps_back();
  test_cc_cubic_persistent_restarts_curve();
  test_cc_cubic_persistent_twice();
  test_cc_cubic_persistent_then_limited();
  test_cc_cubic_curve_after_hystart_exit();
  test_cc_cubic_k_after_fast_convergence();
  test_cc_cubic_limited_and_back_at_once();
  test_cc_cubic_grows_over_bursts();
  test_cc_slow_start_limited_then_grows();
  test_cc_cubic_never_limited_unchanged();
  test_cc_loss_at_recovery_start_ignored();
  test_cc_no_grow_app_limited();
  test_cc_bbr_mode();
  test_cc_bbr_starved_round_cannot_lower_btl_bw();
  test_cc_bbr_cwnd_floor_four_packets();
  test_cc_bbr_cycle_advances_per_round_not_per_tick();
  test_cc_cubic_mode();
  test_cc_cubic_reno_friendly_region();
  test_cc_mss_scales_avoidance_growth();
  test_cc_slow_start();
  test_cc_newreno_avoidance_one_mss_per_window();
  test_cc_loss_halves_floor();
  test_cc_no_grow_in_recovery();
  test_cc_recovery_exit();
  test_cc_persistent_collapse();
  test_cc_persistent_ends_recovery();
  test_cc_persistent_skips_bbr();
  test_cc_loss_skips_bbr();
  test_cc_bbr_no_estimate_yet();
  test_cc_pacing_floors_at_1ms_once_rtt_known();
  test_cc_pacing_zero_srtt_stays_unfloored();
  test_cc_on_ack_grow_bounded_no_overflow();
}
