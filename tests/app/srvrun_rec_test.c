#include "test.h"

/* RFC 9002 5/6 on the server's shipping path (srvrun_feed_acks and the
 * loss-detection/ACK pieces it drives). Expected values are worked by hand
 * from the RFC 9002 Appendix A pseudocode (A.7 UpdateRtt, A.10
 * DetectAndRemoveLostPackets). */

static srvrun_cfg srvrec_cfg(void) {
  srvrun_cfg cfg = {-1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, &g_srvrun_env,
                    0,  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0,  0};
  return cfg;
}

/* A confirmed connection with resp[0] armed over body (n bytes). */
static void srvrec_conn(
    srvrun_conn* c, struct lp_fix* f, u8* body, usz n, wired_obuf* ob) {
  sr_make_confirmed_conn(c, f, ob);
  c->pth[0].cc.cwnd    = 1u << 20;
  c->resp[0].in_use    = 1;
  c->resp[0].stream_id = 0;
  wired_sendsess_arm(&c->resp[0].sess, body, n, SRVRUN_CHUNK);
}

/* Log resp[0]'s next slice as sent under pn at t (bookkeeping only). */
static void srvrec_log(srvrun_conn* c, u64 pn, u64 t) {
  wired_sendq_slice sl;
  CHECK(wired_sendsess_take(&c->resp[0].sess, &sl) == 1);
  CHECK(wired_sendsess_sent(&c->resp[0].sess, &sl, pn, t) == 1);
}

/* pn acknowledged by an earlier step, so later steps re-acking it are
 * duplicates: they raise nothing and take no RTT sample, leaving the loss
 * pass alone under test. */
static void srvrec_preacked(srvrun_conn* c, u64 pn) {
  wired_sendsess_ack(&c->resp[0].sess, pn, pn);
  c->pth[0].largest_acked = pn;
}

/* One step whose ACK frame acknowledges [lo, hi], fed at now_ms. */
static void srvrec_ack(srvrun_conn* c, u64 lo, u64 hi, u64 now_ms) {
  srvrun_cfg      cfg    = srvrec_cfg();
  srvrun_state    st     = {0, c};
  srvrun_step_ctx ctx    = {&cfg, 0, &st, now_ms, 0};
  c->l.path[0].ack_lo[0] = lo;
  c->l.path[0].ack_hi[0] = hi;
  c->l.path[0].ack_n     = 1;
  c->l.path[0].largest   = hi;
  c->l.path[0].delay_raw = 0;
  srvrun_feed_acks(&ctx, &cfg, c);
}

/* A confirmed connection with nothing armed. */
static void srvrec_bare(srvrun_conn* c, struct lp_fix* f, wired_obuf* ob) {
  sr_make_confirmed_conn(c, f, ob);
  c->pth[0].cc.cwnd = 1u << 20;
}

/* One MAX_DATA packet (ack-eliciting control frame) sealed through the
 * production send path at t; its pn. */
static u64 srvrec_ctrl(srvrun_conn* c, u64 t) {
  u8         out[256];
  wired_obuf ob = obuf_of(out, sizeof out);
  u64        pn = c->l.path[0].tx_pn;
  c->l.now_ms   = t;
  CHECK(srvrun_seal_max_data(c, 1000000 + pn, &ob) == 1);
  return pn;
}

/* One step whose ACK frames carry the given ranges (largest first) and
 * ACK Delay field, fed at now_ms. */
static void srvrec_ack_n(
    srvrun_conn* c, const u64 (*r)[2], usz n, u64 delay_raw, u64 now_ms) {
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, now_ms, 0};
  for (usz i = 0; i < n; i++) {
    c->l.path[0].ack_lo[i] = r[i][0];
    c->l.path[0].ack_hi[i] = r[i][1];
  }
  c->l.path[0].ack_n     = n;
  c->l.path[0].largest   = r[0][1];
  c->l.path[0].delay_raw = delay_raw;
  srvrun_feed_acks(&ctx, &cfg, c);
}

/* RFC 9002 6.1.2: loss_delay = 9/8 * max(smoothed_rtt, latest_rtt).
 * Samples 8ms then 40ms: smoothed = 7/8*8 + 40/8 = 12ms, latest = 40ms,
 * so loss_delay = 45ms (13.5ms if latest_rtt were ignored). With pn 101
 * acked, pn 100 (1 below, under kPacketThreshold) stays in flight at 29ms
 * and 44ms elapsed and is lost once 45ms have passed. */
static void test_srvrun_rec_time_threshold_latest_rtt(void) {
  static u8     body[2 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  srvrun_rtt_note(&c, 8);
  srvrun_rtt_note(&c, 40);
  CHECK(c.pth[0].rtt.smoothed_rtt == 12000);
  srvrec_log(&c, 100, 1);
  srvrec_log(&c, 101, 1);
  srvrec_preacked(&c, 101);
  srvrec_ack(&c, 101, 101, 30);
  CHECK(c.resp[0].sess.requeue_n == 0);
  srvrec_ack(&c, 101, 101, 45);
  CHECK(c.resp[0].sess.requeue_n == 0); /* 44ms elapsed < 45ms */
  srvrec_ack(&c, 101, 101, 46);
  CHECK(c.resp[0].sess.requeue_n == 1);
}

/* RFC 9002 6.1.2: the time threshold is at least kGranularity (1ms). A 0ms
 * RTT sample (loopback at ms resolution) gives 9/8 * 0 = 0; without the
 * floor pn0 would be lost the instant pn0+1 is acked. A packet stamped 5 may
 * have left at 5.9, so at 6 the ms is not over yet. */
static void test_srvrun_rec_granularity_floor(void) {
  static u8     body[2 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  srvrun_rtt_note(&c, 0);
  CHECK(srvrun_loss_delay_us(&c.pth[0]) == 2 * RTT_GRANULARITY);
  srvrec_log(&c, 100, 5);
  srvrec_log(&c, 101, 5);
  srvrec_preacked(&c, 101);
  srvrec_ack(&c, 101, 101, 5);
  CHECK(c.resp[0].sess.requeue_n == 0);
  srvrec_ack(&c, 101, 101, 6);
  CHECK(c.resp[0].sess.requeue_n == 0);
  srvrec_ack(&c, 101, 101, 7);
  CHECK(c.resp[0].sess.requeue_n == 1);
}

/* RFC 9000 13.3 on the server path: pn 100 is declared lost by the
 * packet threshold when pn 103 is acked, then a late ACK of pn 100 arrives
 * before the retransmit went out -- the pump must send new data, never
 * pn 100's already-delivered slice. */
static void test_srvrun_rec_spurious_loss_not_resent(void) {
  static u8         body[5 * SRVRUN_CHUNK];
  struct lp_fix     f;
  srvrun_conn       c;
  u8                obuf[1024];
  wired_obuf        ob = {obuf, sizeof obuf, 0};
  wired_sendq_slice sl;
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  for (u64 pn = 100; pn < 104; pn++) {
    srvrec_log(&c, pn, 1);
  }
  srvrec_ack(&c, 101, 103, 2);
  CHECK(c.resp[0].sess.requeue_n == 1);
  srvrec_ack(&c, 100, 100, 3);
  CHECK(c.resp[0].sess.requeue_n == 0);
  CHECK(wired_sendsess_take(&c.resp[0].sess, &sl) == 1);
  CHECK(sl.offset == 4 * SRVRUN_CHUNK); /* new data, not offset 0 */
}

/* RFC 9002 2 / 9002-002: a packet carrying only control frames is in
 * flight from its seal until acknowledged; an ACK-only packet never is; a
 * STREAM packet is counted by its send session's slice bytes, not twice. */
static void test_srvrun_rec_control_packet_counts_inflight(void) {
  static u8     body[SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u8            out[256];
  wired_obuf    sob = obuf_of(out, sizeof out);
  u8            ack[16];
  ack_frame     af = {0, 1, {{0, 0}}, 0, 0, 0, 0};
  u64           pn;
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  CHECK(srvrun_bytes_in_flight(&c, 0) == 0);
  pn = srvrec_ctrl(&c, 10);
  CHECK(c.l.path[0].sent.total_in_flight > 0);
  CHECK(srvrun_bytes_in_flight(&c, 0) == c.l.path[0].sent.total_in_flight);
  {
    wired_srvloop_send_in sin = {
        wired_span_of(c.l.path[0].cli_scid, c.l.path[0].cli_scid_len),
        c.l.path[0].tx_pn++,
        -1,
        wired_span_of(ack, ack_encode(ack, sizeof ack, &af)),
        0,
        0,
        0,
        0};
    usz before = c.l.path[0].sent.total_in_flight;
    CHECK(srvloop_send_onertt_rec(&c.l, &c.s, &sin, &sob) == 1);
    CHECK(
        c.l.path[0].sent.total_in_flight ==
        before); /* ACK-only: not in flight */
  }
  {
    srvrun_cfg      cfg    = srvrec_cfg();
    srvrun_state    st     = {0, &c};
    srvrun_step_ctx ctx    = {&cfg, 0, &st, 10, 0};
    usz             before = c.l.path[0].sent.total_in_flight;
    usz             i;
    srvrun_pump_sess(&ctx, 0);
    CHECK(wired_sendsess_inflight(&c.resp[0].sess) == 1);
    /* RFC 9002 2: the whole STREAM packet is in flight -- the session
     * counts the slice, the record the rest: short header (1 + DCID + 4)
     * and AEAD tag (16) at least. */
    i = sentmeta_find(&c.l.path[0].sent, c.l.path[0].tx_pn - 1);
    CHECK(i < SENTMETA_CAP);
    CHECK(c.l.path[0].sent.pkts[i].held == SRVRUN_CHUNK);
    CHECK(
        c.l.path[0].sent.pkts[i].sent_bytes >=
        SRVRUN_CHUNK + 21u + c.l.path[0].cli_scid_len);
    CHECK(
        c.l.path[0].sent.total_in_flight ==
        before + c.l.path[0].sent.pkts[i].sent_bytes - SRVRUN_CHUNK);
    CHECK(
        srvrun_bytes_in_flight(&c, 0) ==
        SRVRUN_CHUNK + c.l.path[0].sent.total_in_flight);
  }
  srvrec_ack(&c, pn, c.l.path[0].tx_pn - 1, 20);
  CHECK(c.l.path[0].sent.total_in_flight == 0);
}

/* RFC 9002 2 (9002-002): the boot flight counts in bytes in flight -- the
 * Initial (100) and the Handshake datagrams sent so far (300 of 300+200)
 * -- until each half's keys are discarded (RFC 9002 6.2.2), when it leaves
 * bytes in flight (RFC 9002 6.4 / 9002-043). */
static void test_srvrun_rec_boot_flight_counts_inflight(void) {
  srvrun_conn c;
  sr_make_boot_conn(&c, 0);
  c.boot_dgram_count  = 2;
  c.boot_dgram_len[0] = 300;
  c.boot_dgram_len[1] = 200;
  c.boot_dgram_sent   = 1;
  CHECK(srvrun_bytes_in_flight(&c, 0) == 400);
  c.l.hs_rx_seen = 1; /* Initial keys discarded */
  CHECK(srvrun_bytes_in_flight(&c, 0) == 300);
  c.s.phase = WIRED_SERVER_HS_CONFIRMED; /* Handshake keys discarded */
  CHECK(srvrun_bytes_in_flight(&c, 0) == 0);
}

/* RFC 9002 5.1: one RTT sample per ACK frame, from its largest
 * acknowledged packet. Packets at t=0/100/200, one frame acking
 * {pn2} and {pn0} at t=215: the sample is 215-200 = 15ms, taken once
 * (srtt_ms == 15, not blended with a 215ms sample). */
static void test_srvrun_rec_one_sample_per_frame(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u64           pn0, pn2;
  srvrec_bare(&c, &f, &ob);
  pn0 = srvrec_ctrl(&c, 0);
  srvrec_ctrl(&c, 100);
  pn2 = srvrec_ctrl(&c, 200);
  {
    const u64 r[2][2] = {{pn2, pn2}, {pn0, pn0}};
    srvrec_ack_n(&c, r, 2, 0, 215);
  }
  CHECK(c.pth[0].rtt.have_sample == 1);
  CHECK(c.pth[0].latest_rtt_ms == 15);
  CHECK(c.pth[0].srtt_ms == 15);
  CHECK(c.pth[0].rtt.smoothed_rtt == 15000);
}

/* RFC 9002 5.1 / 9002-006: an ACK whose largest acknowledged was already
 * acknowledged takes no sample, even when it newly acks a lower packet. */
static void test_srvrun_rec_no_sample_when_largest_old(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u64           pn0, pn1;
  srvrec_bare(&c, &f, &ob);
  pn0 = srvrec_ctrl(&c, 0);
  pn1 = srvrec_ctrl(&c, 10);
  srvrec_ack(&c, pn1, pn1, 20);
  CHECK(c.pth[0].latest_rtt_ms == 10);
  {
    const u64 r[1][2] = {{pn0, pn1}};
    srvrec_ack_n(&c, r, 1, 0, 300);
  }
  CHECK(c.pth[0].latest_rtt_ms == 10);
  CHECK(c.pth[0].rtt.smoothed_rtt == 10000);
  CHECK(c.l.path[0].sent.total_in_flight == 0); /* pn0 still left flight */
}

/* RFC 9002 5.1 / A.7 / 9002-007: newly acking only non-ack-eliciting
 * packets (an ACK-only packet) takes no sample. */
static void test_srvrun_rec_no_sample_ack_only(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u8            out[256];
  wired_obuf    sob = obuf_of(out, sizeof out);
  u8            ack[16];
  ack_frame     af = {0, 1, {{0, 0}}, 0, 0, 0, 0};
  u64           pn;
  srvrec_bare(&c, &f, &ob);
  pn         = c.l.path[0].tx_pn;
  c.l.now_ms = 0;
  {
    wired_srvloop_send_in sin = {
        wired_span_of(c.l.path[0].cli_scid, c.l.path[0].cli_scid_len),
        c.l.path[0].tx_pn++,
        -1,
        wired_span_of(ack, ack_encode(ack, sizeof ack, &af)),
        0,
        0,
        0,
        0};
    CHECK(srvloop_send_onertt_rec(&c.l, &c.s, &sin, &sob) == 1);
  }
  srvrec_ack(&c, pn, pn, 30);
  CHECK(c.pth[0].rtt.have_sample == 0);
  CHECK(
      sentmeta_find(&c.l.path[0].sent, pn) == SENTMETA_CAP); /* still dropped */
}

/* Two samples on a confirmed connection: 50ms, then latest_ms with the
 * given raw ACK Delay; the resulting smoothed_rtt (us). */
static u64 srvrec_two_samples(u64 latest_ms, u64 delay_raw, u64 exp_p1) {
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u64           pn;
  srvrec_bare(&c, &f, &ob);
  c.s.sdrv.peer_ack_delay_exponent_p1 = exp_p1;
  pn                                  = srvrec_ctrl(&c, 0);
  srvrec_ack(&c, pn, pn, 50);
  pn = srvrec_ctrl(&c, 100);
  {
    const u64 r[1][2] = {{pn, pn}};
    srvrec_ack_n(&c, r, 1, delay_raw, 100 + latest_ms);
  }
  CHECK(c.pth[0].rtt.min_rtt == 50000);
  return c.pth[0].rtt.smoothed_rtt;
}

/* RFC 9002 5.3 / A.7 UpdateRtt after confirmation, first sample 50ms
 * (smoothed 50000us):
 * - ACK Delay 2500 << default exponent 3 = 20ms <= max_ack_delay 25ms:
 *   adjusted = 100 - 20 = 80ms, smoothed = (7*50000 + 80000)/8 = 53750
 * - 5000 << 3 = 40ms, clamped to 25ms: adjusted 75ms -> 53125
 * - 60ms with 20ms delay: 60 < min_rtt 50 + 20, so not subtracted (5.3
 *   9002-017): adjusted 60ms -> 51250
 * - exponent 0 from the peer's transport parameter: 20000 raw = 20ms. */
static void test_srvrun_rec_ack_delay_applied(void) {
  CHECK(srvrec_two_samples(100, 2500, 0) == 53750);
  CHECK(srvrec_two_samples(100, 5000, 0) == 53125);
  CHECK(srvrec_two_samples(60, 2500, 0) == 51250);
  CHECK(srvrec_two_samples(100, 20000, 1) == 53750);
}

/* RFC 9000 18.2: the peer's max_ack_delay (1 + value in sdrv, 0 = absent)
 * defaults to 25ms and otherwise is taken as advertised. */
static void test_srvrun_rec_peer_max_ack_delay(void) {
  srvrun_conn c = {0};
  CHECK(srvrun_peer_max_ack_delay_us(&c) == 25000);
  c.s.sdrv.peer_max_ack_delay_p1 = 1;
  CHECK(srvrun_peer_max_ack_delay_us(&c) == 0);
  c.s.sdrv.peer_max_ack_delay_p1 = 11;
  CHECK(srvrun_peer_max_ack_delay_us(&c) == 10000);
}

/* Two slices of resp[0] sent through the pump at t=0; pn of the first. */
static u64 srvrec_pump_two(srvrun_conn* c) {
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, 0, 0};
  u64             pn0 = c->l.path[0].tx_pn;
  c->l.now_ms         = 0;
  srvrun_pump_sess(&ctx, 0);
  CHECK(wired_sendsess_inflight(&c->resp[0].sess) == 2);
  return pn0;
}

/* RFC 9002 6.1.2 / A.10 / 9002-023: pn0+1 acked at t=8 gives the first
 * sample, 8ms: loss_delay = 9/8 * 8 = 9ms, so pn0 (sent t=0) cannot be
 * declared lost yet and the loss timer is armed for t=9ms. The tick does
 * nothing at t=8; at t=9 it declares pn0 lost, shrinks the window and the
 * pump resends it -- no further ACK needed. */
static void test_srvrun_rec_loss_timer_fires(void) {
  static u8       body[2 * SRVRUN_CHUNK];
  struct lp_fix   f;
  srvrun_conn     c;
  u8              obuf[1024];
  wired_obuf      ob  = {obuf, sizeof obuf, 0};
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, &c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, 8, 0};
  u64             pn0, cwnd, tx;
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  pn0 = srvrec_pump_two(&c);
  srvrec_ack(&c, pn0 + 1, pn0 + 1, 8);
  CHECK(c.pth[0].rtt.smoothed_rtt == 8000);
  CHECK(c.resp[0].sess.requeue_n == 0);
  CHECK(c.pth[0].loss_time_us == 9000);
  CHECK(srvrun_slot_waiting(&c)); /* the poll loop keeps ticking for it */
  cwnd = c.pth[0].cc.cwnd;
  tx   = c.l.path[0].tx_pn;
  srvrun_loss_timer_slot(&ctx, 0);
  CHECK(c.l.path[0].tx_pn == tx && c.pth[0].loss_time_us == 9000);
  ctx.now_ms = 9;
  srvrun_loss_timer_slot(&ctx, 0);
  CHECK(c.pth[0].cc.cwnd < cwnd);
  CHECK(c.l.path[0].tx_pn == tx + 1); /* the lost slice went out again */
  CHECK(c.resp[0].sess.requeue_n == 0);
  CHECK(c.pth[0].loss_time_us == 0);
}

/* RFC 9002 6.2.1 / A.8 (9002-030, 9002-034): the 1-RTT PTO is set only
 * once the handshake is confirmed and never while the loss timer is.
 * Exhaustive over {confirmed, loss timer armed, PTO deadline passed} with
 * an ack-eliciting packet in flight: a probe (pto_count 1) only on the row
 * confirmed, unarmed, due. */
static void test_srvrun_rec_loss_timer_suppresses_pto(void) {
  static const struct {
    int confirmed, armed, pto_due, probed;
  } rows[] = {{0, 0, 0, 0}, {0, 0, 1, 0}, {0, 1, 0, 0}, {0, 1, 1, 0},
              {1, 0, 0, 0}, {1, 0, 1, 1}, {1, 1, 0, 0}, {1, 1, 1, 0}};
  for (usz i = 0; i < sizeof rows / sizeof rows[0]; i++) {
    static u8       body[2 * SRVRUN_CHUNK];
    struct lp_fix   f;
    srvrun_conn     c;
    u8              obuf[1024];
    wired_obuf      ob  = {obuf, sizeof obuf, 0};
    srvrun_cfg      cfg = srvrec_cfg();
    srvrun_state    st  = {0, &c};
    srvrun_step_ctx ctx = {&cfg, 0, &st, 0, 0};
    u64             pn0;
    srvrec_conn(&c, &f, body, sizeof body, &ob);
    pn0 = srvrec_pump_two(&c);
    srvrec_ack(&c, pn0 + 1, pn0 + 1, 8);
    c.pth[0].loss_time_us = rows[i].armed ? 9000 : 0;
    if (!rows[i].confirmed) {
      c.s.phase = WIRED_SERVER_HS_INITIAL;
    }
    ctx.now_ms = rows[i].pto_due ? 10000 : 1;
    srvrun_pto_slot(&ctx, 0);
    CHECK(c.l.path[0].pto_count == rows[i].probed);
  }
}

/* One client 1-RTT PING packet pn stepped through the loop (datagram ECN
 * codepoint ecn); 1 if the step answered it with a packet right away. */
static int srvrec_ping(struct lp_fix* f, u64 pn, u8 ecn) {
  u8         ping[1] = {0x01}, spkt[256], out[1024];
  wired_obuf ob      = {out, sizeof out, 0};
  usz        n       = client_seal_onertt_pn(f, pn, ping, 1, spkt, sizeof spkt);
  f->l.rx_ecn        = ecn; /* counted inside the step once the packet opens */
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(spkt, n), &ob);
  return ob.len != 0;
}

/* RFC 9000 13.2.1: a lone in-order ack-eliciting packet waits out the
 * delay window (the clock never moves here); one after a gap, one below
 * the largest received (reordered) and one in an ECN-CE datagram are each
 * acknowledged at once. */
static void test_srvrun_rec_ack_immediate_on_gap_reorder_ce(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  u8            buf[288];
  lp_confirm(&f, &ob);
  srvrec_ping(&f, 20, 0);
  srvloop_app_ack_append(&f.l, buf, sizeof buf); /* start from nothing owed */
  CHECK(srvrec_ping(&f, 21, 0) == 0);            /* in order: delayed */
  CHECK(f.l.path[0].app_ack_policy.pending == 1);
  srvloop_app_ack_append(&f.l, buf, sizeof buf);
  CHECK(srvrec_ping(&f, 23, 0) == 1); /* pn 22 missing */
  CHECK(f.l.path[0].app_ack_policy.pending == 0);
  CHECK(srvrec_ping(&f, 22, 0) == 1); /* below 23: reordered */
  CHECK(srvrec_ping(&f, 24, 3) == 1); /* ECN-CE */
  CHECK(srvrec_ping(&f, 25, 2) == 0); /* ECT(0), in order: delayed */
}

/* Decode the ACK the loop would send now (marking one owed first: the
 * gapped pings below were each already acknowledged on arrival). */
static void srvrec_peek_ack(wired_srvloop* l, ack_frame* f) {
  u8  buf[300];
  usz n;
  ackpolicy_on_eliciting(&l->path[0].app_ack_policy, 0);
  n = wired_srvloop_ack_peek(l, buf, sizeof buf);
  CHECK(n != 0 && ack_decode(buf, n, f) == n);
}

/* RFC 9000 13.2.3: once the peer acknowledges a packet of ours that carried
 * an ACK with Largest Acknowledged 25, later ACKs stop reporting packets at
 * or below 25: after pn 27 arrives only [27, 27] is left. */
static void test_srvrun_rec_ack_prunes_acked_ranges(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  ack_frame     a;
  u64           ours;
  lp_confirm(&f, &ob);
  srvrec_ping(&f, 21, 0);
  srvrec_ping(&f, 23, 0);
  srvrec_ping(&f, 25, 0);
  {
    u8         pl[300];
    u8         sealed[1500];
    wired_obuf sob = obuf_of(sealed, sizeof sealed);
    usz        al;
    ackpolicy_on_eliciting(&f.l.path[0].app_ack_policy, 0);
    al                        = wired_srvloop_ack_peek(&f.l, pl, sizeof pl);
    wired_srvloop_send_in sin = {
        wired_span_of(f.l.path[0].cli_scid, f.l.path[0].cli_scid_len),
        f.l.path[0].tx_pn++,
        -1,
        wired_span_of(pl, al),
        0,
        0,
        0,
        0};
    ours = sin.pn;
    CHECK(al != 0);
    CHECK(srvloop_send_onertt_rec(&f.l, &f.s, &sin, &sob) == 1);
  }
  {
    u8        pa[32];
    ack_frame peer = {0, 1, {{ours, ours}}, 0, 0, 0, 0};
    usz       n    = ack_encode(pa, sizeof pa, &peer);
    srvloop_collect_acks(&f.l, wired_span_of(pa, n));
  }
  CHECK(f.l.path[0].floor1 == 26);
  srvrec_ping(&f, 27, 0);
  srvrec_peek_ack(&f.l, &a);
  CHECK(a.n_ranges == 1);
  CHECK(a.ranges[0].hi == 27 && a.ranges[0].lo == 27);
}

/* Seal one 1-RTT packet carrying pl through the recorded send path. */
static void srvrec_send_rec(struct lp_fix* f, const u8* pl, usz n) {
  u8                    sealed[1500];
  wired_obuf            sob = obuf_of(sealed, sizeof sealed);
  wired_srvloop_send_in sin = {
      wired_span_of(f->l.path[0].cli_scid, f->l.path[0].cli_scid_len),
      f->l.path[0].tx_pn++,
      -1,
      wired_span_of(pl, n),
      0,
      0,
      0,
      0};
  CHECK(srvloop_send_onertt_rec(&f->l, &f->s, &sin, &sob) == 1);
}

/* RFC 9000 10.1: the idle timer restarts at the first ack-eliciting send
 * since the last receive, whatever the packet carries (here a PING, no
 * STREAM frame); a bare ACK does not, and a later send does not move it. */
static void test_srvrun_rec_idle_restarts_on_any_eliciting(void) {
  struct lp_fix f;
  u8            out[1500];
  wired_obuf    ob   = {out, sizeof out, 0};
  u8            ping = 0x01;
  u8            ack[16];
  ack_frame     a  = {0, 1, {{0, 0}}, 0, 0, 0, 0};
  usz           an = ack_encode(ack, sizeof ack, &a);
  lp_confirm(&f, &ob);
  f.l.ackst.idle_tx_ms = 0;
  f.l.now_ms           = 4000;
  srvrec_send_rec(&f, ack, an);
  CHECK(f.l.ackst.idle_tx_ms == 0);
  f.l.now_ms = 5000;
  srvrec_send_rec(&f, &ping, 1);
  CHECK(f.l.ackst.idle_tx_ms == 5000);
  f.l.now_ms = 6000;
  srvrec_send_rec(&f, &ping, 1);
  CHECK(f.l.ackst.idle_tx_ms == 5000);
}

/* RFC 9000 13.2.4: 33 separate ranges in the receive window (every other
 * pn, 100..164) exceed ACK_MAX_RANGES; the ACK still goes out with the 32
 * newest instead of not at all. */
static void test_srvrun_rec_ack_truncates_ranges(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  ack_frame     a;
  lp_confirm(&f, &ob);
  for (u64 pn = 100; pn <= 164; pn += 2) {
    srvrec_ping(&f, pn, 0);
  }
  srvrec_peek_ack(&f.l, &a);
  CHECK(a.n_ranges == ACK_MAX_RANGES);
  CHECK(a.ranges[0].hi == 164 && a.ranges[31].lo == 102);
}

/* RFC 9000 13.2.1 / 18.2: an ACK owed with no further packet arriving is
 * sent from the poll tick once the delay window passes, and the advertised
 * max_ack_delay covers that window plus the tick. */
static void test_srvrun_rec_tick_flushes_ack(void) {
  struct lp_fix   f;
  srvrun_conn     c;
  u8              obuf[1024];
  wired_obuf      ob  = {obuf, sizeof obuf, 0};
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, &c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, 10, 0};
  u64             tx;
  CHECK(
      STP_DEFAULT_MAX_ACK_DELAY_MS >=
      WIRED_SRVLOOP_MAX_ACK_DELAY_MS + SRVRUN_PTO_MS);
  srvrec_bare(&c, &f, &ob);
  ackpolicy_on_ack_sent(&c.l.path[0].app_ack_policy);
  pnspaces_on_recv(&c.l.path[0].ack_recv, PNS_APP, 40);
  ackpolicy_on_eliciting(&c.l.path[0].app_ack_policy, 0);
  CHECK(srvrun_slot_waiting(&c));
  tx         = c.l.path[0].tx_pn;
  c.l.now_ms = 10;
  srvrun_ack_tick_slot(&ctx, 0);
  CHECK(c.l.path[0].tx_pn == tx && c.l.path[0].app_ack_policy.pending == 1);
  c.l.now_ms = ctx.now_ms = WIRED_SRVLOOP_MAX_ACK_DELAY_MS;
  srvrun_ack_tick_slot(&ctx, 0);
  CHECK(c.l.path[0].tx_pn == tx + 1 && c.l.path[0].app_ack_policy.pending == 0);
}

/* RFC 9002 6.2.1: the Initial/Handshake PTO leaves max_ack_delay out.
 * srtt 10ms, rttvar 5ms: PTO = 10 + max(4*5, 1) = 30ms, not 30 + 25. */
static void test_srvrun_boot_pto_no_max_ack_delay(void) {
  conntable       table[WIRED_CONNTABLE_CAP];
  srvrun_state    st  = {table, sr_test_conns()};
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_step_ctx ctx = {&cfg, 0, &st, 1000 + 29, 0};
  conntable_init(table, WIRED_CONNTABLE_CAP);
  sr_make_boot_conn(&st.conns[0], 1000);
  st.conns[0].pth[0].rtt.smoothed_rtt = 10000;
  st.conns[0].pth[0].rtt.rttvar       = 5000;
  srvrun_test_reset_send_count();
  srvrun_boot_pto_slot(&ctx, 0);
  CHECK(st.conns[0].boot_pto_count == 0);
  ctx.now_ms = 1000 + 30;
  srvrun_boot_pto_slot(&ctx, 0);
  CHECK(srvrun_test_send_count() > 0);
  CHECK(st.conns[0].boot_pto_count == 1);
}

/* RFC 9002 6.2.2 / A.11: discarding the Initial keys resets the boot PTO
 * backoff (pto_count = 0); a step that leaves them alone does not. */
static void test_srvrun_boot_pto_resets_on_initial_discard(void) {
  srvrun_conn   c;
  srvrun_rxmark m;
  sr_make_boot_conn(&c, 0);
  c.boot_pto_count = 3;
  m                = srvrun_rx_mark(&c.l);
  srvrun_boot_on_rx(&c, &m);
  CHECK(c.boot_pto_count == 3); /* hs_rx_seen still 0 */
  c.l.hs_rx_seen = 1;
  m              = srvrun_rx_mark(&c.l);
  srvrun_boot_on_rx(&c, &m);
  CHECK(c.boot_pto_count == 3); /* already discarded before this step */
  m.hs_seen = 0;
  srvrun_boot_on_rx(&c, &m);
  CHECK(c.boot_pto_count == 0);
}

/* RFC 9002 6.2.1: "The PTO backoff factor is reset when an acknowledgment
 * is received" -- a step that newly acknowledged a Handshake packet resets
 * the boot backoff; one that acknowledged nothing new does not, and
 * neither does an ACK of a number never sent (RFC 9002 A.7: only a sent
 * packet is newly acknowledged). */
static void test_srvrun_boot_pto_resets_on_hs_ack(void) {
  srvrun_conn   c;
  srvrun_rxmark m;
  sr_make_boot_conn(&c, 0);
  c.boot_dgram_sent = 2; /* pn 0 and 1 sent */
  c.l.hs_rx_seen    = 1;
  c.l.hs_acked      = 1;
  c.boot_pto_count  = 3;
  m                 = srvrun_rx_mark(&c.l);
  srvrun_boot_on_rx(&c, &m);
  CHECK(c.boot_pto_count == 3);
  c.l.hs_acked |= 1u << 5; /* never sent */
  srvrun_boot_on_rx(&c, &m);
  CHECK(c.boot_pto_count == 3);
  c.l.hs_acked |= 2;
  srvrun_boot_on_rx(&c, &m);
  CHECK(c.boot_pto_count == 0);
}

/* RFC 9000 19.3: srvloop_acked_bits folds every ACK frame of a payload
 * into a bitmask of acknowledged packet numbers below 32. Worked by hand:
 * ranges [3,3] and [0,1] -> bits 0,1,3 = 0xb; [30,40] -> bits 30,31 =
 * 0xc0000000; [40,50] -> 0 (nothing below 32). A PING (0x01) ahead of
 * the ACK is walked past. */
static void test_srvloop_acked_bits(void) {
  ack_frame f = {0};
  u8        pl[64];
  usz       n;
  pl[0]       = 0x01; /* PING, RFC 9000 19.2 */
  f.n_ranges  = 2;
  f.ranges[0] = (ack_range){.hi = 3, .lo = 3};
  f.ranges[1] = (ack_range){.hi = 1, .lo = 0};
  n           = ack_encode(pl + 1, sizeof pl - 1, &f);
  CHECK(n != 0);
  CHECK(srvloop_acked_bits(wired_span_of(pl, 1 + n)) == 0xbu);
  f.n_ranges  = 1;
  f.ranges[0] = (ack_range){.hi = 40, .lo = 30};
  n           = ack_encode(pl, sizeof pl, &f);
  CHECK(srvloop_acked_bits(wired_span_of(pl, n)) == 0xc0000000u);
  f.ranges[0] = (ack_range){.hi = 50, .lo = 40};
  n           = ack_encode(pl, sizeof pl, &f);
  CHECK(srvloop_acked_bits(wired_span_of(pl, n)) == 0);
}

/* A real boot (sr_boot_with_budget: one client Initial served at now 0)
 * that the boot-PTO-per-space tests below drive. */
typedef struct {
  wired_srvboot_id id;
  u8               seed[32], rnd[32], dg[PMTU_MAX];
  conntable        table[WIRED_CONNTABLE_CAP];
  sockaddr         peer;
  srvrun_state     st;
  srvrun_cfg       cfg;
  srvrun_step_ctx  ctx;
  srvrun_conn*     c;
} srvrec_bootfix;

/* Boot f with `budget` antiamp bytes left; each space last sent at ini_ms /
 * hs_ms (RFC 9002 A.8 time_of_last_ack_eliciting_packet). */
static void srvrec_boot(srvrec_bootfix* f, u64 budget, u64 ini_ms, u64 hs_ms) {
  bytes_memset(&f->peer, 0, sizeof f->peer);
  sr_make_id(&f->id, f->seed, f->rnd);
  f->st  = (srvrun_state){f->table, g_srvrun_state.conns};
  f->cfg = sr_antiamp_cfg(&f->id);
  f->ctx = (srvrun_step_ctx){&f->cfg, &f->peer, &f->st, 0, 0};
  f->c   = sr_boot_with_budget(&f->ctx, f->dg, sizeof f->dg, budget);
  CHECK(f->c->up == 1);
  CHECK(wired_server_is_confirmed(&f->c->s) == 0);
  f->c->boot_sent_ms[SRVRUN_BOOT_SP_INI] = ini_ms;
  f->c->boot_sent_ms[SRVRUN_BOOT_SP_HS]  = hs_ms;
}

/* Bytes of the first `max` cached Handshake datagrams whose packet number
 * (= datagram index, srvboot_seal_next) is not in `skip`. */
static u64 srvrec_hs_bytes(const srvrun_conn* c, u32 skip, usz max) {
  u64 sum = 0;
  usz got = 0;
  for (usz i = 0; i < c->boot_dgram_count && got < max; i++) {
    if (!(skip >> i & 1)) {
      sum += c->boot_dgram_len[i];
      got++;
    }
  }
  return sum;
}

/* Client role: one ACK-only packet acknowledging server pn `acked`, sealed
 * toward c's SCID under keys k -- an Initial (byte0 0xc0, padded to the
 * RFC 9000 14.1 1200-byte floor) or a Handshake packet (byte0 0xe0). */
static usz srvrec_client_pkt(
    const srvrun_conn*  c,
    const initial_keys* k,
    u8                  byte0,
    wired_span          pl,
    u8*                 out) {
  aes128 hp;
  aes128_init(&hp, k->hp);
  {
    protect_keys pk = {k, &hp, 0};
    tx_desc      t  = {
        byte0,
        wired_span_of(c->s.sdrv.iscid, c->s.sdrv.iscid_len),
        wired_span_of(g_cli_scid, 6),
        byte0 == 0xc0,
        wired_span_of((const u8*)0, 0),
        1,
        pl,
        0};
    return tx_packet(&pk, &t, wired_mspan_of(out, PMTU_MAX));
  }
}

static usz srvrec_client_ack(
    const srvrun_conn* c, const initial_keys* k, u8 byte0, u64 acked, u8* out) {
  ack_frame f        = {0};
  u8        pl[1170] = {0};
  f.n_ranges         = 1;
  f.ranges[0]        = (ack_range){.hi = acked, .lo = acked};
  CHECK(ack_encode(pl, sizeof pl, &f) != 0);
  return srvrec_client_pkt(
      c, k, byte0, wired_span_of(pl, byte0 == 0xc0 ? sizeof pl : 24), out);
}

/* The client's Initial keys (RFC 9001 5.2: from the original DCID). */
static initial_keys srvrec_client_ini_keys(void) {
  initial_keys ck, sk;
  initpkt_derive_ver(wired_span_of(g_sr_odcid, 8), VERSION_1, &ck, &sk);
  return ck;
}

/* The client's Initial ACK of the server's ServerHello Initial. */
static usz srvrec_client_ini_ack(const srvrun_conn* c, u8* out) {
  initial_keys ck = srvrec_client_ini_keys();
  return srvrec_client_ack(c, &ck, 0xc0, c->ini_next_pn - 1, out);
}

/* A padded client Initial whose one CRYPTO frame carries 8 bytes at Initial
 * stream offset `off`. */
static usz srvrec_client_ini_crypto(const srvrun_conn* c, u64 off, u8* out) {
  static const u8       data[8]  = {1, 0, 0, 4, 3, 3, 0, 0};
  u8                    pl[1170] = {0};
  wired_obuf            ob       = obuf_of(pl, sizeof pl);
  crypto_stream_emit_in ein      = {off, 1024};
  initial_keys          ck       = srvrec_client_ini_keys();
  CHECK(crypto_stream_emit(wired_span_of(data, sizeof data), &ein, &ob));
  return srvrec_client_pkt(c, &ck, 0xc0, wired_span_of(pl, sizeof pl), out);
}

/* The client's Handshake ACK of server Handshake pn `acked`. */
static usz srvrec_client_hs_ack(const srvrun_conn* c, u64 acked, u8* out) {
  const initial_keys* k;
  CHECK(keysched_get(&c->s.sched, KS_CLIENT_HS, &k) == 1);
  return srvrec_client_ack(c, k, 0xe0, acked, out);
}

/* RFC 9002 6.2.1 / A.8: one PTO timer, armed from the EARLIEST of the
 * spaces with ack-eliciting data in flight; on expiry only that space is
 * probed (6.2.4), its own send time restarts and the shared pto_count
 * doubles. Initial sent at 0, Handshake at 50, the boot wait capped at
 * SRVRUN_BOOT_RESEND_CAP_MS: at the cap the Initial alone goes, 50ms later
 * the Handshake alone (at most two datagrams, 6.2.4). */
static void test_srvrun_boot_pto_earliest_space(void) {
  srvrec_bootfix f;
  u64            tx;
  srvrec_boot(&f, 3 * 1220, 0, 50);
  f.c->boot_rx_bytes = 100000; /* the antiamp budget is not under test */
  f.ctx.now_ms       = SRVRUN_BOOT_RESEND_CAP_MS;
  tx                 = f.c->boot_tx_bytes;
  srvrun_boot_pto_slot(&f.ctx, 0);
  CHECK(f.c->boot_tx_bytes - tx == f.c->boot_ini_len);
  CHECK(f.c->boot_sent_ms[SRVRUN_BOOT_SP_INI] == SRVRUN_BOOT_RESEND_CAP_MS);
  CHECK(f.c->boot_sent_ms[SRVRUN_BOOT_SP_HS] == 50);
  CHECK(f.c->boot_pto_count == 1);
  f.ctx.now_ms = 50 + SRVRUN_BOOT_RESEND_CAP_MS;
  tx           = f.c->boot_tx_bytes;
  srvrun_boot_pto_slot(&f.ctx, 0);
  CHECK(f.c->boot_tx_bytes - tx == srvrec_hs_bytes(f.c, 0, 2));
  CHECK(f.c->boot_sent_ms[SRVRUN_BOOT_SP_HS] == 50 + SRVRUN_BOOT_RESEND_CAP_MS);
  CHECK(f.c->boot_pto_count == 2);
}

/* RFC 9002 6.2.4 / RFC 9000 8.1: an Initial-space probe carries the
 * ServerHello Initial and nothing else -- with budget left for the Initial
 * plus one Handshake datagram, no Handshake byte (undecryptable to a client
 * still lacking the ServerHello) rides along. */
static void test_srvrun_boot_pto_initial_probe_no_handshake(void) {
  srvrec_bootfix f;
  u64            tx;
  srvrec_boot(&f, 3 * 1220, 0, 0);
  f.c->boot_tx_bytes =
      3 * f.c->boot_rx_bytes - f.c->boot_ini_len - f.c->boot_dgram_len[0];
  f.ctx.now_ms = SRVRUN_BOOT_RESEND_CAP_MS;
  tx           = f.c->boot_tx_bytes;
  srvrun_boot_pto_slot(&f.ctx, 0); /* a tie goes to Initial (A.8 order) */
  CHECK(f.c->boot_tx_bytes - tx == f.c->boot_ini_len);
}

/* RFC 9002 6.2.1 / A.8: once the client acknowledged the ServerHello
 * Initial, that space has nothing in flight and only the Handshake space
 * arms the timer. A client Initial carrying only that ACK is no
 * retransmission request (RFC 9002 6.2: retransmission is driven by loss
 * detection and the PTO), so it sends nothing by itself. */
static void test_srvrun_boot_pto_handshake_only_after_initial_acked(void) {
  srvrec_bootfix f;
  u8             ack[PMTU_MAX];
  usz            n;
  u64            tx;
  srvrec_boot(&f, 3 * 1220, 0, 0);
  f.c->boot_rx_bytes  = 100000;
  f.c->boot_pto_count = 1;
  n                   = srvrec_client_ini_ack(f.c, ack);
  srvrun_test_reset_send_count();
  srvrun_serve(&f.ctx, wired_mspan_of(ack, n));
  CHECK(f.c->boot_ini_acked == 1);
  CHECK(f.c->boot_pto_count == 0); /* RFC 9002 6.2.1: reset on an ACK */
  CHECK(srvrun_test_send_count() == 0);
  /* RFC 9002 A.7: an ACK of the already acknowledged ServerHello newly
   * acknowledges nothing, so the backoff stays */
  f.c->boot_pto_count = 2;
  srvrun_serve(&f.ctx, wired_mspan_of(ack, srvrec_client_ini_ack(f.c, ack)));
  CHECK(f.c->boot_pto_count == 2);
  f.c->boot_pto_count                  = 0;
  f.c->boot_sent_ms[SRVRUN_BOOT_SP_HS] = 50;
  f.ctx.now_ms                         = SRVRUN_BOOT_RESEND_CAP_MS;
  tx                                   = f.c->boot_tx_bytes;
  srvrun_boot_pto_slot(&f.ctx, 0); /* the Initial would be due: not armed */
  CHECK(f.c->boot_tx_bytes == tx);
  CHECK(f.c->boot_pto_count == 0);
  f.ctx.now_ms = 50 + SRVRUN_BOOT_RESEND_CAP_MS;
  srvrun_boot_pto_slot(&f.ctx, 0);
  CHECK(f.c->boot_tx_bytes - tx == srvrec_hs_bytes(f.c, 0, 2));
  CHECK(f.c->boot_pto_count == 1);
}

/* RFC 9002 6.2.4: a probe may "retransmit unacknowledged data" -- a
 * Handshake packet the client acknowledged is never sent again, neither by
 * the replay its Handshake datagram triggers (srvrun_hs_probe_pending) nor
 * by a later Handshake PTO. This fixture's flight is one Handshake datagram
 * (pn 0); once it is acknowledged (and the Initial keys are gone with the
 * client's Handshake packet) nothing is in flight and nothing is sent -- an
 * interop server re-sent such an acknowledged pn 0 54 times. */
static void test_srvrun_boot_pto_skips_acked_handshake(void) {
  srvrec_bootfix f;
  u8             ack[PMTU_MAX];
  usz            n;
  u64            tx;
  srvrec_boot(&f, 3 * 1220, 0, 0);
  CHECK(f.c->boot_dgram_count >= 1);
  f.c->boot_pto_count = 3;
  n                   = srvrec_client_hs_ack(f.c, 0, ack);
  tx                  = f.c->boot_tx_bytes;
  srvrun_serve(&f.ctx, wired_mspan_of(ack, n));
  CHECK(f.c->l.hs_acked == 1);
  CHECK(f.c->boot_pto_count == 0); /* RFC 9002 6.2.1: reset on an ACK */
  CHECK(f.c->boot_tx_bytes - tx == srvrec_hs_bytes(f.c, 1, 32));
  f.c->boot_sent_ms[SRVRUN_BOOT_SP_HS] = 0;
  f.ctx.now_ms                         = SRVRUN_BOOT_RESEND_CAP_MS;
  tx                                   = f.c->boot_tx_bytes;
  srvrun_boot_pto_slot(&f.ctx, 0);
  CHECK(f.c->boot_tx_bytes - tx == srvrec_hs_bytes(f.c, 1, 2));
  CHECK(f.c->boot_pto_count == (f.c->boot_dgram_count > 1));
}

/* RFC 9000 8.1 / 12.3: once a client Handshake packet validated the
 * address no 3x limit bounds a replay, so a datagram that only LOOKS like a
 * Handshake probe (long header, nothing opens) replays nothing; with the
 * boot PTO not yet due nothing at all goes out. */
static void test_srvrun_boot_unopened_hs_header_no_replay(void) {
  srvrec_bootfix f;
  u8             junk[64];
  usz            n;
  u64            tx;
  srvrec_boot(&f, 3 * 1220, 0, 0);
  f.c->l.hs_rx_seen  = 1;
  f.c->boot_rx_bytes = 100000;
  CHECK(srvrun_boot_hs_armed(f.c) == 1);
  n  = sr_append_handshake_pkt(junk, 0, f.c->scid, f.id.scid_len);
  tx = f.c->boot_tx_bytes;
  for (int i = 0; i < 5; i++) {
    srvrun_serve(&f.ctx, wired_mspan_of(junk, n));
  }
  CHECK(f.c->boot_tx_bytes == tx);
  CHECK(f.c->up == 1);
}

/* RFC 9002 6.2.1: only an ack-eliciting client Handshake packet is a probe.
 * An ACK-only one is answered by nothing -- answering it drew a probe ->
 * ACK -> replay cycle each RTT on paths slower than the replay window. */
static void test_srvrun_boot_hs_ack_only_no_replay(void) {
  srvrec_bootfix f;
  u8             ack[PMTU_MAX];
  usz            n;
  u64            tx;
  srvrec_boot(&f, 3 * 1220, 0, 0);
  f.c->boot_rx_bytes  = 100000;
  f.c->peer_at_onertt = 1; /* keep the Handshake space armed after the ACK */
  f.ctx.now_ms        = SRVRUN_BOOT_RESEND_CAP_MS;
  n                   = srvrec_client_hs_ack(f.c, 0, ack);
  tx                  = f.c->boot_tx_bytes;
  srvrun_serve(&f.ctx, wired_mspan_of(ack, n));
  CHECK(f.c->l.hs_acked == 1);
  CHECK(srvrun_boot_hs_armed(f.c) == 1);
  CHECK(f.c->boot_tx_bytes == tx);
}

/* RFC 9002 6.2.1: a replay triggered by a processed client Handshake probe
 * counts toward SRVRUN_BOOT_PTO_MAX like a PTO probe; with the budget
 * spent a probe replays nothing, and the next boot PTO ends the
 * Handshake-proven boot -- a client that keeps probing without ever
 * acknowledging cannot hold the slot or keep the flight coming. */
static void test_srvrun_boot_probe_budget_ends_exempt_boot(void) {
  srvrec_bootfix f;
  u8             hs[PMTU_MAX];
  usz            n;
  u64            tx;
  srvrec_boot(&f, 3 * 1220, 0, 0);
  f.c->boot_rx_bytes = 100000;
  n                  = sr_client_hs_ping(f.c, 0, hs);
  srvrun_serve(&f.ctx, wired_mspan_of(hs, n));
  CHECK(f.c->l.hs_rx_seen == 1);
  f.c->boot_pto_count = SRVRUN_BOOT_PTO_MAX - 1;
  f.ctx.now_ms        = SRVRUN_BOOT_RESEND_CAP_MS;
  tx                  = f.c->boot_tx_bytes;
  n                   = sr_client_hs_ping(f.c, 1, hs);
  srvrun_serve(&f.ctx, wired_mspan_of(hs, n));
  CHECK(f.c->boot_tx_bytes - tx >= f.c->boot_dgram_len[0]); /* replayed */
  CHECK(f.c->boot_pto_count == SRVRUN_BOOT_PTO_MAX);
  f.ctx.now_ms = 2 * SRVRUN_BOOT_RESEND_CAP_MS;
  tx           = f.c->boot_tx_bytes;
  n            = sr_client_hs_ping(f.c, 2, hs);
  srvrun_serve(&f.ctx, wired_mspan_of(hs, n));
  CHECK(f.c->boot_tx_bytes - tx < f.c->boot_dgram_len[0]); /* ACK at most */
  CHECK(f.c->up == 1);
  f.ctx.now_ms = 3 * SRVRUN_BOOT_RESEND_CAP_MS;
  srvrun_boot_pto_slot(&f.ctx, 0);
  CHECK(srvrun_slot_busy(f.c) == 0);
}

/* RFC 9002 6.2.4: the answer to a client probe is a probe -- at most
 * SRVRUN_BOOT_PROBE_DGRAMS datagrams of the flight, and one answer per
 * SRVRUN_BOOT_RESEND_CAP_MS window however many opened probes arrive. */
static void test_srvrun_boot_probe_burst_one_answer(void) {
  srvrec_bootfix f;
  u8             hs[PMTU_MAX];
  usz            n, sends;
  srvrec_boot(&f, 3 * 1220, 0, 0);
  f.c->boot_rx_bytes = 100000;
  f.ctx.now_ms       = SRVRUN_BOOT_RESEND_CAP_MS;
  srvrun_test_reset_send_count();
  for (u64 pn = 0; pn < 6; pn++) {
    n = sr_client_hs_ping(f.c, pn, hs);
    srvrun_serve(&f.ctx, wired_mspan_of(hs, n));
  }
  sends = srvrun_test_send_count();
  CHECK(sends >= 1); /* the first probe was answered */
  CHECK(sends <= SRVRUN_BOOT_PROBE_DGRAMS);
  CHECK(f.c->boot_pto_count == 1);
}

/* RFC 9000 8.1: a probe never exceeds the anti-amplification budget. With
 * 181 bytes left the ServerHello Initial (>= 1200) cannot go and the
 * Initial PTO sends nothing (no probe spent); a Handshake PTO sends only
 * the small Handshake PING that fits. */
static void test_srvrun_boot_pto_within_antiamp(void) {
  srvrec_bootfix f;
  u64            tx;
  srvrec_boot(&f, 181, 0, 0);
  f.ctx.now_ms = SRVRUN_BOOT_RESEND_CAP_MS;
  tx           = f.c->boot_tx_bytes;
  srvrun_boot_pto_slot(&f.ctx, 0);
  CHECK(f.c->boot_tx_bytes == tx);
  CHECK(f.c->boot_pto_count == 0);
  f.c->boot_sent_ms[SRVRUN_BOOT_SP_INI] = 50;
  srvrun_boot_pto_slot(&f.ctx, 0);
  CHECK(f.c->boot_tx_bytes > tx);
  CHECK(f.c->boot_tx_bytes <= 3 * f.c->boot_rx_bytes);
  CHECK(f.c->boot_pto_count == 1);
}

/* A 4-datagram Handshake flight whose first `sent` went out, the Initial
 * already acknowledged, Handshake last sent at 0, `rx` client bytes
 * received. Distinct lengths 1000..1003 make a boot_tx_bytes delta name the
 * datagrams that went (content is irrelevant: cfg->fd -1 only counts). The
 * real fixture's flight is a single datagram, too few for these cases. */
static void srvrec_hs_flight(srvrun_conn* c, usz sent, u64 rx) {
  sr_antiamp_seed_flight(c);
  for (usz i = 0; i < 4; i++) {
    c->boot_dgram_len[i] = 1000 + i;
    c->boot_tx_bytes += i < sent ? 1000 + i : 0;
  }
  c->up              = 1;
  c->boot_ini_len    = 100;
  c->boot_ini_acked  = 1;
  c->boot_dgram_sent = sent;
  c->boot_rx_bytes   = rx;
  rtt_init(&c->pth[0].rtt);
}

/* RFC 9002 6.2.4: "An endpoint SHOULD include new data in packets that are
 * sent on PTO expiration" -- with datagram 3 still held by the antiamp gate
 * and budget for it now, the Handshake PTO sends that held tail, not
 * datagrams 0 and 1 the client may already have. */
static void test_srvrun_boot_pto_prefers_held_tail(void) {
  conntable       table[WIRED_CONNTABLE_CAP];
  srvrun_state    st  = {table, sr_test_conns()};
  srvrun_cfg      cfg = sr_boot_pto_cfg();
  srvrun_step_ctx ctx = {&cfg, 0, &st, SRVRUN_BOOT_RESEND_CAP_MS, 0};
  srvrun_conn*    c   = &st.conns[0];
  u64             tx;
  conntable_init(table, WIRED_CONNTABLE_CAP);
  srvrec_hs_flight(c, 3, 2 * 1280); /* budget 7680, 3003 spent */
  tx = c->boot_tx_bytes;
  srvrun_boot_pto_slot(&ctx, 0);
  CHECK(c->boot_tx_bytes - tx == 1003);
  CHECK(c->boot_dgram_sent == 4);
  CHECK(c->boot_pto_count == 1);
}

/* RFC 9002 6.2.4: the probe retransmits unacknowledged data only -- with
 * packets 0 and 2 acknowledged, a Handshake PTO re-sends 1 and 3. */
static void test_srvrun_boot_pto_skips_partially_acked(void) {
  conntable       table[WIRED_CONNTABLE_CAP];
  srvrun_state    st  = {table, sr_test_conns()};
  srvrun_cfg      cfg = sr_boot_pto_cfg();
  srvrun_step_ctx ctx = {&cfg, 0, &st, SRVRUN_BOOT_RESEND_CAP_MS, 0};
  srvrun_conn*    c   = &st.conns[0];
  u64             tx;
  conntable_init(table, WIRED_CONNTABLE_CAP);
  srvrec_hs_flight(c, 4, 100000);
  c->l.hs_acked = 0x5;
  tx            = c->boot_tx_bytes;
  srvrun_boot_pto_slot(&ctx, 0);
  CHECK(c->boot_tx_bytes - tx == 1001 + 1003);
  c->l.hs_acked |= 0x2;
  ctx.now_ms = 2 * SRVRUN_BOOT_RESEND_CAP_MS;
  tx         = c->boot_tx_bytes;
  srvrun_boot_pto_slot(&ctx, 0);
  CHECK(c->boot_tx_bytes - tx == 1003);
}

/* RFC 9000 8.1: the bytes of an ACK-only client Initial raise the budget
 * like any other datagram, so a Handshake datagram the gate held back goes
 * out on that receipt (srvrun_boot_release_pending), not at the next PTO. */
static void test_srvrun_boot_ack_only_initial_releases_tail(void) {
  srvrec_bootfix f;
  u8             ack[PMTU_MAX];
  usz            n;
  srvrec_boot(&f, 3 * 1220, 0, 0);
  f.c->boot_dgram_sent = 0; /* the Handshake datagram is held back */
  f.c->boot_tx_bytes   = 3 * f.c->boot_rx_bytes - 100;
  n                    = srvrec_client_ini_ack(f.c, ack);
  srvrun_test_reset_send_count();
  srvrun_serve(&f.ctx, wired_mspan_of(ack, n));
  CHECK(f.c->boot_ini_acked == 1);
  CHECK(f.c->boot_dgram_sent == 1);
  CHECK(srvrun_test_send_count() == 1);
}

/* A client packet under k (byte0 as srvrec_client_pkt) carrying one
 * CONNECTION_CLOSE (is_app: 0x1d, else 0x1c), led by a PING when ping is
 * set (an ack-eliciting close), PADDING after it. */
static usz srvrec_client_close(
    const srvrun_conn*  c,
    const initial_keys* k,
    u8                  byte0,
    u8                  is_app,
    u8                  ping,
    u8*                 out) {
  conn_close_frame cc       = {is_app, 0x0a, 0, 0, 0};
  u8               pl[1170] = {0};
  pl[0]                     = ping; /* 0x01 PING, or 0x00 PADDING */
  CHECK(frame_put_conn_close(pl + 1, sizeof pl - 1, &cc) != 0);
  return srvrec_client_pkt(
      c, k, byte0, wired_span_of(pl, byte0 == 0xc0 ? sizeof pl : 24), out);
}

/* RFC 9000 10.2.2: a CONNECTION_CLOSE on a boot slot (flight out, not
 * confirmed) enters draining -- the held tail an ACK-only Initial would
 * release stays unsent, the slot is freed, no boot PTO fires after and a
 * delayed copy to the same scid draws nothing (the ghost absorbs it). */
static void srvrec_boot_close_case(u8 byte0, u8 is_app, u8 ping) {
  srvrec_bootfix      f;
  u8                  dg[PMTU_MAX], late[PMTU_MAX];
  usz                 n, ln;
  initial_keys        ck = srvrec_client_ini_keys();
  const initial_keys* k  = &ck;
  srvrec_boot(&f, 3 * 1220, 0, 0);
  f.c->boot_dgram_sent = 0;
  f.c->boot_tx_bytes   = 3 * f.c->boot_rx_bytes - 100;
  if (byte0 == 0xe0) {
    CHECK(keysched_get(&f.c->s.sched, KS_CLIENT_HS, &k) == 1);
  }
  n  = srvrec_client_close(f.c, k, byte0, is_app, ping, dg);
  ln = srvrec_client_close(f.c, k, byte0, is_app, ping, late);
  srvrun_test_reset_send_count();
  srvrun_serve(&f.ctx, wired_mspan_of(dg, n));
  CHECK(srvrun_test_send_count() == 0);
  CHECK(srvrun_slot_busy(f.c) == 0);
  f.ctx.now_ms = SRVRUN_BOOT_RESEND_CAP_MS;
  srvrun_boot_pto_slot(&f.ctx, 0);
  srvrun_serve(&f.ctx, wired_mspan_of(late, ln));
  CHECK(srvrun_test_send_count() == 0);
}

static void test_srvrun_boot_peer_close_drains(void) {
  srvrec_boot_close_case(0xc0, 0, 0);
  srvrec_boot_close_case(0xc0, 1, 0);
  srvrec_boot_close_case(0xc0, 0, 0x01); /* CLOSE + PING: ack-eliciting */
  /* characterisation: a Handshake close already took the step path
   * (srvrun_step_and_reap) before the boot Initial fix */
  srvrec_boot_close_case(0xe0, 0, 0);
}

/* RFC 9001 4.1.3: a client Initial reaching a slot whose Handshake keys are
 * installed, with CRYPTO past the ClientHello, closes the connection with
 * PROTOCOL_VIOLATION; RFC 9000 13.3: one inside the ClientHello is a
 * retransmission and is answered with the flight, not closed. */
static void test_srvrun_late_initial_crypto_past_ch_closes(void) {
  srvrec_bootfix f;
  u8             dg[PMTU_MAX];
  int            is_app = -1;
  srvrec_boot(&f, 3 * 1220, 0, 0);
  f.c->boot_rx_bytes = 100000;
  srvrun_test_reset_send_count();
  srvrun_serve(
      &f.ctx, wired_mspan_of(dg, srvrec_client_ini_crypto(f.c, 0, dg)));
  CHECK(f.c->closing == 0);
  CHECK(srvrun_test_send_count() != 0);
  srvrun_serve(
      &f.ctx,
      wired_mspan_of(dg, srvrec_client_ini_crypto(f.c, f.c->s.ini_rx_end, dg)));
  CHECK(sr_close_code(f.c, &is_app) == ERR_PROTOCOL_VIOLATION);
  CHECK(is_app == 0);
  /* RFC 9000 10.2.1: the close was lost and the client sends an Initial
   * again -- it is not processed (its ACK is not taken) and the
   * CONNECTION_CLOSE answers it */
  srvrun_test_reset_send_count();
  srvrun_serve(&f.ctx, wired_mspan_of(dg, srvrec_client_ini_ack(f.c, dg)));
  CHECK(f.c->boot_ini_acked == 0);
  CHECK(srvrun_test_send_count() != 0);
}

/* One srvrun_pto_slot tick of c at now_ms. */
static void srvrec_pto_tick(srvrun_conn* c, u64 now_ms) {
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, now_ms, 0};
  srvrun_pto_slot(&ctx, 0);
}

/* RFC 9002 6.2.1 / A.8 (9002-031): the 1-RTT PTO runs from the LAST
 * ack-eliciting send. Two MAX_DATA packets at t=0 and t=D-1 (D the PTO):
 * not due at D, due at 2D-1. */
static void test_srvrun_pto_restarts_on_send(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u64           d;
  srvrec_bare(&c, &f, &ob);
  d = srvrun_pto_deadline_ms(&c, 0, 0);
  (void)srvrec_ctrl(&c, 0);
  (void)srvrec_ctrl(&c, d - 1);
  srvrec_pto_tick(&c, d);
  CHECK(c.l.path[0].pto_count == 0);
  srvrec_pto_tick(&c, 2 * d - 2);
  CHECK(c.l.path[0].pto_count == 0);
  srvrec_pto_tick(&c, 2 * d - 1);
  CHECK(c.l.path[0].pto_count == 1);
}

/* RFC 9002 A.7: a newly acknowledged packet resets pto_count (a server
 * always completed address validation); a duplicate ACK does not. */
static void test_srvrun_pto_count_resets_on_ack(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u64           pn;
  srvrec_bare(&c, &f, &ob);
  pn = srvrec_ctrl(&c, 0);
  srvrec_pto_tick(&c, srvrun_pto_deadline_ms(&c, 0, 0));
  CHECK(c.l.path[0].pto_count == 1);
  srvrec_ack(&c, pn + 1, pn + 1, 2000); /* the PING probe */
  CHECK(c.l.path[0].pto_count == 0);
  c.l.path[0].pto_count = 2;
  srvrec_ack(&c, pn + 1, pn + 1, 2001); /* duplicate: nothing new */
  CHECK(c.l.path[0].pto_count == 2);
}

/* RFC 9002 6.2.4 (9002-069) / 7.5: with the window full, a PTO probe
 * carries NEW data past cwnd (two packets), and the slice already in flight
 * is neither requeued nor taken out of flight (6.2, 9002-024). */
static void test_srvrun_pto_probe_sends_new_data(void) {
  static u8     body[4 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob  = {obuf, sizeof obuf, 0};
  srvrun_cfg    cfg = srvrec_cfg();
  srvrun_state  st  = {0, &c};
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  c.resp[0].stream_credit = sizeof body;
  c.pth[0].cc.cwnd        = srvrun_pkt_max(&c); /* room for one packet */
  {
    srvrun_step_ctx ctx = {&cfg, 0, &st, 0, 0};
    c.l.now_ms          = 0;
    srvrun_pump_sess(&ctx, 0);
  }
  CHECK(c.resp[0].sess.q.cur == SRVRUN_CHUNK);
  srvrec_pto_tick(&c, srvrun_pto_deadline_ms(&c, 0, 0));
  CHECK(c.l.path[0].pto_count == 1);
  CHECK(c.resp[0].sess.q.cur == 3 * SRVRUN_CHUNK); /* two new slices */
  CHECK(c.resp[0].sess.requeue_n == 0);
  CHECK(wired_sendsess_inflight(&c.resp[0].sess) == 3);
  CHECK(c.l.path[0].probe_n == 0); /* the cwnd waiver ends with the probe */
}

/* RFC 9002 6.2.4 with no new data: copies of the oldest slices go, the
 * originals stay in flight (9002-024). */
static void test_srvrun_pto_probe_retransmits_when_no_new_data(void) {
  static u8     body[2 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  (void)srvrec_pump_two(&c);
  c.pth[0].cc.cwnd = 1;
  srvrec_pto_tick(&c, srvrun_pto_deadline_ms(&c, 0, 0));
  CHECK(c.l.path[0].pto_count == 1);
  CHECK(c.resp[0].sess.requeue_n == 0);                 /* both resent */
  CHECK(wired_sendsess_inflight(&c.resp[0].sess) == 4); /* + originals */
}

/* RFC 9000 13.2.1: an ACK still pending for the connection rides the
 * DATAGRAM's packet (the packet is longer by the ACK frame and the pending
 * count is consumed); with nothing pending the DATAGRAM goes out bare, and
 * an ACK that would not fit beside a full-size DATAGRAM stays pending. */
static void test_srvrun_datagram_carries_pending_ack(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024], dg[1500] = {0};
  wired_obuf    ob  = {obuf, sizeof obuf, 0};
  wired_obuf    dob = obuf_of(dg, sizeof dg);
  srvrun_cfg    cfg = srvrec_cfg();
  usz           bare, room;
  srvrec_bare(&c, &f, &ob);
  c.l.now_ms = 0;
  CHECK(srvrun_send_datagram_now(&cfg, &c, wired_span_of(dg, 10), &dob));
  bare = dob.len;
  pnspaces_on_recv(&c.l.path[0].ack_recv, PNS_APP, 0);
  c.l.path[0].app_ack_policy.pending = 1; /* not yet due on its own */
  dob                                = obuf_of(dg, sizeof dg);
  srvrun_test_reset_send_count();
  CHECK(srvrun_send_datagram_now(&cfg, &c, wired_span_of(dg, 10), &dob));
  CHECK(srvrun_test_send_count() == 1); /* one packet for both */
  CHECK(dob.len > bare);
  CHECK(c.l.path[0].app_ack_policy.pending == 0);
  /* a DATAGRAM that fills the packet leaves no room: the ACK stays */
  room                               = srvrun_dg_room(&c, 1400);
  c.l.path[0].app_ack_policy.pending = 1;
  dob                                = obuf_of(dg, sizeof dg);
  srvrun_send_datagram_now(&cfg, &c, wired_span_of(dg, room - 9), &dob);
  CHECK(c.l.path[0].app_ack_policy.pending == 1);
}

/* A pending App-space ACK of 21 ranges (every other pn 0..40). */
static void srvrec_ack_pending_ranges(srvrun_conn* c) {
  for (u64 pn = 0; pn <= 40; pn += 2) {
    pnspaces_on_recv(&c->l.path[0].ack_recv, PNS_APP, pn);
  }
  c->l.path[0].app_ack_policy.pending = 1;
}

/* RFC 9002 7 / RFC 9221 5.4: the ACK a DATAGRAM's packet carries counts
 * against cwnd too. A window with room for the bare 10-byte DATAGRAM's
 * packet only: the packet that leaves, if any, fits it. A wide window
 * proves the ACK did ride (the packet outgrows the narrow one). */
static void test_srvrun_dg_piggyback_within_cwnd(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024], dg[1500] = {0};
  wired_obuf    ob  = {obuf, sizeof obuf, 0};
  wired_obuf    dob = obuf_of(dg, sizeof dg);
  srvrun_cfg    cfg = srvrec_cfg();
  u64           w   = PMTU_OVERHEAD + 1 + 1 + 10; /* header, tag, frame */
  int           sent;
  srvrec_bare(&c, &f, &ob);
  c.l.now_ms = 0;
  srvrec_ack_pending_ranges(&c);
  c.pth[0].cc.cwnd = w;
  sent = srvrun_send_datagram_now(&cfg, &c, wired_span_of(dg, 10), &dob);
  CHECK(sent);
  CHECK(dob.len <= w);
  CHECK(c.l.path[0].app_ack_policy.pending == 1); /* the ACK waits */
  CHECK(srvrun_bytes_in_flight(&c, 0) <= w);
  srvrec_bare(&c, &f, &ob);
  srvrec_ack_pending_ranges(&c);
  dob = obuf_of(dg, sizeof dg);
  CHECK(srvrun_send_datagram_now(&cfg, &c, wired_span_of(dg, 10), &dob));
  CHECK(c.l.path[0].app_ack_policy.pending == 0);
  CHECK(dob.len > w);
}

/* RFC 9221 5.2 (9221-028) / RFC 9002 6.2.4: an unacknowledged DATAGRAM-only
 * packet arms the PTO (the poll tick stays on for it), and with no stream
 * data to send the probe is a single PING. */
static void test_srvrun_pto_pings_datagram_only(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024], dg[1500] = {0};
  wired_obuf    ob  = {obuf, sizeof obuf, 0};
  wired_obuf    dob = obuf_of(dg, sizeof dg);
  srvrun_cfg    cfg = srvrec_cfg();
  u64           tx;
  srvrec_bare(&c, &f, &ob);
  c.l.now_ms = 0;
  CHECK(srvrun_send_datagram_now(&cfg, &c, wired_span_of(dg, 10), &dob));
  CHECK(srvrun_slot_waiting(&c));
  tx = c.l.path[0].tx_pn;
  srvrun_test_reset_send_count();
  srvrec_pto_tick(&c, srvrun_pto_deadline_ms(&c, 0, 0) - 1);
  CHECK(c.l.path[0].pto_count == 0 && c.l.path[0].tx_pn == tx);
  srvrec_pto_tick(&c, srvrun_pto_deadline_ms(&c, 0, 0));
  CHECK(c.l.path[0].pto_count == 1);
  CHECK(c.l.path[0].tx_pn == tx + 1); /* one PING packet */
  CHECK(srvrun_test_send_count() == 1);
  CHECK(c.l.path[0].last_elicit_ms == srvrun_pto_deadline_ms(&c, 0, 0));
}

/* RFC 9221 5.4 (9221-026/027): a DATAGRAM is congestion controlled -- with
 * the window full nothing is sent (the caller delays or drops it); with
 * room it goes and its packet counts in bytes in flight. */
static void test_srvrun_dg_blocked_by_cwnd(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024], dg[1500] = {0};
  wired_obuf    ob  = {obuf, sizeof obuf, 0};
  wired_obuf    dob = obuf_of(dg, sizeof dg);
  srvrun_cfg    cfg = srvrec_cfg();
  u64           tx;
  srvrec_bare(&c, &f, &ob);
  tx               = c.l.path[0].tx_pn;
  c.pth[0].cc.cwnd = 10; /* below the 13-byte frame (type, length, 10 bytes) */
  CHECK(srvrun_send_datagram_now(&cfg, &c, wired_span_of(dg, 10), &dob) == 0);
  CHECK(c.l.path[0].tx_pn == tx);
  CHECK(srvrun_bytes_in_flight(&c, 0) == 0);
  c.pth[0].cc.cwnd = 1u << 20;
  CHECK(srvrun_send_datagram_now(&cfg, &c, wired_span_of(dg, 10), &dob) == 1);
  CHECK(c.l.path[0].tx_pn == tx + 1);
  CHECK(srvrun_bytes_in_flight(&c, 0) == dob.len); /* the whole packet */
}

/* One 1000-byte DATAGRAM-only packet sent at t; the bytes in flight it
 * adds (RFC 9002 A.1 sent_bytes). */
static u64 srvrec_dg(srvrun_conn* c, u64 t) {
  u8         dg[1500] = {0};
  wired_obuf dob      = obuf_of(dg, sizeof dg);
  srvrun_cfg cfg      = srvrec_cfg();
  u64        before   = srvrun_bytes_in_flight(c, 0);
  c->l.now_ms         = t;
  CHECK(srvrun_send_datagram_now(&cfg, c, wired_span_of(dg, 1000), &dob));
  return srvrun_bytes_in_flight(c, 0) - before;
}

/* A bare NewReno connection, not application limited. */
static void srvrec_reno(srvrun_conn* c, struct lp_fix* f) {
  u8         obuf[1024];
  wired_obuf ob = {obuf, sizeof obuf, 0};
  srvrec_bare(c, f, &ob);
  c->pth[0].cc.algo        = CC_ALGO_NEWRENO;
  c->pth[0].cc.app_limited = 0;
}

/* Four DATAGRAM-only packets sent at 0 under NewReno; their bytes. */
static u64 srvrec_dg_window(srvrun_conn* c, struct lp_fix* f) {
  u64 w = 0;
  srvrec_reno(c, f);
  for (int i = 0; i < 4; i++) {
    w += srvrec_dg(c, 0);
  }
  return w;
}

/* RFC 9002 7.3.1 / B.5 OnPacketsAcked: every acknowledged in-flight packet
 * grows cwnd by its sent_bytes, stream data or not. Slow start: a window of
 * four DATAGRAM-only packets acknowledged grows cwnd by their bytes, as
 * the same bytes of STREAM packets do (test_srvrun_cc_no_growth_app_limited);
 * congestion avoidance (cwnd = ssthresh = that window): by one max datagram
 * size, as test_srvrun_rfc9002_ca_one_datagram_per_window. */
static void test_srvrun_cc_grows_on_datagram_ack(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u64           w    = srvrec_dg_window(&c, &f);
  u64           cwnd = c.pth[0].cc.cwnd;
  CHECK(w > 4000);
  srvrec_ack(&c, 0, c.l.path[0].tx_pn - 1, 10);
  CHECK(c.pth[0].cc.cwnd == cwnd + w);
  w                    = srvrec_dg_window(&c, &f);
  c.pth[0].cc.cwnd     = w;
  c.pth[0].cc.ssthresh = w;
  srvrec_ack(&c, 0, c.l.path[0].tx_pn - 1, 10);
  CHECK(c.pth[0].cc.cwnd == w + MAX_DATAGRAM);
}

/* RFC 9002 B.5: a packet grows cwnd once -- two ranges of one step covering
 * it count it once, and an ACK of it in a later step grows nothing. */
static void test_srvrun_cc_ack_counts_once(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u64           w    = srvrec_dg_window(&c, &f);
  u64           cwnd = c.pth[0].cc.cwnd;
  const u64 r[2][2]  = {{0, c.l.path[0].tx_pn - 1}, {0, c.l.path[0].tx_pn - 1}};
  srvrec_ack_n(&c, r, 2, 0, 10);
  CHECK(c.pth[0].cc.cwnd == cwnd + w);
  srvrec_ack(&c, 0, c.l.path[0].tx_pn - 1, 20);
  CHECK(c.pth[0].cc.cwnd == cwnd + w);
}

/* RFC 9000 9.4: DATAGRAM packets sent before cc was reset for a new path
 * (below mig.cc_from_pn) do not grow the new path's cwnd. */
static void test_srvrun_cc_skips_old_path(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u64           cwnd;
  (void)srvrec_dg_window(&c, &f);
  c.pth[0].mig.cc_from_pn = c.l.path[0].tx_pn;
  cwnd                    = c.pth[0].cc.cwnd;
  srvrec_ack(&c, 0, c.l.path[0].tx_pn - 1, 10);
  CHECK(c.pth[0].cc.cwnd == cwnd);
}

/* RFC 9002 B.5: an acked packet sent before the recovery period began
 * (InCongestionRecovery(time_sent)) is skipped; one sent after it ends the
 * period and grows cwnd by its own bytes only. */
static void test_srvrun_cc_skips_pre_recovery(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u64           cwnd, b;
  srvrec_reno(&c, &f);
  (void)srvrec_dg(&c, 0);
  c.pth[0].cc.in_recovery    = 1;
  c.pth[0].cc.recovery_start = 5;
  b                          = srvrec_dg(&c, 10);
  cwnd                       = c.pth[0].cc.cwnd;
  srvrec_ack(&c, 0, c.l.path[0].tx_pn - 1, 20);
  CHECK(c.pth[0].cc.in_recovery == 0);
  CHECK(c.pth[0].cc.cwnd == cwnd + b);
}

/* One pump pass of c at now_ms. */
static void srvrec_pump(srvrun_conn* c, u64 now_ms) {
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, now_ms, 0};
  c->l.now_ms         = now_ms;
  srvrun_pump_sess(&ctx, 0);
}

/* RFC 9002 7.8 (9002-067): a pass that sent everything with the window
 * still open leaves it underutilized, and the ACK does not grow cwnd; a
 * pass the window cut short is not, and the ACK does. */
static void test_srvrun_cc_no_growth_app_limited(void) {
  static u8     body[4 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u64           w, pn, pkt;
  srvrec_conn(&c, &f, body, SRVRUN_CHUNK, &ob);
  pn = c.l.path[0].tx_pn;
  srvrec_pump(&c, 0);
  CHECK(c.pth[0].cc.app_limited == 1);
  w = c.pth[0].cc.cwnd;
  srvrec_ack(&c, pn, pn, 10);
  CHECK(c.pth[0].cc.cwnd == w);
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  c.resp[0].stream_credit = sizeof body;
  c.pth[0].cc.cwnd        = 2 * srvrun_pkt_max(&c); /* two packets */
  pn                      = c.l.path[0].tx_pn;
  srvrec_pump(&c, 0);
  CHECK(wired_sendsess_inflight(&c.resp[0].sess) == 2);
  CHECK(c.pth[0].cc.app_limited == 0);
  w   = c.pth[0].cc.cwnd;
  pkt = c.l.path[0].sent.pkts[sentmeta_find(&c.l.path[0].sent, pn)].sent_bytes;
  srvrec_ack(&c, pn, pn, 10);
  CHECK(pkt > SRVRUN_CHUNK);
  /* slow start: + the whole real-path STREAM packet, exactly once */
  CHECK(c.pth[0].cc.cwnd == w + pkt);
}

/* RFC 9438 4.2: the send pass keeps the time it left the window open off
 * CUBIC's clock -- 15 s after the loss the first full pass starts at t = 0,
 * and the ACK 50 ms later leaves cwnd under the window before the loss. */
static void test_srvrun_cc_limited_time_off_cubic_clock(void) {
  static u8     body[4 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u64           w, pn;
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  c.resp[0].stream_credit = SRVRUN_CHUNK; /* one slice, window left open */
  cc_init_algo(&c.pth[0].cc, CC_ALGO_CUBIC);
  w = c.pth[0].cc.cwnd = 4 * srvrun_pkt_max(&c);
  cc_on_loss(&c.pth[0].cc, 500, 1000);
  cc_on_ack(&c.pth[0].cc, 0, 1001, 1000); /* recovery ends, the clock starts */
  srvrec_pump(&c, 1000);
  CHECK(c.pth[0].cc.app_limited == 1);
  c.resp[0].stream_credit = sizeof body;
  pn                      = c.l.path[0].tx_pn;
  srvrec_pump(&c, 16000);
  CHECK(c.pth[0].cc.app_limited == 0 && c.pth[0].cc.epoch_ms == 16000);
  srvrec_ack(&c, pn, pn, 16050);
  CHECK(c.pth[0].cc.in_recovery == 0 && c.pth[0].cc.cwnd <= w);
  CHECK(
      c.pth[0].srtt_ms &&
      c.pth[0].cc.srtt_ms == c.pth[0].srtt_ms); /* 4.2 reads the RTT */
}

/* RFC 9000 9.4: a move to a new path while limited starts the controller
 * afresh; none of the old path's limited time reaches the new one. */
static void test_srvrun_cc_path_restart_while_limited(void) {
  srvrun_cfg  cfg = srvrec_cfg();
  srvrun_conn c   = {0};
  pathsel_key k   = {0};
  cc_init_algo(&c.pth[0].cc, CC_ALGO_CUBIC);
  cc_on_loss(&c.pth[0].cc, 500, 1000);
  cc_note_limited(&c.pth[0].cc, 1, 1000);
  k.peer.addr[0] = 1;
  srvrun_path_cc_restart(&cfg, &c, &k);
  CHECK(!c.pth[0].cc.app_limited);
  cc_note_limited(&c.pth[0].cc, 0, 50000);
  CHECK(c.pth[0].cc.epoch_ms == 0);
  cc_on_ack(&c.pth[0].cc, 1200, 50000, 50100);
  CHECK(c.pth[0].cc.cwnd == CC_INIT_WINDOW + 1200);
}

/* Fill c's sent-packet record with SENTMETA_CAP entries no ACK covers and
 * nothing counts, so the packets sent next go unrecorded. */
static void srvrec_record_full(srvrun_conn* c) {
  for (u64 i = 0; i < SENTMETA_CAP; i++) {
    CHECK(sentmeta_on_sent(
        &c->l.path[0].sent,
        &(sentmeta_out){1000000 + i, 0, 0, 0, 0, 0, {0}, 0}));
  }
}

/* Two STREAM packets of resp[0] pumped at 0 with the record full, so
 * neither is recorded; the first one's pn. */
static u64 srvrec_unrecorded_pair(srvrun_conn* c, struct lp_fix* f) {
  static u8  body[4 * SRVRUN_CHUNK];
  u8         obuf[1024];
  wired_obuf ob = {obuf, sizeof obuf, 0};
  u64        pn;
  srvrec_conn(c, f, body, sizeof body, &ob);
  srvrec_record_full(c);
  c->resp[0].stream_credit = sizeof body;
  c->pth[0].cc.cwnd        = 2 * srvrun_pkt_max(c);
  pn                       = c->l.path[0].tx_pn;
  srvrec_pump(c, 0);
  CHECK(wired_sendsess_inflight(&c->resp[0].sess) == 2);
  CHECK(sentmeta_find(&c->l.path[0].sent, pn) == SENTMETA_CAP);
  CHECK(c->pth[0].cc.app_limited == 0);
  return pn;
}

/* RFC 9002 B.5 with more packets in flight than the record holds: a STREAM
 * packet sentmeta_on_sent refused still grows cwnd by its slice once
 * acknowledged (slow start stays exponential past SENTMETA_CAP). */
static void test_srvrun_cc_grows_unrecorded_stream(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u64           pn = srvrec_unrecorded_pair(&c, &f);
  u64           w  = c.pth[0].cc.cwnd;
  srvrec_ack(&c, pn, pn, 10);
  CHECK(c.pth[0].cc.cwnd == w + SRVRUN_CHUNK);
}

/* RFC 9002 B.5 on the unrecorded path too: a slice sent at or before the
 * recovery period's start grows nothing and does not end the period. */
static void test_srvrun_cc_unrecorded_skips_recovery(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u64           pn           = srvrec_unrecorded_pair(&c, &f);
  u64           w            = c.pth[0].cc.cwnd;
  c.pth[0].cc.in_recovery    = 1;
  c.pth[0].cc.recovery_start = 0; /* the slices went out at 0 */
  srvrec_ack(&c, pn, pn, 10);
  CHECK(c.pth[0].cc.cwnd == w);
  CHECK(c.pth[0].cc.in_recovery == 1);
}

/* resp[0]'s slices, sent as packets 300 up while the record is full, are the
 * last ones; everything in the record is acknowledged since. */
static void srvrec_unrecorded_tail(srvrun_conn* c, struct lp_fix* f, usz n) {
  static u8  body[2 * SRVRUN_CHUNK];
  u8         obuf[1024];
  wired_obuf ob = {obuf, sizeof obuf, 0};
  u64        pn = 10;
  srvrec_conn(c, f, body, n * SRVRUN_CHUNK, &ob);
  while (sentmeta_on_sent(
      &c->l.path[0].sent, &(sentmeta_out){pn, 0, 1, 1, 0, 1, {0}, 0})) {
    pn++;
  }
  CHECK(pn < 300);
  c->l.path[0].tx_pn = 300;
  srvrec_pump(c, 0);
  CHECK(wired_sendsess_inflight(&c->resp[0].sess) == n);
  CHECK(srvrun_pto_armed(c, 0) == 1);
  srvrec_ack(c, 0, pn - 1, 10);
  CHECK(srvrun_rec_eliciting(c, 0) == 0);
}

/* RFC 9002 6.2.1: the lost tail of a response is probed although the full
 * record knows none of its packets. Nothing else would: no ACK comes, so the
 * response would wait for the idle timeout. */
static void test_srvrun_pto_unrecorded_tail(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u64           pn;
  srvrec_unrecorded_tail(&c, &f, 2);
  pn = c.l.path[0].tx_pn;
  CHECK(srvrun_pto_armed(&c, 0) == 1);
  CHECK(srvrun_slices_on(&c, 0) == 1 && srvrun_slices_on(&c, 1) == 0);
  srvrec_pto_tick(&c, 100000);
  CHECK(c.l.path[0].pto_count == 1 && c.l.path[0].tx_pn == pn + 2);
  srvrec_ack(&c, pn, pn + 1, 100010);
  CHECK(wired_sendsess_inflight(&c.resp[0].sess) == 0);
  CHECK(srvrun_pto_armed(&c, 0) == 0);
}

/* The packet before the last is lost: one later packet is acknowledged, below
 * the packet threshold (6.1.1), and the loss timer reads the record only. */
static void test_srvrun_pto_unrecorded_before_last(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u64           pn;
  srvrec_unrecorded_tail(&c, &f, 2);
  pn = c.l.path[0].tx_pn;
  srvrec_ack(&c, pn - 1, pn - 1, 11); /* 1 ms before pn - 2 is late */
  CHECK(wired_sendsess_inflight(&c.resp[0].sess) == 1);
  CHECK(c.pth[0].loss_time_us == 0 && srvrun_pto_armed(&c, 0) == 1);
  srvrec_pto_tick(&c, 100000);
  CHECK(c.l.path[0].tx_pn == pn + 1);
  srvrec_ack(&c, pn, pn, 100010);
  CHECK(wired_sendsess_inflight(&c.resp[0].sess) == 0);
}

/* A bare FIN has no bytes, yet it is in flight. One of a send slot counts like
 * one of a response, and neither does once its slot is free. */
static void test_srvrun_pto_unrecorded_fin(void) {
  static const wired_sendq_slice fin = {0, 0, 1};
  struct lp_fix                  f;
  srvrun_conn                    c;
  u8                             obuf[1024];
  wired_obuf                     ob = {obuf, sizeof obuf, 0};
  srvrun_wtsend*                 w;
  srvrec_conn(&c, &f, obuf, 0, &ob);
  CHECK(srvrun_pto_armed(&c, 0) == 0);
  CHECK(wired_sendsess_sent(&c.resp[0].sess, &fin, 300, 0) == 1);
  CHECK(srvrun_pto_armed(&c, 0) == 1);
  c.resp[0].in_use = 0;
  CHECK(srvrun_pto_armed(&c, 0) == 0);
  w = srvrun_wtsend_claim(&c, 0);
  wired_sendsess_arm(&w->sess, obuf, 0, SRVRUN_CHUNK);
  CHECK(srvrun_pto_armed(&c, 0) == 0);
  CHECK(wired_sendsess_sent(&w->sess, &fin, 301, 0) == 1);
  CHECK(srvrun_pto_armed(&c, 0) == 1);
  w->in_use = 0;
  CHECK(srvrun_pto_armed(&c, 0) == 0);
}

/* RFC 9002 A.7: OnAckReceived removes lost packets (OnPacketsLost) before
 * OnPacketsAcked, so one step that loses resp[0]'s slice and acks three
 * DATAGRAM packets ends at the reduced window: the acked packets were sent
 * before the recovery period the loss starts (B.5) and grow nothing. */
static void test_srvrun_cc_loss_before_growth(void) {
  static u8     body[SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u64           pn, w;
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  c.pth[0].cc.algo        = CC_ALGO_NEWRENO;
  c.pth[0].cc.app_limited = 0;
  pn                      = c.l.path[0].tx_pn;
  srvrec_log(&c, pn, 0);
  c.l.path[0].tx_pn = pn + 1;
  for (int i = 0; i < 3; i++) {
    (void)srvrec_dg(&c, 0);
  }
  w = c.pth[0].cc.cwnd;
  srvrec_ack(&c, pn + 1, pn + 3, 10); /* kPacketThreshold: pn is lost */
  CHECK(c.pth[0].cc.in_recovery == 1);
  CHECK(c.pth[0].cc.cwnd == w / 2);
}

/* RFC 9002 B.5 InCongestionRecovery(sent_time) is sent_time <=
 * recovery_start alone: after the period was exited, an ACK of a packet
 * sent before it began still grows nothing. BBR keeps no period, so the
 * same ACK feeds it. */
static void test_srvrun_cc_pre_recovery_after_exit(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u64           cwnd;
  srvrec_reno(&c, &f);
  (void)srvrec_dg(&c, 0);
  c.pth[0].cc.in_recovery    = 0;
  c.pth[0].cc.recovery_start = 5;
  cwnd                       = c.pth[0].cc.cwnd;
  srvrec_ack(&c, 0, c.l.path[0].tx_pn - 1, 20);
  CHECK(c.pth[0].cc.cwnd == cwnd);
  srvrec_reno(&c, &f);
  c.pth[0].cc.algo = CC_ALGO_BBR;
  (void)srvrec_dg(&c, 0);
  c.pth[0].cc.recovery_start = 5;
  CHECK(srvrun_cc_recovering(&c.pth[0], 0) == 0);
}

/* RFC 9002 B.6: OnCongestionEvent decides by the lost packet's send time
 * alone. In a recovery period begun at 5, a slice sent at 10 lost in the
 * same step as the first ACK of later packets starts a new period at the
 * step's time and reduces the window again; that ACK grows nothing. */
static void test_srvrun_cc_loss_in_recovery_new_period(void) {
  static u8     body[SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u64           pn, w;
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  c.pth[0].cc.algo           = CC_ALGO_NEWRENO;
  c.pth[0].cc.app_limited    = 0;
  c.pth[0].cc.in_recovery    = 1;
  c.pth[0].cc.recovery_start = 5;
  pn                         = c.l.path[0].tx_pn;
  srvrec_log(&c, pn, 10);
  c.l.path[0].tx_pn = pn + 1;
  for (int i = 0; i < 3; i++) {
    (void)srvrec_dg(&c, 10);
  }
  w = c.pth[0].cc.cwnd;
  srvrec_ack(&c, pn + 1, pn + 3, 20);
  CHECK(c.pth[0].cc.in_recovery == 1);
  CHECK(c.pth[0].cc.recovery_start == 20);
  CHECK(c.pth[0].cc.cwnd == w / 2);
}

/* n DATAGRAM packets sent at t; the first one's pn. */
static u64 srvrec_dg_n(srvrun_conn* c, int n, u64 t) {
  u64 pn = c->l.path[0].tx_pn;
  for (int i = 0; i < n; i++) {
    (void)srvrec_dg(c, t);
  }
  return pn;
}

/* RFC 9406 4.2: one RTT sample per received ACK feeds HyStart++, ACKs of
 * DATAGRAM packets too: a round of eight 10ms ACKs, then 30ms ones (past
 * lastRoundMinRTT + eta = 14ms). An ACK of eight packets is one sample,
 * so the round leaves slow start for CSS only at its eighth ACK. */
static void test_srvrun_hystart_datagram_rtt(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u64           pn;
  srvrec_reno(&c, &f);
  hystart_init(&c.pth[0].hs);
  pn = srvrec_dg_n(&c, 8, 0);
  for (u64 i = 0; i < 8; i++) {
    srvrec_ack(&c, pn + i, pn + i, 10);
  }
  pn = srvrec_dg_n(&c, 15, 100);
  srvrec_ack(&c, pn, pn + 7, 130);
  CHECK(c.pth[0].hs.css == 0);
  for (u64 i = 8; i < 14; i++) {
    srvrec_ack(&c, pn + i, pn + i, 130);
  }
  CHECK(c.pth[0].hs.css == 0);
  srvrec_ack(&c, pn + 14, pn + 14, 130);
  CHECK(c.pth[0].hs.css == 1);
}

/* An ACK of every DATAGRAM packet sent, carrying ECN counts ce/ect0. */
static void srvrec_ecn_ack(srvrun_conn* c, u64 ce, u64 ect0, u64 now_ms) {
  c->l.path[0].ecn_ack_seen = 1;
  c->l.path[0].ecn_ack_ce   = ce;
  c->l.path[0].ecn_ack_ect0 = ect0;
  c->l.path[0].ecn_ack_ect1 = 0;
  srvrec_ack(c, 0, c->l.path[0].tx_pn - 1, now_ms);
}

/* RFC 9002 B.4 / 7.1.2: a CE increase on an ACK of a DATAGRAM packet sent
 * after the last recovery period starts a new one from that packet's send
 * time; RFC 9000 13.4.2.1: the DATAGRAM packets newly acked bound the
 * count increase, so two acked with one counted fails validation. */
static void test_srvrun_ecn_datagram(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u64           w;
  srvrec_reno(&c, &f);
  ecn_track_init(&c.pth[0].ecn);
  c.pth[0].cc.recovery_start = 5; /* a past period, already left */
  (void)srvrec_dg(&c, 10);
  w = c.pth[0].cc.cwnd;
  srvrec_ecn_ack(&c, 1, 0, 20);
  CHECK(c.pth[0].cc.in_recovery == 1);
  CHECK(c.pth[0].cc.cwnd == w / 2);
  srvrec_reno(&c, &f);
  ecn_track_init(&c.pth[0].ecn);
  (void)srvrec_dg(&c, 10);
  (void)srvrec_dg(&c, 10);
  srvrec_ecn_ack(&c, 0, 1, 20);
  CHECK(c.pth[0].ecn.enabled == 0);
}

/* RFC 9002 7.8 (9002-071): a pass ended by pacing, with data left and the
 * window open, is not application limited. */
static void test_srvrun_cc_paced_not_app_limited(void) {
  static u8     body[4 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  c.resp[0].stream_credit = sizeof body;
  c.pth[0].cc.app_limited = 1;
  c.pth[0].srtt_ms        = 30;
  c.pth[0].pace_tokens    = 0;
  c.pth[0].pace_refill_us = 5000; /* refilled at now: no tokens accrue */
  srvrec_pump(&c, 5);
  CHECK(wired_sendsess_inflight(&c.resp[0].sess) == 0); /* paced */
  CHECK(c.pth[0].cc.app_limited == 0);
}

/* RFC 9002 7.8 (9002-067): a pass that sent everything and left the pacer in
 * debt is application limited -- no data waits for the pacer. */
static void test_srvrun_cc_debt_app_limited(void) {
  static u8     body[SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  c.resp[0].stream_credit = sizeof body;
  c.pth[0].cc.app_limited = 0;
  c.pth[0].srtt_ms        = 30;
  c.pth[0].pace_tokens    = 1;
  c.pth[0].pace_refill_us = 5000; /* refilled at now: no tokens accrue */
  srvrec_pump(&c, 5);
  CHECK(wired_sendq_all_sent(&c.resp[0].sess.q));
  CHECK(c.pth[0].pace_debt > 0);
  CHECK(c.pth[0].cc.app_limited == 1);
}

/* One live send pass of c (srvrun_sess_on_step) with resp[0] holding four
 * slices and one broadcast DATAGRAM queued for its WT session, under a
 * window with room for one slice; datagram_first picks the order. */
static void srvrec_dg_vs_stream(srvrun_conn* c, int datagram_first) {
  static u8       body[4 * SRVRUN_CHUNK];
  static const u8 dg[10] = {0};
  struct lp_fix   f;
  u8              obuf[1024];
  wired_obuf      ob  = {obuf, sizeof obuf, 0};
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, 0, 0};
  srvrec_conn(c, &f, body, sizeof body, &ob);
  c->resp[0].stream_credit               = sizeof body;
  c->s.sdrv.peer_max_datagram_frame_size = 65535;
  c->wt_active                           = 1;
  c->wt.state                            = WIRED_WT_ESTABLISHED;
  c->wt.connect_stream_id                = 4;
  CHECK(srvrun_queue_datagram(c, wired_span_of(dg, sizeof dg)) == 1);
  c->pth[0].cc.cwnd           = srvrun_pkt_max(c);
  c->l.now_ms                 = 0;
  g_srvrun_env.datagram_first = datagram_first;
  srvrun_sess_on_step(&ctx, 0);
  g_srvrun_env.datagram_first = 0;
}

/* RFC 9221 5.1 (9221-019): wired_srvrun_opt.datagram_first orders the send
 * pass when the window cannot hold both -- by default the stream slice
 * goes and the DATAGRAM waits; with it set the DATAGRAM goes first. */
static void test_srvrun_dg_priority_vs_stream(void) {
  srvrun_conn c;
  srvrec_dg_vs_stream(&c, 0);
  CHECK(c.resp[0].sess.q.cur == SRVRUN_CHUNK);
  CHECK(c.dg_pending == 1);
  srvrec_dg_vs_stream(&c, 1);
  CHECK(c.dg_pending == 0);
  CHECK(c.resp[0].sess.q.cur == 0);
}

/* RFC 9221 5.1 (9221-019): the pending queue sends its most urgent DATAGRAM
 * first, arrival order within one urgency. A send pass with window room for
 * one DATAGRAM sends the urgent one; the other two wait in arrival order. */
static void test_srvrun_dg_pending_by_urgency(void) {
  static u8       a[100] = {'a'}, b[100] = {'b'}, d[100] = {'d'};
  struct lp_fix   f;
  srvrun_conn     c;
  u8              obuf[1024];
  wired_obuf      ob  = {obuf, sizeof obuf, 0};
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, &c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, 0, 0};
  srvrec_bare(&c, &f, &ob);
  c.s.sdrv.peer_max_datagram_frame_size = 65535;
  c.wt_active                           = 1;
  c.wt.state                            = WIRED_WT_ESTABLISHED;
  c.wt.connect_stream_id                = 4;
  CHECK(srvrun_queue_datagram_prio(&c, wired_span_of(a, sizeof a), 3) == 1);
  CHECK(srvrun_queue_datagram_prio(&c, wired_span_of(b, sizeof b), 0) == 1);
  CHECK(srvrun_queue_datagram_prio(&c, wired_span_of(d, sizeof d), 3) == 1);
  /* one packet: header and tag, then type, length, qsid, a */
  c.pth[0].cc.cwnd = PMTU_OVERHEAD + 1 + 2 + 1 + sizeof a;
  c.l.now_ms       = 0;
  srvrun_sess_on_step(&ctx, 0);
  CHECK(c.dg_pending == 2);
  CHECK(c.dg_pending_buf[c.dg_pending_head][0] == 'a');
  CHECK(
      c.dg_pending_buf[(c.dg_pending_head + 1) % SRVRUN_DG_PENDING_Q][0] ==
      'd');
}

/* RFC 9000 21.4 / RFC 9002 6.1.1: a purposely skipped packet number has no
 * sent record, so recovery across the gap stays correct -- the packet
 * threshold still counts from the largest acked number, the hole itself is
 * never declared lost, and acking the real packets on both sides of it
 * reclaims them all. */
static void test_srvrun_rec_skip_gap_recovery(void) {
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  u64           pn0, pn1, pn2, r[1][2];
  srvrec_bare(&c, &f, &ob);
  pn0                    = srvrec_ctrl(&c, 10);
  c.l.path[0].pn_skip_at = 1; /* force the skip right after this send */
  pn1                    = srvrec_ctrl(&c, 10);
  pn2                    = srvrec_ctrl(&c, 10);
  CHECK(pn2 == pn1 + 2); /* pn1 + 1 was skipped */
  CHECK(sentmeta_find(&c.l.path[0].sent, pn1 + 1) == SENTMETA_CAP);
  r[0][0] = pn2;
  r[0][1] = pn2;
  srvrec_ack_n(&c, r, 1, 0, 10); /* 0ms RTT: only the packet threshold */
  /* kPacketThreshold 3: pn2 - pn0 = 3 declares pn0 lost (the skipped hole
   * counts as number distance, RFC 9002 6.1.1); pn2 - pn1 = 2 does not. */
  CHECK(sentmeta_find(&c.l.path[0].sent, pn0) == SENTMETA_CAP);
  CHECK(sentmeta_find(&c.l.path[0].sent, pn1) < SENTMETA_CAP);
  r[0][0] = pn0;
  r[0][1] = pn1;
  srvrec_ack_n(&c, r, 1, 0, 11);
  CHECK(sentmeta_find(&c.l.path[0].sent, pn1) == SENTMETA_CAP);
  CHECK(c.l.path[0].sent.total_in_flight == 0);
}

/* RFC 9000 21.4: a long transfer crosses many real skips (one forced per
 * pump round, at an explicit position -- no RNG) and still completes:
 * every slice is acknowledged around the holes, nothing is declared lost
 * from a hole, and the connection never errors. */
static void test_srvrun_rec_skip_long_transfer_completes(void) {
  static u8     body[20 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_conn   c;
  u8            obuf[1024];
  wired_obuf    ob  = {obuf, sizeof obuf, 0};
  srvrun_cfg    cfg = srvrec_cfg();
  srvrun_state  st  = {0, &c};
  u64           r[2][2];
  int           rounds, slots = 0;
  srvrec_conn(&c, &f, body, sizeof body, &ob);
  c.pth[0].cc.cwnd = 2 * SRVRUN_CHUNK; /* a few slices per round, many rounds */
  for (rounds = 0; rounds < 60; rounds++) {
    u64             start  = c.l.path[0].tx_pn, end;
    srvrun_step_ctx ctx    = {&cfg, 0, &st, 10 + (u64)rounds, 0};
    c.l.path[0].pn_skip_at = 1; /* skip right after the round's first send */
    srvrun_pump_sess(&ctx, 0);
    end = c.l.path[0].tx_pn;
    if (end == start) {
      break; /* everything sent and acknowledged */
    }
    CHECK(end > start + 1); /* >= one send, then the skip of start + 1 */
    if (end > start + 2) {
      r[0][0] = start + 2; /* the honest ACK: everything but the hole */
      r[0][1] = end - 1;
      r[1][0] = start;
      r[1][1] = start;
      srvrec_ack_n(&c, r, 2, 0, 10 + (u64)rounds);
    } else {
      r[0][0] = start;
      r[0][1] = start;
      srvrec_ack_n(&c, r, 1, 0, 10 + (u64)rounds);
    }
  }
  CHECK(rounds < 60);
  CHECK(c.l.transport_error == 0);
  CHECK(c.l.path[0].sent.total_in_flight == 0);
  CHECK(wired_sendsess_inflight(&c.resp[0].sess) == 0);
  CHECK(wired_sendsess_done(&c.resp[0].sess) == 1);
  for (usz i = 0; i < WIRED_SRVLOOP_PN_SKIPS; i++) {
    slots += c.l.path[0].pn_skipped1[i] != 0;
  }
  CHECK(slots >= 3); /* the transfer really crossed several skips */
}

/* Idle slots, an empty ring, and a last tick at 1000. */
static srvrun_state srvwake_state(void) {
  srvrun_state st       = {0, sr_test_conns()};
  g_srvrun_env.dgring_n = 0;
  g_srvrun_env.tick_us  = 1000000;
  for (usz i = 0; i < WIRED_CONNTABLE_CAP; i++) {
    mpath_init(&st.conns[i].mp, 1, 0);
  }
  return st;
}

/* The bounded poll's timeout asked for at now_us. */
static u64 srvwake_wait_us(srvrun_state* st, u64 now_us) {
  return srvrun_poll_timeout_us(&g_srvrun_env, st, now_us);
}

/* The same at now_ms, in ms rounded up. */
static u64 srvwake_wait(srvrun_state* st, u64 now_ms) {
  return (srvwake_wait_us(st, now_ms * 1000) + 999) / 1000;
}

/* No deadline waits the full tick; one waits for it, in ms rounded up; one
 * passed since the last tick gets the floor (SRVRUN_WAKE_MIN_US); one that tick
 * already saw and could not clear does not shorten anything (no spin). */
static void test_srvrun_wake_loss_timer(void) {
  srvrun_state st = srvwake_state();
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS);
  st.conns[3].pth[0].loss_time_us = 1005001;
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS); /* slot not up */
  st.conns[3].up = 1;
  CHECK(srvwake_wait(&st, 1000) == 6);
  CHECK(srvwake_wait(&st, 1006) == 1);
  CHECK(srvwake_wait(&st, 1030) == 1);
  g_srvrun_env.tick_us = 1030000;
  CHECK(srvwake_wait(&st, 1030) == SRVRUN_PTO_MS);
  CHECK(srvwake_wait(&st, 1031) == SRVRUN_PTO_MS);
  g_srvrun_env.tick_us            = 1000000;
  st.conns[3].pth[0].loss_time_us = 1026000; /* later than the tick */
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS);
  st.conns[3].pth[0].loss_time_us = 1024000;
  CHECK(srvwake_wait(&st, 1000) == 24);
  st.conns[3].closing = 1; /* a closing slot's tick runs no timer */
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS);
}

/* The next resend of an unacknowledged HANDSHAKE_DONE is a deadline too. */
static void test_srvrun_wake_reconfirm(void) {
  srvrun_state st                     = srvwake_state();
  st.conns[3].up                      = 1;
  st.conns[3].l.ackst.reconfirm_at_ms = 1007;
  CHECK(srvwake_wait(&st, 1000) == 7);
  g_srvrun_env.tick_us = 1007000;
  CHECK(srvwake_wait(&st, 1007) == SRVRUN_PTO_MS);
}

/* The earliest of several connections wins, whichever slot it is on. */
static void test_srvrun_wake_earliest_conn(void) {
  srvrun_state st                 = srvwake_state();
  srvrun_conn* last               = &st.conns[WIRED_CONNTABLE_CAP - 1];
  st.conns[0].up                  = 1;
  st.conns[1].up                  = 1;
  last->up                        = 1;
  st.conns[0].pth[0].loss_time_us = 1020000;
  st.conns[1].pth[0].loss_time_us = 1011000;
  last->pth[0].loss_time_us       = 1004000;
  CHECK(srvwake_wait(&st, 1000) == 4);
  last->pth[0].loss_time_us = 0;
  CHECK(srvwake_wait(&st, 1000) == 11);
}

/* RFC 9000 13.2.1: a delayed ACK is due one delay window after its packet
 * arrived. */
static void test_srvrun_wake_ack_pending(void) {
  srvrun_state st = srvwake_state();
  ackpolicy*   p  = &st.conns[0].l.path[0].app_ack_policy;
  st.conns[0].up  = 1;
  ackpolicy_on_eliciting(p, 990);
  CHECK(srvwake_wait(&st, 1000) == 990 + WIRED_SRVLOOP_MAX_ACK_DELAY_MS - 1000);
  ackpolicy_on_ack_sent(p);
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS);
}

/* RFC 9002 6.2.1: the PTO runs from the last ack-eliciting send, for as
 * long as such a packet is unacknowledged. */
static void test_srvrun_wake_pto(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  srvrun_state  st = srvwake_state();
  srvrun_conn*  c  = &st.conns[0];
  u64           pto;
  srvrec_bare(c, &f, &ob);
  ackpolicy_on_ack_sent(&c->l.path[0].app_ack_policy);
  srvrun_rtt_note(c, 8);
  pto = srvrun_pto_deadline_ms(c, 0, 0);
  CHECK(srvwake_wait(&st, 1000 + pto - 7) == SRVRUN_PTO_MS);
  srvrec_ctrl(c, 1000);
  CHECK(srvwake_wait(&st, 1000 + pto - 7) == 7);
}

/* RFC 9002 6.2.1: the same for the boot flight of a slot not confirmed yet
 * (no RTT sample, so srvrun_boot_pto_wait gives its cap). */
static void test_srvrun_wake_boot_pto(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = {obuf, sizeof obuf, 0};
  srvrun_state  st = srvwake_state();
  srvrun_conn*  c  = &st.conns[0];
  srvrec_bare(c, &f, &ob);
  ackpolicy_on_ack_sent(&c->l.path[0].app_ack_policy);
  c->s.phase                          = WIRED_SERVER_HS_INITIAL;
  c->l.hs_rx_seen                     = 0; /* the Initial is in flight */
  c->boot_ini_len                     = 1;
  c->boot_sent_ms[SRVRUN_BOOT_SP_INI] = 1000;
  CHECK(srvwake_wait(&st, 1000 + SRVRUN_BOOT_RESEND_CAP_MS - 9) == 9);
}

/* c paced by the bucket at 300 B/ms (1.25 * cwnd / srtt), empty at 1000,
 * with stream data every other gate lets go. */
static void srvwake_paced(srvrun_conn* c, struct lp_fix* f, u8* body, usz n) {
  u8         obuf[1024];
  wired_obuf ob = {obuf, sizeof obuf, 0};
  srvrec_conn(c, f, body, n, &ob);
  ackpolicy_on_ack_sent(&c->l.path[0].app_ack_policy);
  c->pth[0].cc.cwnd        = 240000;
  c->pth[0].srtt_ms        = 1000;
  c->conn_credit           = 1u << 24;
  c->resp[0].stream_credit = 1u << 24;
  c->pth[0].pace_tokens    = 0;
  c->pth[0].pace_refill_us = 1000000;
}

/* RFC 9002 7.7: data the pacer holds asks for the time until the bucket is
 * above its debt. The same data held by cwnd, either credit or the send log
 * as well asks for nothing: an ACK or a credit frame wakes the loop. */
static void test_srvrun_wake_pacer_only_when_it_blocks(void) {
  static u8     body[4 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_state  st = srvwake_state();
  srvrun_conn*  c  = &st.conns[0];
  srvwake_paced(c, &f, body, sizeof body);
  CHECK(srvwake_wait(&st, 1000) == 1);
  c->pth[0].pace_debt = 1199;
  CHECK(srvwake_wait(&st, 1000) == 4);
  c->pth[0].pace_debt = 1200; /* 1201 B at 300 B/ms, rounded up */
  CHECK(srvwake_wait(&st, 1000) == 5);
  c->pth[0].acct_inflight = c->pth[0].cc.cwnd;
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS); /* cwnd */
  c->pth[0].acct_inflight = 0;
  c->conn_credit          = 0;
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS); /* MAX_DATA */
  c->conn_credit           = 1u << 24;
  c->resp[0].stream_credit = 0;
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS); /* MAX_STREAM_DATA */
  c->resp[0].stream_credit   = 1u << 24;
  c->resp[0].sess.inflight_n = WIRED_SENDSESS_LOG;
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS); /* send log */
  c->resp[0].sess.inflight_n = 0;
  c->resp[0].sess.q.cur      = c->resp[0].sess.q.len;
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS); /* nothing to send */
}

/* At more than one poll tick per packet next_send_ms is the deadline; a WT
 * send slot's data counts like a response's. */
static void test_srvrun_wake_pacer_next_send_wt(void) {
  static u8     body[SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_state  st = srvwake_state();
  srvrun_conn*  c  = &st.conns[0];
  srvwake_paced(c, &f, body, sizeof body);
  c->resp[0].in_use      = 0;
  c->pth[0].cc.cwnd      = 12000;
  c->pth[0].next_send_ms = 1013;
  CHECK(!srvrun_pace_within_poll_tick(&c->pth[0]));
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS);
  c->wtsend[5].in_use        = 1;
  c->wtsend[5].stream_credit = 1u << 24;
  wired_sendsess_arm(&c->wtsend[5].sess, body, sizeof body, SRVRUN_CHUNK);
  CHECK(srvwake_wait(&st, 1000) == 13);
}

/* A bare FIN the pacer holds asks for the time the debt takes, with no
 * flow-control credit left as well: it carries no stream bytes (RFC 9000
 * 4.1). It is sent when that time comes; held by cwnd it asks for nothing. */
static void test_srvrun_wake_fin_only(void) {
  static u8      body[SRVRUN_CHUNK];
  struct lp_fix  f;
  srvrun_cfg     cfg = srvrec_cfg();
  srvrun_state   st  = srvwake_state();
  srvrun_conn*   c   = &st.conns[0];
  srvrun_wtsend* w   = &c->wtsend[5];
  srvwake_paced(c, &f, body, sizeof body);
  c->resp[0].in_use   = 0;
  c->conn_credit      = 0;
  c->pth[0].pace_debt = 1200;
  w->in_use           = 1;
  w->append_open      = 1;
  w->stream_credit    = 0;
  wired_sendsess_arm(&w->sess, body, sizeof body, SRVRUN_CHUNK);
  w->sess.q.cur = w->sess.q.len;
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS); /* no FIN yet */
  srvrun_wtsend_request_fin(w);
  CHECK(w->fin_only_pending == 1);
  CHECK(srvwake_wait(&st, 1000) == 5); /* 1201 B at 300 B/ms, rounded up */
  c->pth[0].acct_inflight = c->pth[0].cc.cwnd;
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS);
  c->pth[0].acct_inflight = 0;
  for (u64 t = 1004; t <= 1005; t++) {
    srvrun_step_ctx ctx = {&cfg, 0, &st, t, 0};
    srvrun_pump_sess(&ctx, 0);
    CHECK(w->fin_only_pending == (t == 1004));
  }
}

/* RFC 9221 5.4: a queued DATAGRAM the pacer holds asks for the time its
 * whole packet's tokens take; one that cwnd holds, or whose client left,
 * asks for nothing. */
static void test_srvrun_wake_datagram_held(void) {
  static u8            body[SRVRUN_CHUNK];
  struct lp_fix        f;
  srvrun_state         st = srvwake_state();
  srvrun_conn*         c  = &st.conns[2];
  srvrun_dgring_entry* e  = srvrun_dgring_at(&g_srvrun_env, 0);
  srvwake_paced(c, &f, body, sizeof body);
  c->resp[0].in_use     = 0;
  g_srvrun_env.dgring_n = 1;
  e->conn_slot          = 2;
  e->conn_gen           = c->gen;
  e->len                = 900 - SRVRUN_DG_PKT_OVERHEAD;
  CHECK(srvwake_wait(&st, 1000) == 3);
  c->pth[0].acct_inflight = c->pth[0].cc.cwnd;
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS);
  c->pth[0].acct_inflight = 0;
  c->gen++;
  CHECK(srvwake_wait(&st, 1000) == SRVRUN_PTO_MS);
  g_srvrun_env.dgring_n = 0;
}

/* The reading a step's contexts take their us from (srvrun_step_us). */
static void srvpace_clock(u64 us) {
  g_srvrun_env.step_now_ms = us / 1000;
  g_srvrun_env.step_sub_us = (u16)(us % 1000);
}

/* One loop step's send passes at us: every live slot's, then the ring's. */
static void srvpace_step_us(srvrun_state* st, u64 us) {
  srvrun_cfg      cfg = srvrec_cfg();
  u64             t   = us / 1000;
  srvrun_step_ctx ctx = {&cfg, 0, st, t, 0};
  srvpace_clock(us);
  g_srvrun_env.tick_us = us;
  for (int i = 0; i < WIRED_CONNTABLE_CAP; i++) {
    st->conns[i].l.now_ms = t;
    if (st->conns[i].up) {
      srvrun_send_tick_slot(&ctx, i);
    }
  }
  srvrun_dgring_drain(&cfg, st, us);
  srvpace_clock(0);
}

static void srvpace_step(srvrun_state* st, u64 t) {
  srvpace_step_us(st, t * 1000);
}

/* n bytes sent in the 100 ms after an empty bucket keep to c's rate: at
 * most one slice above it, and not far below it. */
static void srvpace_check(const srvrun_conn* c, u64 n) {
  u64 want = 100 * srvrun_pace_rate(&c->pth[0]);
  CHECK(n <= want + SRVRUN_CHUNK);
  CHECK(n + 2 * SRVRUN_CHUNK >= want);
}

/* c at 300 B/ms under one congestion controller. */
static void srvpace_algo(srvrun_conn* c, int algo) {
  c->pth[0].cc.algo       = algo;
  c->pth[0].cc.bbr.btl_bw = 300;
  c->pth[0].cc.bbr.phase  = BBR_PROBE_RTT; /* pacing gain 100% */
}

/* RFC 9002 7.7: the loop's own wake for the pacer sends at the pacing rate,
 * under every congestion controller. */
static void test_srvrun_pace_rate_own_wake(void) {
  static const int algos[] = {CC_ALGO_NEWRENO, CC_ALGO_CUBIC, CC_ALGO_BBR};
  static u8        body[120 * SRVRUN_CHUNK];
  for (usz k = 0; k < sizeof algos / sizeof algos[0]; k++) {
    struct lp_fix f;
    srvrun_state  st = srvwake_state();
    srvrun_conn*  c  = &st.conns[0];
    srvwake_paced(c, &f, body, sizeof body);
    srvpace_algo(c, algos[k]);
    for (u64 t = 1000; t <= 1100; t += srvwake_wait(&st, t)) {
      srvpace_step(&st, t);
    }
    srvpace_check(c, c->resp[0].sess.q.cur);
  }
}

/* The same when something else wakes the loop every ms, as another
 * connection's traffic or pacer does: both connections keep to their rate. */
static void test_srvrun_pace_rate_foreign_wake(void) {
  static u8     body[120 * SRVRUN_CHUNK];
  struct lp_fix f, g;
  srvrun_state  st = srvwake_state();
  srvwake_paced(&st.conns[0], &f, body, sizeof body);
  srvwake_paced(&st.conns[1], &g, body, sizeof body);
  for (u64 t = 1000; t <= 1100; t++) {
    srvpace_step(&st, t);
  }
  srvpace_check(&st.conns[0], st.conns[0].resp[0].sess.q.cur);
  srvpace_check(&st.conns[1], st.conns[1].resp[0].sess.q.cur);
}

/* Queue one more DATAGRAM of len payload bytes for slot 0. */
static void srvpace_queue(const srvrun_state* st, usz len) {
  srvrun_dgring_entry* e =
      srvrun_dgring_at(&g_srvrun_env, g_srvrun_env.dgring_n++);
  e->conn_slot = 0;
  e->conn_gen  = st->conns[0].gen;
  e->len       = len;
  e->urgency   = 0;
  e->seen_ms   = 0;
}

static void srvpace_voice(const srvrun_state* st) { srvpace_queue(st, 120); }

/* c paced at rate B/ms whatever the window, which is wide open. */
static void srvpace_const(srvrun_conn* c, u64 rate) {
  c->pth[0].cc.algo                      = CC_ALGO_BBR;
  c->pth[0].cc.bbr.btl_bw                = rate;
  c->pth[0].cc.bbr.phase                 = BBR_PROBE_RTT;
  c->pth[0].cc.cwnd                      = 1u << 24;
  c->pth[0].srtt_ms                      = 100;
  c->s.sdrv.peer_max_datagram_frame_size = 1500;
}

/* RFC 9221 5.1 / RFC 9002 7.7: a stream that always has data and a DATAGRAM
 * every 20 ms share one connection's rate, and what the stream overdrew does
 * not hold the DATAGRAM: 120 bytes plus overhead are under 1 ms of tokens,
 * and at most one slice goes ahead of it. */
static void test_srvrun_pace_rate_stream_and_datagram(void) {
  static u8     body[120 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_state  st    = srvwake_state();
  srvrun_conn*  c     = &st.conns[0];
  u64           voice = 0, due = 1010, queued = 0, worst = 0;
  srvwake_paced(c, &f, body, sizeof body);
  c->s.sdrv.peer_max_datagram_frame_size = 1500;
  for (u64 t = 1000; t <= 1100; t += srvwake_wait(&st, t)) {
    if (t >= due && !g_srvrun_env.dgring_n) {
      srvpace_voice(&st);
      queued = t;
      due += 20;
    }
    srvpace_step(&st, t);
    if (queued && !g_srvrun_env.dgring_n) {
      voice++;
      worst  = u64_max(worst, t - queued);
      queued = 0;
    }
  }
  CHECK(voice == 5);
  CHECK(worst <= 2);
  srvpace_check(c, c->resp[0].sess.q.cur + voice * 120);
  g_srvrun_env.dgring_n = 0;
}

/* 400 ms at 300 B/ms of an endless stream beside 120-byte DATAGRAMs that
 * never run out, each packet acknowledged 100 ms (one RTT) later: neither
 * starves, the stream never waits longer than max_gap ms, and the packets
 * together keep to the rate. */
static void srvpace_backlog(int algo, u64 cwnd, u64 max_gap) {
  static u8     body[120 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_state  st = srvwake_state();
  srvrun_conn*  c  = &st.conns[0];
  u64           pn[401], acked, sent = 0, voice = 0, last = 0, gap = 0;
  srvwake_paced(c, &f, body, sizeof body);
  c->s.sdrv.peer_max_datagram_frame_size = 1500;
  c->l.path[0].pn_skip_at                = ~(u64)0;
  acked                                  = c->l.path[0].tx_pn;
  for (u64 i = 0; i <= 400; i++) {
    usz before, cur = c->resp[0].sess.q.cur;
    if (i >= 100 && pn[i - 100] > acked) {
      srvrec_ack(c, acked, pn[i - 100] - 1, 1000 + i);
      acked = pn[i - 100];
    }
    srvpace_algo(c, algo); /* the ACKs moved all three */
    c->pth[0].cc.cwnd = cwnd;
    c->pth[0].srtt_ms = 100;
    while (g_srvrun_env.dgring_n < 8) {
      srvpace_voice(&st);
    }
    srvrun_acct_resync(c); /* before counting: what the ACK released */
    before = srvrun_bytes_in_flight(c, 0);
    srvpace_step(&st, 1000 + i);
    sent += srvrun_bytes_in_flight(c, 0) - before;
    voice += 8 - g_srvrun_env.dgring_n;
    if (c->resp[0].sess.q.cur > cur) {
      gap  = u64_max(gap, i - last);
      last = i;
    }
    pn[i] = c->l.path[0].tx_pn;
  }
  CHECK(u64_max(gap, 400 - last) <= max_gap);
  /* the pacer charges a slice's data, not its packet's header */
  CHECK(
      sent <=
      400 * 300 + MAX_DATAGRAM +
          c->resp[0].sess.q.cur / SRVRUN_CHUNK * SRVRUN_DG_PKT_OVERHEAD);
  CHECK(sent >= 400 * 300 * 3 / 4);
  CHECK(voice * 120 * 8 >= sent);
  CHECK(c->l.transport_error == 0);
  g_srvrun_env.dgring_n = 0;
}

/* RFC 9221 5.1 / RFC 9002 7.7: a DATAGRAM backlog does not starve the
 * streams of its connection, with the pacer as the only limit (BBR) and
 * with a congestion window of rate * RTT / 1.25 (CUBIC). */
static void test_srvrun_pace_backlog_leaves_streams_a_share(void) {
  srvpace_backlog(CC_ALGO_BBR, 1u << 20, 15);
  srvpace_backlog(CC_ALGO_CUBIC, 24000, 50);
}

/* The ms until the stream sends its first slice at 100 B/ms, owing debt,
 * beside DATAGRAMs that never run out. Their packets are 600 bytes with a
 * 20-byte client CID, just what the pacer waited for: nothing is left over.
 * 0 = not within a second. */
static u64 srvpace_first_slice_ms(u64 debt, u64* dgrams) {
  static u8     body[8 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_state  st = srvwake_state();
  srvrun_conn*  c  = &st.conns[0];
  u64           i;
  srvwake_paced(c, &f, body, sizeof body);
  srvpace_const(c, 100);
  c->l.path[0].cli_scid_len = 20;
  c->pth[0].pace_debt       = debt;
  *dgrams                   = 0;
  for (i = 1; i <= 1000 && !c->resp[0].sess.q.cur; i++) {
    while (g_srvrun_env.dgring_n < 4) {
      srvpace_queue(&st, 600 - SRVRUN_DG_PKT_OVERHEAD);
    }
    srvpace_step(&st, 1000 + i);
    *dgrams += 4 - g_srvrun_env.dgring_n;
  }
  g_srvrun_env.dgring_n = 0;
  return c->resp[0].sess.q.cur ? i - 1 : 0;
}

/* RFC 9221 5.1 / RFC 9002 7.7: a DATAGRAM backlog pays the streams' debt at
 * no less than half the rate, whatever the packet size: one slice's debt and
 * a full pass's both end. The DATAGRAMs keep the other half. */
static void test_srvrun_pace_backlog_repays_debt(void) {
  u64 dgrams, ms;
  ms = srvpace_first_slice_ms(1099, &dgrams);
  CHECK(ms > 0 && ms <= 2 * 1100 / 100);
  CHECK(dgrams >= 1);
  ms = srvpace_first_slice_ms(22000, &dgrams);
  CHECK(ms > 0 && ms <= 2 * 22000 / 100 + 10);
  CHECK(dgrams * 600 >= 22000 - 600);
}

/* The longest wait of a 120-byte DATAGRAM every 20 ms beside an endless
 * stream over 400 ms at rate B/ms; the stream's bytes in *streamed. */
static u64 srvpace_voice_wait_ms(u64 rate, u64* streamed) {
  static u8     body[60 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_state  st    = srvwake_state();
  srvrun_conn*  c     = &st.conns[0];
  u64           since = 0, worst = 0;
  srvwake_paced(c, &f, body, sizeof body);
  srvpace_const(c, rate);
  for (u64 t = 1000; t <= 1400; t++) {
    if (t % 20 == 0) {
      CHECK(g_srvrun_env.dgring_n == 0); /* the last one left in time */
      srvpace_voice(&st);
      since = t;
    }
    srvpace_step(&st, t);
    if (g_srvrun_env.dgring_n) {
      worst = u64_max(worst, t + 1 - since);
    }
  }
  g_srvrun_env.dgring_n = 0;
  *streamed             = c->resp[0].sess.q.cur;
  return worst;
}

/* RFC 9221 5.1: voice beside a stream at 300 and 600 kbit/s waits for its
 * own packet's tokens and not for the stream's debt, which the slices in
 * between let it off; the stream gets what the voice leaves. */
static void test_srvrun_pace_voice_at_low_rate(void) {
  static const u64 rates[] = {37, 75};
  u64              streamed;
  for (usz k = 0; k < sizeof rates / sizeof rates[0]; k++) {
    /* rounded up to a step, and one step late behind a slice */
    CHECK(srvpace_voice_wait_ms(rates[k], &streamed) <= 164 / rates[k] + 2);
    CHECK(streamed + 21 * 164 + 2 * SRVRUN_CHUNK >= 400 * rates[k]);
  }
}

/* An endless stream beside speakers' DATAGRAMs (200 bytes every 20 ms each:
 * 40 kbit/s and the copy) on a connection its window holds: a link of 50
 * B/ms (400 kbit/s) that acknowledges what one step sent in one go, 100 ms
 * after the last of it left. cwnd 0 leaves the window and the RTT to CUBIC and
 * drops what would queue at the link for more than 100 ms. A DATAGRAM that
 * finds the ring full is not queued, as for the app. */
#define SRVSHARE_MS 60000
#define SRVSHARE_PNS 1024 /* more than are ever in flight */
typedef struct {
  u64 speakers;
  u64 cwnd;
  u64 ms;
  u8  cid_len; /* the client's connection ID */
  int first;   /* datagram_first */
} srvshare_in;
typedef struct {
  u64 silence;   /* the longest without stream data, ms */
  u64 wait;      /* the longest a DATAGRAM waited, ms */
  u64 wait_20s;  /* the same in the first 20 s */
  u64 delivered; /* stream bytes sent */
} srvshare_out;

/* The packets from pn on leave over the link at ms i: ack[] gets when each
 * is acknowledged, 0 = dropped. 1 if one is too large for a DATAGRAM of
 * srvpace_share: stream data, new or resent. */
static int srvshare_link(
    const srvrun_conn* c, u64 from, u64 i, int drops, u64* link, u64* ack) {
  int stream = 0;
  for (u64 pn = from; pn < c->l.path[0].tx_pn; pn++) {
    usz k = sentmeta_find(&c->l.path[0].sent, pn);
    CHECK(k < SENTMETA_CAP);
    stream |= c->l.path[0].sent.pkts[k].sent_bytes > 300;
    ack[pn % SRVSHARE_PNS] = !drops || *link < (i + 100) * 50;
    if (ack[pn % SRVSHARE_PNS]) {
      *link = u64_max(*link, i * 50) + c->l.path[0].sent.pkts[k].sent_bytes;
    }
  }
  for (u64 pn = from; pn < c->l.path[0].tx_pn; pn++) {
    ack[pn % SRVSHARE_PNS] *= *link / 50 + 100;
  }
  return stream;
}

static void srvpace_share(srvshare_in in, srvshare_out* out) {
  static u8       body[SRVSHARE_MS * 50];
  static u64      ack[SRVSHARE_PNS];
  static u64      queued[SRVSHARE_MS];
  struct lp_fix   f;
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = srvwake_state();
  srvrun_conn*    c   = &st.conns[0];
  srvrun_step_ctx ctx = {&cfg, 0, &st, 0, 0};
  u64             acked, link = 0, last = 0;
  usz             qn = 0, gone = 0;
  *out = (srvshare_out){0};
  srvwake_paced(c, &f, body, sizeof body);
  c->s.sdrv.peer_max_datagram_frame_size = 1500;
  c->l.path[0].pn_skip_at                = ~(u64)0;
  c->l.path[0].cli_scid_len              = in.cid_len;
  c->pth[0].cc.algo                      = CC_ALGO_CUBIC;
  c->pth[0].cc.cwnd                      = in.cwnd ? in.cwnd : 12000;
  c->pth[0].srtt_ms                      = 100;
  acked                                  = c->l.path[0].tx_pn;
  g_srvrun_env.datagram_first            = in.first;
  for (u64 i = 1; i <= in.ms; i++) {
    u64 pn     = c->l.path[0].tx_pn;
    ctx.now_ms = c->l.now_ms = 1000 + i;
    for (; acked < pn && ack[acked % SRVSHARE_PNS] <= i; acked++) {
      if (ack[acked % SRVSHARE_PNS]) {
        srvrec_ack(c, acked, acked, 1000 + i);
      }
    }
    c->l.path[0].ack_n = 0;
    if (in.cwnd) { /* the ACKs moved both */
      c->pth[0].cc.cwnd = in.cwnd;
      c->pth[0].srtt_ms = 100;
    }
    for (u64 k = 0; k < in.speakers; k++) {
      if ((i + k) % 20 == 0 && g_srvrun_env.dgring_n < SRVRUN_DGRING_CAP) {
        srvpace_queue(&st, 200);
        queued[qn++ % SRVSHARE_MS] = i;
      }
    }
    srvrun_sess_on_step(&ctx, 0);
    srvpace_step(&st, 1000 + i);
    if (srvshare_link(c, pn, i, !in.cwnd, &link, ack)) {
      last = i;
    }
    for (; gone < qn - g_srvrun_env.dgring_n; gone++) {
      out->wait = u64_max(out->wait, i - queued[gone % SRVSHARE_MS]);
    }
    out->silence = u64_max(out->silence, i - last);
    if (i == 20000) {
      out->wait_20s = out->wait;
    }
  }
  CHECK(c->l.transport_error == 0 && c->up);
  out->delivered              = c->resp[0].sess.q.cur;
  g_srvrun_env.datagram_first = 0;
  g_srvrun_env.dgring_n       = 0;
}

/* RFC 9221 5.1 / 5.4: DATAGRAMs that overload a small congestion window do
 * not silence the streams, whichever goes first: a full packet never fits
 * into the room one ACK frees, so after 800 ms without stream data they
 * wait until it does. */
static void test_srvrun_cwnd_backlog_leaves_streams_a_share(void) {
  for (int k = 0; k < 16; k++) {
    srvshare_in in = {
        k & 1 ? 6 : 15, k & 2 ? 5000 : 8000, 20000, k & 4 ? 0 : 8, k >> 3};
    srvshare_out o;
    srvpace_share(in, &o);
    CHECK(o.silence <= 1000);
    CHECK(!in.first || o.wait <= SRVRUN_DGRING_CAP * 244 * 2 / 50);
  }
}

/* RFC 9221 5.1: what the streams are left costs DATAGRAMs that go first and
 * fit the path no growing queue: the longest wait of a minute is that of its
 * first 20 s. */
static void test_srvrun_cwnd_fitting_dgrams_keep_their_pace(void) {
  for (int k = 0; k < 4; k++) {
    srvshare_in  in = {3, k & 1 ? 5000 : 8000, SRVSHARE_MS, k & 2 ? 0 : 8, 1};
    srvshare_out o;
    srvpace_share(in, &o);
    CHECK(o.silence <= 1000);
    CHECK(o.wait <= 300);
    CHECK(o.wait == o.wait_20s);
  }
}

/* RFC 9221 5.1: the same with the window CUBIC finds behind that link. */
static void test_srvrun_cubic_shares_link(void) {
  srvshare_out o;
  srvpace_share((srvshare_in){3, 0, SRVSHARE_MS, 8, 1}, &o);
  CHECK(o.silence <= 1000);
  CHECK(o.wait <= 300);
  srvpace_share((srvshare_in){6, 0, 20000, 8, 1}, &o);
  CHECK(o.silence <= 1000);
}

/* RFC 9221 5.1: a DATAGRAM held for a late stream leaves in the next tick
 * once that stream is gone, with no packet from the peer. */
static void test_srvrun_late_stream_reset_frees_dgrams(void) {
  struct lp_fix f;
  static u8     body[SRVRUN_CHUNK];
  srvrun_state  st = srvwake_state();
  srvrun_conn*  c  = &st.conns[0];
  srvwake_paced(c, &f, body, sizeof body);
  c->s.sdrv.peer_max_datagram_frame_size = 1500;
  c->pth[0].pace_tokens                  = 5000;
  c->pth[0].cc.cwnd                      = 1000; /* no room for a slice */
  c->stream_wait_ms                      = 1;
  srvpace_voice(&st);
  srvpace_step(&st, 1 + 2 * c->pth[0].srtt_ms);
  CHECK(c->stream_late == 1);
  CHECK(g_srvrun_env.dgring_n == 1);
  c->resp[0].in_use = 0;
  srvpace_step(&st, 2 + 2 * c->pth[0].srtt_ms);
  CHECK(g_srvrun_env.dgring_n == 0);
}

/* RFC 9221 5.1: an ACK the DATAGRAM packet carries costs the streams' debt
 * nothing: it is not charged, as a slice's is not, so the tokens the
 * DATAGRAM waited for still pay its size. */
static void test_srvrun_pace_dg_ack_not_charged(void) {
  struct lp_fix f;
  static u8     body[SRVRUN_CHUNK];
  srvrun_cfg    cfg = srvrec_cfg();
  srvrun_state  st  = srvwake_state();
  srvrun_conn*  c   = &st.conns[0];
  srvwake_paced(c, &f, body, sizeof body);
  srvpace_const(c, 100);
  c->l.path[0].cli_scid_len = 20;
  c->pth[0].pace_debt       = 5000;
  c->pth[0].pace_dg_last    = 1;
  c->pth[0].pace_tokens     = 2 * (120 + SRVRUN_DG_PKT_OVERHEAD);
  c->pth[0].pace_refill_us  = 1000000;
  srvrec_ack_pending_ranges(c);
  srvpace_voice(&st);
  srvrun_dgring_drain(&cfg, &st, 1000000);
  CHECK(g_srvrun_env.dgring_n == 0);
  CHECK(c->l.path[0].app_ack_policy.pending == 0); /* it carried the ACK */
  CHECK(c->pth[0].pace_debt == 5000 - 120 - SRVRUN_DG_PKT_OVERHEAD);
}

/* RFC 9002 7.7: a pass sends one slice of every ready stream, several times
 * the bucket when all are ready, and the pacer waits until all of it is
 * paid: 600 ms at 300 B/ms carry 600 ms of tokens and at most one pass more,
 * and the pause between two passes is one pass's worth. */
static void test_srvrun_pace_rate_many_streams(void) {
  static u8     body[20 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_state  st   = srvwake_state();
  srvrun_conn*  c    = &st.conns[0];
  u64           pass = SRVRUN_RESP_SLOTS * SRVRUN_CHUNK;
  u64           sent = 0, last = 1000, gap = 0;
  srvwake_paced(c, &f, body, sizeof body);
  srvpace_algo(c, CC_ALGO_BBR);
  c->pth[0].cc.cwnd = 1u << 20;
  for (usz i = 1; i < SRVRUN_RESP_SLOTS; i++) {
    c->resp[i].in_use        = 1;
    c->resp[i].stream_id     = 4 * i;
    c->resp[i].stream_credit = 1u << 24;
    wired_sendsess_arm(&c->resp[i].sess, body, sizeof body, SRVRUN_CHUNK);
  }
  for (u64 t = 1000; t <= 1600; t += srvwake_wait(&st, t)) {
    srvpace_step(&st, t);
    if (c->pth[0].acct_inflight > sent) {
      gap  = u64_max(gap, t - last);
      last = t;
      sent = c->pth[0].acct_inflight;
    }
  }
  CHECK(sent > 600 * 300 - pass);
  CHECK(sent <= 600 * 300 + pass);
  CHECK(gap <= pass / 300 + 2);
}

/* 4 ms at rate B/ms with a full bucket at the start, by the loop's own wakes,
 * each lag us late; the most one step sent in *burst. */
static u64 srvpace_fast(u64 rate, u64 lag, u64* burst) {
  static u8     body[120 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_state  st = srvwake_state();
  srvrun_conn*  c  = &st.conns[0];
  srvwake_paced(c, &f, body, sizeof body);
  srvpace_const(c, rate);
  c->pth[0].pace_tokens = SRVRUN_PACE_BURST;
  *burst                = 0;
  for (u64 t = 1000000; t <= 1004000; t += srvwake_wait_us(&st, t) + lag) {
    usz cur = c->resp[0].sess.q.cur;
    srvpace_step_us(&st, t);
    *burst = u64_max(*burst, c->resp[0].sess.q.cur - cur);
  }
  return c->resp[0].sess.q.cur;
}

/* RFC 9002 7.7: a rate of more than one bucket per ms is reached, although
 * the kernel wakes the loop late, and no step sends more than the bucket and
 * the slice that overdraws it. */
static void test_srvrun_pace_rate_fast(void) {
  static const u64 rates[] = {9000, 13000, 20000, 28000};
  for (usz k = 0; k < sizeof rates / sizeof rates[0]; k++) {
    u64 burst;
    u64 n = srvpace_fast(rates[k], 60, &burst);
    CHECK(n + 2 * SRVRUN_PACE_BURST / 5 >= 4 * rates[k]);
    CHECK(n <= 4 * rates[k] + SRVRUN_PACE_BURST + SRVRUN_CHUNK);
    CHECK(burst <= SRVRUN_PACE_BURST + SRVRUN_CHUNK);
  }
}

/* When the pacer lets the next slice go after a refill at 1000 ms: on the
 * ms, as long as half a bucket takes one or more, and on a finer step above
 * that. */
static void test_srvrun_pace_wake_step(void) {
  static const struct {
    u64 rate, debt, us;
  } t[] = {
      {50, 1100, 23000},     /* 400 kbit/s: 22.02 ms */
      {6000, 5000, 1000},    /* 834 us */
      {6001, 5000, 1000},    /* a step of 500 us */
      {6001, 2000, 500},     /* 334 us */
      {20000, 0, 250},       /* half a bucket in 300 us */
      {31250, 0, 125},       /* 250 Mbit/s */
      {31250, 5000, 250},    /* 161 us */
      {(u64)1 << 40, 0, 125} /* no shorter step however fast */
  };
  for (usz k = 0; k < sizeof t / sizeof t[0]; k++) {
    srvrun_conn c = {0};
    cc_init(&c.pth[0].cc);
    srvpace_const(&c, t[k].rate);
    c.pth[0].pace_refill_us = 1000000;
    c.pth[0].pace_debt      = t[k].debt;
    CHECK(srvrun_pace_stream_at_us(&c, 0) == 1000000 + t[k].us);
  }
}

/* The wake asked for is the first step at which the pacer lets a slice go,
 * and 1 us before it still holds. */
static void test_srvrun_pace_wake_is_first_ok(void) {
  static const u64 rates[] = {1, 50, 6001, 14300, 31250, 1000000};
  srvrun_cfg       cfg     = srvrec_cfg();
  for (usz k = 0; k < sizeof rates / sizeof rates[0]; k++) {
    srvrun_conn     c   = {0};
    srvrun_step_ctx ctx = {&cfg, 0, 0, 0, 0};
    u64             at;
    cc_init(&c.pth[0].cc);
    srvpace_const(&c, rates[k]);
    c.pth[0].pace_refill_us = 1000000;
    c.pth[0].pace_debt      = 1100;
    at                      = srvrun_pace_stream_at_us(&c, 0);
    srvpace_clock(at - 1);
    ctx.now_ms = (at - 1) / 1000;
    srvrun_pace_refill(&ctx, &c);
    CHECK(!srvrun_pace_ok(&ctx, &c));
    srvpace_clock(at);
    ctx.now_ms = at / 1000;
    srvrun_pace_refill(&ctx, &c);
    CHECK(srvrun_pace_ok(&ctx, &c));
  }
  srvpace_clock(0);
}

/* 2^24 ms without a send fill the bucket and pay the debt, no more, at a rate
 * whose product with that time is 0 in 64 bits, too; a clock reading before the
 * last refill adds nothing and does not move it back. */
static void test_srvrun_pace_idle_and_backward(void) {
  static const u64 rates[] = {1, 31250, (u64)1 << 40};
  srvrun_cfg       cfg     = srvrec_cfg();
  for (usz k = 0; k < sizeof rates / sizeof rates[0]; k++) {
    srvrun_conn     c   = {0};
    srvrun_step_ctx ctx = {&cfg, 0, 0, 1000 + ((u64)1 << 24), 0};
    cc_init(&c.pth[0].cc);
    srvpace_const(&c, rates[k]);
    c.pth[0].pace_refill_us = 1000000;
    c.pth[0].pace_debt      = SRVRUN_PACE_DEBT_MAX;
    srvrun_pace_refill(&ctx, &c);
    CHECK(c.pth[0].pace_tokens == SRVRUN_PACE_BURST);
    CHECK(c.pth[0].pace_debt == 0);
    c.pth[0].pace_tokens = 7;
    ctx.now_ms           = 500;
    srvrun_pace_refill(&ctx, &c);
    CHECK(c.pth[0].pace_tokens == 7);
    CHECK(c.pth[0].pace_refill_us == (1000 + ((u64)1 << 24)) * 1000);
  }
}

/* The wakes of connections at different rates fall on the steps of the
 * fastest: 10 ms take no more than its 80 of 125 us, and slow ones alone no
 * more than one per ms. */
static usz srvpace_wakes(const u64* rates) {
  static u8     body[120 * SRVRUN_CHUNK];
  struct lp_fix f[3];
  srvrun_state  st = srvwake_state();
  usz           n  = 0;
  for (usz i = 0; i < 3; i++) {
    srvwake_paced(&st.conns[i], &f[i], body, sizeof body);
    srvpace_const(&st.conns[i], rates[i]);
    st.conns[i].pth[0].pace_debt = 300 * i;
  }
  for (u64 t = 1000000; t < 1010000; t += srvwake_wait_us(&st, t)) {
    srvpace_step_us(&st, t);
    n++;
  }
  return n;
}

static void test_srvrun_pace_wakes_shared(void) {
  CHECK(srvpace_wakes((const u64[]){13000, 7000, 50}) <= 41);
  CHECK(srvpace_wakes((const u64[]){5999, 4000, 50}) <= 11);
  CHECK(srvpace_wakes((const u64[]){50, 75, 60}) <= 3);
}

/* The loop's timer pass hands the step's us on to the pacer, and the clock
 * the rest of the step sees is the same reading. */
static void test_srvrun_pace_step_clock(void) {
  static u8     body[4 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_cfg    cfg = srvrec_cfg();
  srvrun_state  st  = srvwake_state();
  srvwake_paced(&st.conns[0], &f, body, sizeof body);
  srvpace_const(&st.conns[0], 31250);
  g_srvrun_env.step_now_on = 1;
  g_srvrun_env.step_now_ms = 1000;
  g_srvrun_env.step_sub_us = 380;
  CHECK(srvrun_now_us(&cfg) == 1000380 && srvrun_now_ms(&cfg) == 1000);
  /* a context of another ms does not borrow this reading's us */
  CHECK(srvrun_step_us(&(srvrun_step_ctx){&cfg, 0, &st, 999, 0}) == 999000);
  srvrun_fire_ptos(&cfg, &st);
  CHECK(st.conns[0].pth[0].pace_refill_us == 1000375);
  g_srvrun_env.step_sub_us = 625;
  srvrun_pump_open_slots(&cfg, &st);
  CHECK(st.conns[0].pth[0].pace_refill_us == 1000625);
  g_srvrun_env.step_now_on = 0;
  srvpace_clock(0);
}

/* A DATAGRAM leaves on the pacer's step, not on the next ms, in the drain at
 * the end of a step and in a slot's own pass. */
static void test_srvrun_pace_datagram_step(void) {
  static u8     body[SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_cfg    cfg = srvrec_cfg();
  srvrun_state  st  = srvwake_state();
  for (int own_pass = 0; own_pass < 2; own_pass++) {
    srvrun_step_ctx ctx = {&cfg, 0, &st, 1000, 0};
    srvwake_paced(&st.conns[0], &f, body, sizeof body);
    srvpace_const(&st.conns[0], 31250);
    st.conns[0].resp[0].in_use = 0;
    srvpace_voice(&st);
    CHECK(srvwake_wait_us(&st, 1000000) == 125);
    srvpace_clock(1000124);
    CHECK(srvrun_dgring_holds(&ctx, 0) == 1);
    srvpace_clock(1000125);
    g_srvrun_env.step_now_on = 1;
    CHECK(srvrun_dgring_holds(&ctx, 0) == 0);
    st.conns[0].pth[0].pace_tokens    = 0;
    st.conns[0].pth[0].pace_refill_us = 1000000;
    if (own_pass) {
      g_srvrun_env.datagram_first = 1;
      srvrun_send_pass(&ctx, 0);
      g_srvrun_env.datagram_first = 0;
    } else {
      srvrun_drain_then_pump(&cfg, &st);
    }
    CHECK(g_srvrun_env.dgring_n == 0);
  }
  g_srvrun_env.step_now_on = 0;
  srvpace_clock(0);
}

/* The debt of an overdraft: paid by the refill before the next slice, gone
 * after an idle spell, never more than one full pass, not carried over to a
 * new path or out of next_send_ms pacing, and none is run up before the
 * first RTT sample, when nothing is paced. */
static void test_srvrun_pace_debt(void) {
  srvrun_conn     c    = {0};
  srvrun_cfg      cfg  = srvrec_cfg();
  srvrun_step_ctx ctx  = {&cfg, 0, 0, 1000, 0};
  pathsel_key     path = {0};
  cc_init(&c.pth[0].cc);
  srvrun_pace_charge(&c, 5000);
  CHECK(c.pth[0].pace_debt == 0);
  c.pth[0].cc.cwnd        = 240000;
  c.pth[0].srtt_ms        = 1000; /* 300 B/ms */
  c.pth[0].pace_refill_us = 1000000;
  c.pth[0].pace_tokens    = 100;
  srvrun_pace_charge(&c, 1000);
  CHECK(c.pth[0].pace_tokens == 0 && c.pth[0].pace_debt == 900);
  ctx.now_ms = 1003;
  srvrun_pace_refill(&ctx, &c);
  CHECK(!srvrun_pace_ok(&ctx, &c)); /* 900 in, 900 owed */
  ctx.now_ms = 1004;
  srvrun_pace_refill(&ctx, &c);
  CHECK(srvrun_pace_ok(&ctx, &c));
  srvrun_pace_charge(&c, 1000000);
  CHECK(c.pth[0].pace_debt == SRVRUN_PACE_DEBT_MAX);
  ctx.now_ms = 1005 + (SRVRUN_PACE_BURST + SRVRUN_PACE_DEBT_MAX) / 300;
  srvrun_pace_refill(&ctx, &c);
  CHECK(c.pth[0].pace_tokens == SRVRUN_PACE_BURST && c.pth[0].pace_debt == 0);
  srvrun_pace_charge(&c, 1000000);
  c.pth[0].cc.cwnd = 30000; /* 32 ms per packet: next_send_ms repays the pass */
  srvrun_pace_next(&ctx, &c);
  CHECK(c.pth[0].next_send_ms > ctx.now_ms && c.pth[0].pace_debt == 0);
  c.pth[0].cc.cwnd = 240000;
  srvrun_pace_charge(&c, 1000000);
  path.peer.addr[0] = 1;
  srvrun_path_cc_restart(&cfg, &c, &path);
  CHECK(c.pth[0].pace_debt == 0);
  CHECK(c.pth[0].next_send_ms == 0); /* the old path's schedule goes too */
}

/* A rate change while debt is owed: the rest of it is paid at the new rate,
 * and the deadline asked for is the first ms the streams may send. */
static void test_srvrun_pace_debt_rate_change(void) {
  static const u64 rates[] = {100, 300, 600};
  srvrun_cfg       cfg     = srvrec_cfg();
  for (usz k = 0; k < sizeof rates / sizeof rates[0]; k++) {
    srvrun_step_ctx ctx = {&cfg, 0, 0, 1001, 0};
    srvrun_conn     c   = {0};
    cc_init_algo(&c.pth[0].cc, CC_ALGO_CUBIC);
    c.pth[0].srtt_ms        = 100;
    c.pth[0].cc.cwnd        = 24000; /* 300 B/ms */
    c.pth[0].pace_refill_us = 1000000;
    c.pth[0].pace_debt      = 2100;
    srvrun_pace_refill(&ctx, &c);
    CHECK(c.pth[0].pace_tokens == 300);
    c.pth[0].cc.cwnd = 80 * rates[k];
    CHECK(
        srvrun_pace_stream_at_us(&c, 0) == (1001 + 1800 / rates[k] + 1) * 1000);
    ctx.now_ms = 1001 + 1800 / rates[k];
    srvrun_pace_refill(&ctx, &c);
    CHECK(!srvrun_pace_ok(&ctx, &c));
    ctx.now_ms++;
    srvrun_pace_refill(&ctx, &c);
    CHECK(srvrun_pace_ok(&ctx, &c));
  }
}

/* One step of the real loop on a silent socket; the wait the next one will
 * ask for. */
static u64 srvwake_step(const srvrun_cfg* cfg, srvrun_state* st) {
  static u8 storage[256];
  mmsg_buf  buf;
  buf.buf = wired_mspan_of(storage, sizeof storage);
  srvrun_step(cfg, st, &buf, 1);
  return srvwake_wait(st, g_srvrun_env.step_now_ms);
}

/* The loop itself: after each step a response the pacer holds asks for the
 * time one slice's debt takes (4 ms at 300 B/ms), and each step sends. Held
 * by cwnd instead, it asks for the whole tick. */
static void test_srvrun_wake_step_paces_stream(void) {
  static u8     body[60 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_cfg    cfg = srvrec_cfg();
  srvrun_state  st  = srvwake_state();
  srvrun_conn*  c   = &st.conns[0];
  sockaddr      sa;
  usz           cur;
  u64           least = ~(u64)0;
  cfg.fd              = wired_udp_socket();
  wired_udp_addr(&sa, 0, (const u8[4]){127, 0, 0, 1});
  CHECK(cfg.fd >= 0 && wired_udp_bind(cfg.fd, &sa) >= 0);
  srvwake_paced(c, &f, body, sizeof body);
  srvwake_step(&cfg, &st); /* spends the first burst */
  for (int i = 0; i < 5; i++) {
    cur = c->resp[0].sess.q.cur;
    CHECK(srvwake_step(&cfg, &st) <= 4);
    CHECK(
        g_srvrun_env.tick_us ==
        g_srvrun_env.step_now_ms * 1000 + g_srvrun_env.step_sub_us);
    CHECK(c->resp[0].sess.q.cur > cur);
  }
  c->pth[0].cc.cwnd = srvrun_bytes_in_flight(c, 0);
  CHECK(srvwake_step(&cfg, &st) == SRVRUN_PTO_MS);
  CHECK(srvwake_step(&cfg, &st) == SRVRUN_PTO_MS);
  /* due in 100 us of the loop's clock, not at its next whole ms */
  g_srvrun_env.step_now_on = 1;
  g_srvrun_env.step_now_ms = g_srvrun_env.tick_us / 1000 + 1;
  g_srvrun_env.step_sub_us = 900;
  c->pth[0].loss_time_us   = (g_srvrun_env.step_now_ms + 1) * 1000;
  for (int i = 0; i < 50; i++) {
    u64 t0 = clock_mono_us();
    CHECK(srvrun_poll_sockets(&cfg, &st) == 0);
    least = u64_min(least, clock_mono_us() - t0);
  }
  CHECK(least >= 100 && least < 1000);
  g_srvrun_env.step_now_on = 0;
  srvpace_clock(0);
  wired_udp_close(cfg.fd);
}

/* A stream that yielded its pump to an overdue DATAGRAM is pumped again in
 * the same step once that has left: no timer of its own would wake the loop
 * for it. A closing connection still sends nothing. */
static void test_srvrun_wake_step_pumps_after_yield(void) {
  static u8     body[60 * SRVRUN_CHUNK];
  struct lp_fix f;
  srvrun_cfg    cfg = srvrec_cfg();
  srvrun_state  st  = srvwake_state();
  srvrun_conn*  c   = &st.conns[0];
  sockaddr      sa;
  usz           cur;
  cfg.fd = wired_udp_socket();
  wired_udp_addr(&sa, 0, (const u8[4]){127, 0, 0, 1});
  CHECK(cfg.fd >= 0 && wired_udp_bind(cfg.fd, &sa) >= 0);
  srvwake_paced(c, &f, body, sizeof body);
  c->s.sdrv.peer_max_datagram_frame_size = 1500;
  c->pth[0].srtt_ms                      = 10;
  srvpace_voice(&st);
  srvrun_dgring_at(&g_srvrun_env, 0)->seen_ms = 1; /* long overdue */
  srvwake_step(&cfg, &st);
  CHECK(g_srvrun_env.dgring_n == 0);
  CHECK(c->resp[0].sess.q.cur > 0);
  cur                   = c->resp[0].sess.q.cur;
  c->closing            = 1;
  c->closing_until_ms   = ~(u64)0;
  c->pth[0].pace_tokens = SRVRUN_PACE_BURST;
  c->pth[0].pace_debt   = 0;
  srvpace_voice(&st);
  srvwake_step(&cfg, &st);
  CHECK(g_srvrun_env.dgring_n == 0); /* the ring shrank: the pump is due */
  CHECK(c->resp[0].sess.q.cur == cur);
  wired_udp_close(cfg.fd);
}

/* RFC 9002 7.8: one step of the real loop sends the first of two DATAGRAMs
 * and the pacer holds the second, while the open stream has nothing ready:
 * pacing holds the sender back, so it is not application limited, also after
 * the pump that follows the drain. Once the second is gone it is. */
static void test_srvrun_wake_step_held_datagram_not_limited(void) {
  static u8     body[100];
  struct lp_fix f;
  srvrun_cfg    cfg = srvrec_cfg();
  srvrun_state  st  = srvwake_state();
  srvrun_conn*  c   = &st.conns[0];
  sockaddr      sa;
  cfg.fd = wired_udp_socket();
  wired_udp_addr(&sa, 0, (const u8[4]){127, 0, 0, 1});
  CHECK(cfg.fd >= 0 && wired_udp_bind(cfg.fd, &sa) >= 0);
  srvwake_paced(c, &f, body, sizeof body);
  srvwake_step(&cfg, &st);
  CHECK(wired_sendq_all_sent(&c->resp[0].sess.q));
  srvpace_const(c, 1);
  c->pth[0].cc.algo        = CC_ALGO_CUBIC;
  c->pth[0].cc.cwnd        = 1u << 20;
  c->pth[0].srtt_ms        = 2u << 20; /* 1 B/ms */
  c->pth[0].pace_debt      = 0;
  c->pth[0].pace_tokens    = 1000 + SRVRUN_DG_PKT_OVERHEAD;
  c->pth[0].pace_refill_us = g_srvrun_env.step_now_ms * 1000;
  srvpace_queue(&st, 1000);
  srvpace_queue(&st, 1000);
  srvwake_step(&cfg, &st);
  CHECK(g_srvrun_env.dgring_n == 1);
  CHECK(!c->pth[0].cc.app_limited);
  c->pth[0].pace_tokens = 1000 + SRVRUN_DG_PKT_OVERHEAD;
  srvwake_step(&cfg, &st);
  CHECK(g_srvrun_env.dgring_n == 0);
  CHECK(c->pth[0].cc.app_limited);
  wired_udp_close(cfg.fd);
}

static void test_srvrun_wake(void) {
  test_srvrun_wake_step_held_datagram_not_limited();
  test_srvrun_pace_backlog_repays_debt();
  test_srvrun_pace_voice_at_low_rate();
  test_srvrun_cwnd_backlog_leaves_streams_a_share();
  test_srvrun_cwnd_fitting_dgrams_keep_their_pace();
  test_srvrun_cubic_shares_link();
  test_srvrun_late_stream_reset_frees_dgrams();
  test_srvrun_pace_dg_ack_not_charged();
  test_srvrun_pace_debt_rate_change();
  test_srvrun_wake_loss_timer();
  test_srvrun_wake_reconfirm();
  test_srvrun_wake_earliest_conn();
  test_srvrun_wake_ack_pending();
  test_srvrun_wake_pto();
  test_srvrun_wake_boot_pto();
  test_srvrun_wake_pacer_only_when_it_blocks();
  test_srvrun_wake_pacer_next_send_wt();
  test_srvrun_wake_fin_only();
  test_srvrun_wake_datagram_held();
  test_srvrun_wake_step_paces_stream();
  test_srvrun_wake_step_pumps_after_yield();
  test_srvrun_pace_backlog_leaves_streams_a_share();
  test_srvrun_pace_rate_own_wake();
  test_srvrun_pace_rate_foreign_wake();
  test_srvrun_pace_rate_stream_and_datagram();
  test_srvrun_pace_rate_many_streams();
  test_srvrun_pace_debt();
  test_srvrun_pace_rate_fast();
  test_srvrun_pace_wake_step();
  test_srvrun_pace_wake_is_first_ok();
  test_srvrun_pace_idle_and_backward();
  test_srvrun_pace_wakes_shared();
  test_srvrun_pace_step_clock();
  test_srvrun_pace_datagram_step();
}

void test_srvrun_rec(void) {
  test_srvrun_wake();
  test_srvrun_rec_time_threshold_latest_rtt();
  test_srvrun_cc_grows_on_datagram_ack();
  test_srvrun_cc_ack_counts_once();
  test_srvrun_cc_skips_old_path();
  test_srvrun_cc_skips_pre_recovery();
  test_srvrun_cc_grows_unrecorded_stream();
  test_srvrun_cc_unrecorded_skips_recovery();
  test_srvrun_pto_unrecorded_tail();
  test_srvrun_pto_unrecorded_before_last();
  test_srvrun_pto_unrecorded_fin();
  test_srvrun_cc_loss_before_growth();
  test_srvrun_cc_loss_in_recovery_new_period();
  test_srvrun_cc_pre_recovery_after_exit();
  test_srvrun_hystart_datagram_rtt();
  test_srvrun_ecn_datagram();
  test_srvrun_rec_granularity_floor();
  test_srvrun_rec_spurious_loss_not_resent();
  test_srvrun_rec_control_packet_counts_inflight();
  test_srvrun_rec_boot_flight_counts_inflight();
  test_srvrun_rec_one_sample_per_frame();
  test_srvrun_rec_no_sample_when_largest_old();
  test_srvrun_rec_no_sample_ack_only();
  test_srvrun_rec_ack_delay_applied();
  test_srvrun_rec_peer_max_ack_delay();
  test_srvrun_rec_loss_timer_fires();
  test_srvrun_rec_loss_timer_suppresses_pto();
  test_srvrun_rec_ack_immediate_on_gap_reorder_ce();
  test_srvrun_rec_ack_prunes_acked_ranges();
  test_srvrun_rec_ack_truncates_ranges();
  test_srvrun_rec_tick_flushes_ack();
  test_srvrun_boot_pto_no_max_ack_delay();
  test_srvrun_boot_pto_resets_on_initial_discard();
  test_srvrun_boot_pto_resets_on_hs_ack();
  test_srvloop_acked_bits();
  test_srvrun_boot_pto_earliest_space();
  test_srvrun_boot_pto_initial_probe_no_handshake();
  test_srvrun_boot_pto_handshake_only_after_initial_acked();
  test_srvrun_boot_pto_skips_acked_handshake();
  test_srvrun_boot_unopened_hs_header_no_replay();
  test_srvrun_boot_hs_ack_only_no_replay();
  test_srvrun_boot_probe_budget_ends_exempt_boot();
  test_srvrun_boot_probe_burst_one_answer();
  test_srvrun_boot_pto_within_antiamp();
  test_srvrun_boot_pto_prefers_held_tail();
  test_srvrun_boot_pto_skips_partially_acked();
  test_srvrun_boot_ack_only_initial_releases_tail();
  test_srvrun_boot_peer_close_drains();
  test_srvrun_late_initial_crypto_past_ch_closes();
  test_srvrun_pto_restarts_on_send();
  test_srvrun_pto_count_resets_on_ack();
  test_srvrun_pto_probe_sends_new_data();
  test_srvrun_pto_probe_retransmits_when_no_new_data();
  test_srvrun_pto_pings_datagram_only();
  test_srvrun_datagram_carries_pending_ack();
  test_srvrun_dg_piggyback_within_cwnd();
  test_srvrun_dg_blocked_by_cwnd();
  test_srvrun_cc_no_growth_app_limited();
  test_srvrun_cc_limited_time_off_cubic_clock();
  test_srvrun_cc_path_restart_while_limited();
  test_srvrun_cc_paced_not_app_limited();
  test_srvrun_cc_debt_app_limited();
  test_srvrun_dg_priority_vs_stream();
  test_srvrun_dg_pending_by_urgency();
  test_srvrun_rec_idle_restarts_on_any_eliciting();
  test_srvrun_rec_skip_gap_recovery();
  test_srvrun_rec_skip_long_transfer_completes();
}
