#include "test.h"

/* Loss recovery, congestion control and path MTU of a connection with two
 * paths (RFC 10069 5.3 to 5.8). Reuses the srvmp_* (srvrun_mp_test.c),
 * srvrec_* and rfcpin_* fixtures. */

#if WIRED_PATH_SLOTS > 1

#define MPREC_SLICES 134

/* A connection with two open paths, each to its own client socket, and
 * resp[0] armed. */
typedef struct {
  struct lp_fix   f;
  u8              obuf[1024];
  u8              body[MPREC_SLICES * SRVRUN_CHUNK];
  u8              left0[MPREC_SLICES]; /* chunks seen in flight on path 0 */
  srvrun_conn*    c;
  wired_sendsess* s;
  i64             sfd, fd[2];
  srvrun_cfg      cfg;
  srvrun_state    st;
  srvrun_step_ctx ctx;
} mprec;

static mprec g_mprec;

/* No probe of a larger packet is due: only what a test asks for leaves. */
static void mprec_path(mprec* t, int i) {
  srvrun_pth* p       = &t->c->pth[i];
  t->fd[i]            = srvmp_client_sock((u16)(4470 + i), &p->peer);
  p->tx_fd            = t->sfd;
  p->cc.cwnd          = 1u << 20;
  p->pmtu.phase       = PMTU_PHASE_COMPLETE;
  p->pmtu.complete_at = 0;
}

static mprec* mprec_new(usz slices) {
  mprec*     t  = &g_mprec;
  wired_obuf ob = {t->obuf, sizeof t->obuf, 0};
  bytes_memset(t, 0, sizeof *t);
  t->c = sr_test_conns();
  srvrec_conn(t->c, &t->f, t->body, slices * SRVRUN_CHUNK, &ob);
  srvmp_open_second(t->c);
  t->s                        = &t->c->resp[0].sess;
  t->c->resp[0].stream_credit = 1u << 30;
  t->c->conn_credit           = 1u << 30;
  t->c->wtx.send_free         = 0; /* in_use set by hand */
  t->sfd                      = wired_udp_socket();
  t->cfg                      = rfcpin_cfg(t->sfd);
  t->st                       = (srvrun_state){0, t->c};
  t->ctx                      = (srvrun_step_ctx){&t->cfg, 0, &t->st, 1000, 0};
  mprec_path(t, 0);
  mprec_path(t, 1);
  return t;
}

static void mprec_done(mprec* t) {
  wired_udp_close(t->sfd);
  wired_udp_close(t->fd[0]);
  wired_udp_close(t->fd[1]);
}

/* A pump pass at now_ms whose packets leave on slot. */
static void mprec_pump(mprec* t, int slot, u64 now_ms) {
  t->ctx.now_ms = t->c->l.now_ms = now_ms;
  t->c->l.txp                    = (u8)slot;
  srvrun_pump_sess(&t->ctx, 0);
}

static void mprec_tick(mprec* t, u64 now_ms) {
  t->ctx.now_ms            = now_ms;
  g_srvrun_env.step_now_ms = now_ms;
  srvrun_tick_slot(&t->ctx, 0);
}

/* The next probe timeout of slot. */
static void mprec_pto(mprec* t, int slot) {
  mprec_tick(t, srvrun_pto_at_ms(t->c, slot));
}

/* An ACK of slot's packets [lo, hi], by number. */
static void mprec_ack(mprec* t, int slot, u64 lo, u64 hi, u64 now_ms) {
  srvloop_path* p = &t->c->l.path[slot];
  t->ctx.now_ms   = now_ms;
  p->ack_lo[0]    = pnkey_of(slot, lo);
  p->ack_hi[0]    = pnkey_of(slot, hi);
  p->ack_n        = 1;
  p->largest      = hi;
  srvrun_feed_acks(&t->ctx, &t->cfg, t->c);
  p->ack_n = 0;
}

/* Slices of s in flight on slot. */
static usz mprec_on(const wired_sendsess* s, int slot) {
  usz n = 0;
  for (usz i = 0; i < s->log_hi; i++) {
    n += s->log[i].inflight && pnkey_on(s->log[i].pn, slot);
  }
  return n;
}

/* RFC 10069 5.3: a full window stops its own path only, also for data that
 * moves there from another path. */
static void test_srvrun_mp_rec_cwnd(void) {
  mprec* t             = mprec_new(6);
  t->c->pth[0].cc.cwnd = 2 * (u64)srvrun_pkt_max(t->c);
  mprec_pump(t, 0, 1000);
  CHECK(mprec_on(t->s, 0) == 2 && mprec_on(t->s, 1) == 0);
  mprec_pump(t, 1, 1000);
  CHECK(mprec_on(t->s, 0) == 2 && mprec_on(t->s, 1) == 4);
  t->c->pth[1].skipped = 1;
  mprec_pump(t, 0, 1000);
  CHECK(mprec_on(t->s, 0) == 2 && mprec_on(t->s, 1) == 0);
  CHECK(t->s->requeue_n == 4);
  t->c->pth[0].cc.cwnd += srvrun_pkt_max(t->c);
  mprec_pump(t, 0, 1000);
  CHECK(mprec_on(t->s, 0) == 3 && t->s->requeue_n == 3);
  mprec_done(t);
}

/* RFC 9002 7.7: data that moved is paced like any other, and the poll wakes
 * for it. */
static void test_srvrun_mp_rec_paced(void) {
  mprec*      t = mprec_new(6);
  srvrun_pth* p = &t->c->pth[0];
  mprec_pump(t, 1, 1000);
  CHECK(mprec_on(t->s, 1) == 6);
  t->c->pth[1].skipped = 1;
  p->srtt_ms           = 50;
  p->cc.cwnd           = 120000; /* 3000 bytes per ms */
  p->pace_refill_ms    = 1000;
  p->pace_debt         = 9000;
  mprec_pump(t, 0, 1000);
  CHECK(mprec_on(t->s, 0) == 0 && t->s->requeue_n == 6);
  CHECK(srvrun_stream_ready(t->c) == 1);
  mprec_pump(t, 0, 1010);
  CHECK(mprec_on(t->s, 0) == 6);
  CHECK(srvrun_stream_ready(t->c) == 0);
  mprec_done(t);
}

/* RFC 10069 5.7: after two PTOs in a row on a path, its data and its kept
 * frames leave on the other one, and it carries only PINGs until it answers. */
static void test_srvrun_mp_rec_skip(void) {
  static const u8 md[] = {0x10, 0x44, 0x00}; /* MAX_DATA 1024 */
  mprec*          t    = mprec_new(4);
  srvrun_conn*    c    = t->c;
  u64             tx1;
  mprec_pump(t, 1, 1000);
  srvrun_rst_keep(c, md, sizeof md);
  c->l.txp = 0;
  srvrun_rst_keep(c, md, sizeof md);
  c->rst[0].tries = c->rst[1].tries = 1;
  CHECK(mprec_on(t->s, 1) == 4 && pnkey_slot(c->rst[0].pn) == 1);
  c->rst[0].due_ms = c->rst[1].due_ms = 100000;
  mprec_pto(t, 1);
  CHECK(c->l.path[1].pto_count == 1 && c->pth[1].skipped == 0);
  CHECK(mprec_on(t->s, 1) == 6 && mprec_on(t->s, 0) == 0); /* two copies */
  CHECK(pnkey_slot(c->rst[0].pn) == 1);
  tx1 = c->l.path[1].tx_pn;
  mprec_pto(t, 1);
  CHECK(c->l.path[1].pto_count == 2 && c->pth[1].skipped == 1);
  CHECK(mprec_on(t->s, 1) == 0 && mprec_on(t->s, 0) == 6);
  CHECK(c->l.path[1].tx_pn == tx1 + 1); /* the PING */
  CHECK(c->l.path[0].pto_count == 0);
  CHECK(c->rst[0].pln != 0 && pnkey_slot(c->rst[0].pn) == 0);
  CHECK(c->rst[0].tries == SRVRUN_PTO_MAX - 1);
  CHECK(c->rst[1].tries == 1 && c->rst[1].due_ms == 100000);
  c->l.rxp = 1; /* a packet arrives on it: new data still goes elsewhere */
  srvrun_mp_tx_default(c, 1);
  CHECK(c->l.txp == 0);
  mprec_ack(t, 0, 0, c->l.path[0].tx_pn, t->ctx.now_ms);
  c->rst[0].pln = 0;
  c->rst[1].pln = sizeof md; /* kept on it since: moved only once */
  c->rst[1].pn  = pnkey_of(1, 900);
  mprec_pto(t, 1);
  CHECK(c->rst[1].tries == 1);
  c->rst[1].pln = 0;
  CHECK(c->l.path[1].pto_count == 3 && c->l.path[1].tx_pn == tx1 + 2);
  mprec_ack(t, 1, tx1, tx1, t->ctx.now_ms + 1);
  CHECK(c->pth[1].skipped == 0 && c->l.path[1].pto_count == 0);
  srvrun_mp_tx_default(c, 1);
  CHECK(c->l.txp == 1);
  mprec_done(t);
}

/* A path without an open alternative is probed as before. */
static void test_srvrun_mp_rec_skip_alone(void) {
  mprec* t            = mprec_new(3);
  t->c->mp.slot[0].st = MPATH_RETAINED;
  mprec_pump(t, 1, 1000);
  mprec_pto(t, 1);
  mprec_pto(t, 1);
  CHECK(t->c->l.path[1].pto_count == 2 && t->c->pth[1].skipped == 0);
  CHECK(mprec_on(t->s, 0) == 0 && mprec_on(t->s, 1) == 7);
  mprec_done(t);
}

/* A FIN without data is in flight too. */
static void test_srvrun_mp_rec_skip_fin(void) {
  mprec*         t = mprec_new(1);
  srvrun_wtsend* w = &t->c->wtsend[0];
  mprec_pump(t, 1, 1000);
  t->c->resp[0].in_use = 0;
  w->in_use            = 1;
  t->c->wtx.send_free  = 0;
  w->stream_id         = 19;
  w->stream_credit     = 5000;
  w->append_open       = 1;
  w->fin_only_pending  = 1;
  wired_sendsess_arm(&w->sess, t->body, 0, SRVRUN_CHUNK);
  mprec_pump(t, 1, 1000);
  CHECK(mprec_on(&w->sess, 1) == 1 && w->sess.inflight_sum == 0);
  mprec_pto(t, 1);
  mprec_pto(t, 1);
  CHECK(mprec_on(&w->sess, 1) == 0 && mprec_on(&w->sess, 0) >= 1);
  CHECK(mprec_on(t->s, 1) == 1); /* a freed slot's log is stale */
  mprec_done(t);
}

static void mprec_mark(mprec* t) {
  for (usz i = 0; i < t->s->log_hi; i++) {
    const wired_sent_slice* e = &t->s->log[i];
    if (e->inflight && pnkey_on(e->pn, 0)) {
      t->left0[e->sl.offset / SRVRUN_CHUNK] = 1;
    }
  }
}

/* A full log moves too, although the requeue has room for a part of it at a
 * time. */
static void test_srvrun_mp_rec_skip_full(void) {
  mprec* t = mprec_new(MPREC_SLICES);
  usz    n = 0;
  u64    third;
  mprec_pump(t, 1, 1000);
  CHECK(mprec_on(t->s, 1) == WIRED_SENDSESS_LOG);
  while (t->s->requeue_n < SENDSESS_REQUEUE_CAP - 126) {
    CHECK(sendsess_push(t->s, &t->s->log[0].sl, t->s->log[0].pn + 1) == 1);
  }
  mprec_pto(t, 1);
  mprec_pto(t, 1);
  CHECK(t->c->pth[1].skipped == 1);
  third = srvrun_pto_at_ms(t->c, 1);
  mprec_mark(t);
  for (u64 ms = t->ctx.now_ms + 25; ms < third && mprec_on(t->s, 0); ms += 25) {
    mprec_ack(t, 0, 0, t->c->l.path[0].tx_pn - 1, ms);
    mprec_tick(t, ms);
    mprec_mark(t);
  }
  CHECK(t->c->l.path[1].pto_count == 2);
  for (usz i = 0; i < WIRED_SENDSESS_LOG; i++) {
    n += t->left0[i];
  }
  CHECK(n == WIRED_SENDSESS_LOG && mprec_on(t->s, 1) == 0);
  mprec_done(t);
}

/* RFC 9000 13.3: a late ACK on the skipped path ends the resend of what it
 * names. */
static void test_srvrun_mp_rec_skip_late_ack(void) {
  mprec* t = mprec_new(4);
  mprec_pump(t, 1, 1000);
  t->c->pth[1].skipped = 1;
  t->c->pth[0].cc.cwnd = 0;
  mprec_pump(t, 0, 1100);
  CHECK(t->s->requeue_n == 4);
  mprec_ack(t, 1, 1, 1, 1200);
  CHECK(t->s->requeue_n == 3 && t->c->pth[1].skipped == 0);
  t->c->pth[0].cc.cwnd = 1u << 20;
  mprec_pump(t, 0, 1200);
  mprec_mark(t);
  CHECK(mprec_on(t->s, 0) == 3);
  CHECK(t->left0[0] && !t->left0[1] && t->left0[2] && t->left0[3]);
  mprec_done(t);
}

/* With every open path skipped the one with fewer PTOs is used, and what is in
 * flight on it is not sent again in each pass. */
static void test_srvrun_mp_rec_skip_all(void) {
  mprec* t = mprec_new(4);
  u64    tx0;
  mprec_pump(t, 0, 1000);
  tx0                       = t->c->l.path[0].tx_pn;
  t->c->pth[0].skipped      = 1;
  t->c->pth[1].skipped      = 1;
  t->c->l.path[0].pto_count = 3;
  t->c->l.path[1].pto_count = 4;
  srvrun_mp_tx_default(t->c, 0);
  CHECK(t->c->l.txp == 0);
  mprec_pump(t, 0, 1010);
  CHECK(mprec_on(t->s, 0) == 4 && t->c->l.path[0].tx_pn == tx0);
  CHECK(srvrun_mp_other_open(t->c, 0) == 1);
  t->c->l.path[0].pto_count = 5;
  srvrun_mp_tx_default(t->c, 0);
  CHECK(t->c->l.txp == 1);
  t->c->pth[0].skipped = 0;
  srvrun_mp_tx_default(t->c, 0);
  CHECK(t->c->l.txp == 0);
  t->c->mp.slot[1].st = MPATH_VALIDATING;
  CHECK(srvrun_mp_other_open(t->c, 0) == -1);
  mprec_done(t);
}

/* An unacknowledged HANDSHAKE_DONE on a skipped path is sent on the other. */
static void test_srvrun_mp_rec_skip_confirm(void) {
  mprec*       t = mprec_new(1);
  srvrun_conn* c = t->c;
  u64          tx1;
  c->resp[0].in_use = 0;
  srvmp_ctrl(c, 1, 1, 1000);
  c->l.confirm_frames[0]  = 0x1e;
  c->l.confirm_frames_len = 1;
  c->l.ackst.hs_done_pn1  = pnkey_of(1, 0) + 1;
  CHECK(srvrun_reconfirm_lost(c) == 0);
  c->pth[1].skipped          = 1;
  c->l.path[1].pto_count     = 2;
  tx1                        = c->l.path[1].tx_pn;
  c->l.ackst.reconfirm_at_ms = 0;
  mprec_tick(t, 1010);
  CHECK(pnkey_slot(c->l.ackst.hs_done_pn1 - 1) == 0);
  CHECK(c->l.path[1].tx_pn == tx1);
  mprec_pto(t, 1);
  CHECK(pnkey_slot(c->l.ackst.hs_done_pn1 - 1) == 0);
  CHECK(c->l.path[1].tx_pn == tx1 + 1);
  mprec_done(t);
}

/* RFC 10069 5.6, 5.8: a slice cut for a path of 1452 bytes is cut again for one
 * of 1200, and a lost probe on one path says nothing about the other. */
static void test_srvrun_mp_rec_pmtu(void) {
  mprec*       t = mprec_new(8);
  srvrun_conn* c = t->c;
  u8           pkt[PMTU_MAX];
  usz          n, all = 0, max0;
  c->pth[0].pmtu.validated = PMTU_MAX;
  c->mp.slot[1].st         = MPATH_IDLE;
  srvrun_pmtu_rechunk(c, 0);
  mprec_pump(t, 0, 1000);
  max0 = rfcpin_recv(t->fd[0], pkt);
  CHECK(max0 > PMTU_BASE && max0 <= PMTU_MAX);
  c->mp.slot[1].st = MPATH_OPEN;
  srvrun_pmtu_rechunk(c, 1);
  CHECK(c->pth[0].pmtu.validated == PMTU_MAX);
  c->pth[0].skipped = 1;
  mprec_pump(t, 1, 1010);
  while ((n = rfcpin_recv(t->fd[1], pkt)) != 0) {
    CHECK(n <= PMTU_BASE);
    all += n;
  }
  CHECK(all > 8 * SRVRUN_CHUNK && mprec_on(t->s, 0) == 0);
  pmtu_set_max(&c->pth[1].pmtu, PMTU_MAX);
  c->pth[1].pmtu.phase      = PMTU_PHASE_SEARCHING;
  c->pth[1].pmtu_probe_pn   = pnkey_of(1, 100);
  c->pth[1].pmtu_probe_size = 1400;
  c->pth[1].largest_acked   = pnkey_of(1, 103);
  c->l.path[1].tx_pn        = 104;
  mprec_pump(t, 1, 1020);
  CHECK(c->pth[1].pmtu.probe_count == 1 && c->pth[0].pmtu.probe_count == 0);
  CHECK(c->pth[0].pmtu.validated == PMTU_MAX);
  mprec_done(t);
}

/* RFC 9002 7.6.2 on one path: a packet acknowledged meanwhile on the other
 * path does not interrupt the period, and that path's window stays. */
static void test_srvrun_mp_rec_persistent(void) {
  mprec*       t = mprec_new(12);
  srvrun_conn* c = t->c;
  u64          cwnd0;
  c->pth[1].rtt.smoothed_rtt = 10000;
  c->pth[1].rtt.rttvar       = 5000;
  c->pth[1].rtt.have_sample  = 1;
  c->pth[1].latest_rtt_ms    = 10;
  c->pth[1].rtt_from_pn      = pnkey_of(1, 0);
  for (u64 i = 0; i < 6; i++) {
    srvrec_log(c, pnkey_of(1, i), 1000 + 500 * i);
  }
  srvrec_log(c, pnkey_of(0, 50), 2000);
  srvrec_log(c, pnkey_of(1, 6), 4000);
  c->l.path[0].tx_pn = 51;
  c->l.path[1].tx_pn = 7;
  mprec_ack(t, 0, 50, 50, 2100);
  cwnd0 = c->pth[0].cc.cwnd;
  mprec_ack(t, 1, 6, 6, 4100);
  /* the minimum, and the packet just acknowledged */
  CHECK(c->pth[1].cc.cwnd <= CC_MIN_WINDOW + SRVRUN_CHUNK);
  CHECK(c->pth[0].cc.cwnd == cwnd0);
  mprec_done(t);
}

/* One packet on path 1 at t, acknowledged ms later in a packet on path rx. */
static void mprec_sample(mprec* t, int rx, u64 at, u64 ms, u64 cli_pn) {
  srvrun_conn* c  = t->c;
  u64          pn = c->l.path[1].tx_pn;
  srvmp_ctrl(c, 1, 1, at);
  srvmp_step_ack(
      &(wired_srvloop_conn){&c->l, &c->s}, rx, cli_pn, SRVMP_ID, pn, pn);
  srvmp_feed_step(c, at + ms);
  c->l.path[1].ack_n = 0;
}

/* RFC 10069 5.4: every new acknowledgement gives a sample, whichever path
 * carried it. A model that keeps the lowest delay takes a higher one only
 * once the old one has expired. */
static void test_srvrun_mp_rec_delay(void) {
  mprec*      t = mprec_new(1);
  srvrun_pth* p = &t->c->pth[1];
  u64         at;
  t->c->resp[0].in_use = 0;
  cc_init_algo(&p->cc, CC_ALGO_BBR);
  mprec_sample(t, 0, 1000, 110, 0);
  CHECK(p->latest_rtt_ms == 110 && p->cc.bbr.rtprop_ms == 110);
  mprec_sample(t, 1, 2000, 200, 0);
  CHECK(p->latest_rtt_ms == 200 && p->cc.bbr.rtprop_ms == 110);
  CHECK(p->rtt.smoothed_rtt > 110000);
  mprec_sample(t, 0, 3000, 100, 1);
  CHECK(p->latest_rtt_ms == 100 && p->cc.bbr.rtprop_ms == 100);
  at = 3100 + BBR_RTPROP_WIN_MS;
  mprec_sample(t, 1, at - 200, 200, 1);
  CHECK(p->latest_rtt_ms == 200 && p->cc.bbr.rtprop_ms == 100);
  mprec_sample(t, 1, at - 199, 200, 2);
  CHECK(p->cc.bbr.rtprop_ms == 200);
  CHECK(t->c->pth[0].latest_rtt_ms == 0);
  mprec_done(t);
}
#endif

void test_srvrun_mp_rec(void) {
#if WIRED_PATH_SLOTS > 1
  test_srvrun_mp_rec_cwnd();
  test_srvrun_mp_rec_paced();
  test_srvrun_mp_rec_skip();
  test_srvrun_mp_rec_skip_alone();
  test_srvrun_mp_rec_skip_fin();
  test_srvrun_mp_rec_skip_full();
  test_srvrun_mp_rec_skip_late_ack();
  test_srvrun_mp_rec_skip_all();
  test_srvrun_mp_rec_skip_confirm();
  test_srvrun_mp_rec_pmtu();
  test_srvrun_mp_rec_persistent();
  test_srvrun_mp_rec_delay();
#endif
}
