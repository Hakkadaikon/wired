#include "test.h"

/* Which path carries the data of a connection with several (RFC 10069 3.3, 4.3,
 * 5.5). Reuses the mprec_* fixture (srvrun_mp_rec_test.c). */

#if WIRED_PATH_SLOTS > 1

/* Both paths have answered: rtt0 and rtt1 ms. */
static mprec* mppk_new(usz slices, u64 rtt0, u64 rtt1) {
  mprec* t                          = mprec_new(slices);
  t->c->pth[0].rtt.smoothed_rtt     = rtt0 * 1000;
  t->c->pth[1].rtt.smoothed_rtt     = rtt1 * 1000;
  t->c->l.path[0].pn_skip_at        = VARINT_MAX;
  t->c->l.path[1].pn_skip_at        = VARINT_MAX;
  t->c->mp.slot[0].peer_status_next = 1;
  return t;
}

/* A whole send pass. */
static void mppk_pass(mprec* t, u64 now_ms) {
  t->ctx.now_ms = t->c->l.now_ms = now_ms;
  srvrun_mp_tx_default(t->c, 0);
  srvrun_pump_sess(&t->ctx, 0);
}

static void test_srvrun_mp_pick_rtt(void) {
  mprec*       t = mppk_new(6, 20, 80);
  srvrun_conn* c = t->c;
  CHECK(srvrun_mp_pick(c, 0) == 0 && srvrun_mp_pick(c, 1) == 1);
  CHECK(srvrun_mp_pick(c, 3) == -1);
  c->pth[0].rtt.smoothed_rtt = 90000;
  CHECK(srvrun_mp_pick(c, 0) == 1 && srvrun_mp_pick(c, 2) == 0);
  c->pth[0].rtt.smoothed_rtt = 80000; /* the lower slot at a tie */
  CHECK(srvrun_mp_pick(c, 0) == 0);
  c->mp.slot[0].st = MPATH_VALIDATING;
  CHECK(srvrun_mp_pick(c, 0) == 1 && srvrun_mp_pick(c, 2) == -1);
  c->mp.slot[0].st = MPATH_RETAINED;
  CHECK(srvrun_mp_pick(c, 0) == 1 && srvrun_mp_pick(c, 2) == -1);
  c->mp.slot[0].st  = MPATH_OPEN;
  c->pth[0].skipped = 1;
  CHECK(srvrun_mp_pick(c, 0) == 1 && srvrun_mp_pick(c, 2) == -1);
  c->pth[1].skipped      = 1;
  c->l.path[0].pto_count = 3;
  c->l.path[1].pto_count = 2;
  CHECK(srvrun_mp_pick(c, 0) == 1 && srvrun_mp_pick(c, 2) == -1);
  mprec_done(t);
}

/* A full window sends the rest to the next path in the same pass; with both
 * full it waits. */
static void test_srvrun_mp_pick_spill(void) {
  mprec*       t    = mppk_new(6, 20, 80);
  srvrun_conn* c    = t->c;
  c->pth[0].cc.cwnd = 2 * (u64)srvrun_pkt_max(c);
  c->pth[1].cc.cwnd = 3 * (u64)srvrun_pkt_max(c);
  c->pth[0].srtt_ms = 20;
  mppk_pass(t, 1000);
  CHECK(mprec_on(t->s, 0) == 2 && mprec_on(t->s, 1) == 3 && c->l.txp == 0);
  CHECK(!wired_sendq_all_sent(&t->s->q));
  mppk_pass(t, 1001);
  CHECK(mprec_on(t->s, 0) == 2 && mprec_on(t->s, 1) == 3);
  mprec_ack(t, 1, 0, 0, 1080);
  mppk_pass(t, 1080);
  CHECK(mprec_on(t->s, 1) == 3 && wired_sendq_all_sent(&t->s->q));
  mprec_done(t);
}

/* RFC 9002 7.8: a path that the others leave no data for is application
 * limited, a full one is not. */
static void test_srvrun_mp_pick_limited(void) {
  mprec*       t    = mppk_new(3, 20, 80);
  srvrun_conn* c    = t->c;
  c->pth[0].cc.cwnd = 2 * (u64)srvrun_pkt_max(c);
  mppk_pass(t, 1000);
  CHECK(c->pth[0].cc.app_limited == 0 && c->pth[1].cc.app_limited == 1);
  mprec_done(t);
}

/* RFC 10069 4.3: path 0 is the client's backup. */
static void test_srvrun_mp_pick_backup(void) {
  mprec*       t = mppk_new(6, 20, 80);
  srvrun_conn* c = t->c;
  CHECK(mpath_peer_status(&c->mp, 0, 1, 1) == 1);
  c->pth[1].cc.cwnd = 2 * (u64)srvrun_pkt_max(c);
  mppk_pass(t, 1000);
  CHECK(mprec_on(t->s, 0) == 0 && mprec_on(t->s, 1) == 2);
  CHECK(srvrun_mp_open_slot(c) == 1);
  c->pth[1].skipped = 1; /* the other one does not answer */
  mppk_pass(t, 1001);
  CHECK(mprec_on(t->s, 0) == 6 && mprec_on(t->s, 1) == 0);
  c->pth[1].skipped = 0;
  CHECK(mpath_peer_status(&c->mp, 1, 0, 1) == 1);
  CHECK(srvrun_mp_pick(c, 0) == 0 && srvrun_mp_pick(c, 1) == 1);
  mprec_done(t);
}

/* What is kept starts with the n bytes at p. */
static int mppk_kept(const srvrun_conn* c, const u8* p, usz n) {
  int hits = 0;
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    hits += c->rst[i].pln == n && ct_diffn(c->rst[i].pl, p, n) == 0;
  }
  return hits;
}

/* RFC 9002 6.2.4, RFC 10069 5.7: the probe timeout of a path sends two packets
 * there, however much other data waits for the path it belongs on. */
static void test_srvrun_mp_pick_probe(void) {
  mprec*       t = mppk_new(1, 20, 80);
  srvrun_conn* c = t->c;
  u64          tx0;
  c->mp.slot[1].peer_backup = 1;
  c->pth[0].cc.cwnd         = 1;
  mprec_pump(t, 1, 1000);
  CHECK(mprec_on(t->s, 1) == 1);
  for (int i = 1; i < 4; i++) {
    c->resp[i].in_use        = 1;
    c->resp[i].stream_id     = 4 * (u64)i;
    c->resp[i].stream_credit = 1u << 30;
    wired_sendsess_arm(
        &c->resp[i].sess, t->body, 40 * SRVRUN_CHUNK, SRVRUN_CHUNK);
  }
  c->wtx.resp_idle = 0;
  tx0              = c->l.path[0].tx_pn;
  t->ctx.now_ms    = srvrun_pto_at_ms(c, 1);
  srvrun_pto_slot(&t->ctx, 0);
  CHECK(c->l.path[1].pto_count == 1);
  CHECK(c->l.path[1].tx_pn == 3 && c->l.path[0].tx_pn == tx0);
  /* the next pass is an ordinary one again */
  c->pth[0].cc.cwnd = 1u << 20;
  mppk_pass(t, t->ctx.now_ms + 1);
  CHECK(c->l.path[0].tx_pn > tx0 + 2 && c->l.path[1].tx_pn == 3);
  mprec_done(t);
}

/* WIRED_PATH_POLICY_FAILOVER, and the PATH_STATUS frames that go with a move
 * (RFC 10069 3.3, 4.3): only the newest one of a path is kept. */
static void test_srvrun_mp_pick_failover(void) {
  static const u8 back0[] = {0x7e, 0x76, 0, 0}, avail0[] = {0x7e, 0x77, 0, 1};
  static const u8 avail1[] = {0x7e, 0x77, SRVMP_ID, 0};
  static const u8 back1[]  = {0x7e, 0x76, SRVMP_ID, 1};
  mprec*          t        = mppk_new(6, 80, 20);
  srvrun_conn*    c        = t->c;
  c->mp_failover           = 1;
  c->pth[0].cc.cwnd        = 2 * (u64)srvrun_pkt_max(c);
  mppk_pass(t, 1000);
  CHECK(mprec_on(t->s, 0) == 2 && mprec_on(t->s, 1) == 0);
  CHECK(!mppk_kept(c, avail1, 4));
  c->pth[0].skipped = 1;
  mppk_pass(t, 1001);
  CHECK(mprec_on(t->s, 0) == 0 && mprec_on(t->s, 1) == 6);
  CHECK(mppk_kept(c, back0, 4) == 1 && mppk_kept(c, avail1, 4) == 1);
  c->pth[0].skipped = 0; /* it answers again: the data stays */
  mppk_pass(t, 1002);
  CHECK(srvrun_mp_pick(c, 0) == 1 && srvrun_mp_pick(c, 2) == -1);
  c->mp.slot[1].st = MPATH_RETAINED;
  c->mp.slot[1].st = MPATH_OPEN;
  CHECK(mpath_peer_status(&c->mp, 1, 0, 1) == 1);
  mppk_pass(t, 1003);
  CHECK(srvrun_mp_pick(c, 0) == 0);
  CHECK(mppk_kept(c, back0, 4) == 0 && mppk_kept(c, avail0, 4) == 1);
  CHECK(mppk_kept(c, avail1, 4) == 0 && mppk_kept(c, back1, 4) == 1);
  c->mp.slot[0].st = MPATH_RETAINED; /* no status for it any more */
  mppk_pass(t, 1004);
  CHECK(srvrun_mp_pick(c, 0) == 1 && mppk_kept(c, avail0, 4) == 1);
  c->mp.slot[0].st  = MPATH_OPEN;
  c->pth[0].skipped = c->pth[1].skipped = 1; /* nothing answers: no move */
  c->l.path[1].pto_count                = 5;
  mppk_pass(t, 1005);
  CHECK(srvrun_mp_pick(c, 0) == 0 && c->mp_data == 1);
  mprec_done(t);
}

/* The policy goes from the options to a connection when it gets its paths. */
static void test_srvrun_mp_policy(void) {
  static wired_srvrun_env env;
  mpcid*                  t;
  srvrun_env_take(
      &env, (wired_srvrun_handler){0},
      &(wired_srvrun_opt){.path_policy = WIRED_PATH_POLICY_FAILOVER});
  CHECK(env.path_policy == WIRED_PATH_POLICY_FAILOVER);
  g_srvrun_env.path_policy = WIRED_PATH_POLICY_FAILOVER;
  t                        = mpcid_new();
  CHECK(t->c->mp_failover == 1 && t->c->mp_data == 0);
  mpcid_close(t);
  g_srvrun_env.path_policy = WIRED_PATH_POLICY_RTT;
  t                        = mpcid_new();
  CHECK(t->c->mp_failover == 0);
  mpcid_close(t);
}

/* ACKs, control frames and probes do not follow the data. */
static void test_srvrun_mp_control_any(void) {
  static const u8 md[] = {0x10, 0x44, 0x00}; /* MAX_DATA 1024 */
  mprec*          t    = mppk_new(2, 80, 20);
  srvrun_conn*    c    = t->c;
  u64             tx;
  c->l.rxp = 0; /* a packet arrived on the slower path */
  srvrun_mp_tx_default(c, 1);
  tx = c->l.path[0].tx_pn;
  srvrun_send_kept(&t->cfg, c, md, sizeof md, "");
  CHECK(c->l.path[0].tx_pn == tx + 1 && c->l.path[1].tx_pn == 0);
  srvrun_pump_sess(&t->ctx, 0);
  CHECK(mprec_on(t->s, 1) == 2 && c->l.txp == 0);
  c->rst[0].pln               = 0;
  c->l.path[0].last_elicit_ms = 0;
  tx                          = c->l.path[0].tx_pn;
  mprec_pto(t, 0);
  CHECK(c->l.path[0].tx_pn > tx);
  mprec_done(t);
}

/* A DATAGRAM leaves on the fastest path that has room for it. */
static void test_srvrun_mp_pick_datagram(void) {
  mprec*       t    = mppk_new(1, 20, 80);
  srvrun_conn* c    = t->c;
  c->resp[0].in_use = 0;
  CHECK(srvrun_mp_dg_slot(c, 100, 1000000) == 0);
  c->pth[0].cc.cwnd = 0;
  CHECK(srvrun_mp_dg_slot(c, 100, 1000000) == 1 && c->l.txp == 0);
  CHECK(srvrun_mp_dg_at_us(c, 100) == 0);
  c->pth[1].srtt_ms        = 80; /* 1250 bytes per ms */
  c->pth[1].cc.cwnd        = 80000;
  c->pth[1].pace_refill_us = 1000000;
  CHECK(srvrun_mp_dg_slot(c, 1100, 1000000) == -1);
  CHECK(srvrun_mp_dg_at_us(c, 1100) == 1001000);
  c->pth[0].srtt_ms        = 20;
  c->pth[0].cc.cwnd        = 20000 * 3;
  c->pth[0].pace_refill_us = 1005000;
  c->pth[0].pace_tokens    = 5000;
  CHECK(srvrun_mp_dg_at_us(c, 1100) == 1001000);
  c->pth[1].pace_refill_us = 1009000;
  CHECK(srvrun_mp_dg_at_us(c, 1100) == 1005000);
  c->pth[0].cc.cwnd        = 0;
  c->pth[1].cc.cwnd        = 2000000; /* 31250 bytes per ms */
  c->pth[1].pace_refill_us = 1000000;
  CHECK(srvrun_mp_dg_at_us(c, 1100) == 1000125);
  CHECK(srvrun_mp_dg_slot(c, 1100, 1000124) == -1);
  CHECK(srvrun_mp_dg_slot(c, 1100, 1000125) == 1);
  c->pth[1].skipped = c->pth[0].skipped = 0;
  c->mp_failover                        = 1;
  c->pth[0].cc.cwnd                     = 0;
  CHECK(srvrun_mp_dg_slot(c, 100, 1000000) == -1);
  mprec_done(t);
}

/* A DATAGRAM leaves on the path chosen for it, from the ring and from the
 * connection's own queue. */
static void test_srvrun_mp_dg_path(void) {
  mprec*       t                         = mppk_new(1, 80, 20);
  srvrun_conn* c                         = t->c;
  c->resp[0].in_use                      = 0;
  c->s.sdrv.peer_max_datagram_frame_size = 1200;
  CHECK(
      srvrun_dgring_push(
          &g_srvrun_env, 0, 0, wired_span_of((const u8*)"hi", 2), 0) == 1);
  srvrun_dgring_at(&g_srvrun_env, 0)->conn_gen = c->gen;
  srvrun_dgring_drain(&t->cfg, &t->st, 1000000);
  CHECK(c->l.path[0].tx_pn == 1 && c->l.path[1].tx_pn == 1 && c->l.txp == 0);
  c->wt_active = c->wt_slot_active[0] = 1;
  srvrun_wt_slot(c, 0)->state         = WIRED_WT_ESTABLISHED;
  c->dg_pending                       = 1;
  c->dg_pending_len[0]                = 2;
  srvrun_pump_datagram(&t->ctx, c);
  CHECK(c->l.path[0].tx_pn == 1 && c->l.path[1].tx_pn == 2 && c->l.txp == 0);
  mprec_done(t);
}

/* RFC 9221 5.1: streams that wait for the window of every path are noted, so
 * that the DATAGRAMs let them go first after a while. */
static void test_srvrun_mp_pick_waits(void) {
  mprec*       t    = mppk_new(6, 20, 80);
  srvrun_conn* c    = t->c;
  c->pth[0].cc.cwnd = c->pth[1].cc.cwnd = 0;
  mppk_pass(t, 1000);
  CHECK(c->stream_wait_ms == 1000 && !c->stream_late);
  mppk_pass(t, 1000 + SRVRUN_STREAM_WAIT_MS + 1000);
  CHECK(c->stream_late == 1);
  mprec_done(t);
}

/* BBR's clock runs on every path: PROBE_RTT starts after 10 s without a new
 * lowest RTT. */
static void test_srvrun_mp_cc_tick(void) {
  mprec* t = mppk_new(1, 20, 80);
  for (int i = 0; i < 2; i++) {
    cc_init_algo(&t->c->pth[i].cc, CC_ALGO_BBR);
    bbr_on_rtt(&t->c->pth[i].cc.bbr, 20, 1);
  }
  srvrun_cc_tick(t->c, 20000);
  CHECK(t->c->pth[0].cc.bbr.phase == BBR_PROBE_RTT);
  CHECK(t->c->pth[1].cc.bbr.phase == BBR_PROBE_RTT);
  mprec_done(t);
}

/* The poll wakes for the pacer of a path that may carry the data only: the
 * other one's time would come and go without a packet. */
static void test_srvrun_mp_pick_wake(void) {
  mprec*       t = mppk_new(6, 20, 80);
  srvrun_conn* c = t->c;
  CHECK(srvrun_mp_stream_ready(c, 0) && srvrun_mp_stream_ready(c, 1));
  c->pth[1].cc.cwnd = 0;
  CHECK(srvrun_mp_stream_ready(c, 0) && !srvrun_mp_stream_ready(c, 1));
  c->pth[1].cc.cwnd = 1u << 20;
  CHECK(mpath_peer_status(&c->mp, 0, 1, 1) == 1);
  CHECK(!srvrun_mp_stream_ready(c, 0) && srvrun_mp_stream_ready(c, 1));
  CHECK(c->l.txp == 0);
  mprec_done(t);
}

/* A path that was not opened has nothing in flight. */
static void test_srvrun_mp_acct_open(void) {
  mprec*       t = mppk_new(4, 20, 80);
  srvrun_conn* c = t->c;
  mprec_pump(t, 1, 1000);
  srvrun_acct_resync(c);
  CHECK(c->pth[1].acct_inflight == 4 * SRVRUN_CHUNK);
  CHECK(c->pth[0].acct_inflight == 0);
  c->mp.slot[1].st = MPATH_RETAINED; /* until the slot is freed */
  srvrun_acct_resync(c);
  CHECK(c->pth[1].acct_inflight == 4 * SRVRUN_CHUNK);
  CHECK(c->pth[0].acct_inflight == 0);
  mprec_done(t);
}

/* --- a client on two networks --- */

#define MPPK_BODY (1u << 20)
#define MPPK_ACKS 4096

/* What the client has to acknowledge, in the order of arrival. */
typedef struct {
  u64 pn[MPPK_ACKS], at[MPPK_ACKS];
  usz head, tail;
  u64 next; /* the number of the next packet that arrives */
  u64 rtt;
  usz bytes;
} mppk_net;

typedef struct {
  mprec*   t;
  mppk_net net[2];
  u64      now, last, gap; /* the longest time without new bytes */
  usz      got;            /* bytes that arrived for the first time */
  u32      rnd;
  u32      loss; /* percent */
  int      dead; /* path 0 carries nothing any more */
  int      bad;  /* bytes that are not the body's */
} mppk_sim;

static u8       g_mppk_body[MPPK_BODY], g_mppk_seen[MPPK_BODY];
static mppk_sim g_mppk;

static mppk_sim* mppk_start(u64 rtt0, u64 rtt1) {
  mppk_sim* m = &g_mppk;
  bytes_memset(m, 0, sizeof *m);
  bytes_memset(g_mppk_seen, 0, sizeof g_mppk_seen);
  for (usz i = 0; i < MPPK_BODY; i++) {
    g_mppk_body[i] = (u8)(i * 7 + (i >> 8) + (i >> 16));
  }
  m->t          = mppk_new(1, rtt0, rtt1);
  m->net[0].rtt = rtt0;
  m->net[1].rtt = rtt1;
  m->now = m->last = 1000;
  for (int i = 0; i < 2; i++) {
    cc_init_algo(&m->t->c->pth[i].cc, CC_ALGO_CUBIC);
    m->net[i].next = m->t->c->l.path[i].tx_pn;
  }
  wired_sendsess_arm(m->t->s, g_mppk_body, MPPK_BODY, SRVRUN_CHUNK);
  return m;
}

static int mppk_lost(mppk_sim* m, int p) {
  m->rnd = m->rnd * 1103515245u + 12345u;
  return (p == 0 && m->dead) || (m->rnd >> 16) % 100 < m->loss;
}

static void mppk_bytes(mppk_sim* m, const stream_frame* f) {
  usz was = m->got;
  for (u64 i = 0; i < f->length; i++) {
    u64 at = f->offset + i;
    m->bad += at >= MPPK_BODY || f->data[i] != g_mppk_body[at];
    m->got += at < MPPK_BODY && !g_mppk_seen[at];
    g_mppk_seen[at % MPPK_BODY] = 1;
  }
  if (m->got > was) {
    m->gap  = u64_max(m->gap, m->now - m->last);
    m->last = m->now;
  }
}

/* The STREAM data in packet pkt of path p. */
static void mppk_read(mppk_sim* m, int p, wired_span pkt) {
  static u8              copy[PMTU_MAX];
  const initial_keys*    k;
  aes128                 hp;
  wired_span             pl = {0, 0};
  framewalk              it;
  framewalk_item         fr;
  stream_frame           f;
  hspkt_onertt_open_desc d = {
      wired_mspan_of(copy, pkt.n), 6, m->net[p].next, p ? SRVMP_ID : 0};
  bytes_memcpy(copy, pkt.p, pkt.n);
  CHECK(keysched_get(&m->t->c->s.sched, KS_SERVER_AP, &k) == 1);
  aes128_init(&hp, k->hp);
  CHECK(hspkt_onertt_open(&(protect_keys){k, &hp, 0}, &d, &pl) == 1);
  framewalk_init(&it, pl.p, pl.n);
  while (framewalk_next(&it, &fr)) {
    if (fr.type >= 8 && fr.type < 16) {
      CHECK(frame_get_stream(fr.start, fr.remaining, &f) != 0);
      if (f.stream_id == 0) { /* else the control stream's SETTINGS again */
        mppk_bytes(m, &f);
        m->net[p].bytes += f.length;
      }
    }
  }
}

static void mppk_arrive(mppk_sim* m, int p) {
  static u8 pkt[PMTU_MAX];
  mppk_net* n = &m->net[p];
  usz       len;
  while ((len = rfcpin_recv(m->t->fd[p], pkt)) != 0) {
    if (!mppk_lost(m, p)) {
      mppk_read(m, p, wired_span_of(pkt, len));
      n->pn[n->tail % MPPK_ACKS]   = n->next;
      n->at[n->tail++ % MPPK_ACKS] = m->now + n->rtt;
    }
    n->next++;
  }
}

static void mppk_acks(mppk_sim* m, int p) {
  mppk_net* n = &m->net[p];
  while (n->head < n->tail && n->at[n->head % MPPK_ACKS] <= m->now) {
    u64 pn = n->pn[n->head++ % MPPK_ACKS];
    if (!(p == 0 && m->dead)) {
      mprec_ack(m->t, p, pn, pn, m->now);
    }
  }
}

/* until bytes have arrived, or 60 s are over. */
static void mppk_run(mppk_sim* m, usz until) {
  for (u64 end = m->now + 60000; m->got < until && m->now < end; m->now += 5) {
    mppk_acks(m, 0);
    mppk_acks(m, 1);
    mprec_tick(m->t, m->now);
    mppk_arrive(m, 0);
    mppk_arrive(m, 1);
  }
}

/* RFC 10069 3.3: 1 MB over both paths at once. */
static void test_srvrun_mp_stream_two_paths(void) {
  for (u32 loss = 0; loss <= 5; loss += 5) {
    mppk_sim* m = mppk_start(20, 40);
    m->loss     = loss;
    mppk_run(m, MPPK_BODY);
    CHECK(m->got == MPPK_BODY && m->bad == 0);
    CHECK(m->net[0].bytes > MPPK_BODY / 10 && m->net[1].bytes > MPPK_BODY / 10);
    mprec_done(m->t);
  }
}

/* Path 0 dies in the middle of the response, which goes on without a gap longer
 * than three PTOs there (one, and the second, doubled) and a round trip here.
 */
static void test_srvrun_mp_pick_dead(void) {
  for (int policy = 0; policy < 2; policy++) {
    mppk_sim* m = mppk_start(20, 80);
    u64       pto;
    m->t->c->mp_failover = (u8)policy;
    mppk_run(m, MPPK_BODY / 3);
    CHECK(m->net[1].bytes == 0 || !policy);
    m->dead = 1;
    m->gap  = 0;
    pto     = srvrun_pto_deadline_ms(m->t->c, 0, 0);
    mppk_run(m, MPPK_BODY);
    CHECK(m->got == MPPK_BODY && m->bad == 0);
    CHECK(m->gap <= 3 * pto + 80 + 25); /* 25: the poll tick */
    CHECK(m->t->c->mp_data == policy);
    mprec_done(m->t);
  }
}

#endif

void test_srvrun_mp_picking(void) {
#if WIRED_PATH_SLOTS > 1
  test_srvrun_mp_pick_rtt();
  test_srvrun_mp_pick_spill();
  test_srvrun_mp_pick_limited();
  test_srvrun_mp_pick_backup();
  test_srvrun_mp_pick_probe();
  test_srvrun_mp_pick_failover();
  test_srvrun_mp_policy();
  test_srvrun_mp_control_any();
  test_srvrun_mp_pick_datagram();
  test_srvrun_mp_dg_path();
  test_srvrun_mp_pick_waits();
  test_srvrun_mp_cc_tick();
  test_srvrun_mp_pick_wake();
  test_srvrun_mp_acct_open();
  test_srvrun_mp_stream_two_paths();
  test_srvrun_mp_pick_dead();
#endif
}
