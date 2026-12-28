#include "test.h"

/* The path policies under measurement (srvrun_mp_sched.c). Reuses the mppk_*
 * fixture (srvrun_mp_pick_test.c). */

#if WIRED_PATH_SLOTS > 1

static mprec* mpps_new(u8 policy, usz slices, u64 rtt0, u64 rtt1) {
  mprec* t        = mppk_new(slices, rtt0, rtt1);
  t->c->mp_policy = policy;
  return t;
}

/* The windows of both paths, in packets. */
static void mpps_windows(srvrun_conn* c, u64 w0, u64 w1) {
  c->pth[0].cc.cwnd = w0 * srvrun_pkt_max(c);
  c->pth[1].cc.cwnd = w1 * srvrun_pkt_max(c);
}

static int mpps_on(const wired_sendsess* s, usz n0, usz n1) {
  return mprec_on(s, 0) == n0 && mprec_on(s, 1) == n1;
}

/* The data goes where it arrives first, and the end of a stream waits for the
 * fast path. */
static void test_srvrun_mps_rate(void) {
  mprec*       t = mpps_new(WIRED_PATH_POLICY_RATE, 4, 20, 200);
  srvrun_conn* c = t->c;
  mpps_windows(c, 2, 100);
  CHECK(srvrun_mp_pick(c, 0) == 0);
  mppk_pass(t, 1000);
  CHECK(mpps_on(t->s, 2, 0) && srvrun_mp_pick(c, 1) == -1);
  t->s->q.len = 400 * SRVRUN_CHUNK; /* more than path 0 clears in 200 ms */
  CHECK(srvrun_mp_pick(c, 1) == 1);
  c->pth[1].rtt.smoothed_rtt = 30000; /* 0 is full, so 1 is sooner */
  CHECK(srvrun_mp_pick(c, 0) == 1);
  t->s->q.len = 4 * SRVRUN_CHUNK;
  mprec_done(t);
}

/* Three packets on path 1 for each one on path 0. */
static void test_srvrun_mps_even(void) {
  mprec* t = mpps_new(WIRED_PATH_POLICY_EVEN, 8, 20, 80);
  mpps_windows(t->c, 10, 30);
  mppk_pass(t, 1000);
  CHECK(mpps_on(t->s, 2, 6));
  mprec_done(t);
}

/* What is in flight goes out once more, on the other path. */
static void test_srvrun_mps_redundant(void) {
  mprec* t = mpps_new(WIRED_PATH_POLICY_RTT, 3, 20, 80);
  mppk_pass(t, 1000);
  CHECK(mpps_on(t->s, 3, 0));
  t->c->mp_policy = WIRED_PATH_POLICY_REDUNDANT;
  mppk_pass(t, 1001);
  CHECK(mpps_on(t->s, 3, 3));
  mppk_pass(t, 1002);
  CHECK(mpps_on(t->s, 3, 3));
  mprec_done(t);
}

/* Two streams take one path each and stay there. The one whose path does not
 * answer moves. */
static void test_srvrun_mps_affinity(void) {
  mprec*       t   = mpps_new(WIRED_PATH_POLICY_AFFINITY, 6, 20, 80);
  srvrun_conn* c   = t->c;
  srvrun_resp* r   = &c->resp[1];
  r->in_use        = 1;
  r->stream_id     = 4;
  r->stream_credit = 1u << 30;
  wired_sendsess_arm(&r->sess, t->body, 6 * SRVRUN_CHUNK, SRVRUN_CHUNK);
  mpps_windows(c, 4, 4);
  mppk_pass(t, 1000);
  CHECK(mpps_on(t->s, 4, 0) && mpps_on(&r->sess, 0, 4));
  c->pth[0].skipped = 1;
  mpps_windows(c, 4, 100);
  mppk_pass(t, 1001);
  CHECK(mprec_on(t->s, 1) >= 2 && t->s->path1 == 2);
  mprec_done(t);
}

/* A packet acknowledges the path it leaves on. A path that is closed has no
 * packets of its own (RFC 10069 3.4). */
static void test_srvrun_mps_own_ack(void) {
  mprec*       t = mpps_new(WIRED_PATH_POLICY_OWN_ACK, 1, 20, 80);
  srvrun_conn* c = t->c;
  u8           pl[SRVRUN_ACK_ROOM];
  srvrun_mp_tx_default(c, 0);
  CHECK(c->l.ackst.ack_own == 3);
  for (int i = 0; i < 2; i++) {
    pnspaces_on_recv(&c->l.path[i].ack_recv, PNS_APP, 60);
    c->l.path[i].app_ack_policy.pending = 2;
  }
  c->l.txp = 1;
  CHECK(wired_srvloop_ack_peek(&c->l, pl, sizeof pl) != 0);
  CHECK(c->l.ackst.ack_slots == 2);
  c->mp.slot[0].st = MPATH_RETAINED;
  srvrun_mp_tx_default(c, 0);
  CHECK(c->l.ackst.ack_own == 2);
  c->mp_policy = WIRED_PATH_POLICY_RTT;
  srvrun_mp_tx_default(c, 0);
  CHECK(c->l.ackst.ack_own == 0);
  mprec_done(t);
}

/* Each of them delivers a whole body: without loss, with loss, and when a path
 * dies. */
static void test_srvrun_mps_whole(void) {
  for (u32 i = 0; i < 5 * 3; i++) {
    mppk_sim* m        = mppk_start(20, 40);
    m->t->c->mp_policy = (u8)(WIRED_PATH_POLICY_RATE + i / 3);
    m->loss            = i % 3 == 1 ? 5 : 0;
    mppk_run(m, MPPK_BODY / 3);
    m->dead = i % 3 == 2;
    mppk_run(m, MPPK_BODY);
    CHECK(m->got == MPPK_BODY && m->bad == 0);
    mprec_done(m->t);
  }
}

#endif

void test_srvrun_mp_sched(void) {
#if WIRED_PATH_SLOTS > 1
  test_srvrun_mps_rate();
  test_srvrun_mps_even();
  test_srvrun_mps_redundant();
  test_srvrun_mps_affinity();
  test_srvrun_mps_own_ack();
  test_srvrun_mps_whole();
#endif
}
