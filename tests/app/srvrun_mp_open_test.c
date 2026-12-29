#include "test.h"

/* A client opens, moves and loses paths (RFC 10069 3.1, 3.4, 5) through the
 * receive path of a connection with the extension. Reuses the mpcid_*
 * fixtures (srvrun_mp_cid_test.c): the client's IDs for path p are all
 * 0xd0 + p, its packets leave from sockets of their own. */

#if WIRED_PATH_SLOTS > 1

#define MPOP_SOCKS 4
typedef struct {
  mpcid*     t;
  i64        fd[MPOP_SOCKS]; /* fd[0] is path 0's */
  sockaddr   at[MPOP_SOCKS];
  u64        pn[256]; /* the client's next packet number, by path ID */
  u8         cid20;   /* 1: the client's IDs of path 1 have 20 bytes */
  u64        now;
  u8         pkt[PMTU_MAX], copy[1500]; /* the last mpop_take */
  usz        n;
  wired_span pl;
} mpop;

static mpop g_mpop;

static const u8 g_mpop_chal[9] = {0x1a, 1, 2, 3, 4, 5, 6, 7, 8};
static const u8 g_mpop_ping[4] = {0x01};

/* The next datagram on socket s opened as a packet of path_id; 0 when none is
 * waiting. pl is empty when it does not open. */
static int mpop_take(mpop* o, int s, u32 path_id) {
  srvrun_stage_flush(&o->t->cfg);
  o->n  = rfcpin_recv(o->fd[s], o->pkt);
  o->pl = o->n ? srvmp_client_open_cid(
                     &o->t->c->s, path_id, o->cid20 && path_id == 1 ? 20 : 6,
                     wired_span_of(o->pkt, o->n), o->copy)
               : wired_span_of(0, 0);
  return o->n != 0;
}

static usz mpop_drain(mpop* o) {
  usz n = 0;
  for (int s = 0; s < MPOP_SOCKS; s++) {
    while (mpop_take(o, s, 0)) {
      n++;
    }
  }
  return n;
}

/* The client permits path IDs up to 3 and gave IDs for 1 and 2. */
static mpop* mpop_new(void) {
  mpop* o = &g_mpop;
  bytes_memset(o, 0, sizeof *o);
  o->t     = mpcid_open(4, wired_span_of((const u8[]){0x3e, 1, 3}, 3), 0);
  o->fd[0] = o->t->cfd;
  o->at[0] = o->t->peer;
  for (int s = 1; s < MPOP_SOCKS; s++) {
    o->fd[s] = srvmp_client_sock((u16)(34582 + s), &o->at[s]);
  }
  mpcid_ncid(o->t, 1, 0, 0, 0xd1);
  mpcid_ncid(o->t, 2, 0, 0, 0xd2);
  o->pn[0] = o->t->pn;
  o->now   = 1000;
  (void)mpop_drain(o);
  return o;
}

static void mpop_done(mpop* o) {
  for (int s = 1; s < MPOP_SOCKS; s++) {
    wired_udp_close(o->fd[s]);
  }
  mpcid_close(o->t);
}

static srvrun_step_ctx mpop_ctx(mpop* o, int s) {
  return (srvrun_step_ctx){&o->t->cfg, &o->at[s], &o->t->st, o->now, 0};
}

/* The client's packet with pl on path_id to the server's ID cid, padded to n
 * bytes of payload, its last byte changed by flip. */
static void mpop_send_cid(
    mpop*      o,
    int        s,
    u32        path_id,
    wired_span cid,
    wired_span pl,
    usz        n,
    u8         flip) {
  const initial_keys* k;
  aes128              hp;
  u8                  body[1300] = {0}, pkt[1500];
  wired_obuf          ob         = obuf_of(pkt, sizeof pkt);
  srvrun_step_ctx     ctx        = mpop_ctx(o, s);
  hspkt_onertt_desc   d          = {
      cid, o->pn[path_id]++, wired_span_of(body, u64_max(n, pl.n)), 0, 0,
      0,   path_id};
  bytes_memcpy(body, pl.p, pl.n);
  CHECK(keysched_get(&o->t->c->s.sched, KS_CLIENT_AP, &k) == 1);
  aes128_init(&hp, k->hp);
  CHECK(hspkt_onertt_build(&(protect_keys){k, &hp, 0}, &d, &ob));
  pkt[ob.len - 1] ^= flip;
  g_srvrun_env.step_now_ms = o->now;
  srvrun_serve(&ctx, wired_mspan_of(pkt, ob.len));
}

/* The slot of path_id, which the server knows. */
static int mpop_slot(const mpop* o, u32 path_id) {
  int slot = mpath_find(&o->t->c->mp, path_id);
  CHECK(slot >= 0);
  return slot < 0 ? 0 : slot;
}

/* mpop_send_cid to the server's which-th ID for path_id. */
static void mpop_send_as(
    mpop* o, int s, u32 path_id, int which, wired_span pl, usz n, u8 flip) {
  const conntable* e = mpcid_ids(o->t);
  int              i = 1 + 2 * mpop_slot(o, path_id) + which;
  mpop_send_cid(
      o, s, path_id, wired_span_of(e->cid[i], e->cid_len[i]), pl, n, flip);
}

static void mpop_send(mpop* o, int s, u32 path_id, wired_span pl) {
  mpop_send_as(o, s, path_id, 0, pl, 1150, 0);
}

static void mpop_ping(mpop* o, int s, u32 path_id) {
  mpop_send(o, s, path_id, SRVMP_SPAN(g_mpop_ping));
}

/* A client ID for path_id with sequence number seq, on path 0. */
static void mpop_ncid(mpop* o, u32 path_id, u64 seq, u8 id) {
  ncid_frame f = mpcid_frame(seq, 0, id);
  u8         pl[SRVRUN_RST_PL];
  usz        n = mpfr_ncid_encode(pl, sizeof pl, path_id, &f);
  mpop_send(o, 0, 0, wired_span_of(pl, n));
}

static void mpop_tick(mpop* o, u64 ms) {
  srvrun_step_ctx ctx      = mpop_ctx(o, 0);
  ctx.now_ms               = o->now += ms;
  g_srvrun_env.step_now_ms = o->now;
  srvrun_tick_slot(&ctx, 0);
  srvrun_path_tick_slot(&ctx, 0);
}

/* The path in slot sends to socket s. */
static int mpop_at(const mpop* o, int slot, int s) {
  pathsel_key a = {0, o->t->c->pth[slot].peer}, b = {0, o->at[s]};
  return pathsel_key_eq(&a, &b);
}

static u8 mpop_st(const mpop* o, int slot) { return o->t->c->mp.slot[slot].st; }

/* The data of the first frame of type (0x1a, 0x1b) in o->pl, or 0. */
static const u8* mpop_path_frame(const mpop* o, u8 type) {
  framewalk      it;
  framewalk_item fr;
  framewalk_init(&it, o->pl.p, o->pl.n);
  while (framewalk_next(&it, &fr)) {
    if (fr.type == type) {
      return fr.start + 1;
    }
  }
  return 0;
}

/* The client answers the PATH_CHALLENGE in o->pl from socket s. */
static void mpop_answer(mpop* o, int s, u32 path_id) {
  u8        f[9] = {0x1b};
  const u8* d    = mpop_path_frame(o, 0x1a);
  CHECK(d != 0);
  if (d) {
    bytes_memcpy(f + 1, d, 8);
  }
  mpop_send(o, s, path_id, SRVMP_SPAN(f));
}

/* Path path_id is opened and validated from socket s. */
static void mpop_open(mpop* o, int s, u32 path_id) {
  mpop_send(o, s, path_id, SRVMP_SPAN(g_mpop_chal));
  CHECK(mpop_take(o, s, path_id) == 1);
  mpop_answer(o, s, path_id);
  CHECK(mpop_st(o, mpop_slot(o, path_id)) == MPATH_OPEN);
  (void)mpop_drain(o);
}

/* The client acknowledges all the server sent on slot, from its socket s. */
static void mpop_ack(mpop* o, int s, int slot) {
  u8  f[32];
  u64 hi = o->t->c->l.path[slot].tx_pn;
  u32 id = o->t->c->mp.slot[slot].id;
  if (hi) {
    mpop_send(o, s, id, wired_span_of(f, srvmp_put_ack(f, id, 0, hi - 1)));
  }
}

/* How many of the packets waiting on socket s are path 0's and lead with
 * PATH_ABANDON for path_id with the low byte code of the error. */
static int mpop_abandons(mpop* o, int s, u8 path_id, u8 code) {
  const u8 f[5] = {0x7e, 0x75, path_id, 0x7e, code};
  int      n    = 0;
  while (mpop_take(o, s, 0)) {
    n += o->pl.n >= 5 && ct_diffn(o->pl.p, f, 5) == 0;
  }
  return n;
}

/* RFC 10069 3.1.1, Figure 4. */
static void test_srvrun_mp_open(void) {
  mpop*     o = mpop_new();
  ack_frame a;
  const u8* r;
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  CHECK(mpop_st(o, 1) == MPATH_VALIDATING);
  CHECK(mpop_take(o, 1, 1) == 1);
  CHECK(o->n == 1200 && o->pkt[1] == 0xd1 && o->pkt[6] == 0xd1);
  CHECK(o->t->c->l.path[1].tx_pn == 1);
  r = mpop_path_frame(o, 0x1b);
  CHECK(r && ct_diffn(r, g_mpop_chal + 1, 8) == 0);
  CHECK(mpop_path_frame(o, 0x1a) != 0);
  CHECK(srvmp_path_ack(o->pl, 1, &a) == 1);
  CHECK(a.ranges[0].hi == 0 && a.ranges[0].lo == 0);
  mpop_answer(o, 1, 1);
  CHECK(mpop_st(o, 1) == MPATH_OPEN && mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

/* RFC 10069 3.1: no PATH_CHALLENGE, and path 1 was never used. */
static void test_srvrun_mp_open_plain(void) {
  mpop* o = mpop_new();
  mpop_ping(o, 1, 2);
  CHECK(mpop_st(o, 2) == MPATH_VALIDATING && mpop_st(o, 1) == MPATH_IDLE);
  CHECK(mpop_take(o, 1, 2) == 1 && mpop_path_frame(o, 0x1a) != 0);
  CHECK(mpop_path_frame(o, 0x1b) == 0);
  mpop_answer(o, 1, 2);
  CHECK(mpop_st(o, 2) == MPATH_OPEN);
  mpop_done(o);
}

/* RFC 10069 5.2: path 0's address is a path of its own under path ID 1, and
 * needs no validation (3.1). */
static void test_srvrun_mp_open_same_addr(void) {
  mpop*     o = mpop_new();
  const u8* r;
  mpop_send(o, 0, 1, SRVMP_SPAN(g_mpop_chal));
  CHECK(mpop_st(o, 1) == MPATH_OPEN && mpop_st(o, 0) == MPATH_OPEN);
  CHECK(mpop_take(o, 0, 1) == 1 && o->pkt[1] == 0xd1);
  r = mpop_path_frame(o, 0x1b);
  CHECK(r && ct_diffn(r, g_mpop_chal + 1, 8) == 0);
  CHECK(mpop_path_frame(o, 0x1a) == 0);
  CHECK(o->t->c->l.path[1].tx_pn >= 1);
  mpop_done(o);
}

/* RFC 9000 8: three times what came, until the address is validated; the full
 * size follows then (RFC 9000 8.2.1, RFC 10069 3.1). */
static void test_srvrun_mp_open_amp(void) {
  mpop* o     = mpop_new();
  usz   bytes = 0, big = 0;
  mpop_send_as(o, 1, 1, 0, SRVMP_SPAN(g_mpop_chal), 25, 0);
  for (int i = 0; i < 40; i++) {
    while (mpop_take(o, 1, 1)) {
      bytes += o->n;
    }
    mpop_tick(o, 25);
  }
  CHECK(bytes > 0 && bytes <= 3 * (25 + 5 + 16 + 20));
  CHECK(mpop_st(o, 1) == MPATH_VALIDATING);
  mpop_send_as(
      o, 1, 1, 0,
      wired_span_of(
          (const u8[]){
              0x1b, o->t->c->pth[1].path.slot[0].data[0],
              o->t->c->pth[1].path.slot[0].data[1],
              o->t->c->pth[1].path.slot[0].data[2],
              o->t->c->pth[1].path.slot[0].data[3],
              o->t->c->pth[1].path.slot[0].data[4],
              o->t->c->pth[1].path.slot[0].data[5],
              o->t->c->pth[1].path.slot[0].data[6],
              o->t->c->pth[1].path.slot[0].data[7]},
          9),
      25, 0);
  CHECK(mpop_st(o, 1) == MPATH_OPEN);
  while (mpop_take(o, 1, 1)) {
    big += o->n == 1200 && mpop_path_frame(o, 0x1a);
  }
  CHECK(big == 1);
  mpop_done(o);
}

/* What fits a datagram to an address of which 40 bytes came: 120 in all, less
 * the header, an ID of 6 bytes, the tag and the frames already there. */
static void test_srvrun_mp_open_room(void) {
  mpop*        o        = mpop_new();
  srvrun_conn* c        = o->t->c;
  pathsel_key  k        = {o->t->cfg.fd, o->at[1]};
  c->l.txp              = 1;
  c->pth[1].path.seeded = 1;
  pathsel_note_rx(&c->pth[1].path, &k, 40);
  CHECK(srvrun_path_room(c, &k, 6, 18) == 120 - 21 - 6 - 18);
  CHECK(srvrun_path_room(c, &k, 6, 100) == 0);
  c->pth[1].path.last_valid = k;
  CHECK(srvrun_path_room(c, &k, 6, 18) == 1200 - 21 - 6 - 18);
  mpop_done(o);
}

/* RFC 10069 3.1: a path that carries no 1200 bytes cannot be used. */
static void test_srvrun_mp_open_small_mtu(void) {
  mpop* o    = mpop_new();
  u8    f[9] = {0x1b};
  mpop_send_as(o, 1, 1, 0, SRVMP_SPAN(g_mpop_chal), 25, 0);
  bytes_memcpy(f + 1, o->t->c->pth[1].path.slot[0].data, 8);
  mpop_send_as(o, 1, 1, 0, SRVMP_SPAN(f), 25, 0);
  CHECK(mpop_st(o, 1) == MPATH_OPEN);
  (void)mpop_drain(o);
  for (int i = 0; i < 400 && mpop_st(o, 1) == MPATH_OPEN; i++) {
    mpop_tick(o, 25);
    mpop_ack(o, 0, 0);
  }
  CHECK(mpop_st(o, 1) == MPATH_RETAINED && mpop_st(o, 0) == MPATH_OPEN);
  CHECK(mpop_abandons(o, 0, 1, 0x76) == 1);
  mpop_done(o);
}

/* RFC 10069 3.1.2: an existing path keeps its state. */
static void test_srvrun_mp_open_keeps_others(void) {
  mpop*      o = mpop_new();
  srvrun_pth p, *q = &o->t->c->pth[0];
  u8         cid;
  q->cc.cwnd          = 77777;
  q->rtt.smoothed_rtt = 12345;
  p                   = *q;
  cid                 = o->t->c->l.path[0].cli_scid[0];
  mpop_open(o, 1, 1);
  CHECK(pathsel_key_eq(&p.path.last_valid, &q->path.last_valid));
  CHECK(!pathsel_probing(&q->path) && q->tx_fd == p.tx_fd);
  CHECK(mpop_at(o, 0, 0));
  CHECK(q->cc.cwnd == 77777 && q->rtt.smoothed_rtt == 12345);
  CHECK(o->t->c->l.path[0].cli_scid[0] == cid);
  CHECK(o->t->c->pth[1].cc.cwnd != 77777);
  mpop_done(o);
}

/* What does not open changes nothing. */
static void test_srvrun_mp_open_garbage(void) {
  mpop* o = mpop_new();
  mpop_send_as(o, 1, 1, 0, SRVMP_SPAN(g_mpop_chal), 1150, 1);
  CHECK(mpop_st(o, 1) == MPATH_IDLE && mpop_drain(o) == 0);
  CHECK(mpop_at(o, 0, 0));
  CHECK(!pathsel_probing(&o->t->c->pth[0].path));
  mpop_open(o, 1, 1);
  mpop_done(o);
}

/* RFC 10069 3: only the client opens paths. */
static void test_srvrun_mp_never_opens(void) {
  mpop* o = mpop_new();
  for (int i = 0; i < 100; i++) {
    mpop_tick(o, 25);
    mpop_ping(o, 0, 0);
  }
  for (int i = 1; i < WIRED_PATH_SLOTS; i++) {
    CHECK(mpop_st(o, i) == MPATH_IDLE && o->t->c->l.path[i].tx_pn == 0);
  }
  while (mpop_take(o, 0, 0)) {
    CHECK(o->pl.n != 0);
  }
  CHECK(mpop_drain(o) == 0);
  mpop_done(o);
}

/* RFC 10069 7.2, 4.2.1: two validations at a time. */
static void test_srvrun_mp_refuse_limit(void) {
  mpop* o = mpop_new();
  mpop_ncid(o, 3, 0, 0xd3);
  (void)mpop_drain(o);
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  mpop_send(o, 2, 2, SRVMP_SPAN(g_mpop_chal));
  mpop_send(o, 3, 3, SRVMP_SPAN(g_mpop_chal));
  CHECK(mpop_st(o, 3) == MPATH_RETAINED && !mpop_take(o, 3, 3));
  CHECK(mpop_st(o, 1) == MPATH_VALIDATING && mpop_st(o, 2) == mpop_st(o, 1));
  CHECK(mpop_abandons(o, 0, 3, 0x75) == 1);
  mpop_send(o, 3, 3, SRVMP_SPAN(g_mpop_chal)); /* answered once */
  CHECK(!mpop_take(o, 3, 3) && mpop_abandons(o, 0, 3, 0x75) == 0);
  CHECK(mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

/* A refused path's PATH_CHALLENGE is not answered on another path (RFC 10069
 * 3.1). */
static void test_srvrun_mp_refuse_silent(void) {
  mpop* o = mpop_new();
  mpop_send(o, 1, 3, SRVMP_SPAN(g_mpop_chal));
  mpop_ping(o, 0, 0);
  while (mpop_take(o, 0, 0)) {
    CHECK(o->pl.n && !mpop_path_frame(o, 0x1b));
  }
  mpop_done(o);
}

/* A known address takes no validation, so it does not count. */
static void test_srvrun_mp_limit_known(void) {
  mpop* o = mpop_new();
  mpop_ncid(o, 3, 0, 0xd3);
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  mpop_send(o, 2, 2, SRVMP_SPAN(g_mpop_chal));
  mpop_send(o, 0, 3, SRVMP_SPAN(g_mpop_chal));
  CHECK(mpop_st(o, 3) == MPATH_OPEN);
  mpop_done(o);
}

/* RFC 9000 10.2.2: a packet that closes the connection opens nothing. */
static void test_srvrun_mp_open_closing(void) {
  mpop* o = mpop_new();
  mpop_send(o, 1, 1, wired_span_of((const u8[]){0x1d, 0, 0}, 3));
  CHECK(mpop_st(o, 1) == MPATH_IDLE && !mpop_take(o, 1, 1));
  mpop_done(o);
}

/* The server's IDs for the path go on with their numbers (RFC 10069 3.2.1),
 * and its first PATH_ACK is sent once. */
static void test_srvrun_mp_open_ids(void) {
  mpop*     o = mpop_new();
  ack_frame a;
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  CHECK(o->t->c->l.path[1].app_ack_policy.pending == 0);
  while (mpop_take(o, 0, 0)) {
    CHECK(srvmp_path_ack(o->pl, 1, &a) == 0);
    CHECK(o->pl.n < 2 || o->pl.p[0] != 0x7e || o->pl.p[1] != 0x78);
  }
  CHECK(o->t->c->pth[1].mig.next == 2);
  mpop_send(o, 0, 0, wired_span_of((const u8[]){0x7e, 0x79, 1, 0}, 4));
  CHECK(o->t->c->pth[1].mig.next == 3 && mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

/* RFC 10069 5.6: a stream already being sent fits the new path, too. */
static void test_srvrun_mp_open_rechunk(void) {
  mpop*           o = mpop_new();
  srvrun_conn*    c = o->t->c;
  static const u8 body[4000];
  wired_sendsess  s = c->resp[0].sess;
  wired_sendsess_arm(&c->resp[0].sess, body, sizeof body, 1400);
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  CHECK(c->resp[0].sess.q.chunk == 1400);
  CHECK(mpop_take(o, 1, 1) == 1);
  mpop_answer(o, 1, 1);
  CHECK(c->resp[0].sess.q.chunk == srvrun_mp_chunk(c));
  c->resp[0].sess = s;
  mpop_done(o);
}

/* RFC 10069 3.1: the client's ID for path 3 arrives after its first packet
 * there: the path stays unused, and the repeated PATH_CHALLENGE opens it. */
static void test_srvrun_mp_open_cid_late(void) {
  mpop* o = mpop_new();
  mpop_tick(o, 30);
  mpop_ack(o, 0, 0);
  CHECK(!srvrun_latch_waiting(o->t->c));
  mpop_send(o, 1, 3, SRVMP_SPAN(g_mpop_chal));
  CHECK(mpop_st(o, 3) == MPATH_IDLE && !mpop_take(o, 1, 3));
  CHECK(mpcid_closed(o->t) == ~0ULL && !o->t->c->pth[3].path.seeded);
  mpop_ncid(o, 3, 0, 0xd3);
  CHECK(mpop_st(o, 3) == MPATH_IDLE);
  mpop_send(o, 1, 3, SRVMP_SPAN(g_mpop_chal));
  CHECK(mpop_st(o, 3) == MPATH_VALIDATING);
  CHECK(mpop_take(o, 1, 3) == 1 && mpop_path_frame(o, 0x1b) != 0);
  mpop_answer(o, 1, 3);
  CHECK(mpop_st(o, 3) == MPATH_OPEN);
  mpop_done(o);
}

/* A client that never gives one gets its packets acknowledged on path 0, by a
 * poll that wakes for it, and no more. */
static void test_srvrun_mp_open_cid_never(void) {
  mpop*     o = mpop_new();
  ack_frame a = {0};
  int       n = 0;
  mpop_ack(o, 0, 0);
  (void)mpop_drain(o);
  for (int i = 0; i < 9; i++) {
    mpop_ping(o, 1, 3);
    CHECK(srvrun_latch_waiting(o->t->c));
    mpop_tick(o, 30);
    while (mpop_take(o, 0, 0)) {
      n += srvmp_path_ack(o->pl, 3, &a);
    }
  }
  CHECK(n >= 5 && n <= 10 && a.ranges[0].hi == 8 && a.ranges[0].lo == 0);
  CHECK(mpop_st(o, 3) == MPATH_IDLE && !mpop_take(o, 1, 3));
  mpop_done(o);
}

/* RFC 9000 9.3: a NAT moves the client from socket 1 to socket 2 before it
 * validated path 1, and only probing frames come from there: the address that
 * answers is the path's. */
static void test_srvrun_mp_open_nat(void) {
  mpop* o = mpop_new();
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  CHECK(mpop_take(o, 1, 1) == 1);
  mpop_send_as(o, 2, 1, 0, SRVMP_SPAN(g_mpop_chal), 25, 0);
  CHECK(mpop_st(o, 1) == MPATH_VALIDATING);
  for (int i = 0; i < 3; i++) {
    u64 got = 0;
    while (mpop_take(o, 2, 1)) {
      got += o->n;
    }
    CHECK(got <= 3 * (25 + 5 + 16 + 20));
  }
  mpop_send(o, 2, 1, SRVMP_SPAN(g_mpop_chal));
  mpop_tick(o, 2000);
  while (mpop_take(o, 2, 1) && !mpop_path_frame(o, 0x1a)) {
  }
  mpop_answer(o, 2, 1);
  CHECK(mpop_st(o, 1) == MPATH_OPEN && mpop_at(o, 1, 2));
  for (int i = 0; i < 100; i++) {
    mpop_tick(o, 100);
    mpop_ack(o, 0, 0);
    mpop_ack(o, 2, 1);
  }
  CHECK(mpop_st(o, 1) == MPATH_OPEN && mpop_at(o, 1, 2));
  CHECK(mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

/* RFC 9000 9.3: the newest non-probing packet came from socket 2, so a late
 * answer from socket 1 does not bring path 1 back there; but it is a validated
 * address to return to (9.3.2). */
static void test_srvrun_mp_open_nat_late(void) {
  mpop* o    = mpop_new();
  u8    f[9] = {0x1b};
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  mpop_ping(o, 2, 1);
  CHECK(mpop_at(o, 1, 2));
  while (mpop_take(o, 1, 1)) {
    const u8* d = mpop_path_frame(o, 0x1a); /* 9.3.3: asked again */
    if (d) {
      bytes_memcpy(f + 1, d, 8);
    }
  }
  mpop_send(o, 1, 1, SRVMP_SPAN(f));
  CHECK(mpop_at(o, 1, 2) && mpop_st(o, 1) == MPATH_OPEN);
  for (int i = 0; i < 400 && !mpop_at(o, 1, 1); i++) {
    mpop_tick(o, 25);
    mpop_ack(o, 0, 0);
  }
  CHECK(mpop_at(o, 1, 1) && mpop_st(o, 1) == MPATH_OPEN);
  CHECK(mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

/* The ID may be in the packet that opens the path. */
static void test_srvrun_mp_open_cid_inside(void) {
  mpop*      o = mpop_new();
  ncid_frame f = mpcid_frame(0, 0, 0xd3);
  u8         pl[SRVRUN_RST_PL];
  mpop_send(o, 1, 3, wired_span_of(pl, mpfr_ncid_encode(pl, sizeof pl, 3, &f)));
  CHECK(mpop_st(o, 3) == MPATH_VALIDATING);
  CHECK(mpop_take(o, 1, 3) == 1 && o->pkt[1] == 0xd3);
  mpop_done(o);
}

/* A response of n bytes waits for its window on the connection, which is small
 * enough that socket 0's buffer holds a burst. */
static void mpop_data(mpop* o, usz n) {
  static u8    body[256 * SRVRUN_CHUNK];
  srvrun_conn* c = o->t->c;
  wired_sendsess_arm(&c->resp[0].sess, body, n, SRVRUN_CHUNK);
  c->resp[0].in_use        = 1;
  c->resp[0].stream_id     = 0;
  c->resp[0].stream_credit = 1u << 30;
  c->conn_credit           = 1u << 30;
  c->pth[0].cc.cwnd        = 1u << 14;
}

/* RFC 10069 3.1, 3.4: no PATH_RESPONSE. No data leaves on the path before. */
static void test_srvrun_mp_validate_fails(void) {
  mpop* o     = mpop_new();
  u64   start = o->now;
  int   chal = 0, gone = 0;
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  mpop_data(o, 200 * SRVRUN_CHUNK);
  while (mpop_st(o, 1) == MPATH_VALIDATING && o->now < start + 10000) {
    mpop_ping(o, 1, 1);
    mpop_tick(o, 25);
    mpop_ack(o, 0, 0);
    if (wired_sendq_all_sent(&o->t->c->resp[0].sess.q)) {
      mpop_data(o, 200 * SRVRUN_CHUNK);
    }
    gone += mpop_abandons(o, 0, 1, 0x76);
  }

  CHECK(mpop_st(o, 1) == MPATH_RETAINED && o->now > start + 500);
  while (mpop_take(o, 1, 1)) {
    CHECK(mpop_path_frame(o, 0x1a) != 0);
    CHECK(!(framewalk_kinds(o->pl) & 1u << FK_STREAM));
    chal++;
  }
  CHECK(chal >= 2); /* sent again before the server gave up */
  CHECK(gone + mpop_abandons(o, 0, 1, 0x76) == 1);
  CHECK(o->t->c->up && mpcid_closed(o->t) == ~0ULL);
  CHECK(mpop_at(o, 1, 1));
  mpop_done(o);
}

/* The random generator fails for the first PATH_CHALLENGE: the path is given
 * up instead of waiting for nothing. */
static void test_srvrun_mp_open_no_random(void) {
  mpop* o = mpop_new();
  srvrun_test_force_challenge_rng_fail(1);
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  srvrun_test_force_challenge_rng_fail(0);
  mpop_tick(o, 25);
  CHECK(mpop_st(o, 1) == MPATH_RETAINED && !mpop_take(o, 1, 1));
  CHECK(mpop_abandons(o, 0, 1, 0x76) == 1);
  mpop_done(o);
}

/* A second datagram while the path is validated. */
static void test_srvrun_mp_open_again(void) {
  mpop*     o = mpop_new();
  const u8* r;
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  CHECK(mpop_take(o, 1, 1) == 1 && !mpop_take(o, 1, 1));
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  CHECK(mpop_st(o, 1) == MPATH_VALIDATING && mpop_take(o, 1, 1) == 1);
  r = mpop_path_frame(o, 0x1b);
  CHECK(r && ct_diffn(r, g_mpop_chal + 1, 8) == 0);
  CHECK(mpop_path_frame(o, 0x1a) == 0);
  CHECK(mpop_at(o, 0, 0));
  mpop_done(o);
}

/* RFC 10069 3.1.2, 5.1, 5.3; RFC 9000 9.3, 9.4: path 1 moves. */
static void test_srvrun_mp_migrate(void) {
  mpop*        o = mpop_new();
  srvrun_conn* c = o->t->c;
  u64          tx;
  mpop_open(o, 1, 1);
  mpop_ncid(o, 1, 1, 0xe1);
  c->pth[0].cc.cwnd          = 77777;
  c->pth[1].cc.cwnd          = 55555;
  c->pth[1].rtt.smoothed_rtt = 4242;
  (void)mpop_drain(o);
  /* another server ID from the same address */
  mpop_send_as(o, 1, 1, 1, SRVMP_SPAN(g_mpop_ping), 1150, 0);
  mpop_ping(o, 1, 1);
  CHECK(c->pth[1].cc.cwnd == 55555 && !pathsel_probing(&c->pth[1].path));
  tx = c->l.path[1].tx_pn;
  /* another address (the port alone would keep the window) */
  c->pth[1].path.last_valid.peer.addr[15] ^= 1;
  mpop_send_as(o, 2, 1, 1, SRVMP_SPAN(g_mpop_ping), 1150, 0);
  CHECK(mpop_at(o, 1, 2));
  CHECK(mpop_take(o, 2, 1) == 1 && o->pkt[1] == 0xe1 && o->pl.n != 0);
  CHECK(c->l.path[1].tx_pn > tx && mpop_st(o, 1) == MPATH_OPEN);
  mpop_answer(o, 2, 1);
  CHECK(c->pth[1].cc.cwnd != 55555 && c->pth[1].rtt.smoothed_rtt != 4242);
  CHECK(c->pth[0].cc.cwnd == 77777 && c->l.path[1].path_id == 1);
  CHECK(mpop_at(o, 0, 0));
  CHECK(!pathsel_probing(&c->pth[0].path) && mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

/* RFC 9000 9.5: path 1's port changes (a NAT rebinding) while the client uses
 * the same server ID and has given only one ID for it; path 0's packets in
 * between do not matter. */
static void test_srvrun_mp_rebind_same_id(void) {
  mpop* o = mpop_new();
  mpop_open(o, 1, 1);
  mpop_ping(o, 1, 1);
  mpop_ping(o, 0, 0);
  mpop_ping(o, 1, 1);
  mpop_ping(o, 0, 0);
  (void)mpop_drain(o);
  mpop_ping(o, 2, 1);
  CHECK(mpop_at(o, 1, 2));
  CHECK(mpop_take(o, 2, 1) == 1 && o->pkt[1] == 0xd1 && o->pl.n != 0);
  CHECK(mpop_path_frame(o, 0x1a) != 0);
  mpop_answer(o, 2, 1);
  CHECK(!pathsel_find(
      &o->t->c->pth[1].path, &(pathsel_key){o->t->cfg.fd, o->at[2]}));
  CHECK(mpop_st(o, 1) == MPATH_OPEN && mpop_st(o, 0) == MPATH_OPEN);
  mpop_done(o);
}

/* The validation of a move fails: path 1 returns to its old address, which
 * still answers. */
static void test_srvrun_mp_migrate_fails(void) {
  mpop*        o = mpop_new();
  srvrun_conn* c = o->t->c;
  mpop_open(o, 1, 1);
  mpop_ping(o, 1, 1);
  mpop_ping(o, 2, 1);
  CHECK(mpop_at(o, 1, 2));
  for (int i = 0; i < 400 && pathsel_probing(&c->pth[1].path); i++) {
    mpop_tick(o, 25);
    while (mpop_take(o, 1, 1)) {
      if (mpop_path_frame(o, 0x1a)) {
        mpop_answer(o, 1, 1);
      }
    }
    mpop_ack(o, 0, 0);
  }
  CHECK(mpop_st(o, 1) == MPATH_OPEN);
  CHECK(mpop_at(o, 1, 1));
  mpop_done(o);
}

/* The address path 1 left gives up first: the new one can still answer. */
static void test_srvrun_mp_migrate_old_gone(void) {
  mpop*         o = mpop_new();
  pathsel_key   k = {o->t->cfg.fd, o->at[1]};
  pathsel_slot* s;
  mpop_open(o, 1, 1);
  mpop_ping(o, 1, 1);
  mpop_ping(o, 2, 1);
  s = pathsel_find(&o->t->c->pth[1].path, &k);
  CHECK(s != 0);
  if (s) {
    s->first_ms = 0;
    o->now += 5000;
    o->t->c->pth[1].path.slot[s == o->t->c->pth[1].path.slot].first_ms = o->now;
  }
  mpop_tick(o, 25);
  CHECK(!pathsel_find(&o->t->c->pth[1].path, &k));
  CHECK(mpop_st(o, 1) == MPATH_OPEN);
  CHECK(mpop_at(o, 1, 2));
  mpop_done(o);
}

/* RFC 10069 2.2: a move to the preferred address keeps path ID 0. */
static void test_srvrun_mp_pref_addr(void) {
  mpop*        o  = mpop_new();
  srvrun_conn* c  = o->t->c;
  i64          fd = o->t->cfg.fd;
  sockaddr     at;
  i64          pref = srvmp_client_sock(34590, &at);
  mpop_ncid(o, 0, 1, 0xe0);
  (void)mpop_drain(o);
  g_srvrun_env.pref_fd = pref;
  g_srvrun_env.rx_fd   = pref;
  mpop_send_as(o, 0, 0, 1, SRVMP_SPAN(g_mpop_ping), 1150, 0);
  while (mpop_take(o, 0, 0) && !mpop_path_frame(o, 0x1a)) {
  }
  mpop_answer(o, 0, 0);
  while (pathsel_probing(&c->pth[0].path) && mpop_take(o, 0, 0)) {
    if (mpop_path_frame(o, 0x1a)) {
      mpop_answer(o, 0, 0);
    }
  }
  CHECK(c->pth[0].tx_fd == pref && c->l.path[0].path_id == 0);
  CHECK(mpop_st(o, 0) == MPATH_OPEN && mpop_st(o, 1) == MPATH_IDLE);
  /* a new path on the first socket is not one that left the preferred one */
  g_srvrun_env.rx_fd = fd;
  mpop_open(o, 1, 1);
  CHECK(c->pth[1].tx_fd == fd && c->pth[0].tx_fd == pref);
  g_srvrun_env.pref_fd = 0;
  g_srvrun_env.rx_fd   = 0;
  wired_udp_close(pref);
  mpop_done(o);
}

/* RFC 10069 5.5: the same frames mean the same on every path. */
static void test_srvrun_mp_frames_any_path(void) {
  for (u32 p = 0; p < 2; p++) {
    mpop*        o = mpop_new();
    srvrun_conn* c = o->t->c;
    mpop_open(o, 1, 1);
    /* MAX_DATA 2^29, a STREAM frame on stream 0, then its RESET_STREAM */
    mpop_send(
        o, (int)p, p, wired_span_of((const u8[]){0x10, 0xa0, 0, 0, 0}, 5));
    CHECK(c->conn_credit == 1u << 29);
    mpop_send(
        o, (int)p, p,
        wired_span_of((const u8[]){0x0a, 0, 3, 'a', 'b', 'c'}, 6));
    CHECK(c->l.streams[0].in_use == 1 && c->l.streams[0].stream_id == 0);
    mpop_send(o, (int)p, p, wired_span_of((const u8[]){0x04, 0, 7, 3}, 4));
    CHECK(c->l.peer_reset_n == 1);
    CHECK(mpcid_closed(o->t) == ~0ULL);
    mpop_done(o);
  }
}

/* RFC 10069 5.9: any path keeps the connection alive. */
static void test_srvrun_mp_idle(void) {
  mpop*        o    = mpop_new();
  srvrun_conn* c    = o->t->c;
  u64          idle = srvrun_idle_ms(c);
  mpop_open(o, 1, 1);
  for (int i = 0; i < 4; i++) {
    o->now += idle / 2 + 1;
    CHECK(!srvrun_idle_due(c, o->now));
    mpop_ping(o, 1, 1);
  }
  CHECK(srvrun_idle_due(c, o->now + srvrun_idle_ms(c)));
  mpop_done(o);
}

/* One sendmsg has one socket. */
static void test_srvrun_mp_stage_splits_fd(void) {
  mpop*           o = mpop_new();
  srvrun_conn*    c = o->t->c;
  sockaddr        at, from;
  i64             fd2     = srvmp_client_sock(34591, &at);
  static const u8 pkt[40] = {0x40};
  u8              got[PMTU_MAX];
  mpop_ping(o, 0, 1);
  (void)mpop_drain(o);
  CHECK(mpop_st(o, 1) == MPATH_OPEN);
  c->pth[1].tx_fd           = fd2;
  c->pth[1].path.last_valid = (pathsel_key){fd2, o->at[0]};
  c->l.txp                  = 0;
  srvrun_send_staged(&o->t->cfg, c, SRVMP_SPAN(pkt), "");
  c->l.txp = 1;
  srvrun_send_staged(&o->t->cfg, c, SRVMP_SPAN(pkt), "");
  srvrun_stage_flush(&o->t->cfg);
  CHECK(poll_wait_readable(o->fd[0], 0) > 0);
  wired_udp_recvfrom(o->fd[0], wired_mspan_of(got, sizeof got), &from);
  CHECK(from.port_be != at.port_be);
  CHECK(poll_wait_readable(o->fd[0], 0) > 0);
  wired_udp_recvfrom(o->fd[0], wired_mspan_of(got, sizeof got), &from);
  CHECK(from.port_be == at.port_be);
  wired_udp_close(fd2);
  mpop_done(o);
}

/* Time passes; path 0's client acknowledges, path 1 is silent, until path 1 is
 * no longer open or the connection ended. */
static void mpop_silence(mpop* o) {
  for (int i = 0; i < 4000 && mpop_st(o, 1) == MPATH_OPEN; i++) {
    (void)mpop_drain(o);
    mpop_tick(o, 500);
    mpop_ack(o, 0, 0);
  }
}

/* RFC 10069 3.4, 4.2.1: a silent path uses up its probes. */
static void test_srvrun_mp_budget(void) {
  mpop* o = mpop_new();
  mpop_open(o, 1, 1);
  o->t->c->l.txp = 1;
  srvrun_pto_ping(
      &(srvrun_step_ctx){&o->t->cfg, 0, &o->t->st, o->now, 0}, o->t->c);
  o->t->c->l.path[1].pto_count = SRVRUN_PTO_MAX - 3; /* saves test time */
  mpop_silence(o);
  CHECK(mpop_st(o, 1) == MPATH_RETAINED && o->t->c->up);
  CHECK(mpop_abandons(o, 0, 1, 0x76) == 1);
  CHECK(o->t->c->pth[1].skipped && mpcid_closed(o->t) == ~0ULL);
  /* path 0 is the only one now: its silence ends the connection (RFC 10069
   * 3.4), in the packet that gives up the path */
  mpop_ack(o, 0, 0);
  o->t->c->l.txp = 0;
  srvrun_pto_ping(
      &(srvrun_step_ctx){&o->t->cfg, 0, &o->t->st, o->now, 0}, o->t->c);
  o->t->c->l.path[0].pto_count = SRVRUN_PTO_MAX;
  (void)mpop_drain(o);
  mpop_tick(o, 10000000);
  CHECK(o->t->c->closing && mpop_st(o, 0) == MPATH_RETAINED);
  CHECK(mpop_take(o, 0, 0) == 1 && o->pl.n > 6);
  CHECK(
      ct_diffn(o->pl.p, (const u8[]){0x7e, 0x75, 0, 0x7e, 0x76, 0x1c, 0}, 7) ==
      0);
  CHECK(!mpop_take(o, 0, 0));
  mpop_done(o);
}

/* RFC 10069 3.4, 5.9: a path that never gave an RTT sample has a long PTO, so
 * the idle time bounds its silence too. */
static void test_srvrun_mp_silent_unsampled(void) {
  mpop* o = mpop_new();
  u64   start, idle;
  mpop_open(o, 1, 1);
  o->t->c->l.txp = 1;
  srvrun_pto_ping(
      &(srvrun_step_ctx){&o->t->cfg, 0, &o->t->st, o->now, 0}, o->t->c);
  start = o->now;
  idle  = srvrun_idle_ms(o->t->c);
  mpop_silence(o);
  CHECK(mpop_st(o, 1) == MPATH_RETAINED);
  CHECK(o->now - start >= idle / 2 && o->now - start <= 2 * idle + 1000);
  CHECK(o->t->c->up && mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

/* RFC 10069 3.4: path 0 is no exception. */
static void test_srvrun_mp_budget_first(void) {
  mpop* o = mpop_new();
  mpop_open(o, 1, 1);
  o->t->c->l.path[0].pto_count = SRVRUN_PTO_MAX;
  o->t->c->l.txp               = 0;
  srvrun_pto_ping(
      &(srvrun_step_ctx){&o->t->cfg, 0, &o->t->st, o->now, 0}, o->t->c);
  mpop_ack(o, 1, 1);
  (void)mpop_drain(o);
  mpop_tick(o, 10000000);
  CHECK(mpop_st(o, 0) == MPATH_RETAINED && mpop_st(o, 1) == MPATH_OPEN);
  CHECK(o->t->c->up && o->t->c->l.txp == 1);
  CHECK(mpop_take(o, 1, 1) == 1 && o->pl.n >= 5);
  CHECK(ct_diffn(o->pl.p, (const u8[]){0x7e, 0x75, 0, 0x7e, 0x76}, 5) == 0);
  mpop_done(o);
}

/* A late ACK of an abandoned path does not bring it back into use. */
static void test_srvrun_mp_abandoned_ack(void) {
  mpop* o = mpop_new();
  mpop_open(o, 1, 1);
  srvrun_mp_abandon(&o->t->cfg, o->t->c, 1, 0x3e76);
  mpop_ack(o, 1, 1);
  CHECK(mpop_st(o, 1) == MPATH_RETAINED && o->t->c->pth[1].skipped == 1);
  CHECK(o->t->c->l.txp == 0 && mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

/* A kept frame without an answer on path 1 is the path's fault while path 0
 * is open: it leaves there. */
static void test_srvrun_mp_budget_kept(void) {
  mpop*           o     = mpop_new();
  srvrun_conn*    c     = o->t->c;
  static const u8 pl[3] = {0x12, 0x40, 0x41}; /* MAX_STREAMS */
  int             hits  = 0;
  mpop_open(o, 1, 1);
  mpop_ack(o, 0, 0);
  c->l.txp = 1;
  srvrun_send_kept(&o->t->cfg, c, pl, sizeof pl, "");
  c->l.txp = 0;
  (void)mpop_drain(o);
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    if (c->rst[i].pln && pnkey_on(c->rst[i].pn, 1)) {
      c->rst[i].tries  = 0;
      c->rst[i].due_ms = o->now;
      hits++;
    }
  }
  CHECK(hits != 0);
  mpop_tick(o, 25);
  mpop_tick(o, 25);
  CHECK(c->up && mpop_st(o, 1) == MPATH_RETAINED);
  hits = 0;
  while (mpop_take(o, 0, 0)) {
    hits += o->pl.n >= 3 && ct_diffn(o->pl.p, pl, 3) == 0;
  }
  CHECK(hits == 1);
  mpop_done(o);
}

/* RFC 9000 9.3, RFC 10069 3.1.3: the validated new address gets a token. */
static void test_srvrun_mp_open_token(void) {
  mpop* o = mpop_new();
  int   n = 0;
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  CHECK(mpop_take(o, 1, 1) == 1);
  mpop_answer(o, 1, 1);
  while (mpop_take(o, 1, 1)) {
    n += o->pl.n && o->pl.p[0] == FRAME_NEW_TOKEN;
  }
  CHECK(n == 1);
  mpop_done(o);
}

/* What a retired path asks for is not issued any more (RFC 10069 3.2.2). */
static void test_srvrun_mp_abandoned_retire(void) {
  mpop* o = mpop_new();
  mpop_open(o, 1, 1);
  srvrun_mp_abandon(&o->t->cfg, o->t->c, 1, 0x3e76);
  mpop_send(o, 0, 0, wired_span_of((const u8[]){0x7e, 0x79, 1, 0}, 4));
  CHECK(o->t->c->pth[1].mig.next == 2 && mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

/* The client's socket s moves to the host 127.0.0.host. */
static void mpop_host(mpop* o, int s, u8 host) {
  wired_udp_close(o->fd[s]);
  o->fd[s] = wired_udp_socket();
  wired_udp_addr(&o->at[s], (u16)(34582 + s), (const u8[4]){127, 0, 0, host});
  CHECK(wired_udp_bind(o->fd[s], &o->at[s]) >= 0);
}

/* The length of the NEW_TOKEN token among what waits on socket s; it is copied
 * to tok. 0 = none. */
static usz mpop_token(mpop* o, int s, u32 path_id, u8* tok) {
  usz n = 0;
  while (mpop_take(o, s, path_id)) {
    const u8*       f = mpop_path_frame(o, FRAME_NEW_TOKEN);
    new_token_frame t;
    if (f && new_token_decode(f - 1, (usz)(o->pl.p + o->pl.n + 1 - f), &t)) {
      n = (usz)t.length;
      bytes_memcpy(tok, t.token, n);
    }
  }
  return n;
}

/* A fresh token of the connection is accepted from 127.0.0.host. */
static int mpop_token_ok(mpop* o, u8 host) {
  sockaddr a;
  u8       tok[SRVRUN_NEWTOK_MAX];
  u64      now = wired_clock_epoch_secs();
  usz      n   = srvrun_newtok_make_all(o->t->c, now, tok);
  wired_udp_addr(&a, 9, (const u8[4]){127, 0, 0, host});
  return srvrun_newtok_ok(
      &a, sdrv_wire_version(&o->t->c->s.sdrv), wired_span_of(tok, n), now);
}

/* Path path_id is opened from socket s; the token that follows goes to tok. */
static usz mpop_open_token(mpop* o, int s, u32 path_id, u8* tok) {
  mpop_send(o, s, path_id, SRVMP_SPAN(g_mpop_chal));
  CHECK(mpop_take(o, s, path_id) == 1);
  mpop_answer(o, s, path_id);
  CHECK(mpop_st(o, mpop_slot(o, path_id)) == MPATH_OPEN);
  return mpop_token(o, s, path_id, tok);
}

/* RFC 10069 3.1.3: the token sent after a new address is validated is good for
 * every address validated so far, once in all (RFC 9000 8.1.4). */
static void test_srvrun_mp_token(void) {
  mpop* o = mpop_new();
  u32   v = sdrv_wire_version(&o->t->c->s.sdrv);
  u8    tok[SRVRUN_NEWTOK_MAX];
  u64   now; /* read after the server stamped the token: never before it */
  usz   n;
  mpop_host(o, 1, 2);
  mpop_host(o, 2, 3);
  n   = mpop_open_token(o, 1, 1, tok);
  now = wired_clock_epoch_secs();
  CHECK(n == 1 + 56 + 32);
  CHECK(!srvrun_newtok_ok(&o->at[2], v, wired_span_of(tok, n), now));
  CHECK(srvrun_newtok_ok(&o->at[0], v, wired_span_of(tok, n), now));
  CHECK(!srvrun_newtok_ok(&o->at[1], v, wired_span_of(tok, n), now));
  CHECK(mpop_token_ok(o, 1) && mpop_token_ok(o, 2) && !mpop_token_ok(o, 3));
#if WIRED_PATH_SLOTS > 2
  n   = mpop_open_token(o, 2, 2, tok);
  now = wired_clock_epoch_secs();
  CHECK(n == 1 + 56 + 2 * 32);
  CHECK(srvrun_newtok_ok(&o->at[2], v, wired_span_of(tok, n), now));
  CHECK(mpop_token_ok(o, 1) && mpop_token_ok(o, 2) && mpop_token_ok(o, 3));
#endif
  mpop_done(o);
}

/* RFC 9000 13.3, 19.7: the packet with the longest token there is, to the
 * longest connection ID, is lost, and the frame is sent again as it was. */
static void test_srvrun_mp_token_lost(void) {
  mpop*      o = mpop_new();
  ncid_frame f = {1, 1, 20, {0}, {7}};
  sockaddr   a;
  u8  pl[SRVRUN_RST_PL], tok[SRVRUN_NEWTOK_MAX], again[SRVRUN_NEWTOK_MAX];
  usz n, m = 0;
  mpop_send(o, 0, 0, wired_span_of(pl, mpfr_ncid_encode(pl, sizeof pl, 1, &f)));
  (void)mpop_drain(o);
  for (u8 h = 3; h < 1 + WIRED_PATH_SLOTS; h++) {
    wired_udp_addr(&a, 9, (const u8[4]){127, 0, 0, h});
    srvrun_newtok_note(o->t->c, &a);
  }
  mpop_host(o, 1, 2);
  o->cid20 = 1;
  n        = mpop_open_token(o, 1, 1, tok);
  CHECK(n == SRVRUN_NEWTOK_MAX);
  /* the resend leaves on path 1, too: path 0 answers even less */
  o->t->c->pth[0].skipped      = 1;
  o->t->c->l.path[0].pto_count = 9;
  for (int k = 0; k < 30 && !m; k++) {
    mpop_tick(o, 100);
    m = mpop_token(o, 1, 1, again);
  }
  CHECK(m == n && ct_diffn(tok, again, n) == 0);
  CHECK(srvrun_newtok_ok(
      &o->at[1], sdrv_wire_version(&o->t->c->s.sdrv), wired_span_of(again, m),
      wired_clock_epoch_secs()));
  mpop_done(o);
}

/* The token names an IP address without its port (RFC 9000 8.1.4), so a second
 * path from the same host adds nothing. */
static void test_srvrun_mp_token_same_host(void) {
  mpop* o = mpop_new();
  u8    tok[SRVRUN_NEWTOK_MAX];
  CHECK(mpop_open_token(o, 1, 1, tok) == SRVRUN_NEWTOK_LEN);
  mpop_done(o);
}

/* The newest WIRED_PATH_SLOTS addresses; one that comes back is the newest.
 * With one path only the newest. */
static void test_srvrun_mp_token_newest(void) {
  mpop*    o = mpop_new();
  sockaddr a;
  for (u8 h = 2; h < 2 + WIRED_PATH_SLOTS; h++) {
    wired_udp_addr(&a, 9, (const u8[4]){127, 0, 0, h});
    srvrun_newtok_note(o->t->c, &a);
  }
  CHECK(!mpop_token_ok(o, 1) && mpop_token_ok(o, 2));
  wired_udp_addr(&a, 9, (const u8[4]){127, 0, 0, 2});
  srvrun_newtok_note(o->t->c, &a);
  wired_udp_addr(&a, 9, (const u8[4]){127, 0, 0, 99});
  srvrun_newtok_note(o->t->c, &a);
  CHECK(mpop_token_ok(o, 99) && mpop_token_ok(o, 2) && !mpop_token_ok(o, 3));
  o->t->c->l.mp_on = 0;
  wired_udp_addr(&a, 9, (const u8[4]){127, 0, 0, 98});
  srvrun_newtok_note(o->t->c, &a);
  CHECK(mpop_token_ok(o, 98) && !mpop_token_ok(o, 99));
  mpop_done(o);
}

/* A new address counts from the step that validates it, also when the token
 * leaves on another path. */
static void test_srvrun_mp_token_other_path(void) {
  mpop*              o = mpop_new();
  srvrun_conn*       c = o->t->c;
  srvrun_step_ctx    ctx;
  srvrun_newtok_mark m;
  u8                 tok[SRVRUN_NEWTOK_MAX];
  mpop_host(o, 1, 2);
  (void)mpop_open_token(o, 1, 1, tok);
  srvrun_newtok_note(c, &c->pth[0].peer);
  c->tok_addrs = 1;
  CHECK(mpop_token_ok(o, 1) && !mpop_token_ok(o, 2));
  c->l.rxp = (u8)mpop_slot(o, 1);
  c->l.txp = 0;
  m        = srvrun_newtok_mark_of(c);
  m.valid  = c->pth[0].path.last_valid;
  m.seeded = 1;
  ctx      = mpop_ctx(o, 1);
  srvrun_send_new_token(&ctx, c, &m);
  CHECK(mpop_token_ok(o, 1) && mpop_token_ok(o, 2));
  mpop_done(o);
}

#endif

void test_srvrun_mp_opening(void) {
#if WIRED_PATH_SLOTS > 1
  test_srvrun_mp_token();
  test_srvrun_mp_token_lost();
  test_srvrun_mp_token_same_host();
  test_srvrun_mp_token_newest();
  test_srvrun_mp_token_other_path();
  test_srvrun_mp_open();
  test_srvrun_mp_open_plain();
  test_srvrun_mp_open_same_addr();
  test_srvrun_mp_open_amp();
  test_srvrun_mp_open_room();
  test_srvrun_mp_open_small_mtu();
  test_srvrun_mp_open_keeps_others();
  test_srvrun_mp_open_garbage();
  test_srvrun_mp_never_opens();
  test_srvrun_mp_refuse_limit();
  test_srvrun_mp_open_cid_late();
  test_srvrun_mp_open_cid_never();
  test_srvrun_mp_open_nat();
  test_srvrun_mp_open_nat_late();
  test_srvrun_mp_refuse_silent();
  test_srvrun_mp_limit_known();
  test_srvrun_mp_open_closing();
  test_srvrun_mp_open_ids();
  test_srvrun_mp_open_rechunk();
  test_srvrun_mp_open_cid_inside();
  test_srvrun_mp_validate_fails();
  test_srvrun_mp_open_no_random();
  test_srvrun_mp_open_again();
  test_srvrun_mp_migrate();
  test_srvrun_mp_rebind_same_id();
  test_srvrun_mp_migrate_fails();
  test_srvrun_mp_migrate_old_gone();
  test_srvrun_mp_pref_addr();
  test_srvrun_mp_frames_any_path();
  test_srvrun_mp_idle();
  test_srvrun_mp_stage_splits_fd();
  test_srvrun_mp_budget();
  test_srvrun_mp_budget_first();
  test_srvrun_mp_silent_unsampled();
  test_srvrun_mp_abandoned_ack();
  test_srvrun_mp_budget_kept();
  test_srvrun_mp_open_token();
  test_srvrun_mp_abandoned_retire();
#endif
}
