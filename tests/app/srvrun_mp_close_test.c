#include "test.h"

/* Paths are abandoned, forgotten and their slots used again (RFC 10069 3.4).
 * Reuses the mpop_* fixtures (srvrun_mp_open_test.c). */

#if WIRED_PATH_SLOTS > 1

/* The server's two IDs of one path, as the client keeps them. */
typedef struct {
  u8 cid[2][WIRED_MAX_CID_LEN];
  u8 len;
} mpcl_ids;

static mpcl_ids mpcl_keep(const mpop* o, int slot) {
  const conntable* e = mpcid_ids(o->t);
  mpcl_ids         k = {.len = e->cid_len[1 + 2 * slot]};
  bytes_memcpy(k.cid[0], e->cid[1 + 2 * slot], WIRED_MAX_CID_LEN);
  bytes_memcpy(k.cid[1], e->cid[2 + 2 * slot], WIRED_MAX_CID_LEN);
  return k;
}

/* The client abandons path_id, on path via and socket s. */
static void mpcl_rx(mpop* o, int s, u32 via, u8 path_id) {
  mpop_send(o, s, via, wired_span_of((const u8[]){0x7e, 0x75, path_id, 0}, 4));
}

/* How many packets waiting on socket s are path_id's and start with the n
 * bytes at p; the others go. */
static int mpcl_count(mpop* o, int s, u32 path_id, const u8* p, usz n) {
  int hits = 0;
  while (mpop_take(o, s, path_id)) {
    hits += o->pl.n >= n && ct_diffn(o->pl.p, p, n) == 0;
  }
  return hits;
}

#define MPCL_COUNT(o, s, path_id, ...)          \
  mpcl_count(                                   \
      o, s, path_id, (const u8[]){__VA_ARGS__}, \
      sizeof((const u8[]){__VA_ARGS__}))

/* Until the slot, which is retained, is about to be freed, less ms. */
static void mpcl_until(mpop* o, int slot, u64 ms) {
  CHECK(mpop_st(o, slot) == MPATH_RETAINED);
  mpop_tick(o, o->t->c->mp.slot[slot].free_at_ms - o->now - ms);
}

/* The client permits as many path IDs as the test needs. */
static mpop* mpcl_new(void) {
  mpop* o = mpop_new();
  mpop_send(o, 0, 0, wired_span_of((const u8[]){0x7e, 0x7a, 0x7f, 0xff}, 4));
  (void)mpop_drain(o);
  g_srvrun_env.sreset_used = 0;
  return o;
}

/* A datagram of n bytes to cid; how many datagrams the server answers. */
static int mpcl_stray(mpop* o, const u8* cid, u8 len, usz n) {
  static u8       dg[1500];
  srvrun_step_ctx ctx = mpop_ctx(o, 3);
  int             got = 0;
  bytes_memset(dg, 0x55, sizeof dg);
  dg[0] = 0x41;
  bytes_memcpy(dg + 1, cid, len);
  srvrun_serve(&ctx, wired_mspan_of(dg, n));
  srvrun_stage_flush(&o->t->cfg);
  while (rfcpin_recv(o->fd[3], o->pkt)) {
    got++;
  }
  return got;
}

static int mpcl_strays(mpop* o, const mpcl_ids* k) {
  return mpcl_stray(o, k->cid[0], k->len, 1200) +
         mpcl_stray(o, k->cid[1], k->len, 1200);
}

/* RFC 10069 3.4.1, Figure 5, for path 0; 3.4.3. */
static void test_srvrun_mp_abandon_rx(void) {
  mpop*        o   = mpop_new();
  srvrun_conn* c   = o->t->c;
  ack_frame    a   = {0};
  int          ans = 0, acks = 0;
  mpop_open(o, 1, 1);
  mpop_ping(o, 0, 0);
  (void)mpop_drain(o);
  mpcl_rx(o, 1, 1, 0);
  CHECK(mpop_st(o, 0) == MPATH_RETAINED && mpop_st(o, 1) == MPATH_OPEN);
  CHECK(c->mp.slot[0].abandon_tx && c->mp.slot[0].abandon_rx);
  mpop_tick(o, 30);
  while (mpop_take(o, 1, 1)) {
    ans += o->pl.n >= 4 &&
           ct_diffn(o->pl.p, (const u8[]){0x7e, 0x75, 0, 0}, 4) == 0;
    acks += srvmp_path_ack(o->pl, 0, &a);
  }
  CHECK(ans == 1 && acks >= 1 && a.ranges[0].hi == o->pn[0] - 1);
  CHECK(!mpop_take(o, 0, 0));
  for (int i = 0; i < PEERCID_CAP; i++) {
    CHECK(!c->pth[0].pcid.e[i].in_use);
  }
  CHECK(MPCID_KEPT(o->t, 0, 0x7e, 0x79) == 0);
  CHECK(mpcid_closed(o->t) == ~0ULL && c->up);
  mpop_done(o);
}

/* One answer, whose loss alone sends it again; the time to keep the path runs
 * from the first. */
static void test_srvrun_mp_abandon_again(void) {
  mpop* o = mpop_new();
  u64   at;
  mpop_open(o, 1, 1);
  mpcl_rx(o, 0, 0, 1);
  at = o->t->c->mp.slot[1].free_at_ms;
  o->now += 100;
  mpcl_rx(o, 0, 0, 1);
  CHECK(o->t->c->mp.slot[1].free_at_ms == at);
  CHECK(MPCL_COUNT(o, 0, 0, 0x7e, 0x75, 1, 0) == 1);
  CHECK(MPCID_KEPT(o->t, 0, 0x7e, 0x75, 1, 0) == 1);
  mpop_done(o);
}

/* The time is that of the abandoned path, not of the one its PATH_ABANDON
 * arrives on. */
static void test_srvrun_mp_abandon_slow(void) {
  mpop* o = mpop_new();
  u64   pto;
  mpop_open(o, 1, 1);
  rtt_init(&o->t->c->pth[0].rtt);
  o->t->c->pth[0].rtt.smoothed_rtt = 2000000;
  pto                              = srvrun_pto_deadline_ms(o->t->c, 0, 0);
  mpcl_rx(o, 1, 1, 0);
  CHECK(pto > 2000 && mpop_st(o, 0) == MPATH_RETAINED);
  CHECK(o->t->c->mp.slot[0].free_at_ms == o->now + 3 * pto);
  mpop_done(o);
}

/* RFC 10069 4.2: any 62-bit error code. */
static void test_srvrun_mp_abandon_codes(void) {
  static const u64 code[] = {0x3e, 0x3e75, 0x3e76, 0x3e77, 0x1234, VARINT_MAX};
  for (usz i = 0; i < sizeof code / sizeof code[0]; i++) {
    mpop*     o = mpop_new();
    mpfr_pair f = {MPFR_PATH_ABANDON, {1, code[i]}};
    u8        pl[24];
    mpop_open(o, 1, 1);
    mpop_send(o, 0, 0, wired_span_of(pl, mpfr_pair_encode(pl, sizeof pl, &f)));
    CHECK(mpop_st(o, 1) == MPATH_RETAINED && mpcid_closed(o->t) == ~0ULL);
    mpop_done(o);
  }
}

/* RFC 10069 3.4: abandoning a path nobody used is no error, also in the first
 * packet on it. */
static void test_srvrun_mp_abandon_unused(void) {
  mpop* o = mpop_new();
  mpcl_rx(o, 0, 0, 2);
  CHECK(mpop_st(o, 2) == MPATH_RETAINED);
  CHECK(MPCL_COUNT(o, 0, 0, 0x7e, 0x75, 2, 0) == 1);
  mpcl_rx(o, 1, 1, 1);
  CHECK(mpop_st(o, 1) == MPATH_RETAINED && !mpop_take(o, 1, 1));
  CHECK(MPCL_COUNT(o, 0, 0, 0x7e, 0x75, 1, 0) == 1);
  mpcl_until(o, 2, 0);
  CHECK(mpop_st(o, 2) == MPATH_IDLE && o->t->c->mp.slot[2].id == 5);
  CHECK(mpcid_closed(o->t) == ~0ULL && o->t->c->up);
  mpop_done(o);
}

/* RFC 10069 3.4: the only open path. RFC 9000 10.2.1's repeats would have to
 * leave on it, so there are none. */
static void test_srvrun_mp_abandon_last(void) {
  mpop* o = mpop_new();
  mpcl_rx(o, 0, 0, 0);
  CHECK(o->t->c->closing && mpop_st(o, 0) == MPATH_RETAINED);
  CHECK(mpop_take(o, 0, 0) == 1 && o->pl.n >= 6);
  CHECK(ct_diffn(o->pl.p, (const u8[]){0x7e, 0x75, 0, 0, 0x1c, 0}, 6) == 0);
  for (int i = 0; i < 4; i++) {
    mpop_ping(o, 0, 0);
  }
  CHECK(!mpop_take(o, 0, 0));
  mpop_done(o);
}

/* The kinds of all frames that wait on socket s for path_id; *bytes their
 * datagrams. */
static u32 mpcl_kinds(mpop* o, int s, u32 path_id, usz* bytes) {
  u32 k = 0;
  while (mpop_take(o, s, path_id)) {
    k |= framewalk_kinds(o->pl);
    *bytes += o->n;
  }
  return k;
}

/* The answer to the PATH_CHALLENGE that is out on slot. */
static void mpcl_answer(mpop* o, int s, int slot) {
  u8 f[9] = {0x1b};
  bytes_memcpy(f + 1, o->t->c->pth[slot].path.slot[0].data, 8);
  mpop_send(o, s, o->t->c->mp.slot[slot].id, SRVMP_SPAN(f));
}

/* The client's PATH_CHALLENGE and its PATH_ABANDON of path 0 in the packet that
 * opens path 1: it leaves the network of path 0. The answer is the last packet
 * there (RFC 10069 3.4). */
static mpop* mpcl_leave(void) {
  mpop* o = mpop_new();
  u8    pl[13];
  mpop_data(o, 100 * SRVRUN_CHUNK);
  bytes_memcpy(pl, g_mpop_chal, 9);
  bytes_memcpy(pl + 9, (const u8[]){0x7e, 0x75, 0, 0}, 4);
  mpop_send(o, 1, 1, SRVMP_SPAN(pl));
  CHECK(mpop_st(o, 0) == MPATH_RETAINED && mpop_st(o, 1) == MPATH_VALIDATING);
  CHECK(!o->t->c->closing);
  CHECK(mpop_take(o, 0, 0) == 1 && o->pl.n >= 4);
  CHECK(ct_diffn(o->pl.p, (const u8[]){0x7e, 0x75, 0, 0}, 4) == 0);
  CHECK(!mpop_take(o, 0, 0));
  return o;
}

/* RFC 10069 3.4: the connection waits for the path that validates. Nothing but
 * the validation leaves before; all that was held leaves there after it. */
static void test_srvrun_mp_handover(void) {
  mpop* o = mpcl_leave();
  usz   n = 0;
  u64   tx;
  CHECK(!(mpcl_kinds(o, 1, 1, &n) & 1u << FK_STREAM) && n == 1200);
  tx = o->t->c->l.path[1].tx_pn;
  mpop_ping(o, 1, 1);
  mpop_tick(o, 50);
  CHECK(!mpop_take(o, 1, 1) && o->t->c->l.path[1].tx_pn == tx);
  /* path 0's slot becomes path 4's meanwhile */
  o->t->c->mp.local_max          = 3;
  o->t->c->mp.peer_max           = 9;
  o->t->c->mp.slot[0].free_at_ms = o->now;
  mpop_tick(o, 25);
  CHECK(mpop_st(o, 0) == MPATH_IDLE && !mpop_take(o, 1, 1));
  mpcl_answer(o, 1, 1);
  CHECK(mpop_st(o, 1) == MPATH_OPEN && o->t->c->l.txp == 1);
  CHECK(mpcl_kinds(o, 1, 1, &n) & 1u << FK_STREAM);
  mpop_tick(o, 25);
  CHECK(MPCID_KEPT(o->t, 0, 0x7e, 0x75, 0, 0) == 1);
  CHECK(MPCL_COUNT(o, 1, 1, 0x7e, 0x75, 0, 0) == 1);
  CHECK(!mpop_take(o, 0, 0));
  CHECK(o->t->c->up && mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

/* The new path ID and its IDs were held, too. */
static void test_srvrun_mp_handover_ids(void) {
  mpop* o   = mpcl_leave();
  int   max = 0, ids = 0;
  o->t->c->mp.peer_max           = 9;
  o->t->c->mp.slot[0].free_at_ms = o->now;
  mpop_tick(o, 25);
  CHECK(o->t->c->mp.slot[0].id == 4);
  mpcl_answer(o, 1, 1);
  mpop_tick(o, 25);
  while (mpop_take(o, 1, 1)) {
    max += o->pl.n > 2 && ct_diffn(o->pl.p, (const u8[]){0x7e, 0x7a}, 2) == 0;
    ids +=
        o->pl.n > 3 && ct_diffn(o->pl.p, (const u8[]){0x7e, 0x78, 4}, 3) == 0;
  }
  CHECK(max == 1);
  CHECK(ids == 2);
  mpop_done(o);
}

/* An ACK of the packet that a held frame did not leave in does not take it for
 * delivered. */
static void test_srvrun_mp_handover_kept(void) {
  mpop* o = mpcl_leave();
  mpcl_answer(o, 1, 1);
  mpop_ack(o, 1, 1);
  mpop_tick(o, 25);
  CHECK(MPCL_COUNT(o, 1, 1, 0x7e, 0x75, 0, 0) == 1);
  mpop_done(o);
}

/* How many frames are kept for resending. */
static int mpcl_kept_n(const srvrun_conn* c) {
  int n = 0;
  for (usz i = 0; i < sizeof c->rst / sizeof c->rst[0]; i++) {
    n += c->rst[i].pln != 0;
  }
  return n;
}

/* What is sent once and noted as sent waits, too: STREAMS_BLOCKED (RFC 9000
 * 19.14) and GOAWAY (RFC 9114 5.2). No packet number is spent and nothing
 * leaves past the other gates. */
static void test_srvrun_mp_handover_once(void) {
  mpop*           o   = mpcl_leave();
  srvrun_conn*    c   = o->t->c;
  srvrun_step_ctx ctx = mpcid_ctx(o->t);
  u8              out[256];
  wired_obuf      ob = obuf_of(out, sizeof out);
  u64             cnt, tx;
  int             kept;
  ctx.now_ms = o->now;
  (void)mpop_drain(o);
  cnt                    = g_srvrun_send_count;
  c->uni_blocked_seen    = 1;
  c->uni_blocked_sent_at = ~0ULL;
  c->l.hs_done_sent      = 1;
  kept                   = mpcl_kept_n(c);
  srvrun_pump_sess(&ctx, 0);
  srvrun_goaway_all(&o->t->cfg, &o->t->st);
  CHECK(c->uni_blocked_seen == 1 && !c->goaway_sent);
  CHECK(mpcl_kept_n(c) == kept);
  srvrun_send(&o->t->cfg, c, SRVMP_SPAN(g_mpop_ping), "");
  CHECK(g_srvrun_send_count == cnt);
  c->l.confirm_frames_len = 1;
  tx                      = c->l.path[1].tx_pn;
  srvrun_reconfirm(&ctx, c);
  CHECK(!srvrun_seal_ctl(c, g_mpop_ping, sizeof g_mpop_ping, &ob));
  CHECK(c->l.path[1].tx_pn == tx && c->l.txp == 1);
  mpcl_answer(o, 1, 1);
  srvrun_pump_sess(&ctx, 0);
  srvrun_goaway_all(&o->t->cfg, &o->t->st);
  CHECK(!c->uni_blocked_seen && c->goaway_sent);
  mpop_done(o);
}

/* What the client may still send: the limits rise while nothing may leave, and
 * are told on the new path. No limit is noted as told before (RFC 9000 4.1,
 * 4.6). */
static void test_srvrun_mp_handover_credit(void) {
  mpop*                      o  = mpcl_leave();
  srvrun_conn*               c  = o->t->c;
  wired_srvloop_stream_slot* rq = &c->l.streams[1];
  usz                        n  = 0;
  u64                        tx;
  u32                        k;
  (void)mpop_drain(o);
  tx                           = c->l.path[1].tx_pn;
  c->resp[0].in_use            = 0;
  c->l.wt_streams[0].in_use    = 1;
  c->l.wt_streams[0].stream_id = 4;
  c->wt_rx_reaped_total        = 1u << 30;
  rq->in_use                   = 1;
  rq->stream_id                = 8;
  rq->body.on                  = 1;
  rq->body.base                = 4096;
  mpop_ping(o, 1, 1);
  CHECK(c->l.path[1].tx_pn == tx && c->rx_max_data_advertised == 0);
  CHECK(c->l.wt_streams[0].credit_advertised == 0);
  CHECK(rq->body.granted == 0);
  mpcl_answer(o, 1, 1);
  k = mpcl_kinds(o, 1, 1, &n);
  CHECK(k & 1u << FK_MAX_STREAM_DATA && k & 1u << FK_MAX_DATA);
  CHECK(c->rx_max_data_advertised > 1u << 30);
  CHECK(c->l.wt_streams[0].credit_advertised == WIRED_SRVLOOP_WT_BUF_CAP);
  CHECK(rq->body.granted == 4096);
  mpop_done(o);
}

/* The MAX_STREAMS frames of type type that wait on socket 1 for path 1, by the
 * last one's value; the others go. */
static u64 mpcl_max_streams(mpop* o, u8 type) {
  u64 v = 0;
  while (mpop_take(o, 1, 1)) {
    if (o->pl.n > 1 && o->pl.p[0] == type) {
      (void)varint_decode(o->pl.p + 1, o->pl.n - 1, &v);
    }
  }
  return v;
}

/* RFC 9000 4.6: streams that end meanwhile raise the limit, and the client may
 * ask for it (STREAMS_BLOCKED, 0x16 and 0x17). */
static void test_srvrun_mp_handover_streams(void) {
  for (u8 uni = 0; uni < 2; uni++) {
    mpop*           o   = mpcl_leave();
    srvrun_conn*    c   = o->t->c;
    srvrun_step_ctx ctx = mpcid_ctx(o->t);
    u64             tx, want;
    usz             n = 0;
    ctx.now_ms        = o->now;
    (void)mpop_drain(o);
    c->resp[0].in_use = 0;
    tx                = c->l.path[1].tx_pn;
    if (uni) {
      want = wired_srvloop_uni_stream_limit() + 2;
      srvrun_grant_uni_streams(&o->t->cfg, c, 2);
    } else {
      want = srvrun_stream_limit_base(&ctx) + 2;
      srvrun_grant_streams(&ctx, c, srvrun_stream_limit_base(&ctx), 2);
    }
    mpop_send(o, 1, 1, wired_span_of((const u8[]){0x16 + uni, 5}, 2));
    CHECK(c->l.path[1].tx_pn == tx);
    mpop_tick(o, 2000); /* past the times of the repeats */
    CHECK(!(mpcl_kinds(o, 1, 1, &n) & 1u << FK_MAX_STREAMS));
    CHECK(uni || c->grant_retries == 2);
    mpcl_answer(o, 1, 1);
    CHECK(mpcl_max_streams(o, 0x12 + uni) == want);
    mpop_done(o);
  }
}

/* How many of the frames that wait on socket 1 for path 1 are the start of
 * stream 0. */
static int mpcl_starts(mpop* o) {
  framewalk      it;
  framewalk_item fr;
  int            n = 0;
  while (mpop_take(o, 1, 1)) {
    framewalk_init(&it, o->pl.p, o->pl.n);
    while (framewalk_next(&it, &fr)) {
      /* STREAM without the OFF bit (RFC 9000 19.8) */
      n += (fr.type & ~3ULL) == 0x08 && fr.start[1] == 0;
    }
  }
  return n;
}

/* RFC 9110 10.1.1: the 100 (Continue) a request asked for starts its stream,
 * and the final response follows it. */
static void test_srvrun_mp_handover_continue(void) {
  static const u8 dat[] = {0, 0x02, 'h', 'i'};
  mpop*           o     = mpcl_leave();
  srvrun_conn*    c     = o->t->c;
  u8              f[512], body[32];
  usz             h = 0, n = sr_sl_expect_headers(f, sizeof f, &h);
  stream_frame    sf = {0, h, sizeof dat, dat, 1};
  wired_obuf      ob = obuf_of(body, sizeof body);
  u64             tx;
  int             at0;
  c->resp[0].in_use = 0;
  (void)mpop_drain(o);
  tx = c->l.path[1].tx_pn;
  mpop_send(o, 1, 1, wired_span_of(f, n));
  CHECK(srvrun_send_continue(&o->t->cfg, c, 0) == 0);
  CHECK(srvrun_req_slot_of(c, 0) && c->l.path[1].tx_pn == tx);
  mpcl_answer(o, 1, 1);
  at0 = mpcl_starts(o);
  CHECK(at0 == 1 && !srvrun_resp_find(c, 0));
  CHECK(srvrun_continue_shift(c, 0) != 0);
  tx = srvrun_continue_shift(c, 0);
  CHECK(appdata_stream_frame(&sf, &ob) == 1);
  mpop_send(o, 1, 1, wired_span_of(body, ob.len));
  CHECK(srvrun_resp_find(c, 0) != 0);
  CHECK(srvrun_resp_find(c, 0)->sess.stream_base_offset == tx);
  mpop_done(o);
}

/* A response that starts meanwhile, before the body as a 413 does, takes the
 * place of the 100 (Continue): no second frame at offset 0 follows. */
static void test_srvrun_mp_handover_answered(void) {
  mpop*        o = mpcl_leave();
  srvrun_conn* c = o->t->c;
  u8           f[512];
  usz          h = 0, n = sr_sl_expect_headers(f, sizeof f, &h);
  c->resp[0].in_use = 0;
  (void)mpop_drain(o);
  mpop_send(o, 1, 1, wired_span_of(f, n));
  CHECK(srvrun_req_slot_of(c, 0) != 0);
  c->resp[0].in_use = 1; /* on stream 0 */
  srvrun_start_wt_status(&g_srvrun_env, 0, c, &c->resp[0], 413, 0);
  mpcl_answer(o, 1, 1);
  CHECK(mpcl_starts(o) == 1);
  mpop_done(o);
}

/* A DATAGRAM waits for the path as well. */
static void test_srvrun_mp_handover_datagram(void) {
  mpop* o                                      = mpcl_leave();
  usz   n                                      = 0;
  o->t->c->resp[0].in_use                      = 0;
  o->t->c->s.sdrv.peer_max_datagram_frame_size = 1200;
  (void)mpop_drain(o);
  CHECK(
      srvrun_dgring_push(
          &g_srvrun_env, 0, 0, wired_span_of((const u8*)"hi", 2), 0) == 1);
  srvrun_dgring_at(&g_srvrun_env, 0)->conn_gen = o->t->c->gen;
  mpop_tick(o, 25);
  srvrun_dgring_drain(&o->t->cfg, &o->t->st, o->now * 1000);
  CHECK(g_srvrun_env.dgring_n == 1 && !mpop_take(o, 1, 1));
  mpcl_answer(o, 1, 1);
  srvrun_dgring_drain(&o->t->cfg, &o->t->st, o->now * 1000);
  CHECK(g_srvrun_env.dgring_n == 0);
  CHECK(mpcl_kinds(o, 1, 1, &n) & 1u << FK_DATAGRAM);
  mpop_done(o);
}

/* The other path's validation fails: the connection ends there. */
static void test_srvrun_mp_handover_fails(void) {
  static const u8 end[] = {0x7e, 0x75, 1, 0x7e, 0x76, 0x1c, 0};
  mpop*           o     = mpcl_leave();
  u64             start = o->now;
  int             last = 0, data = 0;
  while (!o->t->c->closing && o->now < start + 10000) {
    mpop_ping(o, 1, 1);
    mpop_tick(o, 25);
    while (mpop_take(o, 1, 1)) {
      data += (framewalk_kinds(o->pl) & 1u << FK_STREAM) != 0;
      last = o->pl.n >= 7 && ct_diffn(o->pl.p, end, 7) == 0;
    }
  }
  CHECK(o->t->c->closing && o->now >= start + 500 && o->now < start + 5000);
  CHECK(last && data == 0 && mpop_st(o, 1) == MPATH_RETAINED);
  mpop_ping(o, 1, 1);
  CHECK(!mpop_take(o, 0, 0) && !mpop_take(o, 1, 1));
  mpop_done(o);
}

/* RFC 9000 8.1: the client says no more after a small first packet, so there is
 * no room for a CONNECTION_CLOSE: a silent end, not one on path 0. */
static void test_srvrun_mp_handover_silent(void) {
  mpop* o     = mpop_new();
  usz   bytes = 0;
  mpop_send_as(o, 1, 1, 0, SRVMP_SPAN(g_mpop_chal), 25, 0);
  (void)srvrun_mp_spent(&o->t->cfg, o->t->c, 0);
  CHECK(mpop_abandons(o, 0, 0, 0x76) == 1);
  for (int i = 0; i < 400 && !o->t->c->closing; i++) {
    mpop_tick(o, 25);
    (void)mpcl_kinds(o, 1, 1, &bytes);
  }
  (void)mpcl_kinds(o, 1, 1, &bytes);
  CHECK(bytes > 0 && bytes <= 3 * (25 + 5 + 16 + 20) && !mpop_take(o, 0, 0));
  CHECK(o->t->c->closing);
  mpop_done(o);
}

/* The path that still validates decides, whatever other path is abandoned
 * meanwhile; without one the connection ends at once. */
static void test_srvrun_mp_handover_others(void) {
  mpop* o = mpcl_leave();
  mpcl_rx(o, 1, 1, 3); /* never used */
  CHECK(mpop_st(o, 3) == MPATH_RETAINED && !o->t->c->closing);
  mpop_send(o, 2, 2, SRVMP_SPAN(g_mpop_chal));
  mpcl_rx(o, 2, 2, 1);
  CHECK(mpop_st(o, 1) == MPATH_RETAINED && !o->t->c->closing);
  CHECK(mpop_st(o, 2) == MPATH_VALIDATING && MPCL_COUNT(o, 1, 1, 0x7e) == 0);
  mpcl_answer(o, 2, 2);
  mpop_tick(o, 25);
  CHECK(mpop_st(o, 2) == MPATH_OPEN && mpcid_closed(o->t) == ~0ULL);
  mpcl_rx(o, 2, 2, 2);
  CHECK(o->t->c->closing && mpop_st(o, 2) == MPATH_RETAINED);
  mpop_done(o);
  o = mpcl_leave();
  mpcl_rx(o, 1, 1, 1);
  CHECK(o->t->c->closing && mpop_st(o, 1) == MPATH_RETAINED);
  mpop_done(o);
}

/* Any other error that ends the connection meanwhile is told on the path that
 * validates. */
static void test_srvrun_mp_handover_error(void) {
  mpop* o = mpcl_leave();
  (void)mpop_drain(o);
  srvrun_mp_tx_default(o->t->c, 0);
  srvrun_send_transport_close(&o->t->cfg, o->t->c, 1, wired_span_of(0, 0));
  CHECK(MPCL_COUNT(o, 1, 1, 0x1c, 1) == 1 && !mpop_take(o, 0, 0));
  mpop_done(o);
}

/* The probes of the only open path are used up while another validates. */
static void test_srvrun_mp_handover_spent(void) {
  mpop* o = mpop_new();
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  CHECK(srvrun_mp_spent(&o->t->cfg, o->t->c, 0) == 1);
  CHECK(!o->t->c->closing && mpop_st(o, 0) == MPATH_RETAINED);
  CHECK(mpop_abandons(o, 0, 0, 0x76) == 1 && mpop_take(o, 1, 1) == 1);
  mpop_answer(o, 1, 1);
  CHECK(mpop_st(o, 1) == MPATH_OPEN && o->t->c->up);
  mpop_done(o);
}

/* An idle server does not wake for a connection that is gone. */
static void test_srvrun_mp_waiting_down(void) {
  mpop* o = mpcl_new();
  mpop_open(o, 1, 1);
  mpcl_rx(o, 1, 1, 0);
  srvrun_mp_abandon(&o->t->cfg, o->t->c, 2, 0x3e76);
  mpcl_until(o, 2, 0);
  mpcl_rx(o, 1, 1, 2);
  mpop_ping(o, 1, 1);
  CHECK(srvrun_mp_waiting(o->t->c) && mpath_dead_timed(&o->t->c->mp));
  mpop_send(o, 1, 1, wired_span_of((const u8[]){0x1c, 0, 0, 0}, 4));
  o->t->c->l.path[1].app_ack_policy.pending = 1;
  CHECK(!o->t->c->up && !srvrun_mp_waiting(o->t->c));
  CHECK(!srvrun_slot_waiting(o->t->c));
  mpop_done(o);
}

/* The memory of freed paths is walked only if a reset could be sent, and does
 * not cost one. */
static void test_srvrun_mp_dead_ids_budget(void) {
  mpop*    o = mpcl_new();
  mpcl_ids k = mpcl_keep(o, 1);
  srvrun_mp_abandon(&o->t->cfg, o->t->c, 1, 0x3e76);
  mpcl_until(o, 1, 0);
  g_srvrun_env.sreset_used = 0;
  CHECK(mpcl_strays(o, &k) == 0 && g_srvrun_env.sreset_used == 0);
  g_srvrun_env.sreset_used = SRVRUN_SRESET_PER_SEC;
  g_srvrun_env.sreset_ms   = o->now;
  CHECK(mpcl_stray(o, (const u8[8]){9, 9, 9, 9, 9, 9, 9, 9}, 8, 1200) == 0);
  g_srvrun_env.sreset_used = 0;
  mpop_done(o);
}

/* RFC 9000 10.2.2: nothing answers a packet that closes the connection. */
static void test_srvrun_mp_abandon_closing(void) {
  mpop* o = mpop_new();
  mpop_open(o, 1, 1);
  mpop_send(
      o, 0, 0, wired_span_of((const u8[]){0x7e, 0x75, 1, 0, 0x1c, 0, 0, 0}, 8));
  CHECK(!o->t->c->up && mpop_drain(o) == 0);
  mpop_done(o);
}

/* A packet for a closing connection on a path without an address yet. */
static void test_srvrun_mp_closing_unused(void) {
  mpop* o = mpop_new();
  usz   sent;
  srvrun_send_transport_close(&o->t->cfg, o->t->c, 1, wired_span_of(0, 0));
  (void)mpop_drain(o);
  sent           = g_srvrun_send_count;
  o->t->c->l.txp = 1;
  mpop_ping(o, 1, 1);
  CHECK(g_srvrun_send_count == sent && mpop_drain(o) == 0);
  mpop_done(o);
}

/* Both paths in one packet. */
static void test_srvrun_mp_abandon_both(void) {
  mpop* o = mpop_new();
  mpop_open(o, 1, 1);
  mpop_send(
      o, 1, 1,
      wired_span_of((const u8[]){0x7e, 0x75, 1, 0, 0x7e, 0x75, 0, 0}, 8));
  CHECK(o->t->c->closing);
  CHECK(mpop_st(o, 0) == MPATH_RETAINED && mpop_st(o, 1) == MPATH_RETAINED);
  mpop_done(o);
}

/* RFC 10069 3.4: nothing leaves on an abandoned path, though data waits. */
static void test_srvrun_mp_abandon_silent(void) {
  mpop* o = mpcl_new();
  mpop_open(o, 1, 1);
  mpop_data(o, 100 * SRVRUN_CHUNK);
  srvrun_mp_abandon(&o->t->cfg, o->t->c, 1, 0x3e76);
  CHECK(!mpop_take(o, 1, 1));
  for (int i = 0; i < 200; i++) {
    mpop_ping(o, i < 9, i < 9);
    mpop_tick(o, 25);
    mpop_ack(o, 0, 0);
    CHECK(!mpop_take(o, 1, 1));
    (void)mpop_drain(o);
    o->t->c->l.path[0].pn_skip_at = VARINT_MAX;
  }
  CHECK(mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

/* RFC 10069 3.4.3: what still arrives is acknowledged on another path. */
static void test_srvrun_mp_retain(void) {
  mpop*     o = mpop_new();
  ack_frame a = {0};
  int       n = 0;
  mpop_open(o, 1, 1);
  mpcl_rx(o, 0, 0, 1);
  mpop_ack(o, 0, 0);
  mpop_ack(o, 0, 0);
  (void)mpop_drain(o);
  mpcl_until(o, 1, 40);
  mpop_send(o, 1, 1, SRVMP_SPAN(g_mpop_chal));
  mpop_ncid(o, 1, 2, 0xd9); /* too late for that path */
  CHECK(mpcid_held(o->t, 1) == 0);
  CHECK(srvrun_latch_waiting(o->t->c));
  mpop_tick(o, 30);
  CHECK(mpop_st(o, 1) == MPATH_RETAINED);
  while (mpop_take(o, 0, 0)) {
    n += srvmp_path_ack(o->pl, 1, &a);
  }
  CHECK(n >= 1 && a.ranges[0].hi == o->pn[1] - 1);
  CHECK(!mpop_take(o, 1, 1));
  mpop_tick(o, 10);
  CHECK(mpop_st(o, 1) != MPATH_RETAINED);
  mpop_done(o);
}

/* The client does not answer: three PTOs, then the slot is the next path's
 * (RFC 10069 4.6) with IDs of its own, and the connection goes on. */
static void test_srvrun_mp_unanswered(void) {
  mpop*    o = mpcl_new();
  mpcl_ids k = mpcl_keep(o, 1), now;
  mpop_open(o, 1, 1);
  srvrun_mp_abandon(&o->t->cfg, o->t->c, 1, 0x3e76);
  (void)mpop_drain(o);
  mpcl_until(o, 1, 1);
  CHECK(mpop_st(o, 1) == MPATH_RETAINED);
  CHECK(mpcid_find(o->t, k.cid[0], k.len).path == 1);
  mpop_tick(o, 1);
  CHECK(mpop_st(o, 1) == MPATH_IDLE && o->t->c->mp.slot[1].id == 4);
  CHECK(MPCL_COUNT(o, 0, 0, 0x7e, 0x7a, 4) == 1);
  CHECK(MPCID_KEPT(o->t, 0, 0x7e, 0x78, 4, 0) == 1);
  CHECK(MPCID_KEPT(o->t, 0, 0x7e, 0x78, 4, 1) == 1);
  now = mpcl_keep(o, 1);
  for (int i = 0; i < 2; i++) {
    CHECK(mpcid_find(o->t, k.cid[i], k.len).slot == -1);
    CHECK(mpcid_find(o->t, now.cid[i], now.len).slot == 0);
    CHECK(mpcid_find(o->t, now.cid[i], now.len).path == 1);
  }
  CHECK(o->t->c->up && mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

/* Every place for a kept frame is taken, or free again. */
static void mpcl_fill(mpop* o, u8 pln) {
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    o->t->c->rst[i] =
        (srvrun_rst){.pl = {1}, .pln = pln, .due_ms = o->now + 60000};
  }
}

/* A new path ID the client would not hear of waits. */
static void test_srvrun_mp_free_no_room(void) {
  mpop* o = mpcl_new();
  mpop_open(o, 1, 1);
  srvrun_mp_abandon(&o->t->cfg, o->t->c, 1, 0x3e76);
  mpcl_until(o, 1, 1);
  mpcl_fill(o, 1);
  mpop_tick(o, 1);
  CHECK(mpop_st(o, 1) == MPATH_FREE && o->t->c->mp.local_max == 3);
  mpcl_fill(o, 0);
  mpop_tick(o, 1);
  CHECK(mpop_st(o, 1) == MPATH_IDLE && o->t->c->mp.local_max == 4);
  CHECK(MPCL_COUNT(o, 0, 0, 0x7e, 0x7a, 4) == 1);
  mpop_done(o);
}

/* RFC 10069 3.4.2: the client may still hold a freed path's reset tokens. An
 * ID nobody issued draws a reset. */
static void test_srvrun_mp_dead_ids_silent(void) {
  mpop*    o = mpcl_new();
  mpcl_ids k = mpcl_keep(o, 1);
  mpop_open(o, 1, 1);
  CHECK(mpcl_stray(o, (const u8[8]){9, 9, 9, 9, 9, 9, 9, 9}, 8, 1200) == 1);
  srvrun_mp_abandon(&o->t->cfg, o->t->c, 1, 0x3e76);
  mpcl_until(o, 1, 0);
  CHECK(mpcl_strays(o, &k) == 0);
  CHECK(mpcl_stray(o, (const u8[8]){9, 9, 9, 9, 9, 9, 9, 9}, 8, 1200) == 1);
  o->t->table[0].live = 0; /* the connection is over, and so is its record */
  CHECK(mpcl_strays(o, &k) == 2);
  mpop_done(o);
}

/* The client opens the path in slot 1, and both sides abandon it. */
static void mpcl_turn(mpop* o) {
  u8 id = (u8)o->t->c->mp.slot[1].id;
  if (id > 2) { /* mpop_new gave the others */
    mpop_ncid(o, id, 0, (u8)(0x40 + id));
  }
  mpop_open(o, 1, id);
  mpcl_rx(o, 0, 0, id);
  mpop_ack(o, 0, 0);
  mpcl_until(o, 1, 0);
  mpop_ack(o, 0, 0);
  (void)mpop_drain(o);
  CHECK(o->t->c->mp.slot[1].id == o->t->c->mp.local_max);
}

/* The record is the path ID's, not the slot's. */
static void test_srvrun_mp_dead_ids_reused_slot(void) {
  mpop*    o = mpcl_new();
  mpcl_ids k = mpcl_keep(o, 1), k4;
  srvrun_mp_abandon(&o->t->cfg, o->t->c, 1, 0x3e76);
  mpcl_until(o, 1, 0);
  k4 = mpcl_keep(o, 1);
  mpcl_turn(o);
  mpcl_turn(o);
  CHECK(mpcl_strays(o, &k) == 0);
  CHECK(mpcl_strays(o, &k4) == 2); /* path 4 was answered */
  CHECK(o->t->c->up && mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

/* The answer comes after the slot was freed: three PTOs more. */
static void test_srvrun_mp_dead_ids_answered(void) {
  mpop*    o = mpcl_new();
  mpcl_ids k = mpcl_keep(o, 1);
  u64      keep;
  srvrun_mp_abandon(&o->t->cfg, o->t->c, 1, 0x3e76);
  keep = o->t->c->mp.slot[1].free_at_ms - o->now;
  mpcl_until(o, 1, 0);
  mpop_tick(o, 60000);
  CHECK(mpcl_strays(o, &k) == 0);
  mpop_ack(o, 0, 0);
  (void)mpop_drain(o);
  mpcl_rx(o, 0, 0, 1);
  CHECK(mpcid_closed(o->t) == ~0ULL);
  mpop_tick(o, 100);
  mpcl_rx(o, 0, 0, 1); /* a repeat does not prolong it */
  mpop_tick(o, keep - 101);
  CHECK(MPCL_COUNT(o, 0, 0, 0x7e, 0x75) == 0);
  CHECK(mpcl_strays(o, &k) == 0);
  mpop_tick(o, 1);
  CHECK(mpcl_strays(o, &k) == 2);
  mpop_done(o);
}

/* The server gives up the path of slot and nobody answers. */
static void mpcl_dead(mpop* o, int slot) {
  srvrun_mp_abandon(&o->t->cfg, o->t->c, slot, 0x3e76);
  mpop_ack(o, 0, 0);
  mpcl_until(o, slot, 0);
  mpop_ack(o, 0, 0);
  (void)mpop_drain(o);
}

/* As many unanswered paths as are remembered: the last gives no new path ID,
 * and one more ends the connection. */
static void test_srvrun_mp_dead_ids_full(void) {
  mpop*  o = mpcl_new();
  mpath* m = &o->t->c->mp;
  mpcl_dead(o, 1);
  mpcl_dead(o, 2);
  mpcl_dead(o, 3);
  CHECK(m->local_max == 6 && m->slot[1].id == 4);
  mpcl_dead(o, 1);
  CHECK(m->local_max == 6 && mpop_st(o, 1) == MPATH_FREE);
  mpop_tick(o, 30);
  CHECK(!srvrun_mp_waiting(o->t->c));
  mpcl_rx(o, 0, 0, 2); /* answers one */
  mpop_tick(o, 30);
  CHECK(srvrun_mp_waiting(o->t->c)); /* for the record's time to pass */
  mpop_tick(o, 3500);
  CHECK(m->local_max == 7 && m->slot[1].id == 7);
  mpcl_dead(o, 1);
  CHECK(m->local_max == 7 && mpop_st(o, 1) == MPATH_FREE);
  srvrun_mp_abandon(&o->t->cfg, o->t->c, 2, 0x3e76);
  mpcl_until(o, 2, 1);
  CHECK(mpcid_closed(o->t) == ~0ULL);
  mpop_tick(o, 1);
  CHECK(mpcid_closed(o->t) == 0 && o->t->c->closing);
  mpop_done(o);
}

/* All that names packets of the freed path: the next one starts its numbers at
 * 0 again. */
static void test_srvrun_mp_free_forgets(void) {
  mpop*             o     = mpcl_new();
  srvrun_conn*      c     = o->t->c;
  wired_sendsess*   s     = &c->resp[0].sess;
  static const u8   pl[2] = {1, 1};
  wired_sendq_slice sl;
  srvrun_rst*       kept = 0;
  mpop_open(o, 1, 1);
  srvrun_mp_abandon(&o->t->cfg, c, 1, 0x3e76);
  mpop_tick(o, 25);
  mpop_ack(o, 0, 0);
  /* a slice in flight, one lost as packet 5, one being resent */
  mpop_data(o, 2 * SRVRUN_CHUNK);
  for (u64 pn = 5; pn < 7; pn++) {
    CHECK(wired_sendsess_take(s, &sl) == 1);
    CHECK(wired_sendsess_sent(s, &sl, pnkey_of(1, pn), o->now) == 1);
  }
  c->pth[1].skipped = 0; /* or the slices leave the path before */
  srvrun_rst_keep(c, pl, sizeof pl);
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    if (c->rst[i].pln == 2) {
      kept         = &c->rst[i];
      kept->pn     = pnkey_of(1, 5);
      kept->due_ms = ~0ULL;
    }
  }
  c->l.path[0].ackd_pn1[3]     = pnkey_of(1, 5) + 1;
  c->l.path[0].ackd_largest[3] = 900;
  c->l.path[0].ackd_pn1[4]     = pnkey_of(0, 5) + 1;
  c->l.ackst.hs_done_pn1       = pnkey_of(1, 5) + 1;
  c->pth[1].away_n             = 2;
  c->pth[1].away_bytes         = 2200;
  c->pth[1].any_acked          = 1;
  c->pth[1].largest_acked      = pnkey_of(1, 9);
  c->s.ku_cur_lo[1]            = 100;
  c->s.ku_cur_hi[1]            = 500;
  c->l.ids[1].claimed          = 2;
  c->s.spin_rx[1]              = 1;
  mpcl_until(o, 1, 0);
  CHECK(c->mp.slot[1].id == 4 && c->l.path[1].path_id == 4);
  CHECK(wired_sendsess_inflight_slot(s, 1) == 0);
  for (usz i = 0; i < s->requeue_n; i++) {
    CHECK(!pnkey_on(s->requeue_pn[i] - 1, 1));
  }
  CHECK(kept && kept->pln == 2 && !pnkey_on(kept->pn, 1));
  CHECK(c->l.path[0].ackd_pn1[3] == 0);
  CHECK(c->l.path[0].ackd_pn1[4] == pnkey_of(0, 5) + 1);
  CHECK(c->l.ackst.hs_done_pn1 != pnkey_of(1, 5) + 1);
  CHECK(c->l.ackst.hs_done_pn1 != 0); /* HANDSHAKE_DONE is still owed */
  CHECK(c->pth[1].away_n == 0 && c->pth[1].away_bytes == 0);
  CHECK(!c->pth[1].any_acked && c->pth[1].largest_acked == 0);
  CHECK(c->s.ku_cur_lo[1] == ~0ULL && c->s.ku_cur_hi[1] == 0);
  CHECK(c->l.ids[1].claimed == 0 && c->s.spin_rx[1] == 0);
  CHECK(c->l.path[1].tx_pn == 0 && !c->l.path[1].app_rx_seen);
  mpop_done(o);
}

/* RFC 10069 2.4: path 4 in path 1's slot: a nonce of its own, numbers from 0,
 * on its first packet and with the next keys. */
static void test_srvrun_mp_reuse(void) {
  mpop* o = mpcl_new();
  mpop_open(o, 1, 1);
  mpcl_rx(o, 0, 0, 1);
  mpcl_until(o, 1, 0);
  mpop_ncid(o, 4, 0, 0xd4);
  (void)mpop_drain(o);
  CHECK(o->t->c->l.path[1].tx_pn == 0);
  mpop_send(o, 2, 4, SRVMP_SPAN(g_mpop_chal));
  CHECK(mpop_take(o, 2, 4) == 1 && o->pkt[1] == 0xd4);
  CHECK(o->pl.n && mpop_path_frame(o, 0x1a) && o->t->c->l.path[1].tx_pn == 1);
  mpop_answer(o, 2, 4);
  CHECK(mpop_st(o, 1) == MPATH_OPEN && mpop_at(o, 1, 2));
  CHECK(!o->t->c->pth[1].skipped);
  mpop_done(o);
}

/* Path 0 is gone and its slot path 4's: everything runs on path 1, and what
 * the frames of RFC 9000 say about path ID 0 is ignored (RFC 10069 4). */
static void test_srvrun_mp_path0_gone(void) {
  mpop*        o = mpcl_new();
  srvrun_conn* c = o->t->c;
  mpcl_ids     k = mpcl_keep(o, 0);
  ncid_frame   f = mpcid_frame(0, 0, 0xee);
  u8           pl[SRVRUN_RST_PL];
  mpop_open(o, 1, 1);
  mpcl_rx(o, 1, 1, 0);
  mpcl_until(o, 0, 0);
  CHECK(mpop_st(o, 0) == MPATH_IDLE && c->mp.slot[0].id == 4);
  CHECK(mpcid_find(o->t, k.cid[0], k.len).slot == -1);
  CHECK(MPCID_KEPT(o->t, 0, 0x7e, 0x78, 4, 0) == 1);
  CHECK(MPCID_KEPT(o->t, 0, 0x7e, 0x78, 4, 1) == 1);
  k = mpcl_keep(o, 0);
  CHECK(ct_diffn(k.cid[0], c->scid, k.len) == 0);
  CHECK(ct_diffn(k.cid[1], c->l.spare_cid, k.len) == 0);
  mpop_send(o, 1, 1, wired_span_of((const u8[]){2, 0x80, 1, 0, 0, 0, 0, 0}, 8));
  mpop_send(o, 1, 1, wired_span_of((const u8[]){0x19, 1}, 2));
  mpop_send(o, 1, 1, wired_span_of(pl, ncid_encode(pl, sizeof pl, &f)));
  CHECK(mpcid_closed(o->t) == ~0ULL && mpcid_held(o->t, 0) == 0);
  CHECK(c->pth[0].mig.next == 2);
  mpop_ping(o, 1, 1);
  mpop_tick(o, 30);
  CHECK(mpop_take(o, 1, 1) == 1 && c->l.txp == 1);
  f = mpcid_frame(0, 0, 0xd4);
  mpop_send(o, 1, 1, wired_span_of(pl, mpfr_ncid_encode(pl, sizeof pl, 4, &f)));
  mpop_open(o, 2, 4);
  CHECK(mpcid_closed(o->t) == ~0ULL && c->l.path[0].path_id == 4);
  mpop_done(o);
}

/* A datagram that ends in the token of the client's IDs (16 zeros). */
static void mpcl_reset(mpop* o) {
  srvrun_step_ctx ctx    = mpop_ctx(o, 1);
  u8              dg[60] = {0x41, 7, 7, 7, 7, 7, 7, 7};
  srvrun_serve(&ctx, wired_mspan_of(dg, sizeof dg));
}

/* RFC 9000 10.3.1, RFC 10069 3.4.2: any path's token ends the connection, but
 * not that of an ID that is retired with its path. */
static void test_srvrun_mp_reset(void) {
  mpop* o = mpcl_new();
  mpop_open(o, 1, 1);
  mpcl_rx(o, 0, 0, 1);
  mpcl_reset(o);
  CHECK(o->t->c->up && o->t->table[0].live);
  mpop_done(o);
  o = mpcl_new();
  mpop_open(o, 1, 1);
  mpcl_reset(o);
  CHECK(!o->t->c->up && !o->t->table[0].live);
  mpop_done(o);
}

/* CONNECTION_CLOSE: the client's on any path, ours on an open one. */
static void test_srvrun_mp_close_any(void) {
  mpop* o = mpcl_new();
  mpop_open(o, 1, 1);
  mpop_send(o, 1, 1, wired_span_of((const u8[]){0x1c, 0, 0, 0}, 4));
  CHECK(!o->t->c->up);
  mpop_done(o);
  o = mpcl_new();
  mpop_open(o, 1, 1);
  mpcl_rx(o, 1, 1, 0);
  (void)mpop_drain(o);
  mpop_ping(o, 0, 0); /* a late one on the abandoned path */
  srvrun_send_transport_close(&o->t->cfg, o->t->c, 1, wired_span_of(0, 0));
  CHECK(MPCL_COUNT(o, 1, 1, 0x1c, 1) == 1 && !mpop_take(o, 0, 0));
  mpop_ping(o, 0, 0);
  CHECK(MPCL_COUNT(o, 1, 1, 0x1c, 1) == 1 && !mpop_take(o, 0, 0));
  mpop_done(o);
}

/* RFC 9000 10.2.2: all eight IDs of a closed connection draw no reset, also
 * after a second such connection closed. */
static void test_srvrun_mp_ghosts_all(void) {
  mpop*           o   = mpcl_new();
  srvrun_step_ctx ctx = mpop_ctx(o, 0);
  conntable       e   = *mpcid_ids(o->t);
  srvrun_note_ghost(&ctx, o->t->c);
  for (int k = 1; k < 9; k++) {
    CHECK(e.cid_len[k] != 0);
    o->t->table[0].cid[k][0] ^= 0xff;
  }
  srvrun_note_ghost(&ctx, o->t->c);
  for (int k = 1; k < 9; k++) {
    CHECK(srvrun_ghost_match(&ctx, wired_span_of(e.cid[k], e.cid_len[k])));
  }
  mpop_done(o);
}

static void test_srvrun_mp_abandon_forged(void) {
  mpop* o = mpop_new();
  mpop_open(o, 1, 1);
  mpop_send_as(
      o, 1, 1, 0, wired_span_of((const u8[]){0x7e, 0x75, 0, 0}, 4), 40, 1);
  CHECK(mpop_st(o, 0) == MPATH_OPEN && !o->t->c->mp.slot[0].abandon_rx);
  CHECK(!mpop_take(o, 1, 1));
  mpop_done(o);
}

/* RFC 10069 4: a limit is a limit, also here. */
static void test_srvrun_mp_abandon_over(void) {
  mpop* o = mpop_new();
  mpcl_rx(o, 0, 0, 4);
  CHECK(mpcid_closed(o->t) == ERR_PROTOCOL_VIOLATION);
  mpop_done(o);
}

/* A client may open and drop paths without end. Each costs it three PTOs, and
 * what the server holds does not grow with their number. The 16 datagrams a
 * turn are what was measured here, not a limit the server keeps. */
static void test_srvrun_mp_churn(void) {
  mpop*        o     = mpcl_new();
  srvrun_conn* c     = o->t->c;
  u64          start = o->now;
  int          worst = 0;
  for (int i = 0; i < 40; i++) {
    int sent                = g_srvrun_send_count;
    c->l.path[0].pn_skip_at = VARINT_MAX;
    mpcl_turn(o);
    worst = (int)u64_max((u64)worst, (u64)(g_srvrun_send_count - sent));
    CHECK(mpath_count(&c->mp, MPATH_IDLE) == 3);
  }
  CHECK(c->mp.slot[1].id == 43 && c->mp.local_max == 43);
  CHECK(o->now - start >= 40 * 2900);
  CHECK(worst <= 16);
  CHECK(MPCID_KEPT(o->t, 0, 0x7e, 0x75) == 0);
  CHECK(MPCID_KEPT(o->t, 0, 0x7e, 0x78) == 0);
  for (int k = 0; k < CONNTABLE_IDS; k++) {
    CHECK(mpcid_ids(o->t)->cid_len[k] != 0);
  }
  CHECK(c->up && mpcid_closed(o->t) == ~0ULL);
  mpop_done(o);
}

#endif

void test_srvrun_mp_closing(void) {
#if WIRED_PATH_SLOTS > 1
  test_srvrun_mp_abandon_rx();
  test_srvrun_mp_abandon_again();
  test_srvrun_mp_abandon_slow();
  test_srvrun_mp_abandon_codes();
  test_srvrun_mp_abandon_unused();
  test_srvrun_mp_abandon_last();
  test_srvrun_mp_handover();
  test_srvrun_mp_handover_ids();
  test_srvrun_mp_handover_kept();
  test_srvrun_mp_handover_once();
  test_srvrun_mp_handover_credit();
  test_srvrun_mp_handover_streams();
  test_srvrun_mp_handover_continue();
  test_srvrun_mp_handover_answered();
  test_srvrun_mp_handover_datagram();
  test_srvrun_mp_handover_error();
  test_srvrun_mp_waiting_down();
  test_srvrun_mp_dead_ids_budget();
  test_srvrun_mp_abandon_closing();
  test_srvrun_mp_closing_unused();
  test_srvrun_mp_handover_fails();
  test_srvrun_mp_handover_silent();
  test_srvrun_mp_handover_others();
  test_srvrun_mp_handover_spent();
  test_srvrun_mp_abandon_both();
  test_srvrun_mp_abandon_silent();
  test_srvrun_mp_retain();
  test_srvrun_mp_unanswered();
  test_srvrun_mp_free_no_room();
  test_srvrun_mp_dead_ids_silent();
  test_srvrun_mp_dead_ids_reused_slot();
  test_srvrun_mp_dead_ids_answered();
  test_srvrun_mp_dead_ids_full();
  test_srvrun_mp_free_forgets();
  test_srvrun_mp_reuse();
  test_srvrun_mp_path0_gone();
  test_srvrun_mp_reset();
  test_srvrun_mp_close_any();
  test_srvrun_mp_ghosts_all();
  test_srvrun_mp_abandon_forged();
  test_srvrun_mp_abandon_over();
  test_srvrun_mp_churn();
#endif
}
