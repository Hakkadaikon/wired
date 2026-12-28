#include "test.h"

/* Connection IDs per path (RFC 10069 3.2, 4.4 to 4.7) through the receive
 * path of a connection whose handshake negotiated the extension. Reuses the
 * srvmp_* fixtures (srvrun_mp_test.c). */

#if WIRED_PATH_SLOTS > 1

typedef struct {
  struct lp_fix    f;
  wired_srvboot_id id;
  u8               seed[32], rnd[32];
  conntable        table[WIRED_CONNTABLE_CAP];
  srvrun_state     st;
  srvrun_cfg       cfg;
  sockaddr         peer;
  srvrun_conn*     c;
  u64              pn; /* the client's next packet number on path 0 */
  i64              cfd;
} mpcid;

static mpcid g_mpcid;

static srvrun_step_ctx mpcid_ctx(mpcid* t) {
  return (srvrun_step_ctx){&t->cfg, &t->peer, &t->st, 1000, 0};
}

/* The client's Finished arrives. in_tp: the spare ID went out in
 * preferred_address. */
static mpcid* mpcid_open(u32 max_paths, wired_span tp, int in_tp) {
  mpcid*          t = &g_mpcid;
  u8              pkt[PMTU_MAX];
  sockaddr        at;
  srvrun_step_ctx ctx;
  usz             n;
  bytes_memset(t, 0, sizeof *t);
  srvmp_flight(&t->f, max_paths, tp);
  sr_make_id(&t->id, t->seed, t->rnd);
  t->cfd    = srvmp_client_sock(34581, &t->peer);
  t->cfg    = rfcpin_cfg(srvmp_client_sock(34582, &at));
  t->cfg.id = &t->id;
  t->c      = sr_test_conns();
  t->st     = (srvrun_state){t->table, t->c};
  ctx       = mpcid_ctx(t);
  conntable_init(t->table, WIRED_CONNTABLE_CAP);
  CHECK(conntable_insert(t->table, WIRED_CONNTABLE_CAP, g_sr_odcid, 8) == 0);
  srvrun_conn_fresh(&ctx, t->c, 0);
  t->c->s    = t->f.s;
  t->c->l    = t->f.l;
  t->c->l.mp = &t->c->mp;
  sr_rebind_server(&t->c->s);
  bytes_memcpy(t->c->scid, t->c->s.sdrv.iscid, t->c->s.sdrv.iscid_len);
  srvrun_issue_spare_cid(&t->cfg, t->table, t->c);
  t->c->l.spare_cid_in_tp = (u8)in_tp;
  srvrun_open_done(&ctx, 0, 1);
  n = srvmp_finish_pkt(&t->f, -1, pkt);
  srvrun_serve_slot(&ctx, 0, wired_mspan_of(pkt, n));
  t->pn = 1;
  return t;
}

static void mpcid_close(mpcid* t) {
  wired_udp_close(t->cfd);
  wired_udp_close(t->cfg.fd);
}

/* The client's payload pl arrives on path 0. */
static void mpcid_rx(mpcid* t, const u8* pl, usz n) {
  u8              pkt[1500];
  srvrun_step_ctx ctx = mpcid_ctx(t);
  n                   = srvmp_client_pkt(
      &t->c->s, 0, t->pn++, 0, wired_span_of(pl, n),
      wired_mspan_of(pkt, sizeof pkt));
  srvrun_serve_slot(&ctx, 0, wired_mspan_of(pkt, n));
}

#define MPCID_RX(t, ...) \
  mpcid_rx(t, (const u8[]){__VA_ARGS__}, sizeof((const u8[]){__VA_ARGS__}))

static const u8 g_mpcid_tp1[] = {0x3e, 1, 1};
static const u8 g_mpcid_tp2[] = {0x3e, 1, 2};

/* Four paths here; the client permits path IDs 0 and 1. */
static mpcid* mpcid_new(void) {
  return mpcid_open(4, SRVMP_SPAN(g_mpcid_tp1), 0);
}

/* The code the connection closed with, ~0 while it is open. */
static u64 mpcid_closed(const mpcid* t) {
  int app = 0;
  return sr_close_code(t->c, &app);
}

/* How many kept packets start with the n bytes at p; f, unless 0, is the last
 * one's PATH_NEW_CONNECTION_ID. */
static int mpcid_kept(const mpcid* t, const u8* p, usz n, ncid_frame* f) {
  int hits = 0;
  u64 id;
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    const srvrun_rst* e = &t->c->rst[i];
    if (e->pln < n || ct_diffn(e->pl, p, n) != 0) {
      continue;
    }
    hits++;
    CHECK(!f || mpfr_ncid_decode(e->pl, e->pln, &id, f) == e->pln);
  }
  return hits;
}

#define MPCID_KEPT(t, f, ...) \
  mpcid_kept(t, (const u8[]){__VA_ARGS__}, sizeof((const u8[]){__VA_ARGS__}), f)

/* A client connection ID, all of b. */
static ncid_frame mpcid_frame(u64 seq, u64 rpt, u8 b) {
  ncid_frame f = {seq, rpt, 6, {0}, {0}};
  bytes_memset(f.cid, b, 6);
  return f;
}

/* A PATH_NEW_CONNECTION_ID from the client, the ID all of b. */
static void mpcid_ncid(mpcid* t, u64 path, u64 seq, u64 rpt, u8 b) {
  u8         pl[SRVRUN_RST_PL];
  ncid_frame f = mpcid_frame(seq, rpt, b);
  mpcid_rx(t, pl, mpfr_ncid_encode(pl, sizeof pl, path, &f));
}

static const conntable* mpcid_ids(const mpcid* t) { return &t->table[0]; }

static conntable_hit mpcid_find(const mpcid* t, const u8* cid, u8 n) {
  return conntable_find(t->table, WIRED_CONNTABLE_CAP, cid, n);
}

/* RFC 10069 3.2.1: the IDs of every path both sides permit, no others. */
static void test_srvrun_mp_issue(void) {
  mpcid*           t  = mpcid_new();
  const conntable* e  = mpcid_ids(t);
  const u8*        cf = t->c->l.confirm_frames;
  int              at = 0, same = 0;
  ncid_frame       f;
  CHECK(t->c->l.mp_on == 1 && mpcid_closed(t) == ~0ULL);
  while (at + 4 < t->c->l.confirm_frames_len &&
         ct_diffn(cf + at, (const u8[]){0x7e, 0x78, 0, 1}, 4)) {
    at++;
  }
  CHECK(at + 4 < t->c->l.confirm_frames_len);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 0) == 0);
  CHECK(MPCID_KEPT(t, &f, 0x7e, 0x78, 1, 0, 0) == 1);
  CHECK(ct_diffn(f.cid, e->cid[3], f.cid_len) == 0);
  CHECK(MPCID_KEPT(t, &f, 0x7e, 0x78, 1, 1, 0) == 1);
  CHECK(ct_diffn(f.cid, e->cid[4], f.cid_len) == 0);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78) == 2);
  for (int i = 1; i < 5; i++) {
    CHECK(e->cid_len[i] == t->id.scid_len);
    for (int k = i + 1; k < 5; k++) {
      same += ct_diffn(e->cid[i], e->cid[k], e->cid_len[i]) == 0;
    }
  }
  CHECK(same == 0 && e->cid_len[5] == 0 && e->cid_len[7] == 0);
  mpcid_close(t);
}

/* RFC 10069 4.3: what the client says about its paths, in the order of its
 * numbers, also for a path ID that is not in use; our own status is another
 * one (3.3). */
static void test_srvrun_mp_status_rx(void) {
  mpcid*      t = mpcid_new();
  mpath_slot* s = t->c->mp.slot;
  MPCID_RX(t, 0x7e, 0x76, 0, 0);
  CHECK(s[0].peer_backup == 1 && s[1].peer_backup == 0);
  MPCID_RX(t, 0x7e, 0x77, 0, 0); /* not newer */
  CHECK(s[0].peer_backup == 1);
  MPCID_RX(t, 0x7e, 0x77, 0, 5);
  MPCID_RX(t, 0x7e, 0x76, 0, 4);
  CHECK(s[0].peer_backup == 0);
  MPCID_RX(t, 0x7e, 0x76, 1, 0);
  MPCID_RX(t, 0x7e, 0x76, 3, 9); /* our limit is 3 */
  CHECK(s[1].st == MPATH_IDLE && s[1].peer_backup == 1);
  CHECK(s[3].peer_backup == 1 && s[0].peer_backup == 0);
  CHECK(s[1].local_backup == 0 && s[1].local_status_seq == 0);
  CHECK(mpcid_closed(t) == ~0ULL);
  MPCID_RX(t, 0x7e, 0x76, 4, 0);
  CHECK(mpcid_closed(t) == ERR_PROTOCOL_VIOLATION);
  mpcid_close(t);
}

/* The client may open a path as soon as HANDSHAKE_DONE confirms the handshake,
 * which takes an ID: the IDs are there first. */
static void test_srvrun_mp_issue_first(void) {
  mpcid*         t = mpcid_new();
  u8             pkt[PMTU_MAX], copy[1500];
  framewalk      it;
  framewalk_item fr;
  usz            n;
  int            ids = 0, before = -1;
  while ((n = rfcpin_recv(t->cfd, pkt)) != 0) {
    wired_span pl = srvmp_client_open(&t->c->s, 0, wired_span_of(pkt, n), copy);
    framewalk_init(&it, pl.p, pl.n);
    while (framewalk_next(&it, &fr)) {
      ids += fr.type == MPFR_PATH_NEW_CONNECTION_ID && fr.start[2] == 1;
    }
    /* the reply starts with the ACK of the client's Finished */
    before = pkt[0] & 0x80 ? ids : before;
  }
  CHECK(ids == 2 && before == 2);
  mpcid_close(t);
}

/* The IDs of three paths leave ahead of HANDSHAKE_DONE, with a higher packet
 * number. An ACK of them alone does not declare HANDSHAKE_DONE lost (RFC 9002
 * 6.1.1). */
static void test_srvrun_mp_issue_gap(void) {
  mpcid* t = mpcid_open(4, wired_span_of((const u8[]){0x3e, 1, 3}, 3), 0);
  u8     pkt[PMTU_MAX], copy[1500], f[32];
  usz    n, first = 0, done = 0;
  while ((n = rfcpin_recv(t->cfd, pkt)) != 0 && !(pkt[0] & 0x80)) {
    first++;
  }
  CHECK(first >= 1 && MPCID_KEPT(t, 0, 0x7e, 0x78) == 6);
  while (rfcpin_recv(t->cfd, pkt)) {
  }
  mpcid_rx(t, f, srvmp_put_ack(f, 0, 1, first));
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78) == 0);
  while ((n = rfcpin_recv(t->cfd, pkt)) != 0) {
    wired_span pl = srvmp_client_open(&t->c->s, 0, wired_span_of(pkt, n), copy);
    done += framewalk_kinds(pl) >> FK_HANDSHAKE_DONE & 1;
  }
  CHECK(done == 0);
  mpcid_close(t);
}

/* The announced reset token is the one a reset for that ID carries (RFC 9000
 * 10.3.2). */
static void test_srvrun_mp_issue_token(void) {
  mpcid*     t = mpcid_new();
  u8         want[NCID_TOKEN];
  ncid_frame f;
  CHECK(MPCID_KEPT(t, &f, 0x7e, 0x78, 1, 0) == 1);
  srvboot_reset_token(&t->id, f.cid, f.cid_len, want);
  CHECK(ct_diffn(f.token, want, sizeof want) == 0);
  mpcid_close(t);
}

/* RFC 10069 4.6: the client raises its limit; the same value again and a
 * lower one change nothing. */
static void test_srvrun_mp_issue_raise(void) {
  mpcid* t = mpcid_new();
  MPCID_RX(t, 0x7e, 0x7a, 2);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 2, 0) == 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 2, 1) == 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78) == 4);
  MPCID_RX(t, 0x7e, 0x7a, 2);
  MPCID_RX(t, 0x7e, 0x7a, 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78) == 4);
  MPCID_RX(t, 0x7e, 0x7a, 0x40, 0x64); /* 100: our own limit is 3 */
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78) == 6);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 3) == 2 && mpcid_closed(t) == ~0ULL);
  mpcid_close(t);
}

/* RFC 10069 2.1: a limit of 0 turns the extension on for path ID 0 alone. */
static void test_srvrun_mp_issue_none(void) {
  static const u8 tp0[] = {0x3e, 1, 0};
  mpcid*          t     = mpcid_open(4, SRVMP_SPAN(tp0), 0);
  CHECK(t->c->l.mp_on == 1 && MPCID_KEPT(t, 0, 0x7e, 0x78) == 0);
  MPCID_RX(t, 0x7e, 0x7a, 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78) == 2);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 1) == 2);
  mpcid_close(t);
}

/* RFC 10069 3.2.1: no gap in the path IDs, whatever slot holds them. */
static void test_srvrun_mp_issue_order(void) {
  mpcid*          t   = mpcid_new();
  srvrun_step_ctx ctx = mpcid_ctx(t);
  u8              pl[SRVRUN_RST_PL];
  wired_obuf      ob  = obuf_of(pl, sizeof pl);
  t->c->mp.peer_max   = 6;
  t->c->mp.local_max  = 6;
  t->c->mp.slot[2].id = 6;
  t->c->mp.slot[3].id = 5;
  CHECK(srvrun_mp_issue_one(&ctx, t->c, &ob) == 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 5) == 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 6) == 0);
  t->c->mp.slot[3].st = MPATH_RETAINED; /* abandoned */
  srvrun_mp_issue(&ctx, t->c);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 5) == 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 6) == 2);
  mpcid_close(t);
}

/* Without a free resend entry the IDs wait. */
static void test_srvrun_mp_issue_room(void) {
  mpcid*          t       = mpcid_new();
  srvrun_step_ctx ctx     = mpcid_ctx(t);
  static const u8 junk[2] = {1, 1};
  u64             tx      = t->c->l.path[0].tx_pn;
  while (srvrun_rst_room(t->c)) {
    srvrun_rst_keep(t->c, junk, sizeof junk);
  }
  t->c->mp.peer_max = 2;
  srvrun_mp_issue(&ctx, t->c);
  CHECK(t->c->pth[2].mig.next == 0);
  CHECK(t->c->l.path[0].tx_pn == tx);
  srvrun_rst_forget(t->c, junk, sizeof junk);
  /* nor anything once the client has closed (RFC 9000 10.2.2) */
  t->c->l.peer_closed = 1;
  srvrun_mp_issue(&ctx, t->c);
  t->c->l.peer_closed = 0;
  t->c->closing       = 1;
  srvrun_mp_issue(&ctx, t->c);
  t->c->closing = 0;
  CHECK(t->c->pth[2].mig.next == 0 && t->c->l.path[0].tx_pn == tx);
  srvrun_mp_issue(&ctx, t->c);
  CHECK(t->c->l.path[0].tx_pn == tx + 1);
  CHECK(t->c->pth[2].mig.next == 2);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 2) == 2);
  mpcid_close(t);
}

/* RFC 9000 5.1.1: the ID in preferred_address is sequence 1 of path 0. */
static void test_srvrun_mp_issue_pref(void) {
  mpcid*         t = mpcid_open(4, SRVMP_SPAN(g_mpcid_tp1), 1);
  framewalk      it;
  framewalk_item fr;
  framewalk_init(&it, t->c->l.confirm_frames, t->c->l.confirm_frames_len);
  while (framewalk_next(&it, &fr)) {
    CHECK(frame_classify(fr.type) != FK_PATH_NEW_CONNECTION_ID);
  }
  CHECK(t->c->l.confirm_frames_len != 0);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 0) == 0);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 1) == 2);
  MPCID_RX(t, 0x7e, 0x79, 0, 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 0, 2) == 1);
  mpcid_close(t);
}

/* RFC 10069 4.5: only the named path's ID is replaced. */
static void test_srvrun_mp_retire(void) {
  mpcid*    t = mpcid_new();
  conntable e = *mpcid_ids(t);
  u64       pn;
  u8        n = t->id.scid_len;
  CHECK(mpcid_find(t, e.cid[3], n).slot == 0);
  CHECK(mpcid_find(t, e.cid[3], n).path == 1);
  pn                   = t->c->l.path[1].tx_pn;
  t->c->pth[1].cc.cwnd = 77777;
  MPCID_RX(t, 0x7e, 0x79, 1, 0);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 1, 2, 0) == 1);
  CHECK(t->c->pth[1].mig.scid == 2 && t->c->pth[1].mig.spare == 1);
  CHECK(t->c->l.path[1].tx_pn == pn && t->c->pth[1].cc.cwnd == 77777);
  CHECK(mpcid_find(t, e.cid[3], n).slot == -1);
  CHECK(mpcid_find(t, e.cid[4], n).path == 1);
  CHECK(mpcid_find(t, mpcid_ids(t)->cid[3], n).path == 1);
  CHECK(mpcid_find(t, e.cid[1], n).slot == 0);
  CHECK(t->c->pth[0].mig.next == 2);
  MPCID_RX(t, 0x7e, 0x79, 1, 0); /* again: ignored */
  CHECK(t->c->pth[1].mig.next == 3);
  MPCID_RX(t, 0x19, 1);
  CHECK(t->c->pth[0].mig.spare == 2 && t->c->pth[1].mig.next == 3);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78, 0, 2, 0) == 1);
  CHECK(ct_diffn(t->c->l.spare_cid, mpcid_ids(t)->cid[2], n) == 0);
  CHECK(mpcid_closed(t) == ~0ULL);
  MPCID_RX(t, 0x7e, 0x79, 1, 3);
  CHECK(mpcid_closed(t) == ERR_PROTOCOL_VIOLATION);
  mpcid_close(t);
}

/* The client's payload that retires both IDs of all four paths. */
static usz mpcid_retire_all(u8 pl[32]) {
  usz n = 0;
  for (u8 i = 0; i < 8; i++) {
    bytes_memcpy(pl + n, (const u8[]){0x7e, 0x79, i / 2, i % 2}, 4);
    n += 4;
  }
  return n;
}

/* Every ID in e still routes to its path (on 1) or no longer does (0). */
static int mpcid_routes(const mpcid* t, const conntable* e, int on) {
  int ok = 1;
  for (int k = 1; k < CONNTABLE_IDS; k++) {
    conntable_hit h = mpcid_find(t, e->cid[k], e->cid_len[k]);
    ok &= on ? h.slot == 0 && h.path == (k - 1) / 2 : h.slot == -1;
  }
  return ok;
}

/* All IDs retired in one datagram: each path gets two new ones, and only
 * those route. */
static void test_srvrun_mp_retire_all(void) {
  mpcid*    t = mpcid_open(4, wired_span_of((const u8[]){0x3e, 1, 3}, 3), 0);
  conntable e = *mpcid_ids(t);
  u8        pl[32];
  usz       n = mpcid_retire_all(pl);
  CHECK(mpcid_routes(t, &e, 1));
  mpcid_rx(t, pl, n);
  CHECK(mpcid_closed(t) == ~0ULL);
  CHECK(mpcid_routes(t, &e, 0));
  e = *mpcid_ids(t);
  CHECK(mpcid_routes(t, &e, 1));
  for (int i = 0; i < 4; i++) {
    CHECK(t->c->pth[i].mig.next == 4);
  }
  mpcid_close(t);
}

/* Without a free resend entry nothing is issued, however often the client
 * asks; the retired IDs are replaced once there is room. */
static void test_srvrun_mp_retire_room(void) {
  mpcid* t = mpcid_open(4, wired_span_of((const u8[]){0x3e, 1, 3}, 3), 0);
  srvrun_step_ctx ctx     = mpcid_ctx(t);
  conntable       e       = *mpcid_ids(t);
  static const u8 junk[2] = {1, 1};
  u8              pl[32];
  usz             n = mpcid_retire_all(pl);
  while (srvrun_rst_room(t->c)) {
    srvrun_rst_keep(t->c, junk, sizeof junk);
  }
  mpcid_rx(t, pl, n);
  mpcid_rx(t, pl, n);
  CHECK(mpcid_closed(t) == ~0ULL && mpcid_routes(t, &e, 1));
  CHECK(t->c->pth[0].mig.next == 2 && t->c->pth[3].mig.next == 2);
  srvrun_rst_forget(t->c, junk, sizeof junk);
  srvrun_path_tick(&ctx, t->c);
  CHECK(mpcid_routes(t, &e, 0));
  for (int i = 0; i < 4; i++) {
    CHECK(t->c->pth[i].mig.next == 4);
  }
  srvrun_path_tick(&ctx, t->c);
  CHECK(t->c->pth[0].mig.next == 4);
  mpcid_close(t);
}

/* The random generator fails: the ID is replaced later. */
static void test_srvrun_mp_retire_no_random(void) {
  mpcid*          t   = mpcid_open(4, SRVMP_SPAN(g_mpcid_tp1), 0);
  srvrun_step_ctx ctx = mpcid_ctx(t);
  rng_test_fail_after(0);
  MPCID_RX(t, 0x7e, 0x79, 1, 1);
  rng_test_fail_after(-1);
  CHECK(t->c->pth[1].mig.next == 2 && mpcid_closed(t) == ~0ULL);
  srvrun_path_tick(&ctx, t->c);
  CHECK(t->c->pth[1].mig.next == 3);
  srvrun_path_tick(&ctx, t->c);
  CHECK(t->c->pth[1].mig.next == 3);
  mpcid_close(t);
}

/* A path without IDs cannot have one retired. */
static void test_srvrun_mp_retire_none(void) {
  mpcid* t = mpcid_new();
  MPCID_RX(t, 0x7e, 0x79, 2, 0);
  CHECK(mpcid_closed(t) == ERR_PROTOCOL_VIOLATION);
  mpcid_close(t);
}

/* RFC 10069 4.4: "MUST NOT" raise Retire Prior To while earlier retirements
 * of the path are open; the server never raises it. */
static void test_srvrun_mp_rpt_wait(void) {
  mpcid*     t = mpcid_new();
  ncid_frame f;
  u64        id;
  int        n = 0;
  MPCID_RX(t, 0x7e, 0x79, 1, 0, 0x7e, 0x79, 1, 1);
  MPCID_RX(t, 0x7e, 0x79, 1, 2);
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    const srvrun_rst* e = &t->c->rst[i];
    if (e->pln && mpfr_ncid_decode(e->pl, e->pln, &id, &f)) {
      n++;
      CHECK(f.retire_prior_to == 0);
    }
  }
  CHECK(n == 5 && t->c->pth[1].mig.next == 5);
  mpcid_close(t);
}

/* How many of the peer's IDs slot holds. */
static int mpcid_held(const mpcid* t, int slot) {
  int n = 0;
  for (usz i = 0; i < PEERCID_CAP; i++) {
    n += t->c->pth[slot].pcid.e[i].in_use;
  }
  return n;
}

/* RFC 10069 4.4: each frame goes to the pool of its path. */
static void test_srvrun_mp_ncid(void) {
  mpcid*     t = mpcid_new();
  ncid_frame f;
  u8         pl[SRVRUN_RST_PL];
  mpcid_ncid(t, 1, 0, 0, 0xd0);
  CHECK(mpcid_held(t, 0) == 1 && mpcid_held(t, 1) == 1);
  CHECK(t->c->pth[1].pcid.e[0].seq == 0 && t->c->pth[1].pcid.e[0].has_token);
  mpcid_ncid(t, 1, 1, 1, 0xd1);
  CHECK(mpcid_held(t, 0) == 1 && mpcid_held(t, 1) == 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x79, 1, 0) == 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x79, 0) == 0 && MPCID_KEPT(t, 0, 0x19) == 0);
  mpcid_ncid(t, 1, 2, 0, 0xd2); /* a lower Retire Prior To */
  CHECK(mpcid_held(t, 1) == 2 && t->c->pth[1].pcid.rpt == 1);
  f = mpcid_frame(1, 0, 0xe1); /* RFC 9000's frame is about path ID 0 */
  mpcid_rx(t, pl, ncid_encode(pl, sizeof pl, &f));
  CHECK(mpcid_held(t, 0) == 2 && mpcid_held(t, 1) == 2);
  CHECK(mpcid_closed(t) == ~0ULL);
  mpcid_close(t);
}

/* RFC 9000 19.15: Retire Prior To above the sequence number. */
static void test_srvrun_mp_ncid_shape(void) {
  mpcid*     t = mpcid_new();
  ncid_frame f = mpcid_frame(1, 1, 0xd1);
  u8         pl[SRVRUN_RST_PL];
  usz        n = mpfr_ncid_encode(pl, sizeof pl, 1, &f);
  CHECK(n == 28 && pl[4] == 1);
  pl[4] = 2;
  mpcid_rx(t, pl, n);
  CHECK(mpcid_closed(t) == ERR_FRAME_ENCODING_ERROR);
  mpcid_close(t);
}

/* RFC 10069 4: a path ID above our limit, in each frame that names one. */
static void test_srvrun_mp_over(void) {
  static const u8 pl[][6] = {{0x3e, 4, 0, 0, 0}, {0x7e, 0x75, 4, 0},
                             {0x7e, 0x76, 4, 0}, {0x7e, 0x77, 4, 0},
                             {0x7e, 0x79, 4, 0}, {0x7e, 0x7b, 4, 0},
                             {0x7e, 0x7c, 4, 0}};
  mpcid*          t       = mpcid_new();
  mpcid_ncid(t, 4, 0, 0, 0xd0);
  CHECK(mpcid_closed(t) == ERR_PROTOCOL_VIOLATION);
  mpcid_close(t);
  for (usz i = 0; i < sizeof pl / sizeof pl[0]; i++) {
    t = mpcid_new();
    mpcid_rx(t, pl[i], sizeof pl[i]);
    CHECK(mpcid_closed(t) == ERR_PROTOCOL_VIOLATION);
    mpcid_close(t);
  }
}

/* RFC 10069 2.1: the limit of four IDs holds for each path by itself. */
static void test_srvrun_mp_ncid_limit(void) {
  mpcid* t = mpcid_new();
  for (u8 i = 0; i < 4; i++) {
    mpcid_ncid(t, 1, i, 0, (u8)(0xd0 + i));
  }
  for (u8 i = 1; i < 4; i++) {
    mpcid_ncid(t, 0, i, 0, (u8)(0xe0 + i));
  }
  CHECK(mpcid_held(t, 0) == 4 && mpcid_held(t, 1) == 4);
  CHECK(mpcid_closed(t) == ~0ULL);
  mpcid_ncid(t, 1, 4, 0, 0xd4);
  CHECK(mpcid_closed(t) == ERR_CONNECTION_ID_LIMIT_ERROR);
  mpcid_close(t);
}

/* RFC 10069 3.2.1: an ID is issued once per connection. A repeat of the same
 * frame is no second issue. */
static void test_srvrun_mp_ncid_dup(void) {
  mpcid*     t    = mpcid_new();
  ncid_frame bad  = mpcid_frame(1, 0, 0xd0);
  ncid_frame good = mpcid_frame(1, 0, 0xd1);
  u8         pl[2 * SRVRUN_RST_PL];
  usz        n;
  mpcid_ncid(t, 1, 0, 0, 0xd0);
  mpcid_ncid(t, 1, 0, 0, 0xd0);
  CHECK(mpcid_held(t, 1) == 1 && mpcid_closed(t) == ~0ULL);
  n = mpfr_ncid_encode(pl, sizeof pl, 0, &bad);
  n += mpfr_ncid_encode(pl + n, sizeof pl - n, 1, &good);
  mpcid_rx(t, pl, n); /* the good frame does not hide the error */
  CHECK(mpcid_held(t, 0) == 1);
  CHECK(mpcid_closed(t) == ERR_PROTOCOL_VIOLATION);
  mpcid_close(t);
}

/* A late frame below Retire Prior To is retired, once. */
static void test_srvrun_mp_ncid_late(void) {
  mpcid* t = mpcid_new();
  mpcid_ncid(t, 1, 3, 3, 0xd3);
  mpcid_ncid(t, 1, 1, 0, 0xd1);
  CHECK(mpcid_held(t, 1) == 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x79, 1, 1) == 1);
  mpcid_ncid(t, 1, 1, 0, 0xd1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x79) == 1);
  CHECK(mpcid_closed(t) == ~0ULL);
  mpcid_close(t);
}

/* RFC 9000 19.16: the packet with the retirement does not use the retired
 * ID. */
static void test_srvrun_mp_retire_self(void) {
  mpcid*     t = mpcid_new();
  u8         pkt[PMTU_MAX], copy[1500];
  wired_span pl;
  usz        n;
  int        found = 0;
  while (rfcpin_recv(t->cfd, pkt)) {
  }
  mpcid_ncid(t, 0, 1, 1, 0xe1);
  srvrun_stage_flush(&t->cfg);
  while ((n = rfcpin_recv(t->cfd, pkt)) != 0) {
    pl = srvmp_client_open(&t->c->s, 0, wired_span_of(pkt, n), copy);
    if (pl.n >= 4 && ct_diffn(pl.p, (const u8[]){0x7e, 0x79, 0, 0}, 4) == 0) {
      found++;
      CHECK(pkt[1] == 0xe1 && pkt[6] == 0xe1);
    }
  }
  CHECK(found == 1);
  mpcid_close(t);
}

/* RFC 9000 5.1.2: an ID bound to an address the server no longer uses is
 * retired, in the form of path ID 0. */
static void test_srvrun_mp_retire_unused(void) {
  mpcid*      t   = mpcid_new();
  pathsel_key old = {77, t->peer};
  mpcid_ncid(t, 0, 1, 0, 0xe1);
  CHECK(peercid_bind(&t->c->pth[0].pcid, &old)->seq == 1);
  srvrun_path_sweep(&t->cfg, t->c);
  srvrun_path_retire(&t->cfg, t->c);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x79, 0, 1) == 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x79) == 1);
  mpcid_close(t);
}

/* RFC 10069 4.6: below the transport parameter, or above 2^32 - 1. */
static void test_srvrun_mp_max_low(void) {
  mpcid* t = mpcid_open(4, SRVMP_SPAN(g_mpcid_tp2), 0);
  MPCID_RX(t, 0x7e, 0x7a, 2);
  CHECK(mpcid_closed(t) == ~0ULL);
  MPCID_RX(t, 0x7e, 0x7a, 1);
  CHECK(mpcid_closed(t) == ERR_PROTOCOL_VIOLATION);
  mpcid_close(t);
  t = mpcid_open(4, SRVMP_SPAN(g_mpcid_tp2), 0);
  MPCID_RX(t, 0x7e, 0x7a, 0xc0, 0, 0, 1, 0, 0, 0, 0);
  CHECK(mpcid_closed(t) == ERR_PROTOCOL_VIOLATION);
  mpcid_close(t);
}

/* RFC 10069 4.7: how far the client says we are must be true. */
static void test_srvrun_mp_blocked(void) {
  mpcid* t                               = mpcid_new();
  t->c->l.path[0].app_ack_policy.pending = 0;
  MPCID_RX(t, 0x7e, 0x7b, 0);
  CHECK(t->c->l.path[0].app_ack_policy.pending != 0);
  t->c->l.path[0].app_ack_policy.pending = 0;
  MPCID_RX(t, 0x7e, 0x7b, 3);
  t->c->l.path[0].app_ack_policy.pending = 0;
  MPCID_RX(t, 0x7e, 0x7c, 1, 2);
  CHECK(t->c->l.path[0].app_ack_policy.pending != 0);
  MPCID_RX(t, 0x7e, 0x7c, 0, 2);
  CHECK(mpcid_closed(t) == ~0ULL && t->c->pth[1].mig.next == 2);
  MPCID_RX(t, 0x7e, 0x7c, 1, 3);
  CHECK(mpcid_closed(t) == ERR_PROTOCOL_VIOLATION);
  mpcid_close(t);
}

/* A finished path ID below the limit: its frames are ignored (RFC 10069 4). */
static void test_srvrun_mp_cid_gone(void) {
  mpcid* t = mpcid_new();
  mpath_free(&t->c->mp, 1);
  mpcid_ncid(t, 1, 0, 0, 0xd0);
  MPCID_RX(t, 0x7e, 0x79, 1, 9);
  MPCID_RX(t, 0x7e, 0x7c, 1, 9);
  CHECK(mpcid_closed(t) == ~0ULL && mpcid_held(t, 1) == 0);
  mpcid_close(t);
}

/* Only the newest limit is resent. */
static void test_srvrun_mp_max_resend(void) {
  mpcid* t           = mpcid_new();
  t->c->mp.local_max = 4;
  srvrun_mp_send_max(&t->cfg, t->c);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x7a, 4) == 1);
  t->c->mp.local_max = 5;
  srvrun_mp_send_max(&t->cfg, t->c);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x7a) == 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x7a, 5) == 1);
  CHECK(MPCID_KEPT(t, 0, 0x7e, 0x78) == 2);
  mpcid_close(t);
}

/* RFC 10069 3.2: the ID a packet names says which path it is on. */
static void test_srvrun_mp_find_path(void) {
  mpcid*           t   = mpcid_new();
  const conntable* e   = mpcid_ids(t);
  srvrun_step_ctx  ctx = mpcid_ctx(t);
  u8               n   = t->id.scid_len;
  CHECK(srvrun_find_slot(&ctx, wired_span_of(e->cid[4], n)) == 0);
  CHECK(t->c->l.rxp == 1);
  CHECK(srvrun_find_slot(&ctx, wired_span_of(e->cid[0], 8)) == 0);
  CHECK(t->c->l.rxp == 0);
  CHECK(srvrun_find_slot(&ctx, wired_span_of(e->cid[3], (usz)(n - 1))) == -1);
  mpcid_close(t);
}

/* RFC 9000 10.2.2: the peer's last packets on any path draw no reset. */
static void test_srvrun_mp_ghosts(void) {
  mpcid*          t   = mpcid_new();
  srvrun_step_ctx ctx = mpcid_ctx(t);
  conntable       e   = *mpcid_ids(t);
  srvrun_note_ghost(&ctx, t->c);
  for (int k = 1; k < 5; k++) {
    CHECK(srvrun_ghost_match(&ctx, wired_span_of(e.cid[k], e.cid_len[k])));
  }
  mpcid_close(t);
}

/* Without the extension path 0 keeps RFC 9000's frames. */
static void test_srvrun_mp_cid_off(void) {
  mpcid*     t = mpcid_open(4, wired_span_of(0, 0), 0);
  ncid_frame f = mpcid_frame(1, 1, 0xe1);
  u8         pl[64];
  CHECK(t->c->l.mp_on == 0 && MPCID_KEPT(t, 0, 0x7e) == 0);
  MPCID_RX(t, 0x19, 1);
  CHECK(MPCID_KEPT(t, 0, 0x18, 2, 0) == 1);
  mpcid_rx(t, pl, ncid_encode(pl, sizeof pl, &f));
  CHECK(MPCID_KEPT(t, 0, 0x19, 0) == 1 && MPCID_KEPT(t, 0, 0x7e) == 0);
  CHECK(mpcid_closed(t) == ~0ULL);
  mpcid_close(t);
}

/* Both paths owe an acknowledgement; room for one: they take turns. */
static void test_srvloop_mp_ack_turn(void) {
  static struct lp_fix f;
  u8                   out[1500], buf[SRVRUN_ACK_ROOM];
  wired_obuf           ob = obuf_of(out, sizeof out);
  u64                  pn = 0;
  usz                  room;
  lp_confirm(&f, &ob);
  srvmp_two_paths(&f.l);
  f.l.ackst.ack_defer = 1;
  CHECK(srvmp_step_ping(&f, 0, 0, 0, 0) == 1);
  for (int i = 0; i < 4; i++) {
    int other = ~i & 1; /* the one that went out last */
    CHECK(srvmp_step_ping(&f, other, other ? SRVMP_ID : 0, ++pn, 0) == 1);
    room = wired_srvloop_ack_peek(&f.l, buf, sizeof buf) - 1;
    for (int k = 0; k < 2; k++) { /* not sent: the same again */
      CHECK(wired_srvloop_ack_peek(&f.l, buf, room) != 0);
      CHECK(f.l.ackst.ack_slots == 1u << (i & 1));
    }
    wired_srvloop_ack_mark_sent(&f.l);
  }
}

/* c with both paths owing an acknowledgement; *one is the length of the
 * first. */
static srvrun_conn* mpcid_two_acks(struct lp_fix* f, usz* one) {
  srvrun_conn* c = srvmp_ku_conn(f);
  u8           buf[SRVRUN_ACK_ROOM];
  for (int i = 0; i < 2; i++) {
    pnspaces_on_recv(&c->l.path[i].ack_recv, PNS_APP, 60);
    c->l.path[i].app_ack_policy.pending = 2;
  }
  c->l.ackst.ack_defer = 1;
  c->l.txp             = 0;
  *one                 = wired_srvloop_ack_peek(&c->l, buf, sizeof buf);
  *one                 = wired_srvloop_ack_peek(&c->l, buf, *one - 1);
  CHECK(*one != 0 && c->l.ackst.ack_slots == 1);
  return c;
}

/* A packet with room for one of two PATH_ACKs takes it. */
static void test_srvrun_mp_ack_part(void) {
  struct lp_fix     f;
  usz               one;
  srvrun_conn*      c  = mpcid_two_acks(&f, &one);
  wired_sendq_slice sl = {0};
  u8                pl[SRVRUN_ACK_ROOM];
  sl.len = srvrun_mps(c) - one;
  CHECK(srvrun_slice_ack_peek(c, &sl, pl) == one);
  sl.len++;
  CHECK(srvrun_slice_ack_peek(c, &sl, pl) == 0);
  c->pth[0].cc.cwnd = 1u << 20;
  CHECK(srvrun_dg_ack_peek(c, 1000 - 9 - one, pl, 1000) == one);
  CHECK(srvrun_dg_ack_peek(c, 1000 - 9 - one + 1, pl, 1000) == 0);
  c->pth[0].cc.cwnd =
      srvrun_bytes_in_flight(c, 0) + PMTU_OVERHEAD + 9 + 100 + one;
  CHECK(srvrun_dg_ack_peek(c, 100, pl, 1000) == one);
  c->pth[0].cc.cwnd--;
  CHECK(srvrun_dg_ack_peek(c, 100, pl, 1000) == 0);
}

/* Acknowledgements as long as they get, on every slot of c: many ranges, large
 * numbers, ECN counts. */
static void mpcid_many_ranges(srvrun_conn* c) {
  u64 big = (u64)1 << 40;
  for (int i = 0; i < WIRED_PATH_SLOTS; i++) {
    c->mp.slot[i].id      = (u32)i;
    c->mp.slot[i].st      = MPATH_OPEN;
    c->l.path[i].path_id  = (u32)i;
    c->l.path[i].ack_recv = (pnspaces_recv){0};
    for (u64 pn = big; pn < big + 128; pn += 2) {
      pnspaces_on_recv(&c->l.path[i].ack_recv, PNS_APP, pn);
    }
    c->l.path[i].ecn_ect0               = big;
    c->l.path[i].ecn_ect1               = big;
    c->l.path[i].ecn_ce                 = big;
    c->l.path[i].app_ack_policy.pending = 2;
  }
  c->mp.n         = WIRED_PATH_SLOTS;
  c->mp.local_max = WIRED_PATH_SLOTS - 1;
}

/* PATH_ACKs that are due and fill more than one packet all go out at once. */
static void test_srvrun_mp_ack_flush_all(void) {
  struct lp_fix   f;
  srvrun_conn*    c   = srvmp_ku_conn(&f);
  srvrun_cfg      cfg = srvrec_cfg();
  srvrun_state    st  = {0, c};
  srvrun_step_ctx ctx = {&cfg, 0, &st, 5000, 0};
  mpcid_many_ranges(c);
  c->up       = 1;
  c->l.now_ms = 5000;
  c->l.txp    = 0;
  srvrun_ack_tick_slot(&ctx, 0);
  for (int i = 0; i < WIRED_PATH_SLOTS; i++) {
    CHECK(c->l.path[i].app_ack_policy.pending == 0);
  }
}

#endif

void test_srvrun_mp_cid(void) {
#if WIRED_PATH_SLOTS > 1
  test_srvrun_mp_issue();
  test_srvrun_mp_status_rx();
  test_srvrun_mp_issue_first();
  test_srvrun_mp_issue_gap();
  test_srvrun_mp_issue_token();
  test_srvrun_mp_issue_raise();
  test_srvrun_mp_issue_none();
  test_srvrun_mp_issue_order();
  test_srvrun_mp_issue_room();
  test_srvrun_mp_issue_pref();
  test_srvrun_mp_retire();
  test_srvrun_mp_retire_none();
  test_srvrun_mp_retire_all();
  test_srvrun_mp_retire_room();
  test_srvrun_mp_retire_no_random();
  test_srvrun_mp_rpt_wait();
  test_srvrun_mp_ncid();
  test_srvrun_mp_ncid_shape();
  test_srvrun_mp_over();
  test_srvrun_mp_ncid_limit();
  test_srvrun_mp_ncid_dup();
  test_srvrun_mp_ncid_late();
  test_srvrun_mp_retire_self();
  test_srvrun_mp_retire_unused();
  test_srvrun_mp_max_low();
  test_srvrun_mp_blocked();
  test_srvrun_mp_cid_gone();
  test_srvrun_mp_max_resend();
  test_srvrun_mp_find_path();
  test_srvrun_mp_ghosts();
  test_srvrun_mp_cid_off();
  test_srvloop_mp_ack_turn();
  test_srvrun_mp_ack_part();
  test_srvrun_mp_ack_flush_all();
#endif
}
