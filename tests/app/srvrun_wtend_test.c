/* @file
 * The client's end of a WebTransport session on srvrun's shipping path
 * (draft-ietf-webtrans-http3-16 6, RFC 9000 2.2: the CONNECT stream's bytes
 * and its FIN come in any order and any number of frames). Uses the helpers of
 * srvrun_test.c, srvrun_close_test.c and srvrun_wtsess_test.c, included earlier
 * in the same unity TU.
 *
 * Test list:
 * - HEADERS, WT_CLOSE_SESSION, FIN: every cut in two and, behind the HEADERS,
 *   in three pieces, in every order, as one packet and as one packet each:
 *   one open, one close, and the capsule was read -- a bad message in it is
 *   H3_MESSAGE_ERROR, a good one is not.
 * - the same with no capsule: the FIN alone is the end.
 * - a CONNECT held for SETTINGS that has all of this already.
 * - a FIN ahead of missing bytes ends nothing yet, RESET_STREAM does at once,
 *   also with another stream's FIN behind it.
 * - a second HEADERS in the CONNECT's packet closes the connection (RFC 9114
 *   4.4), with and without FIN.
 * - a refused CONNECT with FIN gives its request slot back.
 * - RESET_STREAM beside another stream's, or beside the CONNECT's HEADERS.
 * - the CONNECT stream's credit comes back once, for every end and refusal.
 * - STOP_SENDING on the CONNECT stream with every send slot taken. */

static int g_wte_opens;

static void wte_on_session(
    void* ctx, wired_wt_session* s, wired_span path, wired_span protocol) {
  (void)ctx;
  (void)s;
  (void)path;
  (void)protocol;
  g_wte_opens++;
}

static srvrun_conn* wte_watch(srvrun_conn* c) {
  g_sl_cfg.wt_on_session = wte_on_session;
  g_wte_opens            = 0;
  return c;
}

/* The fixture as wte_every_order made it: a handshake per case is too slow. */
static srvrun_conn g_wte_new;

static srvrun_conn* wte_again(void) {
  g_test_conns[0] = g_wte_new;
  g_sl_pn         = 10;
  g_sl_closes     = 0;
  return wte_watch(&g_test_conns[0]);
}

/* The CONNECT's HEADERS frame; returns its length. */
static usz wte_headers(u8* out, usz cap) {
  h3req_pseudo_in pin = lp_pin(1);
  pin.authority       = wts_s("localhost");
  return lp_raw_request(&pin, out, cap) - 4;
}

/* A WT_CLOSE_SESSION whose message is not UTF-8, in one DATA frame. */
static usz wte_bad_close(u8* out, usz cap) {
  static const u8 bad[] = {0, 0, 0, 7, 0xC3};
  wired_obuf      b     = obuf_of(out, cap);
  CHECK(
      capsule_encode(
          &b, WTCAPSULE_TYPE_CLOSE, wired_span_of(bad, sizeof bad)) == 1);
  sr_h3data(&b, 0);
  return b.len;
}

/* The CONNECT stream's bytes d[0..n), its FIN on the piece that ends it. */
typedef struct {
  u8  d[256];
  usz hlen;
  usz n;
  int one_packet;
} wte_stream;

/* One STREAM frame behind what pl holds (appdata_stream_frame writes from its
 * buffer's start). */
static void wte_frame(wired_obuf* pl, const stream_frame* sf) {
  wired_obuf b = obuf_of(pl->p + pl->len, pl->cap - pl->len);
  CHECK(appdata_stream_frame(sf, &b) == 1);
  pl->len += b.len;
}

/* Pieces [at[i], at[i + 1]) in the order ord. */
static void wte_send(
    srvrun_conn*      c,
    const wte_stream* s,
    const usz*        at,
    const u8*         ord,
    usz               pieces) {
  u8         pl[512];
  wired_obuf sob = obuf_of(pl, sizeof pl);
  for (usz i = 0; i < pieces; i++) {
    usz          from = at[ord[i]], to = at[ord[i] + 1];
    stream_frame sf = {
        0, from, to - from, s->d + from, (u8)(ord[i] + 1u == pieces)};
    wte_frame(&sob, &sf);
    if (!s->one_packet || i + 1 == pieces) {
      sr_sl_step(c, pl, sob.len);
      sob.len = 0;
    }
  }
}

static void wte_check(srvrun_conn* c, u64 reset) {
  CHECK(g_wte_opens == 1 && g_sl_closes == 1);
  CHECK(c->wt_active == 0 && c->closing == 0);
  CHECK(wts_reset_code(c, 0) == reset);
  CHECK(src_connect_fin_sent(c) == (reset == WTS_NONE));
  CHECK(!sr_sl_has_slot(c, 0));
}

static void wte_two(const wte_stream* s, u64 reset) {
  static const u8 ord[2][2] = {{0, 1}, {1, 0}};
  for (usz cut = 1; cut <= s->n; cut++) {
    for (usz o = 0; o < 2; o++) {
      const usz    at[] = {0, cut, s->n};
      srvrun_conn* c    = wte_again();
      wte_send(c, s, at, ord[o], 2);
      wte_check(c, reset);
    }
  }
}

static void wte_three(const wte_stream* s, u64 reset) {
  static const u8 ord[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2},
                               {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
  for (usz cut = s->hlen; cut <= s->n; cut++) {
    for (usz o = 0; o < 6; o++) {
      const usz    at[] = {0, s->hlen, cut, s->n};
      srvrun_conn* c    = wte_again();
      wte_send(c, s, at, ord[o], 3);
      wte_check(c, reset);
    }
  }
}

static void wte_every_order(wte_stream* s, u64 reset) {
  static const u8 whole[] = {0};
  const usz       at[]    = {0, s->n};
  srvrun_conn*    c;
  g_wte_new = *sr_sl_fixture();
  c         = wte_again();
  wte_send(c, s, at, whole, 1);
  wte_check(c, reset);
  for (s->one_packet = 0; s->one_packet < 2; s->one_packet++) {
    wte_two(s, reset);
    wte_three(s, reset);
  }
}

static void test_srvrun_wt_end_close_capsule_every_order(void) {
  wte_stream s = {.n = 0};
  s.hlen       = wte_headers(s.d, sizeof s.d);
  s.n          = s.hlen + src_close_capsule(s.d + s.hlen, sizeof s.d - s.hlen);
  wte_every_order(&s, WTS_NONE);
  s.n = s.hlen + wte_bad_close(s.d + s.hlen, sizeof s.d - s.hlen);
  wte_every_order(&s, H3_MESSAGE_ERROR);
}

static void test_srvrun_wt_end_fin_alone_every_order(void) {
  wte_stream s = {.n = 0};
  s.hlen = s.n = wte_headers(s.d, sizeof s.d);
  wte_every_order(&s, WTS_NONE);
}

static void test_srvrun_wt_end_held_connect(void) {
  static const u8 whole[] = {0};
  wte_stream      s       = {.n = 0};
  srvrun_conn*    c       = wte_watch(sr_sl_fixture_no_settings());
  usz             at[]    = {0, 0};
  s.hlen                  = wte_headers(s.d, sizeof s.d);
  s.n   = s.hlen + wte_bad_close(s.d + s.hlen, sizeof s.d - s.hlen);
  at[1] = s.n;
  wte_send(c, &s, at, whole, 1);
  CHECK(c->wt_held_mask != 0 && g_wte_opens == 0);
  wts_send_settings(c, 1);
  wte_check(c, H3_MESSAGE_ERROR);
}

/* RESET_STREAM on the CONNECT stream, then stream 4's FIN if with_fin. */
static void wte_reset(srvrun_conn* c, u64 final, int with_fin) {
  static const u8    hdr[] = {0x40, 0x41, 0x00};
  u8                 pl[64];
  reset_stream_frame rs  = {0, 0x100, final};
  wired_obuf         sob = obuf_of(pl, sizeof pl);
  stream_frame       sf  = {4, 0, sizeof hdr, hdr, 1};
  sob.len                = reset_stream_encode(pl, sizeof pl, &rs);
  if (with_fin) {
    wte_frame(&sob, &sf);
  }
  sr_sl_step(c, pl, sob.len);
}

static void test_srvrun_wt_end_reset_does_not_wait(void) {
  u8  cap[64];
  usz n = src_close_capsule(cap, sizeof cap);
  for (int with_fin = 0; with_fin < 2; with_fin++) {
    srvrun_conn* c    = wte_watch(sr_sl_fixture());
    usz          hlen = wts_connect(c, 0, "https", "webtransport", 0, 0);
    src_connect_send(c, hlen + 1, cap + 1, n - 1, 1);
    CHECK(c->wt_active == 1 && g_sl_closes == 0);
    wte_reset(c, hlen + n, with_fin);
    CHECK(c->wt_active == 0 && g_sl_closes == 1);
    CHECK(c->closing == 0 && !sr_sl_has_slot(c, 0));
  }
}

/* A trailer section, or a second CONNECT, behind the HEADERS. */
static void wte_second_headers(int trailer, int fin) {
  static const u8 field[] = {0x00, 0x00, 0x21, 'a', 0x01, 'b'};
  u8              d[256];
  usz             n = wte_headers(d, sizeof d);
  wired_obuf      b = obuf_of(d + n, sizeof d - n);
  srvrun_conn*    c = wte_watch(sr_sl_fixture());
  if (trailer) {
    CHECK(
        h3_frame_put(&b, H3_FRAME_HEADERS, wired_span_of(field, sizeof field)));
  } else {
    b.len = wte_headers(d + n, sizeof d - n);
  }
  src_connect_send(c, 0, d, n + b.len, fin);
  CHECK(c->closing == 1 && c->wt_active == 0);
  CHECK(src_kept_close(c).error_code == H3_FRAME_UNEXPECTED);
  CHECK(g_wte_opens == g_sl_closes);
}

static void test_srvrun_wt_end_second_headers_closes_connection(void) {
  for (int i = 0; i < 4; i++) {
    wte_second_headers(i & 1, i >> 1);
  }
}

static void test_srvrun_wt_end_refused_connect_frees_slot(void) {
  srvrun_conn* c             = wte_watch(sr_sl_fixture());
  u64          lo            = c->l.path[0].tx_pn;
  g_sl_cfg.wt_resource_check = sr_wt_resource_check_405;
  sr_sl_send_headers(c, 0, "CONNECT", 1);
  CHECK(g_wte_opens == 0 && c->wt_active == 0);
  CHECK(sr_sl_has_slot(c, 0));
  sr_sl_ack_from(c, lo);
  CHECK(!sr_sl_has_slot(c, 0) && c->closing == 0);
}

/* One RESET_STREAM behind what pl holds. */
static void wte_put_reset(wired_obuf* pl, u64 id, u64 final) {
  reset_stream_frame rs = {id, 0x100, final};
  pl->len += reset_stream_encode(pl->p + pl->len, pl->cap - pl->len, &rs);
}

/* A fixture whose client negotiated flow control, so that it may open more than
 * one session (draft-ietf-webtrans-http3-15 5.1). */
static srvrun_conn* wte_sessions_fixture(void) {
  srvrun_conn* c          = wte_watch(sr_sl_fixture());
  c->l.peer_wt_initial[0] = 1;
  return c;
}

/* One packet: RESET_STREAM on a[0] and a[1], in that order. */
static void wte_two_resets(srvrun_conn* c, const u64 a[2], const u64 final[2]) {
  u8         pl[64];
  wired_obuf b = obuf_of(pl, sizeof pl);
  wte_put_reset(&b, a[0], final[0]);
  wte_put_reset(&b, a[1], final[1]);
  sr_sl_step(c, pl, b.len);
}

/* Another request stream (4) or a client uni stream (14) reset in the packet
 * that resets the CONNECT stream, in either order. */
static void test_srvrun_wt_end_reset_beside_another(void) {
  static const u64 other[] = {4, 14};
  for (usz i = 0; i < 4; i++) {
    srvrun_conn* c      = wte_watch(sr_sl_fixture());
    usz          hlen   = wts_connect(c, 0, "https", "webtransport", 0, 0);
    usz          at     = i >> 1; /* the CONNECT's place in the packet */
    u64          ids[2] = {0, 0}, final[2] = {0, 0};
    ids[!at]  = other[i & 1];
    final[at] = hlen;
    wte_two_resets(c, ids, final);
    CHECK(g_wte_opens == 1 && g_sl_closes == 1);
    CHECK(c->wt_active == 0 && c->closing == 0 && !sr_sl_has_slot(c, 0));
  }
}

static void test_srvrun_wt_end_reset_of_two_sessions(void) {
  srvrun_conn* c      = wte_sessions_fixture();
  u64          ids[2] = {0, 4}, final[2];
  final[0]            = wts_connect(c, 0, "https", "webtransport", 0, 0);
  final[1]            = wts_connect(c, 4, "https", "webtransport", 0, 0);
  CHECK(g_wte_opens == 2);
  wte_two_resets(c, ids, final);
  CHECK(g_wte_opens == 2 && g_sl_closes == 2);
  CHECK(srvrun_wt_slot_by_connect_id(c, 0) < 0);
  CHECK(srvrun_wt_slot_by_connect_id(c, 4) < 0);
  CHECK(c->closing == 0 && !sr_sl_has_slot(c, 0) && !sr_sl_has_slot(c, 4));
}

/* The CONNECT's HEADERS and its RESET_STREAM in one packet, in either order;
 * with held, SETTINGS come after it. */
static void wte_headers_and_reset(int reset_first, int held) {
  u8           d[256], pl[512];
  usz          n   = wte_headers(d, sizeof d);
  wired_obuf   b   = obuf_of(pl, sizeof pl);
  stream_frame sf  = {0, 0, n, d, 0};
  srvrun_conn* c   = held ? sr_sl_fixture_no_settings() : sr_sl_fixture();
  u64          lo  = c->l.path[0].tx_pn;
  u64          lim = sr_sl_limit(wte_watch(c));
  if (reset_first) {
    wte_put_reset(&b, 0, n);
  }
  wte_frame(&b, &sf);
  if (!reset_first) {
    wte_put_reset(&b, 0, n);
  }
  sr_sl_step(c, pl, b.len);
  if (held) {
    CHECK(g_wte_opens == 0);
    wts_send_settings(c, 1);
  }
  CHECK(g_wte_opens == 1 && g_sl_closes == 1);
  CHECK(c->wt_active == 0 && c->closing == 0 && !sr_sl_has_slot(c, 0));
  sr_sl_ack_from(c, lo);
  CHECK(sr_sl_limit(c) == lim + 1);
}

static void test_srvrun_wt_end_headers_and_reset(void) {
  for (int i = 0; i < 4; i++) {
    wte_headers_and_reset(i & 1, i >> 1);
  }
}

/* After this server closed a session, the client's end of its CONNECT stream is
 * seen beside another stream's RESET_STREAM: a FIN and a RESET_STREAM. */
static void test_srvrun_wt_end_wait_sees_end_beside_reset(void) {
  for (int i = 0; i < 4; i++) {
    srvrun_conn* c    = wte_watch(sr_sl_fixture());
    usz          hlen = wts_connect(c, 0, "https", "webtransport", 0, 0);
    u8           pl[64];
    wired_obuf   b  = obuf_of(pl, sizeof pl);
    stream_frame sf = {0, hlen, 0, pl, 1};
    srvrun_wt_close_all_live(&g_sl_cfg, &g_sl_st);
    CHECK(srvrun_wt_close_waiting(&g_sl_st) == 1);
    if (i & 1) {
      wte_put_reset(&b, 4, 0);
    }
    if (i >> 1) {
      wte_put_reset(&b, 0, hlen);
    } else {
      wte_frame(&b, &sf);
    }
    if (!(i & 1)) {
      wte_put_reset(&b, 4, 0);
    }
    sr_sl_step(c, pl, b.len);
    CHECK(srvrun_wt_close_waiting(&g_sl_st) == 0);
  }
}

/* The ways the session on stream 0 ends. */
enum {
  WTE_FIN,
  WTE_RESET,
  WTE_CAPSULE,
  WTE_BAD_CAPSULE,
  WTE_STOP,
  WTE_APP,
  WTE_SHUTDOWN,
  WTE_WAYS
};

static void wte_step_ping(srvrun_conn* c) {
  static const u8 ping[] = {0x01};
  sr_sl_step(c, ping, sizeof ping);
}

static void wte_send_capsule(srvrun_conn* c, usz hlen, int bad) {
  u8  d[64];
  usz n = bad ? wte_bad_close(d, sizeof d) : src_close_capsule(d, sizeof d);
  src_connect_send(c, hlen, d, n, 0);
}

static void wte_end_by_server(srvrun_conn* c, int way) {
  if (way == WTE_APP) {
    c->wt_close_pending[0] = 1;
  } else {
    srvrun_wt_close_all_live(&g_sl_cfg, &g_sl_st);
  }
  wte_step_ping(c);
}

static void wte_end(srvrun_conn* c, usz hlen, int way) {
  switch (way) {
    case WTE_FIN:
      src_connect_send(c, hlen, 0, 0, 1);
      break;
    case WTE_RESET:
      wte_reset(c, hlen, 0);
      break;
    case WTE_CAPSULE:
    case WTE_BAD_CAPSULE:
      wte_send_capsule(c, hlen, way == WTE_BAD_CAPSULE);
      break;
    case WTE_STOP:
      sr_sl_stop(c, 0, 0x100);
      CHECK(wts_reset_code(c, 0) == 0x100); /* RFC 9000 3.5 */
      break;
    default:
      wte_end_by_server(c, way);
  }
}

/* RFC 9000 4.6: a session holds its CONNECT stream's credit while it lives and
 * returns it once, whichever way it ends and whether its 200 was acknowledged
 * by then (early) or not. */
static void wte_credit(int way, int early) {
  srvrun_conn* c    = wte_watch(sr_sl_fixture());
  u64          lo   = c->l.path[0].tx_pn;
  u64          lim  = sr_sl_limit(c);
  usz          hlen = wts_connect(c, 0, "https", "webtransport", 0, 0);
  if (early) {
    sr_sl_ack_from(c, lo);
    CHECK(!srvrun_resp_find(c, 0));
  }
  CHECK(sr_sl_limit(c) == lim && c->wt_active == 1);
  wte_end(c, hlen, way);
  CHECK(c->wt_active == 0 && g_sl_closes == 1);
  for (int i = 0; i < 3; i++) {
    sr_sl_ack_from(c, lo);
    CHECK(sr_sl_limit(c) == lim + 1);
  }
  CHECK(c->closing == 0);
}

static void test_srvrun_wt_end_returns_credit_once(void) {
  for (int way = 0; way < WTE_WAYS; way++) {
    wte_credit(way, 0);
    wte_credit(way, 1);
  }
}

/* A 200 that could not be sent is reset; its session still holds the credit. */
static void test_srvrun_wt_end_credit_of_failed_answer(void) {
  srvrun_conn* c        = wte_watch(sr_sl_fixture());
  u64          lim      = sr_sl_limit(c);
  usz          hlen     = wts_connect(c, 0, "https", "webtransport", 0, 0);
  c->resp[0].arm_failed = 1;
  wte_step_ping(c);
  CHECK(!srvrun_resp_find(c, 0) && c->wt_active == 1);
  CHECK(sr_sl_limit(c) == lim);
  wte_reset(c, hlen, 0);
  wte_step_ping(c);
  CHECK(c->wt_active == 0 && sr_sl_limit(c) == lim + 1);
}

/* With n sessions open and their 200s acknowledged, every request stream the
 * client may still open has room; the ended sessions give theirs back. */
static void wte_limit_has_room(u64 n) {
  srvrun_conn* c  = wte_sessions_fixture();
  u64          lo = c->l.path[0].tx_pn, base = sr_sl_limit(c), lim;
  usz          hlen[SRVRUN_MAX_WT_SESSIONS];
  for (u64 i = 0; i < n; i++) {
    hlen[i] = wts_connect(c, 4 * i, "https", "webtransport", 0, 0);
  }
  sr_sl_ack_from(c, lo);
  lim = sr_sl_limit(c);
  for (u64 i = n; i < lim; i++) {
    static const u8 part[] = {0x01, 0x10, 0x00}; /* HEADERS, cut short */
    wts_stream(c, 4 * i, part, sizeof part);
    CHECK(sr_sl_has_slot(c, 4 * i));
  }
  CHECK(c->closing == 0);
  for (u64 i = 0; i < n; i++) {
    u8         pl[64];
    wired_obuf b = obuf_of(pl, sizeof pl);
    wte_put_reset(&b, 4 * i, hlen[i]);
    sr_sl_step(c, pl, b.len);
  }
  CHECK((u64)g_sl_closes == n && sr_sl_limit(c) == base + n);
}

static void test_srvrun_wt_end_limit_has_room(void) {
  for (u64 n = 1; n <= SRVRUN_MAX_WT_SESSIONS; n++) {
    wte_limit_has_room(n);
  }
}

/* The ways the request on stream 0 is refused. */
static void wte_refuse_malformed(srvrun_conn* c) {
  wts_connect(c, 0, "http", "webtransport", 0, 0);
}

static void wte_refuse_past_goaway(srvrun_conn* c) {
  c->goaway_sent = 1;
  c->goaway_id   = 0;
  sr_sl_send_headers(c, 0, "GET", 1);
}

static void wte_refuse_protocol(srvrun_conn* c) {
  wts_connect(c, 0, "https", "other", 0, 0);
}

static void wte_refuse_resource(srvrun_conn* c) {
  g_sl_cfg.wt_resource_check = sr_wt_resource_check_405;
  wts_connect(c, 0, "https", "webtransport", 0, 0);
}

static void wte_refuse_stopped(srvrun_conn* c) {
  sr_sl_stop(c, 0, 0x100);
  wts_connect(c, 0, "https", "webtransport", 0, 0);
}

/* A malformed CONNECT with its RESET_STREAM in the same packet. */
static void wte_refuse_and_reset(srvrun_conn* c) {
  u8              d[256], pl[512];
  h3req_pseudo_in pin = lp_pin(1);
  wired_obuf      b   = obuf_of(pl, sizeof pl);
  stream_frame    sf  = {0, 0, 0, d, 0};
  pin.authority       = wts_s("localhost");
  pin.scheme          = wts_s("http");
  sf.length           = lp_raw_request(&pin, d, sizeof d) - 4;
  wte_frame(&b, &sf);
  wte_put_reset(&b, 0, sf.length);
  sr_sl_step(c, pl, b.len);
}

/* RFC 9000 4.6: stream id was refused; its credit comes back once. */
static void wte_refused(srvrun_conn* c, u64 id, u64 lo, u64 lim) {
  for (int i = 0; i < 3; i++) {
    sr_sl_ack_from(c, lo);
    CHECK(sr_sl_limit(c) == lim + 1);
  }
  CHECK(c->closing == 0 && !sr_sl_has_slot(c, id));
}

static void test_srvrun_wt_end_refusal_returns_credit_once(void) {
  static void (*const refuse[])(srvrun_conn*) = {
      wte_refuse_malformed, wte_refuse_past_goaway, wte_refuse_protocol,
      wte_refuse_resource,  wte_refuse_stopped,     wte_refuse_and_reset};
  for (usz i = 0; i < sizeof refuse / sizeof refuse[0]; i++) {
    srvrun_conn* c   = wte_watch(sr_sl_fixture());
    u64          lo  = c->l.path[0].tx_pn;
    u64          lim = sr_sl_limit(c);
    refuse[i](c);
    CHECK(g_wte_opens == 0);
    wte_refused(c, 0, lo, lim);
  }
}

/* Refused after it was held for SETTINGS. */
static void test_srvrun_wt_end_refusal_of_held_returns_credit_once(void) {
  srvrun_conn* c   = wte_watch(sr_sl_fixture_no_settings());
  u64          lo  = c->l.path[0].tx_pn;
  u64          lim = sr_sl_limit(c);
  wte_refuse_malformed(c);
  CHECK(sr_sl_has_slot(c, 0));
  wts_send_settings(c, 1);
  wte_refused(c, 0, lo, lim);
}

/* A second session without flow control is refused; the first stays. */
static void test_srvrun_wt_end_refusal_of_second_returns_credit_once(void) {
  srvrun_conn* c   = wte_watch(sr_sl_fixture());
  u64          lo  = c->l.path[0].tx_pn;
  u64          lim = sr_sl_limit(c);
  wts_connect(c, 0, "https", "webtransport", 0, 0);
  wts_connect(c, 4, "https", "webtransport", 0, 0);
  wte_refused(c, 4, lo, lim);
  CHECK(g_wte_opens == 1 && c->wt_active == 1);
}

/* RFC 9000 3.5: STOP_SENDING on the CONNECT stream is answered with its own
 * code also when no send slot is free. */
static void test_srvrun_wt_end_stop_without_send_slot(void) {
  srvrun_conn*   c  = wte_watch(sr_sl_fixture());
  u64            lo = c->l.path[0].tx_pn;
  srvrun_wtsend* w;
  wts_connect(c, 0, "https", "webtransport", 0, 0);
  sr_sl_ack_from(c, lo);
  while ((w = srvrun_wtsend_claim(c, 0)) != 0) {
    w->append_open     = 1; /* idle, and never reaped */
    w->stream_id       = 15;
    w->wt_session_slot = -1;
  }
  sr_sl_stop(c, 0, 0x100);
  CHECK(wts_reset_code(c, 0) == 0x100);
  CHECK(c->wt_active == 0 && g_sl_closes == 1 && c->closing == 0);
}

void test_srvrun_wtend(void) {
  test_srvrun_wt_end_refusal_returns_credit_once();
  test_srvrun_wt_end_refusal_of_held_returns_credit_once();
  test_srvrun_wt_end_refusal_of_second_returns_credit_once();
  test_srvrun_wt_end_stop_without_send_slot();
  test_srvrun_wt_end_reset_beside_another();
  test_srvrun_wt_end_reset_of_two_sessions();
  test_srvrun_wt_end_headers_and_reset();
  test_srvrun_wt_end_wait_sees_end_beside_reset();
  test_srvrun_wt_end_returns_credit_once();
  test_srvrun_wt_end_credit_of_failed_answer();
  test_srvrun_wt_end_limit_has_room();
  test_srvrun_wt_end_close_capsule_every_order();
  test_srvrun_wt_end_fin_alone_every_order();
  test_srvrun_wt_end_held_connect();
  test_srvrun_wt_end_reset_does_not_wait();
  test_srvrun_wt_end_second_headers_closes_connection();
  test_srvrun_wt_end_refused_connect_frees_slot();
}
