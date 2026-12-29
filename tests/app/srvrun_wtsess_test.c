/* @file
 * WebTransport session establishment and session errors on srvrun's shipping
 * path (draft-ietf-webtrans-http3-16 3.1/3.2/4/5.4/6, RFC 9297 2.1.1/3.2).
 * Every case seals real client packets through sr_sl_step (srvrun_test.c),
 * included earlier in the same unity TU, as do srvrun_close_test.c's
 * src_connect_send / src_kept_close / src_connect_fin_sent.
 *
 * Test list:
 * - malformed CONNECT (RFC 9114 4.1.2, reset H3_MESSAGE_ERROR, no session,
 *   no response): :scheme http (3.2); Content-Length, Content-Type or
 *   Transfer-Encoding on the capsule-protocol request (RFC 9297 3.2); any
 *   other regular field still establishes.
 * - client requirements (3.1): a held CONNECT is rejected as malformed when
 *   the client's SETTINGS carry SETTINGS_H3_DATAGRAM=0 or omit it, and
 *   established when they carry 1; a value of 2 closes the connection with
 *   H3_SETTINGS_ERROR (RFC 9297 2.1.1); a webtransport-h3 CONNECT needs the
 *   client's reset_stream_at TP, the draft-07 "webtransport" token does not.
 * - DATAGRAM send (RFC 9297 2.1.1): refused until the peer's
 *   SETTINGS_H3_DATAGRAM=1 has been received.
 * - session id (4): a WT uni or bidi stream naming a non-client-bidi session
 *   id closes the connection with H3_ID_ERROR; one naming a client-bidi id
 *   with no live session (a closed one, 4/WTH3-031) does not.
 * - WT_MAX_STREAM_DATA / WT_STREAM_DATA_BLOCKED (5.4): close the session.
 * - after the peer's WT_CLOSE_SESSION (6): more bytes in the same frame, or
 *   in a later one, reset the CONNECT stream with H3_MESSAGE_ERROR; a bare
 *   FIN at the capsule's end does not.
 * - RESET_STREAM_AT ahead of the stream header (4.4, draft-17 wording; the
 *   frame is aiomoqt's capture): nothing reaches the app until the header
 *   names the session, then one reset with the code, and the slot is freed
 *   (client bidi and client uni); a resent copy adds nothing; header and
 *   reset in one packet are one reset, queued once. */

#include "wt_reset_peer_golden.h"

#define WTS_NONE (~(u64)0)

/* The error code of the kept RESET_STREAM on stream id, WTS_NONE if none. */
static u64 wts_reset_code(const srvrun_conn* c, u64 id) {
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    const srvrun_rst*  e  = &c->rst[i];
    reset_stream_frame rs = {0, 0, 0};
    if (e->pln && e->pl[0] == 0x04 && reset_stream_decode(e->pl, e->pln, &rs) &&
        rs.stream_id == id) {
      return rs.error_code;
    }
  }
  return WTS_NONE;
}

static wired_span wts_s(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

/* A CONNECT on stream id (:scheme scheme, :protocol proto) plus one regular
 * field line hname: hval when hname is non-null, behind the frame bytes pre,
 * as one client packet with no FIN. Returns the bytes up to the HEADERS
 * frame's end. */
static usz wts_connect_pre(
    srvrun_conn* c,
    u64          id,
    wired_span   pre,
    const char*  scheme,
    const char*  proto,
    const char*  hname,
    const char*  hval) {
  u8              fields[256], h3buf[300], pl[512];
  wired_obuf      fob = obuf_of(fields, sizeof fields);
  wired_obuf      hob = obuf_of(h3buf + pre.n, sizeof h3buf - pre.n);
  wired_obuf      sob = obuf_of(pl, sizeof pl);
  h3req_pseudo_in pin = {
      wts_s("CONNECT"), wts_s(scheme), wts_s("localhost"), wts_s("/"),
      wts_s(proto)};
  CHECK(h3req_enc_pseudo(&pin, &fob) == 1);
  if (hname) { /* h3req_enc_header writes from its buffer's start */
    wired_obuf lob = obuf_of(fields + fob.len, sizeof fields - fob.len);
    CHECK(h3req_enc_header(wts_s(hname), wts_s(hval), &lob) == 1);
    fob.len += lob.len;
  }
  CHECK(h3_frame_put(&hob, H3_FRAME_HEADERS, wired_span_of(fields, fob.len)));
  bytes_memcpy(h3buf, pre.p, pre.n);
  {
    stream_frame sf = {id, 0, pre.n + hob.len, h3buf, 0};
    CHECK(appdata_stream_frame(&sf, &sob) == 1);
  }
  sr_sl_step(c, pl, sob.len);
  return pre.n + hob.len;
}

static usz wts_connect(
    srvrun_conn* c,
    u64          id,
    const char*  scheme,
    const char*  proto,
    const char*  hname,
    const char*  hval) {
  return wts_connect_pre(
      c, id, wired_span_of(0, 0), scheme, proto, hname, hval);
}

/* The CONNECT on stream 0 was refused as malformed: no session, no
 * response, its stream reset with H3_MESSAGE_ERROR. */
static void wts_check_malformed(const srvrun_conn* c) {
  CHECK(c->wt_active == 0);
  CHECK(c->resp[0].in_use == 0);
  CHECK(wts_reset_code(c, 0) == H3_MESSAGE_ERROR);
  CHECK(g_sr_wt_handler_calls == 0);
}

static void test_srvrun_wt_connect_http_scheme_malformed(void) {
  srvrun_conn* c = sr_sl_fixture();
  wts_connect(c, 0, "http", "webtransport", 0, 0);
  wts_check_malformed(c);
}

static void test_srvrun_wt_connect_capsule_forbidden_fields_malformed(void) {
  static const char* const bad[][2] = {
      {"content-length", "0"},
      {"content-type", "text/plain"},
      {"transfer-encoding", "chunked"}};
  for (usz i = 0; i < 3; i++) {
    srvrun_conn* c = sr_sl_fixture();
    wts_connect(c, 0, "https", "webtransport", bad[i][0], bad[i][1]);
    wts_check_malformed(c);
  }
}

static void test_srvrun_wt_connect_other_field_establishes(void) {
  srvrun_conn* c = sr_sl_fixture();
  wts_connect(c, 0, "https", "webtransport", "x-a", "b");
  CHECK(c->wt_active == 1);
  CHECK(wts_reset_code(c, 0) == WTS_NONE);
}

/* The client's control stream (2) carrying SETTINGS: one
 * SETTINGS_H3_DATAGRAM=v pair, or none when v is WTS_NONE. */
static void wts_send_settings(srvrun_conn* c, u64 v) {
  u8           ctrl[16], pl[64];
  usz          n   = 0;
  wired_obuf   sob = obuf_of(pl, sizeof pl);
  stream_frame sf;
  ctrl[n++] = 0x00; /* control stream type */
  ctrl[n++] = H3_FRAME_SETTINGS;
  ctrl[n++] = v == WTS_NONE ? 0 : 2;
  if (v != WTS_NONE) {
    ctrl[n++] = H3_SETTING_H3_DATAGRAM;
    ctrl[n++] = (u8)v;
  }
  sf = (stream_frame){2, 0, n, ctrl, 0};
  CHECK(appdata_stream_frame(&sf, &sob) == 1);
  sr_sl_step(c, pl, sob.len);
}

/* A CONNECT held for the client's SETTINGS, which then arrive with
 * SETTINGS_H3_DATAGRAM v (the production default before SETTINGS: 0). */
static srvrun_conn* wts_held_then_settings(u64 v) {
  srvrun_conn* c          = sr_sl_fixture_no_settings();
  c->l.h3peer.h3_datagram = 0;
  wts_connect(c, 0, "https", "webtransport", 0, 0);
  CHECK(c->wt_held_mask != 0);
  wts_send_settings(c, v);
  CHECK(c->wt_held_mask == 0);
  return c;
}

static void test_srvrun_wt_settings_h3_datagram_required(void) {
  srvrun_conn* c = wts_held_then_settings(0);
  wts_check_malformed(c);
  CHECK(c->closing == 0);
  c = wts_held_then_settings(WTS_NONE);
  wts_check_malformed(c);
  c = wts_held_then_settings(1);
  CHECK(c->wt_active == 1);
  CHECK(c->l.h3peer.h3_datagram == 1);
}

static void test_srvrun_settings_h3_datagram_two_closes_connection(void) {
  srvrun_conn* c = sr_sl_fixture_no_settings();
  wts_send_settings(c, 2);
  CHECK(c->closing == 1);
  CHECK(src_kept_close(c).error_code == H3_SETTINGS_ERROR);
}

/* WTH3-007: no max_datagram_frame_size TP is malformed too. */
static void test_srvrun_wt_no_datagram_tp_malformed(void) {
  srvrun_conn* c                         = sr_sl_fixture();
  c->s.sdrv.peer_max_datagram_frame_size = 0;
  wts_connect(c, 0, "https", "webtransport", 0, 0);
  wts_check_malformed(c);
}

static void test_srvrun_wt_h3_token_requires_reset_stream_at(void) {
  srvrun_conn* c                 = sr_sl_fixture();
  c->s.sdrv.peer_reset_stream_at = 0;
  wts_connect(c, 0, "https", "webtransport-h3", 0, 0);
  wts_check_malformed(c);
  c                              = sr_sl_fixture();
  c->s.sdrv.peer_reset_stream_at = 1;
  wts_connect(c, 0, "https", "webtransport-h3", 0, 0);
  CHECK(c->wt_active == 1);
  c                              = sr_sl_fixture();
  c->s.sdrv.peer_reset_stream_at = 0; /* draft-07 token: not required */
  wts_connect(c, 0, "https", "webtransport", 0, 0);
  CHECK(c->wt_active == 1);
}

static void test_srvrun_wt_datagram_needs_peer_h3_datagram(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob        = obuf_of(obuf, sizeof obuf);
  srvrun_conn*  c         = sr_wtsend_fixture(&f, &ob);
  wired_span    d         = wired_span_of(sr_dg_payload, sizeof sr_dg_payload);
  usz           n0        = g_srvrun_env.dgring_n;
  c->l.h3peer.h3_datagram = 0;
  CHECK(wired_server_wt_send_datagram_to(&c->wt, d) == 0);
  CHECK(srvrun_queue_datagram(c, d) == 0);
  CHECK(g_srvrun_env.dgring_n == n0);
  c->l.h3peer.h3_datagram = 1;
  CHECK(srvrun_queue_datagram(c, d) == 1);
}

/* One STREAM frame on stream id carrying d at offset 0, no FIN. */
static void wts_stream(srvrun_conn* c, u64 id, const u8* d, usz n) {
  u8           pl[64];
  wired_obuf   sob = obuf_of(pl, sizeof pl);
  stream_frame sf  = {id, 0, n, d, 0};
  CHECK(appdata_stream_frame(&sf, &sob) == 1);
  sr_sl_step(c, pl, sob.len);
}

/* An established session on CONNECT stream 0, then stream id opening with
 * the 2-byte signal varint sig naming session sid. */
static srvrun_conn* wts_signal(u64 id, u8 sig, u8 sid) {
  srvrun_conn* c   = sr_sl_fixture();
  u8           d[] = {0x40, sig, sid, 'x'};
  wts_connect(c, 0, "https", "webtransport", 0, 0);
  CHECK(c->wt_active == 1);
  wts_stream(c, id, d, sizeof d);
  return c;
}

static void test_srvrun_wt_non_client_bidi_session_id_closes(void) {
  static const struct {
    u64 id;
    u8  sig, sid;
  } rows[] = {{14, 0x54, 1}, {14, 0x54, 2}, {4, 0x41, 3}, {4, 0x41, 6}};
  for (usz i = 0; i < sizeof rows / sizeof rows[0]; i++) {
    srvrun_conn* c = wts_signal(rows[i].id, rows[i].sig, rows[i].sid);
    CHECK(c->closing == 1);
    CHECK(src_kept_close(c).error_code == H3_ID_ERROR);
  }
}

/* 4 / WTH3-031: a client-bidi id with no live session is not invalid. */
static void test_srvrun_wt_closed_session_id_not_an_id_error(void) {
  srvrun_conn* c = wts_signal(14, 0x54, 8);
  CHECK(c->closing == 0);
  c = wts_signal(4, 0x41, 8);
  CHECK(c->closing == 0);
  CHECK(c->wt_active == 1);
}

/* DATA-framed capsule (type, one-varint value 5) on CONNECT stream 0 at
 * offset at. */
static void wts_capsule(srvrun_conn* c, u64 at, u64 type) {
  u8         cap[32];
  u8         v[] = {5};
  wired_obuf b   = obuf_of(cap, sizeof cap);
  CHECK(capsule_encode(&b, type, wired_span_of(v, 1)) == 1);
  sr_h3data(&b, 0);
  src_connect_send(c, at, cap, b.len, 0);
}

static void test_srvrun_wt_stream_level_flow_capsule_session_error(void) {
  static const u64 types[] = {
      WTCAPSULE_TYPE_MAX_STREAM_DATA, WTCAPSULE_TYPE_STREAM_DATA_BLOCKED};
  for (usz i = 0; i < 2; i++) {
    srvrun_conn* c    = sr_sl_fixture();
    usz          hlen = wts_connect(c, 0, "https", "webtransport", 0, 0);
    wts_capsule(c, hlen, types[i]);
    CHECK(g_sl_closes == 1);
    CHECK(c->wt_active == 0);
    CHECK(src_connect_fin_sent(c));
    CHECK(c->closing == 0);
  }
}

/* WT_CLOSE_SESSION (code 7, "bye") in one DATA frame, then `extra` more
 * capsule bytes (another WT_CLOSE_SESSION) in the same frame when set. */
static usz wts_close_then(u8* out, usz cap, int extra) {
  usz n = src_close_capsule(out, cap);
  if (extra) {
    n += src_close_capsule(out + n, cap - n);
  }
  return n;
}

static void test_srvrun_wt_data_after_close_same_frame_resets(void) {
  srvrun_conn* c    = sr_sl_fixture();
  usz          hlen = wts_connect(c, 0, "https", "webtransport", 0, 0);
  u8           cap[128];
  usz          n = wts_close_then(cap, sizeof cap, 1);
  src_connect_send(c, hlen, cap, n, 0);
  CHECK(g_sl_closes == 1);
  CHECK(c->wt_active == 0);
  CHECK(wts_reset_code(c, 0) == H3_MESSAGE_ERROR);
}

static void test_srvrun_wt_data_after_close_later_frame_resets(void) {
  srvrun_conn*    c    = sr_sl_fixture();
  usz             hlen = wts_connect(c, 0, "https", "webtransport", 0, 0);
  u8              cap[64];
  static const u8 more[] = {0x00, 0x00}; /* an empty DATA frame */
  usz             n      = wts_close_then(cap, sizeof cap, 0);
  src_connect_send(c, hlen, cap, n, 0);
  CHECK(g_sl_closes == 1);
  CHECK(src_connect_fin_sent(c));
  CHECK(wts_reset_code(c, 0) == WTS_NONE);
  src_connect_send(c, hlen, cap, n, 0); /* a retransmission: no new data */
  CHECK(wts_reset_code(c, 0) == WTS_NONE);
  src_connect_send(c, hlen + n, more, sizeof more, 0);
  CHECK(wts_reset_code(c, 0) == H3_MESSAGE_ERROR);
}

static void test_srvrun_wt_fin_after_close_no_reset(void) {
  srvrun_conn* c    = sr_sl_fixture();
  usz          hlen = wts_connect(c, 0, "https", "webtransport", 0, 0);
  u8           cap[64];
  usz          n = wts_close_then(cap, sizeof cap, 0);
  src_connect_send(c, hlen, cap, n, 0);
  src_connect_send(c, hlen + n, 0, 0, 1);
  CHECK(wts_reset_code(c, 0) == WTS_NONE);
  CHECK(c->l.wt_watch.id == 0);
  CHECK(c->closing == 0);
}

/* RFC 9297 3.2: a WT_CLOSE_SESSION that starts in the CONNECT's own packet
 * reaches the session once, wherever that packet cuts it. */
static void test_srvrun_wt_capsule_begun_in_connect_packet(void) {
  h3req_pseudo_in pin = lp_pin(1);
  u8              raw[256];
  usz             hlen, n;
  pin.authority = wts_s("localhost");
  hlen          = lp_raw_request(&pin, raw, sizeof raw) - 4;
  n             = wts_close_then(raw + hlen, sizeof raw - hlen, 0);
  for (usz cut = 0; cut <= n; cut++) {
    srvrun_conn* c     = sr_sl_fixture();
    int          whole = cut == n;
    src_connect_send(c, 0, raw, hlen + cut, 0);
    CHECK(c->wt_active == !whole && g_sl_closes == whole);
    CHECK(wts_reset_code(c, 0) == WTS_NONE);
    src_connect_send(c, hlen + cut, raw + hlen + cut, n - cut, 0);
    CHECK(c->wt_active == 0 && g_sl_closes == 1);
    CHECK(c->closing == 0);
  }
}

/* RFC 9114 7.2.8 / 9: a reserved (GREASE) frame ahead of the CONNECT's
 * HEADERS is skipped, and capsules start after the HEADERS, not after the
 * first frame. The 3 bytes are moxygen's (proxygen) actual stream-0 prefix
 * from a captured run: type 0x176 (0x1f * 11 + 0x21), length 0. */
static void test_srvrun_wt_connect_after_grease_frame(void) {
  static const u8 grease[] = {0x41, 0x76, 0x00};
  srvrun_conn*    c        = sr_sl_fixture();
  u8              cap[64];
  usz             hlen = wts_connect_pre(
      c, 0, wired_span_of(grease, sizeof grease), "https", "webtransport", 0,
      0);
  usz n = wts_close_then(cap, sizeof cap, 0);
  CHECK(c->wt_active == 1);
  src_connect_send(c, hlen, cap, n, 0);
  CHECK(c->closing == 0); /* no H3_FRAME_UNEXPECTED over the HEADERS */
  CHECK(g_sl_closes == 1);
  CHECK(c->wt_active == 0);
}

static int g_wts_resets;
static u64 g_wts_reset_id;
static int g_wts_reset_mapped;
static u32 g_wts_reset_code;

static void wts_on_reset(
    void* ctx, wired_wt_session* s, u64 id, int mapped, u32 code) {
  (void)ctx;
  (void)s;
  g_wts_resets++;
  g_wts_reset_id     = id;
  g_wts_reset_mapped = mapped;
  g_wts_reset_code   = code;
}

/* Session 0 with WT stream 4 open, then one peer frame on stream 4. */
static srvrun_conn* wts_reset_step(const u8* pkt, usz n) {
  static const u8 hdr[]       = {0x40, 0x41, 0x00, 'x'};
  srvrun_conn*    c           = sr_sl_fixture();
  g_sl_cfg.wt_on_stream_reset = wts_on_reset;
  g_wts_resets                = 0;
  wts_connect(c, 0, "https", "webtransport", 0, 0);
  wts_stream(c, 4, hdr, sizeof hdr);
  sr_sl_step(c, pkt, n);
  return c;
}

/* 4.4: a WT stream is reset with RESET_STREAM_AT (reliable size = the
 * stream header), and that is still the peer's reset. The frame is
 * aiomoqt's (wt_reset_peer_golden.h): WT code 1, final size 94, reliable
 * size 3. */
static void test_srvrun_wt_reset_stream_at_delivers_reset(void) {
  srvrun_conn* c =
      wts_reset_step(wt_aiomoqt_reset_at, sizeof wt_aiomoqt_reset_at);
  CHECK(g_wts_resets == 1);
  CHECK(g_wts_reset_id == 4);
  CHECK(g_wts_reset_mapped == 1 && g_wts_reset_code == 1);
  CHECK(c->closing == 0);
}

/* aiomoqt's RESET_STREAM_AT (wt_reset_peer_golden.h) on stream id: only
 * the id byte differs from the capture. */
static usz wts_rsa(u8 id, u8* out) {
  bytes_memcpy(out, wt_aiomoqt_reset_at, sizeof wt_aiomoqt_reset_at);
  out[1] = id;
  return sizeof wt_aiomoqt_reset_at;
}

/* A plain RESET_STREAM (RFC 9000 19.4) on stream id with the same code
 * (0x52e4a40fa8dc, WT code 1) and Final Size final. */
static usz wts_rst(u8 id, u8 final, u8* out) {
  bytes_memcpy(out, wt_aiomoqt_reset_at, 10);
  out[0]  = 0x04;
  out[1]  = id;
  out[10] = 0x40; /* a 2-byte varint, as the capture encodes 94 */
  out[11] = final;
  return 12;
}

/* One STREAM frame on stream id at offset off. */
static void wts_stream_at(srvrun_conn* c, u64 id, u64 off, const u8* d, usz n) {
  u8           pl[64];
  wired_obuf   sob = obuf_of(pl, sizeof pl);
  stream_frame sf  = {id, off, n, d, 0};
  CHECK(appdata_stream_frame(&sf, &sob) == 1);
  sr_sl_step(c, pl, sob.len);
}

/* A fixture with session 0 established and the reset callback counting. */
static srvrun_conn* wts_reset_fixture(void) {
  srvrun_conn* c              = sr_sl_fixture();
  g_sl_cfg.wt_on_stream_reset = wts_on_reset;
  g_wts_resets                = 0;
  g_wts_reset_id              = 0;
  g_wts_reset_code            = 0;
  g_wts_reset_mapped          = 0;
  wts_connect(c, 0, "https", "webtransport", 0, 0);
  return c;
}

/* 1 if the accounting table still holds a reset for stream id
 * (wired_srvloop_rxacct's reset_held). */
static int wts_held(const srvrun_conn* c, u64 id) {
  int held = 0;
  for (usz i = 0; i < WIRED_SRVLOOP_RXACCT_CAP; i++) {
    const wired_srvloop_rxacct* e = &c->l.rxacct[i];
    held |= e->in_use && e->stream_id == id && e->reset_held;
  }
  return held;
}

/* Exactly one reset reached the app for stream id, with WT code 1 when
 * mapped, no stream slot is left in use, no reset is left held, and the
 * one peer reset frame counted once toward the reset limit. */
static void wts_check_one_reset(const srvrun_conn* c, u64 id, int mapped) {
  CHECK(wts_held(c, id) == 0);
  CHECK(c->l.peer_reset_count == 1); /* the replay is not a peer frame */
  CHECK(g_wts_resets == 1);
  CHECK(g_wts_reset_id == id);
  CHECK(g_wts_reset_mapped == mapped);
  CHECK(g_wts_reset_code == (u32)mapped);
  CHECK(c->l.wt_streams[0].in_use == 0);
  CHECK(c->l.wt_uni_streams[0].in_use == 0);
  CHECK(c->closing == 0);
  CHECK(c->wt_active == 1);
}

/* More streams with a known final size than the receive accounting table
 * holds: every entry that may be retired is (rxacct_room). */
static void wts_rxacct_churn(srvrun_conn* c) {
  for (usz k = 0; k < 2 * WIRED_SRVLOOP_RXACCT_CAP; k++) {
    wired_srvloop_rxacct* e = srvloop_rxacct_entry(&c->l, 400 + 4 * k);
    if (e) {
      finalsize_set(&e->fs, 0);
    }
  }
}

/* 4.4: the recorded reset outlives a full accounting table -- the header
 * is resent a PTO later, and a busy connection claims many entries in
 * between. Rows: client bidi 4, client uni 14. */
static void test_srvrun_wt_reset_stream_at_survives_table_churn(void) {
  static const struct {
    u8 id, sig;
  } rows[] = {{4, 0x41}, {14, 0x54}};
  for (usz i = 0; i < sizeof rows / sizeof rows[0]; i++) {
    u8           rsa[13], hdr[] = {0x40, rows[i].sig, 0x00};
    srvrun_conn* c = wts_reset_fixture();
    sr_sl_step(c, rsa, wts_rsa(rows[i].id, rsa));
    wts_rxacct_churn(c);
    CHECK(g_wts_resets == 0);
    wts_stream(c, rows[i].id, hdr, sizeof hdr);
    wts_check_one_reset(c, rows[i].id, 1);
  }
}

/* Held entries never pin the table: a peer that holds more early resets
 * than the accounting table has entries still gets every new stream
 * accounted, the oldest held entry giving way. The reset whose code was
 * given up still ends its slot when the header arrives, with no
 * application code (client uni 14). */
static void test_srvrun_wt_reset_stream_at_held_overflow(void) {
  static const u8 uni[] = {0x40, 0x54, 0x00};
  u8              rsa[13];
  srvrun_conn*    c = wts_reset_fixture();
  sr_sl_step(c, rsa, wts_rsa(14, rsa));
  for (usz k = 0; k < 2 * WIRED_SRVLOOP_RXACCT_CAP; k++) {
    wired_srvloop_rxacct* e = srvloop_rxacct_entry(&c->l, 400 + 4 * k);
    CHECK(e != 0);
    if (e) {
      finalsize_set(&e->fs, 0);
      e->reset_held = 1;
    }
  }
  wts_stream(c, 14, uni, sizeof uni);
  wts_check_one_reset(c, 14, 0);
}

/* 4.4: the header cut inside its type varint, with RESET_STREAM_AT in
 * between (its Reliable Size covers the header, so the rest still comes):
 * the app gets the reset once, and no slot lingers. */
static void test_srvrun_wt_reset_stream_at_inside_split_header(void) {
  static const struct {
    u8 id, sig;
  } rows[] = {{4, 0x41}, {14, 0x54}};
  for (usz i = 0; i < sizeof rows / sizeof rows[0]; i++) {
    u8           rsa[13], hdr[] = {0x40, rows[i].sig, 0x00};
    srvrun_conn* c = wts_reset_fixture();
    wts_stream_at(c, rows[i].id, 0, hdr, 1);
    sr_sl_step(c, rsa, wts_rsa(rows[i].id, rsa));
    wts_stream_at(c, rows[i].id, 1, hdr + 1, 2);
    CHECK(srvloop_stream_slot_find(&c->l, rows[i].id) < 0);
    CHECK(c->l.strays.n == 0);
    wts_check_one_reset(c, rows[i].id, 1);
  }
}

/* One STREAM frame of stream 14 holding wire[off..end). */
static void wts_uni_piece(
    srvrun_conn* c, const u8* wire, usz off, usz end, u8 fin) {
  u8           pl[32];
  stream_frame sf = {14, off, end - off, wire + off, fin};
  sr_sl_step(c, pl, frame_put_stream(pl, sizeof pl, &sf));
}

/* The same, cut from the WT uni header of session sid plus one byte of
 * data. */
static void wts_uni_cut(srvrun_conn* c, u8 sid, usz off, usz end, u8 fin) {
  const u8 wire[] = {0x40, 0x54, sid, 'x'};
  wts_uni_piece(c, wire, off, end, fin);
}

static void wts_uni_reset(srvrun_conn* c, u8 id) {
  u8 rst[12];
  sr_sl_step(c, rst, wts_rst(id, 4, rst));
}

/* Stream 14's RESET_STREAM_AT with this Reliable Size. */
static void wts_uni_reset_at(srvrun_conn* c, u64 reliable) {
  u8                    pl[32];
  reset_stream_at_frame ra = {14, 0x52e4a40fa8dc, 4, reliable};
  sr_sl_step(c, pl, reset_stream_at_encode(pl, sizeof pl, &ra));
}

/* The uni streams the peer may open beyond the initial limit. */
static u64 wts_uni_credit(const srvrun_conn* c) {
  u64 lim = c->uni_stream_limit_advertised;
  return lim ? lim - wired_srvloop_uni_stream_limit() : 0;
}

static void wts_uni_over(const srvrun_conn* c, u64 credit) {
  CHECK(wts_uni_credit(c) == credit);
  CHECK(c->l.wt_uni_streams[0].in_use == 0);
  CHECK(c->l.heads.n == 0);
  CHECK(c->l.strays.n == 0);
  CHECK(c->closing == 0);
}

static void wts_on_data(
    void* ctx, wired_wt_session* s, u64 id, wired_span data, int fin) {
  (void)ctx, (void)s, (void)id, (void)data, (void)fin;
}

/* RFC 9000 4.6: a client uni stream reset before any byte of it arrived has
 * ended like any other, so the peer may open one more -- once, whether the
 * reset is resent or the late header still opens and ends a slot: by the
 * reset, or (fin) by its FIN once the app took the data. */
static void test_srvrun_wt_uni_reset_before_header_returns_credit(void) {
  for (u8 fin = 0; fin < 2; fin++) {
    srvrun_conn* c             = wts_reset_fixture();
    g_sl_cfg.wt_on_stream_data = wts_on_data;
    wts_uni_reset(c, 14);
    CHECK(wts_uni_credit(c) == 1);
    wts_uni_reset(c, 14);
    CHECK(wts_uni_credit(c) == 1);
    wts_uni_cut(c, 0, 0, 4, fin);
    CHECK(g_wts_resets == !fin);
    wts_uni_over(c, 1);
    wts_uni_reset(c, 18); /* the next one counts again */
    wts_uni_over(c, 2);
    g_sl_cfg.wt_on_stream_data = 0;
  }
}

/* RFC 9000 4.6: as above, the late header naming a session that is not open
 * (its slot waits and ends with the resent reset), then one whose session
 * has no room for another early stream (its slot ends at once). */
static void test_srvrun_wt_uni_late_header_no_second_credit(void) {
  srvrun_conn* c = wts_reset_fixture();
  wts_uni_reset(c, 14);
  wts_uni_cut(c, 4, 0, 3, 0);
  CHECK(c->l.wt_uni_streams[0].in_use == 1);
  wts_uni_reset(c, 14);
  wts_uni_over(c, 1);
  c           = wts_reset_fixture();
  c->wt.state = WIRED_WT_UNESTABLISHED;
  for (u64 k = 0; k < WIRED_WT_MAX_BUFFERED_STREAMS; k++) {
    CHECK(wired_wt_session_offer_stream(&c->wt, 102 + 4 * k) == 1);
  }
  wts_uni_reset(c, 14);
  wts_uni_cut(c, 0, 0, 3, 0);
  wts_uni_over(c, 1);
}

/* RFC 9114 6.2: a stream may end before its header is whole. It has ended
 * all the same: its credit goes back once (RFC 9000 4.6). */
static void test_srvrun_wt_uni_fin_inside_header_returns_credit(void) {
  for (usz n = 0; n < 3; n++) {
    u8           rst[12];
    srvrun_conn* c = wts_reset_fixture();
    wts_uni_cut(c, 0, 0, n, 1);
    wts_uni_over(c, 1);
    wts_uni_cut(c, 0, 0, n, 1);
    sr_sl_step(c, rst, wts_rst(14, (u8)n, rst));
    wts_uni_over(c, 1);
  }
}

/* draft-ietf-quic-reliable-stream-reset-11 5: a RESET_STREAM_AT ends the
 * stream once the bytes below its Reliable Size are in; the credit goes
 * back then, not before. Rows: they open a slot, a RESET_STREAM drops them,
 * and they end inside the header, arriving after the reset or before. */
static void test_srvrun_wt_uni_reset_at_credit_when_bytes_in(void) {
  srvrun_conn* c = wts_reset_fixture();
  wts_uni_reset_at(c, 3);
  CHECK(wts_uni_credit(c) == 0);
  wts_uni_cut(c, 0, 0, 3, 0);
  wts_uni_over(c, 1);
  c = wts_reset_fixture();
  wts_uni_reset_at(c, 3);
  wts_uni_reset(c, 14);
  wts_uni_over(c, 1);
  c = wts_reset_fixture();
  wts_uni_reset_at(c, 2);
  wts_uni_cut(c, 0, 0, 1, 0);
  CHECK(wts_uni_credit(c) == 0);
  wts_uni_cut(c, 0, 1, 2, 0);
  wts_uni_over(c, 1);
  c = wts_reset_fixture();
  wts_uni_cut(c, 0, 0, 2, 0);
  wts_uni_reset_at(c, 2);
  wts_uni_over(c, 1);
}

/* draft-ietf-quic-reliable-stream-reset-11 5.2: a later RESET_STREAM_AT may
 * lower the Reliable Size, not raise it: one that raises it was overtaken. */
static void test_srvrun_wt_uni_reset_at_overtaken_credit(void) {
  srvrun_conn* c = wts_reset_fixture();
  wts_uni_reset_at(c, 1);
  wts_uni_reset_at(c, 3);
  wts_uni_cut(c, 0, 0, 1, 0);
  wts_uni_over(c, 1);
}

/* RFC 9114 6.2: a stream of an unknown type is discarded, and it ends like
 * any other (RFC 9000 4.6): with a RESET_STREAM_AT behind or ahead of its
 * type, or once its FIN and every byte before it are in. */
static void test_srvrun_uni_unknown_type_returns_credit(void) {
  static const u8 wire[] = {0x21, 'a', 'b', 'c'};
  for (u8 k = 0; k < 4; k++) {
    srvrun_conn* c = wts_reset_fixture();
    if (k == 0) {
      wts_uni_piece(c, wire, 0, 1, 0);
      CHECK(wts_uni_credit(c) == 0);
      wts_uni_reset_at(c, 1);
    } else if (k == 1) {
      wts_uni_reset_at(c, 1);
      CHECK(wts_uni_credit(c) == 0);
      wts_uni_piece(c, wire, 0, 1, 0);
    } else if (k == 2) {
      wts_uni_piece(c, wire, 0, 4, 1);
    } else {
      wts_uni_piece(c, wire, 0, 1, 0);
      wts_uni_piece(c, wire, 2, 4, 1);
      CHECK(wts_uni_credit(c) == 0);
      wts_uni_piece(c, wire, 1, 2, 0);
    }
    wts_uni_over(c, 1);
    wts_uni_piece(c, wire, 0, 1, 0);
    wts_uni_reset(c, 14);
    wts_uni_over(c, 1);
  }
}

static u32 wts_rand(u32* s, u32 n) {
  *s = *s * 1103515245u + 12345u;
  return (*s >> 16) % n;
}

/* RFC 9000 2.2 / 4.6: pieces of the stream and its reset in random order,
 * then all of both: one credit, nothing left behind. */
static void test_srvrun_wt_uni_random_order_one_credit(void) {
  u32 seed = 12345;
  for (usz it = 0; it < 40; it++) {
    srvrun_conn* c = wts_reset_fixture();
    for (u32 k = 2 + wts_rand(&seed, 8); k; k--) {
      u32 off = wts_rand(&seed, 5), end = off + wts_rand(&seed, 5 - off);
      if (wts_rand(&seed, 3) == 0) {
        wts_uni_reset(c, 14);
      } else {
        wts_uni_cut(c, 0, off, end, end == 4);
      }
    }
    wts_uni_cut(c, 0, 0, 4, 1);
    wts_uni_reset(c, 14);
    wts_uni_over(c, 1);
  }
}

/* RFC 9000 4.6: a stream whose slot was already released gave its credit
 * back then; a RESET_STREAM received after that, once or twice, adds none.
 * Rows: released by FIN, by a first RESET_STREAM. */
static void test_srvrun_wt_uni_reset_after_release_no_credit(void) {
  static const u8 hdr[] = {0x40, 0x54, 0x00};
  u64             base  = wired_srvloop_uni_stream_limit();
  for (u8 fin = 0; fin < 2; fin++) {
    u8           pl[32], rst[12];
    wired_obuf   sob = obuf_of(pl, sizeof pl);
    stream_frame sf  = {14, 0, sizeof hdr, hdr, fin};
    srvrun_conn* c   = wts_reset_fixture();
    CHECK(appdata_stream_frame(&sf, &sob) == 1);
    sr_sl_step(c, pl, sob.len);
    for (usz k = 0; k < 3; k++) {
      sr_sl_step(c, rst, wts_rst(14, 3, rst));
    }
    CHECK(c->l.wt_uni_streams[0].in_use == 0);
    CHECK(c->uni_stream_limit_advertised == base + 1);
    CHECK(c->closing == 0);
  }
}

/* 4.4: the header split after its type (0x40 0x41 / 0x40 0x54, then the
 * session id), with RESET_STREAM_AT in between: the session id completes
 * the header, the app gets the reset once, and no slot lingers. */
static void test_srvrun_wt_reset_stream_at_between_type_and_session(void) {
  static const struct {
    u8 id, sig;
  } rows[] = {{4, 0x41}, {14, 0x54}};
  for (usz i = 0; i < sizeof rows / sizeof rows[0]; i++) {
    u8           rsa[13], hdr[] = {0x40, rows[i].sig, 0x00};
    srvrun_conn* c = wts_reset_fixture();
    wts_stream_at(c, rows[i].id, 0, hdr, 2);
    sr_sl_step(c, rsa, wts_rsa(rows[i].id, rsa));
    wts_stream_at(c, rows[i].id, 2, hdr + 2, 1);
    wts_check_one_reset(c, rows[i].id, 1);
  }
}

/* RFC 9000 3.2: a plain RESET_STREAM ahead of a reordered stream header
 * (client uni 14) ends the slot the late header opens, with its code. */
static void test_srvrun_wt_reset_stream_before_header_ends_slot(void) {
  static const u8 hdr[] = {0x40, 0x54, 0x00};
  u8              rst[12];
  srvrun_conn*    c = wts_reset_fixture();
  sr_sl_step(c, rst, wts_rst(14, 3, rst));
  CHECK(g_wts_resets == 0);
  wts_stream(c, 14, hdr, sizeof hdr);
  wts_check_one_reset(c, 14, 1);
}

/* open 1: every accounting entry a live stream with no final size (the
 * table full, rxacct_room's shortcut); open 0: every entry freed, as when
 * those streams end and retire. */
static void wts_rxacct_open_all(srvrun_conn* c, int open) {
  for (usz k = 0; k < WIRED_SRVLOOP_RXACCT_CAP; k++) {
    wired_srvloop_rxacct* e = &c->l.rxacct[k];
    e->in_use               = open;
    e->stream_id            = 400 + 4 * k;
    finalsize_init(&e->fs);
  }
}

/* The same on raw QUIC (no stream header): a RESET_STREAM (code, Final
 * Size 1) ahead of the stream's first byte ends the slot that byte opens,
 * with the code sent -- 0 included, raw QUIC passes any u32. When the
 * record is lost -- churn retired it (lose 1), or the table was full of
 * open entries when the reset came (lose 2) -- the app is told so (mapped
 * 0), not handed a code 0 the peer never sent. */
static void test_srvrun_raw_reset_stream_before_data_ends_slot(void) {
  static const struct {
    u8  code, lose;
    int mapped;
  } rows[]            = {{1, 0, 1}, {0, 0, 1}, {1, 1, 0}, {1, 2, 0}};
  static const u8 b[] = {'x'};
  for (usz i = 0; i < sizeof rows / sizeof rows[0]; i++) {
    u8           rst[]          = {0x04, 0x02, rows[i].code, 0x01};
    srvrun_conn* c              = sr_sl_fixture();
    g_sl_cfg.wt_on_stream_reset = wts_on_reset;
    g_wts_resets                = 0;
    g_wts_reset_mapped          = -1;
    c->s.sdrv.alpn              = SALPN_RAW;
    if (rows[i].lose == 2) {
      wts_rxacct_open_all(c, 1);
    }
    sr_sl_step(c, rst, sizeof rst);
    if (rows[i].lose == 2) {
      wts_rxacct_open_all(c, 0);
    }
    if (rows[i].lose == 1) {
      wts_rxacct_churn(c);
    }
    CHECK(g_wts_resets == 0);
    wts_stream(c, 2, b, sizeof b);
    CHECK(g_wts_resets == 1);
    CHECK(g_wts_reset_id == 2);
    CHECK(g_wts_reset_mapped == rows[i].mapped);
    CHECK(rows[i].mapped == 0 || g_wts_reset_code == rows[i].code);
    CHECK(c->l.wt_uni_streams[0].in_use == 0);
    CHECK(c->closing == 0);
  }
}

/* RFC 9000 3.2 / 4.6, draft-ietf-quic-reliable-stream-reset-11 5: an early
 * RESET_STREAM_AT with Reliable Size 3 on client bidi 4 that turns out to
 * be an HTTP/3 request (a HEADERS frame cut short): the request is
 * cancelled and its stream credit returned once, as a RESET_STREAM on an
 * open request does; a later RESET_STREAM for the stream changes nothing. */
static void test_srvrun_early_reset_stream_at_then_request_cancels(void) {
  static const u8 req[] = {0x01, 0x10, 0x00, 0x00};
  u8              rsa[13], rst[12];
  srvrun_conn*    c    = sr_sl_fixture();
  u64             base = srvrun_stream_limit_base(&g_sl_ctx);
  sr_sl_step(c, rsa, wts_rsa(4, rsa));
  CHECK(c->stream_limit_advertised == 0); /* nothing granted yet */
  wts_stream(c, 4, req, sizeof req);
  CHECK(c->stream_limit_advertised == base + 1);
  CHECK(srvloop_stream_slot_find(&c->l, 4) < 0);
  CHECK(g_sr_wt_handler_calls == 0);
  CHECK(wts_held(c, 4) == 0);
  sr_sl_step(c, rst, wts_rst(4, 94, rst));
  CHECK(c->stream_limit_advertised == base + 1);
  CHECK(c->closing == 0);
}

/* One packet [RESET_STREAM_AT 4, STREAM 8 FIN] with the accounting table
 * full of open entries (8 among them): the reset finds no entry, and the
 * FIN frees one that dispatch then claims for 4 with no reset recorded.
 * No hold is set on it, so the request 4 later opens is not cancelled with
 * a code 0 the peer never sent; it stays open (the
 * srvloop_reset_hold_owed shortcut). */
static void test_srvrun_early_reset_stream_at_full_table_holds_nothing(void) {
  static const u8 req[] = {0x01, 0x10, 0x00, 0x00};
  u8              pl[64];
  usz             n   = wts_rsa(4, pl);
  wired_obuf      sob = obuf_of(pl + n, sizeof pl - n);
  stream_frame    fin = {8, 0, 0, 0, 1};
  srvrun_conn*    c   = sr_sl_fixture();
  CHECK(appdata_stream_frame(&fin, &sob) == 1);
  wts_rxacct_open_all(c, 1);
  c->l.rxacct[0].stream_id = 8;
  sr_sl_step(c, pl, n + sob.len);
  CHECK(wts_held(c, 4) == 0);
  wts_stream(c, 4, req, sizeof req);
  CHECK(srvloop_stream_slot_find(&c->l, 4) >= 0);
  CHECK(c->closing == 0);
}

/* 4.4: the reset can overtake the stream header it promises (Reliable
 * Size 3 = the header, which the peer resends until ACKed,
 * draft-ietf-quic-reliable-stream-reset-11 5): once the header names the
 * session, the app gets the reset and its code, and the stream slot is
 * freed. Rows: client bidi 4 (signal 0x41), client uni 14 (type 0x54). */
static void test_srvrun_wt_reset_stream_at_before_header_delivers_reset(void) {
  static const struct {
    u8 id, sig;
  } rows[] = {{4, 0x41}, {14, 0x54}};
  for (usz i = 0; i < sizeof rows / sizeof rows[0]; i++) {
    u8           rsa[13], hdr[] = {0x40, rows[i].sig, 0x00};
    srvrun_conn* c              = sr_sl_fixture();
    g_sl_cfg.wt_on_stream_reset = wts_on_reset;
    g_wts_resets                = 0;
    g_wts_reset_id              = 0;
    g_wts_reset_code            = 0;
    wts_connect(c, 0, "https", "webtransport", 0, 0);
    sr_sl_step(c, rsa, wts_rsa(rows[i].id, rsa));
    CHECK(g_wts_resets == 0); /* no session known for the stream yet */
    wts_stream(c, rows[i].id, hdr, sizeof hdr);
    CHECK(g_wts_resets == 1);
    CHECK(g_wts_reset_id == rows[i].id);
    CHECK(g_wts_reset_mapped == 1 && g_wts_reset_code == 1);
    CHECK(c->l.wt_streams[0].in_use == 0);
    CHECK(c->l.wt_uni_streams[0].in_use == 0);
    CHECK(c->closing == 0);
    CHECK(c->wt_active == 1);
    sr_sl_step(c, rsa, wts_rsa(rows[i].id, rsa)); /* a resent copy */
    CHECK(g_wts_resets == 1);
  }
}

/* 4.4: header and reset in ONE packet reach the app as one reset. */
static void test_srvrun_wt_reset_stream_at_with_header_delivers_once(void) {
  static const u8 hdr[] = {0x40, 0x41, 0x00};
  u8              pl[64];
  wired_obuf      sob         = obuf_of(pl, sizeof pl);
  stream_frame    sf          = {4, 0, sizeof hdr, hdr, 0};
  srvrun_conn*    c           = sr_sl_fixture();
  g_sl_cfg.wt_on_stream_reset = wts_on_reset;
  g_wts_resets                = 0;
  wts_connect(c, 0, "https", "webtransport", 0, 0);
  CHECK(appdata_stream_frame(&sf, &sob) == 1);
  sob.len += wts_rsa(4, pl + sob.len);
  sr_sl_step(c, pl, sob.len);
  CHECK(c->l.peer_reset_n == 1); /* not queued a second time */
  CHECK(g_wts_resets == 1);
  CHECK(g_wts_reset_id == 4);
  CHECK(c->l.wt_streams[0].in_use == 0);
}

/* 4.4: STOP_SENDING carries the WT code like RESET_STREAM and reaches the
 * app through wt_on_stream_reset. It frees the whole bidi slot (existing
 * behaviour, out of scope), so only delivery and the open session are
 * pinned here. 0x52e4a40fa8dc is WT code 1. */
static void test_srvrun_wt_stop_sending_mapped_delivers_app_error_code(void) {
  static const u8 ss[] = {0x05, 0x04, 0xc0, 0x00, 0x52,
                          0xe4, 0xa4, 0x0f, 0xa8, 0xdc};
  srvrun_conn*    c    = wts_reset_step(ss, sizeof ss);
  CHECK(g_wts_resets == 1);
  CHECK(g_wts_reset_id == 4);
  CHECK(g_wts_reset_mapped == 1 && g_wts_reset_code == 1);
  CHECK(c->closing == 0);
  CHECK(c->wt_active == 1);
}

/* 4.4: 0x100 is below the WT code range, so the app sees no code. */
static void test_srvrun_wt_stop_sending_unmapped_delivers_no_app_error_code(
    void) {
  static const u8 ss[] = {0x05, 0x04, 0x41, 0x00};
  srvrun_conn*    c    = wts_reset_step(ss, sizeof ss);
  CHECK(g_wts_resets == 1);
  CHECK(g_wts_reset_mapped == 0);
  CHECK(c->closing == 0);
  CHECK(c->wt_active == 1);
}

/* 4.4: RESET_STREAM_AT code 0x100, final size 94, reliable size 3. */
static void test_srvrun_wt_reset_stream_at_unmapped_delivers_no_app_error_code(
    void) {
  static const u8 rsa[] = {0x24, 0x04, 0x41, 0x00, 0x40, 0x5e, 0x03};
  srvrun_conn*    c     = wts_reset_step(rsa, sizeof rsa);
  CHECK(g_wts_resets == 1);
  CHECK(g_wts_reset_mapped == 0);
  CHECK(c->closing == 0);
  CHECK(c->wt_active == 1);
}

void test_srvrun_wtsess(void) {
  test_srvrun_wt_capsule_begun_in_connect_packet();
  test_srvrun_wt_reset_stream_at_delivers_reset();
  test_srvrun_wt_reset_stream_at_before_header_delivers_reset();
  test_srvrun_wt_reset_stream_at_with_header_delivers_once();
  test_srvrun_wt_reset_stream_at_survives_table_churn();
  test_srvrun_wt_reset_stream_at_held_overflow();
  test_srvrun_wt_reset_stream_at_inside_split_header();
  test_srvrun_wt_reset_stream_at_between_type_and_session();
  test_srvrun_wt_reset_stream_before_header_ends_slot();
  test_srvrun_wt_uni_reset_before_header_returns_credit();
  test_srvrun_wt_uni_late_header_no_second_credit();
  test_srvrun_wt_uni_fin_inside_header_returns_credit();
  test_srvrun_wt_uni_reset_at_credit_when_bytes_in();
  test_srvrun_wt_uni_reset_at_overtaken_credit();
  test_srvrun_uni_unknown_type_returns_credit();
  test_srvrun_wt_uni_random_order_one_credit();
  test_srvrun_wt_uni_reset_after_release_no_credit();
  test_srvrun_raw_reset_stream_before_data_ends_slot();
  test_srvrun_early_reset_stream_at_then_request_cancels();
  test_srvrun_early_reset_stream_at_full_table_holds_nothing();
  test_srvrun_wt_stop_sending_mapped_delivers_app_error_code();
  test_srvrun_wt_stop_sending_unmapped_delivers_no_app_error_code();
  test_srvrun_wt_reset_stream_at_unmapped_delivers_no_app_error_code();
  test_srvrun_wt_connect_after_grease_frame();
  test_srvrun_wt_connect_http_scheme_malformed();
  test_srvrun_wt_connect_capsule_forbidden_fields_malformed();
  test_srvrun_wt_connect_other_field_establishes();
  test_srvrun_wt_settings_h3_datagram_required();
  test_srvrun_settings_h3_datagram_two_closes_connection();
  test_srvrun_wt_no_datagram_tp_malformed();
  test_srvrun_wt_h3_token_requires_reset_stream_at();
  test_srvrun_wt_datagram_needs_peer_h3_datagram();
  test_srvrun_wt_non_client_bidi_session_id_closes();
  test_srvrun_wt_closed_session_id_not_an_id_error();
  test_srvrun_wt_stream_level_flow_capsule_session_error();
  test_srvrun_wt_data_after_close_same_frame_resets();
  test_srvrun_wt_data_after_close_later_frame_resets();
  test_srvrun_wt_fin_after_close_no_reset();
}
