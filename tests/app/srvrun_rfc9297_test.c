#include "test.h"

/* RFC 9297 rows pinned on the server's shipping path (the sr_sl_* and
 * rfcpin_* fixtures, srvrun_test.c). */

/* RFC 9297 2.1.1 (9297-015): SETTINGS_H3_DATAGRAM is only ever sent as 1.
 * Read off the confirmation packet: with DATAGRAM negotiated the setting
 * is present with value 1 (also with 0-RTT acceptance staged, which the
 * SETTINGS do not depend on); without it the setting is absent -- no
 * other value is ever sent. */
static void test_srvrun_rfc9297_h3_datagram_setting_is_one(void) {
  static rfcpin_wire w;
  for (int i = 0; i < 3; i++) {
    struct lp_fix        f;
    const rfcpin_stream* s;
    u64                  v     = ~0ULL;
    int                  dgram = i != 0;
    rfcpin_confirm(&f, &w, dgram, i == 2);
    s = rfcpin_wire_stream(&w, SRVRUN_CTRL_STREAM);
    CHECK(s != 0);
    CHECK(s && rfcpin_setting(s, H3_SETTING_H3_DATAGRAM, &v) == dgram);
    CHECK(!dgram || v == 1);
  }
}

/* RFC 9297 3.2 / 3.5 (9297-026, 9297-027): a DATAGRAM capsule (type 0x00)
 * longer than the CONNECT stream's receive window is not buffered -- it
 * could not fit -- but skipped by its length across windows: the stream
 * keeps its credit growing for all of it, no datagram reaches the
 * session, and the WT_CLOSE_SESSION after it is still applied. */
static void test_srvrun_rfc9297_datagram_capsule_past_window_skipped(void) {
  static u8             caps[SR_REQ_BUF_CAP + 3000], dg[SR_REQ_BUF_CAP + 2000];
  wired_obuf            cb   = obuf_of(caps, sizeof caps);
  srvrun_conn*          c    = sr_sl_fixture();
  usz                   hlen = sr_sl_send_headers(c, 0, "CONNECT", 0);
  wired_srvrun_wt_usage before, after;
  CHECK(c->wt_active == 1);
  wired_srvrun_env_wt_usage(&g_srvrun_env, &before);
  CHECK(capsule_encode(&cb, 0x00, wired_span_of(dg, sizeof dg)) == 1);
  CHECK(
      wired_wtcapsule_encode_close(&cb, 7, wired_span_of((const u8*)"", 0)) ==
      1);
  sr_h3data(&cb, 0);
  CHECK(sr_cap_send(c, hlen, caps, cb.len) == cb.len);
  wired_srvrun_env_wt_usage(&g_srvrun_env, &after);
  CHECK(after.datagrams == before.datagrams);
  CHECK(g_sl_closes == 1);
  CHECK(c->wt_active == 0);
}

/* rqs_fixture with the transport parameters both captured quic-go clients
 * sent and a "webtransport-h3" CONNECT needs (srvrun_wt_peer_ok):
 * max_datagram_frame_size 16383 and reset_stream_at. */
static srvrun_conn* rqs_wt_fixture(sr_net* n, rfcpin_wire* w) {
  srvrun_conn* c                         = rqs_fixture(n, w);
  c->s.sdrv.peer_max_datagram_frame_size = 16383;
  c->s.sdrv.peer_reset_stream_at         = 1;
  return c;
}

/* RFC 9297 3.2 (9297-024), against a third-party peer: webtransport-go's
 * Session.CloseWithError(4242, "i317 bye") sent STOP_SENDING
 * (WT_SESSION_GONE) and its WT_CLOSE_SESSION capsule inside one DATA frame
 * with the FIN, all in one packet (rqs_close, #317). Replayed, the session
 * the CONNECT opened ends with that packet, the server answers the
 * STOP_SENDING with RESET_STREAM echoing the code (RFC 9000 3.5), the body
 * is not H3_MESSAGE_ERROR, and the connection stays open. The STOP_SENDING
 * precedes the capsule and alone closes the session (srvrun_connect_stop),
 * so this only shows a valid capsule is not rejected; reassembly is proven
 * by test_srvrun_rfc9297_quicgo_capsule_split. */
static void test_srvrun_rfc9297_webtransportgo_close_capsule(void) {
  static rfcpin_wire w;
  sr_net             n;
  srvrun_conn*       c = rqs_wt_fixture(&n, &w);
  rqs_replay(&rqs_close, c, &n, &w, 0, rqs_close.pkts - 1);
  CHECK(c->wt_active == 1 && c->wt.state == WIRED_WT_ESTABLISHED);
  rqs_replay(&rqs_close, c, &n, &w, rqs_close.pkts - 1, rqs_close.pkts);
  CHECK(c->wt_active == 0 && c->wt.state == WIRED_WT_CLOSED);
  CHECK(rfcpin_wire_reset_code(&w, 0) == WTERR_SESSION_GONE);
  CHECK(!c->closing);
  sr_net_close(&n);
}

/* RFC 9297 3.2 (9297-024), against a third-party peer: quic-go's http3
 * stream wrote one WT_CLOSE_SESSION capsule (68 43 0e, code 4242,
 * "i317 split") as three DATA frames -- 1 byte inside the type varint, 8,
 * 8 -- one per packet, after an Extended CONNECT (rqs_split, #317).
 * Replayed, the capsule is held across the frames (1, then 9 bytes), the
 * session stays up until the third frame completes it, then closes with
 * the server's FIN on the CONNECT stream and no RESET_STREAM: a valid
 * close, with no FIN from the client to end it otherwise. */
static void test_srvrun_rfc9297_quicgo_capsule_split(void) {
  static rfcpin_wire w;
  sr_net             n;
  srvrun_conn*       c = rqs_wt_fixture(&n, &w);
  rqs_replay(&rqs_split, c, &n, &w, 0, 3);
  CHECK(c->wt_active == 1 && c->wt_capq[0].n == 1);
  rqs_replay(&rqs_split, c, &n, &w, 3, 4);
  CHECK(c->wt_active == 1 && c->wt_capq[0].n == 9);
  CHECK(!rfcpin_wire_stream(&w, 0)->fin);
  rqs_replay(&rqs_split, c, &n, &w, 4, 5);
  CHECK(c->wt_active == 0 && c->wt.state == WIRED_WT_CLOSED);
  CHECK(rfcpin_wire_stream(&w, 0)->fin == 1);
  CHECK(rfcpin_wire_reset_code(&w, 0) == ~0ULL && !c->closing);
  sr_net_close(&n);
}

void test_srvrun_rfc9297(void) {
  test_srvrun_rfc9297_h3_datagram_setting_is_one();
  test_srvrun_rfc9297_datagram_capsule_past_window_skipped();
  test_srvrun_rfc9297_webtransportgo_close_capsule();
  test_srvrun_rfc9297_quicgo_capsule_split();
}
