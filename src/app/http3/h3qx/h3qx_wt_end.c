#include "app/http3/core/h3/frame.h"
#include "app/http3/h3qx/h3qx_impl.h"
#include "app/http3/server/srvrun/srvrun_impl.h"
#include "app/webtransport/capsule/wtcapsule/wtcapsule.h"
#include "app/webtransport/wtwire/wtwire.h"
#include "common/bytes/text/utf8.h"

/* WebTransport over HTTP/3 over QMux, the session's datagrams (RFC 9297
 * 2.1) and its end (draft-ietf-webtrans-http3-17 6). */

static void h3qx_wt_dg_deliver(h3qx* h, wired_span d) {
  u64 id = 0;
  usz n  = wired_wtwire_qsid_take(d, &id);
  if (!n || id != h->wt_sid) {
    return; /* malformed or foreign quarter stream id: dropped */
  }
  h->wtcfg->wt_on_datagram(
      h->wtcfg->wt_datagram_ctx, h->wt_sess, wired_span_of(d.p + n, d.n - n));
}

static int h3qx_wt_dg_due(const h3qx* h) {
  return h3qx_wt_live(h) && h->wtcfg->wt_on_datagram;
}

/* RFC 9297 2.1: an HTTP Datagram for the one session. */
void h3qx_wt_dgram(h3qx* h, wired_span d) {
  if (h3qx_wt_dg_due(h)) {
    h3qx_wt_dg_deliver(h, d);
  }
}

/* Every cause ends the session the same way: wt_on_session_close once,
 * only for a session the app was told about (the QMux bridge's rule). */
void h3qx_wt_close(h3qx* h) {
  if (!h3qx_wt_live(h)) {
    return;
  }
  h->wt_sess->state = WIRED_WT_CLOSED;
  srvrun_notify_wt_close(h->wtcfg, h->wt_sess);
}

/* -17 6 / RFC 9297 3.2: WT_CLOSE_SESSION (message cut to whole UTF-8 as
 * srvrun does) in a DATA frame with FIN on the CONNECT stream, then
 * CONNECTION_CLOSE with H3_NO_ERROR (one session per connection): the
 * app's code rides only the capsule. qxconn_send is all or nothing, so
 * the capsule is written before the close. shortcut: a capsule refused
 * for credit is dropped and the connection still closes; reset the
 * stream first (srvrun_send_wt_close) if a client needs that told. */
int h3qx_wt_end(h3qx* h, qxconn* c, u32 code, wired_span msg, wired_obuf* out) {
  u8         cap[16 + 4 + WTCAPSULE_CLOSE_MESSAGE_MAX];
  u8         df[16 + sizeof cap]; /* + DATA type and length varints */
  wired_obuf cb = obuf_of(cap, sizeof cap);
  wired_obuf db = obuf_of(df, sizeof df);
  if (!h3qx_wt_live(h)) {
    return 0;
  }
  msg.n = utf8_truncate_len(msg, WTCAPSULE_CLOSE_MESSAGE_MAX);
  wired_wtcapsule_encode_close(&cb, code, msg);
  h3_frame_put(&db, H3_FRAME_DATA, wired_span_of(cap, cb.len));
  qxconn_send(c, h->wt_sid, wired_span_of(df, db.len), 1, out);
  return qxconn_close(c, H3_NO_ERROR, h3qx_none(), out);
}
