#include "app/http3/core/h3/frame.h"
#include "app/http3/h3qx/h3qx_impl.h"
#include "app/http3/request/h3resp/resp_build.h"
#include "app/http3/server/srvrun/srvrun_impl.h"
#include "app/webtransport/capsule/wtcapsule/wtcapsule.h"
#include "app/webtransport/wtwire/wtwire.h"
#include "common/bytes/text/utf8.h"

/* WebTransport over HTTP/3 over QMux, the session's start once its 200
 * is out (draft-ietf-webtrans-http3-17 3.3), its datagrams (RFC 9297
 * 2.1) and its end (-17 6). */

/* The CONNECT's 200 held in r's slot: h3qx_resp.c sends it as the credit
 * allows, without FIN, and h3qx_wt_sent finishes the session. The path
 * and the subprotocol token wait behind it for wt_on_session. 0 when
 * they do not fit the slot. */
static int h3qx_wt_hold(
    h3qx*              h,
    h3qx_req*          r,
    const qpack_field* f,
    wired_span         path,
    wired_span         tok) {
  wired_obuf rb = obuf_of(r->buf, sizeof r->buf);
  if (!h3resp_prefix_field(200, 0, 0, f, &rb) ||
      !obuf_fits(&rb, path.n + tok.n)) {
    return 0;
  }
  bytes_memcpy(r->buf + rb.len, path.p, path.n);
  bytes_memcpy(r->buf + rb.len + path.n, tok.p, tok.n);
  r->n         = rb.len;
  r->off       = 0;
  r->resp      = 1;
  r->wt        = 1;
  h->wt_path_n = path.n;
  h->wt_tok_n  = tok.n;
  return 1;
}

/* Not established until the 200 is out (h3qx_wt_live stays 0), but the
 * one session per connection is taken (h3qx_wt_full) and the CONNECT
 * stream's later bytes are the session's (h3qx_wt_stream). */
static void h3qx_wt_pending(h3qx* h, u64 sid) {
  wired_wt_session_init(h->wt_sess, sid); /* keeps gen */
  h->wt_known = 1;
  h->wt_sid   = sid;
}

/* The 200 could not be written though the credit covered it (no room in
 * the output): not a wait, the connection closes as before. */
static int h3qx_wt_stuck(qxconn* c, const h3qx_req* r) {
  return r->wt && qxconn_credit(c, r->sid) >= r->n - r->off;
}

static void h3qx_wt_fail(qxconn* c, h3qx_req* r, wired_obuf* out) {
  r->used = 0;
  r->wt   = 0;
  qxconn_close(c, H3_INTERNAL_ERROR, h3qx_none(), out);
}

/* -17 3.3: negotiate the subprotocol and answer 200 with wt-protocol.
 * The 200 waits for credit like any h3qx response; only once it is out
 * is the session established and the app told (h3qx_wt_sent). */
static void h3qx_wt_session(
    h3qx*                       h,
    qxconn*                     c,
    h3qx_req*                   r,
    const wired_h3reqdrive_req* q,
    wired_obuf*                 out) {
  static const u8 name[] = {'w', 't', '-', 'p', 'r', 'o',
                            't', 'o', 'c', 'o', 'l'};
  srvrun_wt_proto p;
  qpack_field     f;
  srvrun_wt_proto_pick(h->wtcfg, q, &p);
  f = (qpack_field){
      wired_span_of(name, sizeof name), wired_span_of(p.sfv, p.sfv_len)};
  if (!h3qx_wt_hold(
          h, r, p.sfv_len ? &f : 0, wired_span_of(q->path, q->path_len),
          wired_span_of(p.tok, p.tok_len))) {
    h3qx_wt_fail(c, r, out);
    return;
  }
  h3qx_wt_pending(h, r->sid);
  h3qx_resp_push(h, c, r, out);
}

void h3qx_wt_open(
    h3qx*                       h,
    qxconn*                     c,
    h3qx_req*                   r,
    const wired_h3reqdrive_req* q,
    wired_obuf*                 out) {
  h3qx_wt_session(h, c, r, q, out);
  if (h3qx_wt_stuck(c, r)) {
    h3qx_wt_fail(c, r, out);
  }
}

static int h3qx_wt_sent_now(const h3qx_req* r) {
  return r->wt && r->off == r->n;
}

void h3qx_wt_sent(h3qx* h, h3qx_req* r) {
  const srvrun_cfg* cfg = h->wtcfg;
  const u8*         at  = r->buf + r->n;
  if (!h3qx_wt_sent_now(r)) {
    return;
  }
  r->wt = 0;
  wired_wt_session_establish(h->wt_sess);
  cfg->env->wt_usage.sessions++;
  cfg->wt_on_session(
      cfg->wt_session_ctx, h->wt_sess, wired_span_of(at, h->wt_path_n),
      wired_span_of(at + h->wt_path_n, h->wt_tok_n));
}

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
