#include "app/http3/core/h3/settings_check.h"
#include "app/http3/h3qx/h3qx_impl.h"
#include "app/http3/request/h3resp/resp_build.h"
#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/bytes/varint/varint.h"

/* WebTransport sessions over HTTP/3 over QMux
 * (draft-ietf-webtrans-http3-17 3, RFC 9220 3, RFC 9297 2.1.1,
 * draft-kazuho-httpbis-http3-over-qmux-00): the Extended CONNECT that
 * opens the connection's one session on the driver slot's sess, answered
 * with srvrun's subprotocol negotiation and origin check. Its streams:
 * h3qx_wt_strm.c, datagrams and end: h3qx_wt_end.c. */

void h3qx_wt_enable(h3qx* h, const srvrun_cfg* cfg, wired_wt_session* sess) {
  h->wtcfg   = cfg;
  h->wt_sess = sess;
}

static void h3qx_wt_setting(h3qx* h, u64 id, u64 v) {
  if (id == H3_SETTING_H3_DATAGRAM) {
    h->peer_dgram = (u8)(v == 1);
  }
}

/* RFC 9297 2.1.1: latch the peer's SETTINGS_H3_DATAGRAM (the payload was
 * validated by h3conn_peer_settings_ok). */
void h3qx_wt_settings(h3qx* h, wired_span p) {
  usz off = 0;
  u64 id  = 0;
  u64 v   = 0;
  while (varint_take(p, &off, &id) && varint_take(p, &off, &v)) {
    h3qx_wt_setting(h, id, v);
  }
}

/* What one CONNECT is judged on (h3qx_wt_verdict). */
typedef struct {
  const h3qx*                 h;
  const qxconn*               c;
  const wired_h3reqdrive_req* r;
  wired_wt_resource_decision  d;
} h3qx_wt_ask;

/* RFC 9220 3: an Extended CONNECT for a protocol not served is 501. */
static u16 h3qx_wt_gate_proto(h3qx_wt_ask* a) {
  return srvrun_is_wt_connect_unsupported_protocol(a->r) ? 501 : 0;
}

static int h3qx_wt_reset_at_ok(const h3qx_wt_ask* a) {
  return a->c->peer.reset_stream_at || !srvrun_wt_protocol_is_h3(a->r);
}

/* -17 3.1/3.2 as srvrun_wt_peer_ok checks on QUIC: H3_DATAGRAM=1 in the
 * client's SETTINGS, max_datagram_frame_size and, for webtransport-h3,
 * reset_stream_at in its transport parameters. shortcut: a CONNECT that
 * arrives before the client's SETTINGS is answered 400, not held (3.2);
 * hold it if a real client sends one. */
static int h3qx_wt_peer_ok(const h3qx_wt_ask* a) {
  return a->h->peer_dgram && a->c->peer.max_datagram_frame_size &&
         h3qx_wt_reset_at_ok(a);
}

static u16 h3qx_wt_gate_shape(h3qx_wt_ask* a) {
  return h3qx_wt_peer_ok(a) && srvrun_wt_request_ok(a->r) ? 0 : 400;
}

/* -17 3.2: the app's resource check (srvrun_dispatch_wt_resource).
 * shortcut: the 421 for an origin the certificate does not cover is
 * QUIC-only, h3qx does not compare the authority with it; add it with
 * the plain h3qx requests. */
static u16 h3qx_wt_gate_resource(h3qx_wt_ask* a) {
  srvrun_wt_resource_ask(a->h->wtcfg, a->r, &a->d);
  return a->d.status;
}

static u16 h3qx_wt_gate_origin(h3qx_wt_ask* a) {
  return srvrun_wt_origin_ok(a->h->wtcfg, a->r) ? 0 : 403;
}

/* RFC 9114 10.5.2, srvrun_wt_no_room's 429: this connection's one
 * session exists, or the server's QUIC sessions fill their pool.
 * shortcut: one session per connection; track several when a client
 * needs them. shortcut: h3qx's own sessions (at most one per pooled
 * h3qx connection) are not counted against that pool; count them if
 * h3qx sessions must share it. */
static int h3qx_wt_full(const h3qx* h) {
  const wired_srvrun_env* env = h->wtcfg->env;
  return h->wt_known ||
         srvrun_wt_active_pool(env, 0) >= srvrun_pool_cap(env, 0);
}

static u16 h3qx_wt_gate_room(h3qx_wt_ask* a) {
  return h3qx_wt_full(a->h) ? 429 : 0;
}

/* QUIC's order (srvrun_dispatch_resp): protocol, shape, resource,
 * origin, room. */
static u16 (*const h3qx_wt_gates[])(h3qx_wt_ask*) = {
    h3qx_wt_gate_proto,  h3qx_wt_gate_shape, h3qx_wt_gate_resource,
    h3qx_wt_gate_origin, h3qx_wt_gate_room,
};

static u16 h3qx_wt_verdict(h3qx_wt_ask* a) {
  for (usz i = 0; i < sizeof h3qx_wt_gates / sizeof h3qx_wt_gates[0]; i++) {
    u16 st = h3qx_wt_gates[i](a);
    if (st) {
      return st;
    }
  }
  return 200;
}

/* A HEADERS-only answer on sid: the 200 keeps the CONNECT stream open
 * (RFC 9220 3), a rejection ends it. 1 when it went out. */
static int h3qx_wt_answer(
    qxconn* c, u64 sid, u16 st, const qpack_field* f, wired_obuf* out) {
  /* +16: RFC 9114 7.1 HEADERS frame type + length varints (8 + 8 max) */
  static u8  buf[H3RESP_FIELD_SECTION_MAX + 16];
  wired_obuf rb = obuf_of(buf, sizeof buf);
  if (!h3resp_prefix_field(st, 0, 0, f, &rb) ||
      !qxconn_send(c, sid, wired_span_of(rb.p, rb.len), st != 200, out)) {
    qxconn_close(c, H3_INTERNAL_ERROR, h3qx_none(), out);
    return 0;
  }
  return 1;
}

/* A refusal; a 3xx from the resource check carries its location
 * (srvrun_start_wt_resource_status). */
static void h3qx_wt_refuse(
    qxconn* c, u64 sid, const h3qx_wt_ask* a, u16 st, wired_obuf* out) {
  static const u8 name[] = {'l', 'o', 'c', 'a', 't', 'i', 'o', 'n'};
  qpack_field     f      = {
      wired_span_of(name, sizeof name),
      wired_span_of(a->d.location, a->d.location_len)};
  h3qx_wt_answer(c, sid, st, st / 100 == 3 ? &f : 0, out);
}

static void h3qx_wt_establish(h3qx* h, u64 sid) {
  wired_wt_session_init(h->wt_sess, sid); /* keeps gen */
  wired_wt_session_establish(h->wt_sess);
  h->wtcfg->env->wt_usage.sessions++;
  h->wt_known = 1;
  h->wt_sid   = sid;
}

/* -17 3.3: negotiate the subprotocol and answer 200 with wt-protocol;
 * only an answer that went out establishes the session and tells the
 * app. */
static void h3qx_wt_session(
    h3qx*                       h,
    qxconn*                     c,
    u64                         sid,
    const wired_h3reqdrive_req* r,
    wired_obuf*                 out) {
  static const u8   name[] = {'w', 't', '-', 'p', 'r', 'o',
                              't', 'o', 'c', 'o', 'l'};
  const srvrun_cfg* cfg    = h->wtcfg;
  srvrun_wt_proto   p;
  qpack_field       f;
  srvrun_wt_proto_pick(cfg, r, &p);
  f = (qpack_field){
      wired_span_of(name, sizeof name), wired_span_of(p.sfv, p.sfv_len)};
  if (!h3qx_wt_answer(c, sid, 200, p.sfv_len ? &f : 0, out)) {
    return;
  }
  h3qx_wt_establish(h, sid);
  cfg->wt_on_session(
      cfg->wt_session_ctx, h->wt_sess, wired_span_of(r->path, r->path_len),
      wired_span_of(p.tok, p.tok_len));
}

static void h3qx_wt_connect(
    h3qx*                       h,
    qxconn*                     c,
    u64                         sid,
    const wired_h3reqdrive_req* r,
    wired_obuf*                 out) {
  h3qx_wt_ask a  = {h, c, r, {0}};
  u16         st = h3qx_wt_verdict(&a);
  if (st != 200) {
    h3qx_wt_refuse(c, sid, &a, st, out);
    return;
  }
  h3qx_wt_session(h, c, sid, r, out);
}

/* One decode for the early CONNECT look (~10 KiB: static, one call). */
static wired_h3reqdrive_req h3qx_wt_req;

/* r starts with a whole HEADERS frame (a capsule may follow it). */
static int h3qx_wt_headers(const h3qx_req* r) {
  h3_frame f    = {0};
  usz      used = h3_frame_get(wired_span_of(r->buf, r->n), &f);
  return used != 0 && f.type == H3_FRAME_HEADERS;
}

static int h3qx_wt_due(const h3qx* h, const h3qx_req* r) {
  return h->wtcfg != 0 && !r->looked && h3qx_wt_headers(r);
}

/* Decoded once, the first time its HEADERS is whole. shortcut: a
 * non-CONNECT request seen here is decoded again at FIN, so a
 * dynamic-table section is decoded twice; decode once if a real h3qx
 * client streams dynamic-table request bodies beside WebTransport. */
static int h3qx_wt_extended(const wired_h3reqdrive_req* r) {
  return srvrun_is_wt_connect(r) ||
         srvrun_is_wt_connect_unsupported_protocol(r);
}

static int h3qx_wt_is_connect(h3qx* h, h3qx_req* r) {
  r->looked = 1;
  return h3qx_req_decode(h, r, &h3qx_wt_req) && h3qx_wt_extended(&h3qx_wt_req);
}

static int h3qx_wt_take(h3qx* h, h3qx_req* r) {
  return h3qx_wt_due(h, r) && h3qx_wt_is_connect(h, r);
}

void h3qx_wt_try(h3qx* h, qxconn* c, h3qx_req* r, wired_obuf* out) {
  if (!h3qx_wt_take(h, r)) {
    return;
  }
  qdyn_dec_section_ack(&h->h3.qdec, r->sid, h3qx_wt_req.qpack_ric);
  h3qx_dec_flush(h, c, out);
  r->used = 0; /* the CONNECT stream leaves the request slots */
  h3qx_wt_connect(h, c, r->sid, &h3qx_wt_req, out);
}
