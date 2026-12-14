#include "app/http3/h3qx/h3qx_impl.h"
#include "app/http3/request/h3resp/resp_build.h"
#include "app/qpack/qpackdyn/dec_stream.h"

/* HTTP/3-over-QMux requests (RFC 9114 4.1): each client bidi stream is
 * buffered whole (QMux delivers it in order), decoded at FIN against the
 * connection's QPACK dynamic table, answered through the application's
 * wired_http_handler, and the response sent with FIN. */

/* Decode scratch: exactly the advertised SETTINGS_MAX_FIELD_SECTION_SIZE
 * (control_settings.h), so a compliant section always fits. One static:
 * decode and respond happen within one h3qx_on_stream call. */
static u8 h3qx_scratch[WIRED_H3_MAX_FIELD_SECTION];
/* One response round's body (wired_http_exchange.body). */
static u8 h3qx_body[H3QX_BODY_MAX];
/* The framed response: HEADERS (:status + content-type field section,
 * under H3RESP_FIELD_SECTION_MAX) plus the DATA frame around the body. */
static u8 h3qx_resp[H3QX_BODY_MAX + H3RESP_FIELD_SECTION_MAX + 16];

static int h3qx_req_is(const h3qx_req* r, u64 sid) {
  return r->used && r->sid == sid;
}

static h3qx_req* h3qx_req_find(h3qx* h, u64 sid) {
  for (usz i = 0; i < H3QX_REQS; i++) {
    if (h3qx_req_is(&h->reqs[i], sid)) {
      return &h->reqs[i];
    }
  }
  return 0;
}

static h3qx_req* h3qx_req_open(h3qx* h, u64 sid) {
  for (usz i = 0; i < H3QX_REQS; i++) {
    if (!h->reqs[i].used) {
      h->reqs[i] = (h3qx_req){.sid = sid, .used = 1};
      return &h->reqs[i];
    }
  }
  return 0;
}

static h3qx_req* h3qx_req_at(h3qx* h, u64 sid) {
  h3qx_req* r = h3qx_req_find(h, sid);
  return r ? r : h3qx_req_open(h, sid);
}

static void h3qx_req_put(h3qx_req* r, wired_span d) {
  if (d.n > (usz)H3QX_REQ_BUF - r->n) {
    r->over = 1; /* the rest is dropped; 413 at FIN */
    return;
  }
  bytes_memcpy(r->buf + r->n, d.p, d.n);
  r->n += d.n;
}

/* shortcut: handler x->fields are not encoded over h3qx (h3resp_build
 * carries :status and content-type only); switch to
 * h3resp_prefix_fields_qenc when an h3qx application needs them. */
static void h3qx_respond(
    qxconn*     c,
    u64         sid,
    u16         status,
    const char* ct,
    wired_span  body,
    wired_obuf* out) {
  wired_obuf rb = obuf_of(h3qx_resp, sizeof h3qx_resp);
  if (!h3resp_build(status, ct, body, &rb) ||
      !qxconn_send(c, sid, wired_span_of(rb.p, rb.len), 1, out)) {
    qxconn_close(c, H3_INTERNAL_ERROR, h3qx_none(), out);
  }
}

static void h3qx_served(
    qxconn*                    c,
    u64                        sid,
    const wired_http_exchange* x,
    wired_span                 body,
    wired_obuf*                out) {
  if (x->more) { /* shortcut: multi-round bodies are not served (501) */
    h3qx_respond(c, sid, 501, 0, h3qx_none(), out);
    return;
  }
  h3qx_respond(c, sid, x->status ? x->status : 200, x->content_type, body, out);
}

static void h3qx_serve(
    h3qx*                       h,
    qxconn*                     c,
    u64                         sid,
    const wired_h3reqdrive_req* req,
    wired_obuf*                 out) {
  wired_http_exchange x    = {0};
  wired_obuf          body = obuf_of(h3qx_body, sizeof h3qx_body);
  int                 sendb;
  if (!h->http) {
    h3qx_respond(c, sid, 501, 0, h3qx_none(), out);
    return;
  }
  x.req  = req;
  x.body = &body;
  sendb  = h->http(h->http_ctx, &x);
  h3qx_served(
      c, sid, &x, sendb ? wired_span_of(body.p, body.len) : h3qx_none(), out);
}

static u64 h3qx_reject_code(const wired_h3reqdrive_req* req) {
  return req->reject_code ? req->reject_code : H3_MESSAGE_ERROR;
}

/* RFC 9114 4.1.1 / RFC 9204 2.2.3: a request the decode refused. */
static void h3qx_reject(
    qxconn* c, u64 sid, const wired_h3reqdrive_req* req, wired_obuf* out) {
  if (req->qpack_failed) { /* RFC 9204 2.2.3: a connection error */
    qxconn_close(c, QPACK_DECOMPRESSION_FAILED, h3qx_none(), out);
    return;
  }
  if (req->too_large_status) {
    h3qx_respond(c, sid, req->too_large_status, 0, h3qx_none(), out);
    return;
  }
  qxconn_reset(c, sid, h3qx_reject_code(req), 0, out);
}

static int h3qx_decode(h3qx* h, const h3qx_req* r, wired_h3reqdrive_req* req) {
  wired_h3reqdrive_h3_in in = {
      wired_span_of(r->buf, r->n), 1,
      wired_mspan_of(h3qx_scratch, sizeof h3qx_scratch), 0};
  return wired_h3srv_on_request_raw(&h->h3, &in, req);
}

static void h3qx_answer(h3qx* h, qxconn* c, h3qx_req* r, wired_obuf* out) {
  static wired_h3reqdrive_req req; /* ~10 KiB: static, used in one call */
  u64                         sid = r->sid;
  r->used                         = 0;
  if (r->over) {
    h3qx_respond(c, sid, 413, 0, h3qx_none(), out);
    return;
  }
  if (!h3qx_decode(h, r, &req)) {
    h3qx_reject(c, sid, &req, out);
    return;
  }
  qdyn_dec_section_ack(&h->h3.qdec, sid, req.qpack_ric);
  h3qx_dec_flush(h, c, out);
  h3qx_serve(h, c, sid, &req, out);
}

void h3qx_request(
    h3qx* h, qxconn* c, u64 sid, wired_span d, int fin, wired_obuf* out) {
  h3qx_req* r = h3qx_req_at(h, sid);
  if (!r) { /* cannot happen within initial_max_streams_bidi == H3QX_REQS */
    qxconn_reset(c, sid, H3_REQUEST_REJECTED, 0, out);
    return;
  }
  h3qx_req_put(r, d);
  if (fin) {
    h3qx_answer(h, c, r, out);
  }
}

static void h3qx_abort_req(h3qx* h, qxconn* c, u64 sid, wired_obuf* out) {
  h3qx_req* r = h3qx_req_find(h, sid);
  if (!r) {
    return;
  }
  r->used = 0;
  qdyn_dec_stream_cancel(&h->h3.qdec, sid); /* RFC 9204 4.4.2 */
  h3qx_dec_flush(h, c, out);
}

void h3qx_abort(h3qx* h, qxconn* c, u64 sid, wired_obuf* out) {
  if ((sid & 3) == 2) { /* a peer uni stream (h3qx_uni.c) */
    h3qx_uni_reset(h, c, sid, out);
    return;
  }
  if ((sid & 3) == 0) {
    h3qx_abort_req(h, c, sid, out);
  }
}
