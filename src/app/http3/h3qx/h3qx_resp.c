#include "app/http3/h3qx/h3qx_impl.h"
#include "app/http3/request/h3resp/resp_build.h"
#include "common/bytes/util/num.h"

/* HTTP/3-over-QMux responses: framed into the request's slot and sent
 * as the stream credit allows, FIN with the last piece; h3qx_tick sends
 * the rest. */

/* The framed response: HEADERS (:status + content-type field section,
 * under H3RESP_FIELD_SECTION_MAX) plus the DATA frame around the body. */
static u8 h3qx_resp[H3QX_BODY_MAX + H3RESP_FIELD_SECTION_MAX + 16];

/* shortcut: handler x->fields are not encoded over h3qx (h3resp_build
 * carries :status and content-type only); switch to
 * h3resp_prefix_fields_qenc when an h3qx application needs them. */
_Static_assert(
    sizeof h3qx_resp <= H3QX_REQ_BUF, "a response fits its request slot");

/* No credit: offer the whole rest, which qxconn refuses with its
 * once-per-limit STREAM_DATA_BLOCKED / DATA_BLOCKED (RFC 9000 4.1). */
static usz h3qx_push_len(usz credit, usz left) {
  return credit ? credit : left;
}

/* FIN rides the last piece, except on a CONNECT's 200 (RFC 9220 3). */
static int h3qx_push_fin(const h3qx_req* r, usz n, usz left) {
  return n == left && !r->wt;
}

/* Send as much of r's response as the credit allows, FIN with the last
 * piece; the rest waits in the slot for h3qx_tick (no credit, no room). A
 * stream no longer writable (reset, STOP_SENDING) drops it. */
static void h3qx_push(qxconn* c, h3qx_req* r, wired_obuf* out) {
  usz left = r->n - r->off;
  usz n    = h3qx_push_len((usz)u64_min(qxconn_credit(c, r->sid), left), left);
  if (!qxconn_writable(c, r->sid)) {
    r->used = 0;
    return;
  }
  if (qxconn_send(
          c, r->sid, wired_span_of(r->buf + r->off, n),
          h3qx_push_fin(r, n, left), out)) {
    r->off += n;
  }
  r->used = r->off < r->n;
}

void h3qx_respond(
    qxconn*     c,
    h3qx_req*   r,
    u16         status,
    const char* ct,
    wired_span  body,
    wired_obuf* out) {
  wired_obuf rb = obuf_of(h3qx_resp, sizeof h3qx_resp);
  if (!h3resp_build(status, ct, body, &rb)) {
    r->used = 0;
    qxconn_close(c, H3_INTERNAL_ERROR, h3qx_none(), out);
    return;
  }
  bytes_memcpy(r->buf, rb.p, rb.len);
  r->n    = rb.len;
  r->off  = 0;
  r->resp = 1;
  h3qx_push(c, r, out);
}

void h3qx_resp_push(h3qx* h, qxconn* c, h3qx_req* r, wired_obuf* out) {
  h3qx_push(c, r, out);
  h3qx_wt_sent(h, r);
}

static void h3qx_retry(h3qx* h, qxconn* c, h3qx_req* r, wired_obuf* out) {
  if (r->used && r->resp) {
    h3qx_resp_push(h, c, r, out);
  }
}

void h3qx_tick(h3qx* h, qxconn* c, wired_obuf* out) {
  for (usz i = 0; i < H3QX_REQS; i++) {
    h3qx_retry(h, c, &h->reqs[i], out);
  }
}
