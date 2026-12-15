#include "app/http3/h3qx/h3qx_impl.h"
#include "app/http3/request/h3resp/resp_build.h"

/* HTTP/3-over-QMux responses: framed into the request's slot and sent
 * with FIN; one qxconn_send refused (no credit, no room) is retried by
 * h3qx_tick. */

/* The framed response: HEADERS (:status + content-type field section,
 * under H3RESP_FIELD_SECTION_MAX) plus the DATA frame around the body. */
static u8 h3qx_resp[H3QX_BODY_MAX + H3RESP_FIELD_SECTION_MAX + 16];

/* shortcut: handler x->fields are not encoded over h3qx (h3resp_build
 * carries :status and content-type only); switch to
 * h3resp_prefix_fields_qenc when an h3qx application needs them. */
_Static_assert(
    sizeof h3qx_resp <= H3QX_REQ_BUF, "a response fits its request slot");

/* Send r's response; a refusal (no credit, no room) keeps it in the slot
 * for h3qx_tick, a stream no longer writable (reset, STOP_SENDING) drops
 * it. */
static void h3qx_push(qxconn* c, h3qx_req* r, wired_obuf* out) {
  r->used = qxconn_writable(c, r->sid) &&
            !qxconn_send(c, r->sid, wired_span_of(r->buf, r->n), 1, out);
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
  r->resp = 1;
  h3qx_push(c, r, out);
}

static void h3qx_retry(qxconn* c, h3qx_req* r, wired_obuf* out) {
  if (r->used && r->resp) {
    h3qx_push(c, r, out);
  }
}

void h3qx_tick(h3qx* h, qxconn* c, wired_obuf* out) {
  for (usz i = 0; i < H3QX_REQS; i++) {
    h3qx_retry(c, &h->reqs[i], out);
  }
}
