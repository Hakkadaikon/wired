#include "app/http3/server/srvloop/respond_impl.h"

static const u8* build_body(
    wired_srvloop* l, u8* body, usz* body_len, const char** content_type);

/* RFC 9110 9.3: ask the registered handler to build the response body for the
 * decoded request. No handler (or it declines) -> a body-less 200. The body is
 * written into the caller's buffer; *body_len is 0 when there is none.
 * *content_type is left at its caller-supplied value (0) unless the handler
 * sets it. */
static const u8* build_body(
    wired_srvloop* l, u8* body, usz* body_len, const char** content_type) {
  wired_obuf ob         = obuf_of(body, WIRED_SRVLOOP_BODY_MAX);
  int        more       = 0;
  u64        total_size = 0;
  *body_len             = 0;
  if (l->on_request &&
      l->on_request(
          l->req_ctx, &l->req, 0, &ob, content_type, &more, &total_size)) {
    *body_len = ob.len;
    return body;
  }
  return (const u8*)0;
}

/* RFC 9114 4.1 / 4.3.2: the 200 STREAM frame for the decoded request, carrying
 * the handler-built body; an empty section when no request was decoded. */
int srvloop_response_frame(wired_srvloop* l, int got_request, wired_obuf* out) {
  u8          body[WIRED_SRVLOOP_BODY_MAX];
  usz         body_len;
  const u8*   b;
  const char* content_type = 0;
  if (!got_request) {
    out->len = 0;
    return 1;
  }
  b = build_body(l, body, &body_len, &content_type);
  {
    wired_h3srv_send_in send = {
        WIRED_SRVLOOP_RESP_STREAM,
        {200, wired_span_of(b, body_len), content_type}};
    return wired_h3srv_build_response(&l->h3, &send, out);
  }
}

/* RFC 9000 12.2 / 19.4: a short-header (1-RTT) packet carries no length and
 * must be the datagram's last packet, so the confirmation and a coalesced 200
 * cannot be two separate 1-RTT packets — they share ONE payload. SETTINGS +
 * HANDSHAKE_DONE come first (srvloop_build_settings_frame must mark SETTINGS
 * sent before the 200 may be built), then the 200 STREAM when a GET was
 * decoded; otherwise the payload is the confirmation alone. Frame order within
 * a packet does not constrain HTTP/3 stream order, so a peer routes each STREAM
 * by its id. */
int srvloop_confirm_then_maybe_200(
    const wired_srvloop_conn* c, int got_request, wired_obuf* out) {
  wired_obuf ob = obuf_of(out->p, out->cap);
  usz        a;
  if (!srvloop_confirm_payload(c, &ob)) {
    return 0;
  }
  a  = ob.len;
  ob = obuf_of(out->p + a, out->cap - a);
  if (!srvloop_response_frame(c->l, got_request, &ob)) {
    return 0;
  }
  out->len = a + ob.len;
  return 1;
}
