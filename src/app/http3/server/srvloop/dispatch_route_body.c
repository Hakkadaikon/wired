#include "app/http3/server/srvloop/dispatch_impl.h"
#include "app/http3/server/srvloop/srvloop_impl.h"

static int route_body_overflowed(const wired_srvloop_stream_slot* slot);
static u16 route_too_large_status(const wired_srvloop_stream_slot* slot);
static int route_window_stuck(const wired_srvloop_stream_slot* slot);
static int route_body_decode(
    const wired_srvloop_dispatch_ctx* ctx,
    wired_srvloop_stream_slot*        slot,
    usz                               n);
static int route_body_unsendable(
    const wired_srvloop* l, const wired_srvloop_stream_slot* s);
static int route_is_over(const wired_srvloop_dispatch_ctx* ctx, int i);

/* The leading HEADERS frame is whole in req_buf and its section was not
 * already found too large (an on_body request's decode, route_body_start,
 * leaves 431 in slot->req): only the body overflowed. */
static int route_body_overflowed(const wired_srvloop_stream_slot* slot) {
  h3_frame f = {0};
  usz      n = h3_frame_get(wired_span_of(slot->req_buf, slot->req_len), &f);
  return n && f.type == H3_FRAME_HEADERS && slot->req.too_large_status != 431;
}

/* RFC 6585 5 / RFC 9110 15.5.14 / 15.5.20: 431 when the leading HEADERS
 * frame itself does not fit req_buf or its section is past this server's
 * limit, 413 when only the body overflowed. The one place a streaming-body
 * consumer would accept the overflow instead. */
static u16 route_too_large_status(const wired_srvloop_stream_slot* slot) {
  return route_body_overflowed(slot) ? 413 : 431;
}

/* RFC 9000 4.1: a window full of contiguous bytes with no FIN -- a client
 * that honors the request-stream credit can send no more, so the request
 * can never complete in it. ponytail: a request of exactly one window whose
 * FIN comes in a later, separate empty frame is answered here too. */
static int route_window_stuck(const wired_srvloop_stream_slot* slot) {
  return bodywin_frontier(&slot->body) == BODYWIN_CAP && !slot->req_fin;
}

/* 1 if slot i overflowed req_buf before its request was answered, on an h3
 * connection (an hq-interop request line has no status to answer with). */
static int route_is_over(const wired_srvloop_dispatch_ctx* ctx, int i) {
  const wired_srvloop_stream_slot* slot = &ctx->l->streams[i];
  return route_window_stuck(slot) && !slot->req_done &&
         ctx->s->sdrv.alpn != SALPN_HQ;
}

/* An overflowed request is answered as soon as the overflow lands, not at
 * FIN: a client stalled on stream flow control might never send one. The
 * request is handed up empty except for too_large_status. Returns 1 if
 * slot i was handled this way. */
int srvloop_route_complete_over(const wired_srvloop_dispatch_ctx* ctx, int i) {
  wired_srvloop_stream_slot* slot = &ctx->l->streams[i];
  u16                        status;
  if (!route_is_over(ctx, i)) {
    return 0;
  }
  slot->req_done             = 1;
  status                     = route_too_large_status(slot);
  slot->req                  = (wired_h3reqdrive_req){0};
  slot->req.too_large_status = status;
  srvloop_qdec_cancel_slot(ctx->l, i); /* RFC 9204 2.2.2.2: reading abandoned */
  srvloop_route_note_done(ctx->l, i);
  return 1;
}

/* ---- Streaming request body (wired_srvloop_on_body) ---- */

/* The app streams request bodies, and this is an h3 connection (an
 * hq-interop request line has no body framing). */
int srvloop_route_body_on(const wired_srvloop_dispatch_ctx* ctx) {
  return ctx->l->on_body && ctx->s->sdrv.alpn != SALPN_HQ;
}

/* Bytes up to the end of the leading HEADERS frame (past any GREASE ahead of
 * it, RFC 9114 7.2.8) whole inside slot's contiguous window prefix, 0 when
 * there is none yet -- or the slot was already answered on the buffered
 * path. */
usz srvloop_route_body_head_len(const wired_srvloop_stream_slot* slot) {
  if (slot->req_done) {
    return 0;
  }
  return wired_h3reqdrive_headers_end(wired_span_of(
      slot->req_buf, bodywin_clip(&slot->body, bodywin_frontier(&slot->body))));
}

/* RFC 9114 4.1: decode slot's leading n-byte HEADERS frame alone into
 * slot->req. Its values view only into req_scratch, which the window never
 * touches: the n bytes end at the HEADERS frame, so no body view points
 * into req_buf when the body later slides through it. 1 for a decoded
 * non-CONNECT request. */
static int route_body_decode(
    const wired_srvloop_dispatch_ctx* ctx,
    wired_srvloop_stream_slot*        slot,
    usz                               n) {
  wired_h3reqdrive_h3_in rin = {
      wired_span_of(slot->req_buf, n), 0,
      wired_mspan_of(slot->req_scratch, sizeof slot->req_scratch), 0};
  return wired_h3srv_on_request_raw(ctx->h3, &rin, &slot->req) &&
         !srvloop_req_method_is_connect(&slot->req);
}

/* Start streaming slot's body once its HEADERS frame is whole: decode it
 * and slide it out of the window. 0 leaves the slot on the buffered path
 * (no whole HEADERS yet, undecodable, or a CONNECT). */
int srvloop_route_body_start(
    const wired_srvloop_dispatch_ctx* ctx, wired_srvloop_stream_slot* slot) {
  usz n = srvloop_route_body_head_len(slot);
  if (!n || !route_body_decode(ctx, slot, n)) {
    return 0;
  }
  bodywin_consume(&slot->body, slot->req_buf, n);
  slot->body.on = 1;
  return 1;
}

/* s's send side already ended (an early STOP_SENDING was answered with
 * RESET_STREAM, send_done) and its HEADERS are whole, its body not yet
 * streaming. */
static int route_body_unsendable(
    const wired_srvloop* l, const wired_srvloop_stream_slot* s) {
  return wired_srvloop_closed_has(&l->send_done, s->stream_id) && !s->body.on &&
         srvloop_route_body_head_len(s);
}

/* RFC 9114 4.1.1: no response can go out on slot i (route_body_unsendable),
 * so refuse it with H3_REQUEST_REJECTED (wt_refused: STOP_SENDING, its
 * stream credit returned) BEFORE any of its body reaches on_body -- the
 * request then truly was "not processed in any way" -- and free its slot. */
int srvloop_route_body_refused(wired_srvloop* l, int i) {
  u64 id = l->streams[i].stream_id;
  if (!route_body_unsendable(l, &l->streams[i])) {
    return 0;
  }
  srvloop_qdec_cancel_slot(l, i); /* RFC 9204 2.2.2.2: reading abandoned */
  wired_srvloop_wt_refuse(l, id);
  wired_srvloop_slot_release(l, id);
  return 1;
}
