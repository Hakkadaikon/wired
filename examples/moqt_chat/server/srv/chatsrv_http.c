/* moqt_chat's plain HTTP/3 answers: POST /rtc with --webrtc, as on the TCP side
 * (srv/chatsrv_rtc.c), and a hint for everything else. */

#include "moqt_chat/server/srv/chatsrv_impl.h"

/* An Origin longer than this is no allow-list's. */
#define CHATSRV_HTTP_ORIGIN_MAX 255

static void chatsrv_http_hint(wired_http_exchange* x) {
  static const u8 chatsrv_http_body[] =
      "moqt_chat: connect via WebTransport to join the chat room. The "
      "server offers the subprotocols moqt-23 moqt-22 moqt-19 moqt-18 "
      "(draft-ietf-moq-transport-23/22/19/18); with no subprotocol "
      "negotiated the session runs draft-ietf-moq-transport-19. Each "
      "participant PUBLISHes its tracks and SUBSCRIBEs to every other "
      "participant's tracks.\n";
  x->content_type = "text/plain";
  x->body->len    = 0;
  wired_obuf_put(
      x->body, wired_span_of(chatsrv_http_body, sizeof chatsrv_http_body - 1));
}

/* POST /rtc, whatever its query. */
static int chatsrv_http_is_rtc(const wired_h3reqdrive_req* rq) {
  wired_span path = wired_h3req_path(rq);
  return wired_span_eq_cstr(
             wired_span_of(rq->method, rq->method_len), "POST") &&
         wired_span_eq_cstr(
             bytes_sub(path, 0, bytes_find(path, 0, '?')), CHATSRV_RTC_PATH);
}

/* A page of an allowed Origin may read the answer (Fetch 3.3). With no
 * allow-list nothing is echoed, as on the TCP side. */
static void chatsrv_http_cors(
    const chatsrv* v, wired_http_exchange* x, wired_span origin) {
  static u8       kept[CHATSRV_HTTP_ORIGIN_MAX]; /* read after the call */
  static const u8 name[] = "access-control-allow-origin";
  if (!v->allowed_origins || origin.n > sizeof kept) {
    return;
  }
  bytes_memcpy(kept, origin.p, origin.n);
  x->fields[0] = (wired_http_field){
      wired_span_of(name, sizeof name - 1), wired_span_of(kept, origin.n)};
  x->field_count = 1;
}

/* The body is whole: one beyond the SDK's request window (10 KiB with the
 * head) was answered 413 before this. */
static void chatsrv_http_rtc(const chatsrv* v, wired_http_exchange* x) {
  wired_post_req rq = {
      .target = wired_h3req_path(x->req),
      .origin = wired_span_of(x->req->origin, x->req->origin_len),
      .body   = wired_span_of(x->req->body, x->req->body_len)};
  bytes_memcpy(rq.addr, x->peer.addr, sizeof rq.addr);
  if (!chatsrv_origin_ok(v, rq.origin)) {
    x->status = 403;
    return;
  }
  chatsrv_http_cors(v, x, rq.origin);
  x->status = chatsrv_rtc_post(0, &rq, x->body, &x->content_type);
}

int chatsrv_on_http(void* ctx, wired_http_exchange* x) {
  if (chatsrv_rtc_on() && chatsrv_http_is_rtc(x->req)) {
    chatsrv_http_rtc(ctx, x);
  } else {
    chatsrv_http_hint(x);
  }
  return 1;
}
