#include "app/http3/server/qxsrv/qxsrv_impl.h"

/* One HTTP/1.1 POST on the TCP side (RFC 9112): an http/1.1 connection
 * whose request names opt->qmux_post_path. The path, the Origin and the
 * size are checked before the body is read into the slot; the handler's
 * answer goes out with Connection: close, then close_notify, SHUT_WR and
 * the bounded drain, so a client still sending its body can read a refusal
 * (RFC 9112 9.6). Nothing behind the body is read as a request. */

/* The slot's stage holds both: the body, then the handler's answer. Only
 * qxsrv_send on a slot in phase QMUX writes it otherwise, a slot that took a
 * POST goes to DRAIN and never to QMUX, and qxsrv_drop wipes it. */
static u8* qxsrv_post_body(qxsrv_conn* c) { return c->stage; }
static u8* qxsrv_post_out(qxsrv_conn* c) { return c->stage + H1POST_BODY_MAX; }
_Static_assert(
    H1POST_BODY_MAX + QXSRV_POST_OUT <= QXSRV_OP_MAX,
    "a POST outgrows the stage");

static const char qxsrv_post_m[] = "POST ";

int qxsrv_post_is(const qxsrv* q, const qxsrv_conn* c) {
  usz n = sizeof qxsrv_post_m - 1;
  return q->post_path && c->head_n >= n &&
         bytes_span_eq(
             wired_span_of(c->head, n),
             wired_span_of((const u8*)qxsrv_post_m, n));
}

/* The Origin goes back only once wt_origin_check accepted it, so with no
 * check registered no other site's page reads an answer. */
static wired_span qxsrv_post_allow(const qxsrv_conn* c) {
  wired_span o = c->post.rq.origin;
  o.n *= (usz)c->post_cors;
  return o;
}

static usz qxsrv_post_put(
    qxsrv_conn* c, u16 status, const char* ctype, usz body_n) {
  u8         b[H1POST_ANSWER_MAX + WSHS_HEAD_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  h1post_put(&o, status, ctype, qxsrv_post_allow(c), body_n);
  qxsrv_seal(c, &o);
  return o.len;
}

/* The answer, then the drain until the client's close_notify or EOF. */
static void qxsrv_post_answer(
    qxsrv_conn* c, u16 status, const char* ctype, const wired_obuf* body) {
  if (qxsrv_post_put(c, status, ctype, body->len)) {
    qxsrv_seal(c, body);
  }
  c->phase       = QXSRV_DRAIN;
  c->deadline_ms = c->now_ms + QXSRV_DRAIN_MS;
}

static void qxsrv_post_refuse(qxsrv_conn* c, u16 status) {
  wired_obuf none = obuf_of(qxsrv_post_out(c), 0);
  qxsrv_post_answer(c, status, 0, &none);
}

void qxsrv_post_reap(qxsrv* q, qxsrv_conn* c) {
  (void)q;
  if (c->now_ms >= c->deadline_ms) {
    qxsrv_post_refuse(c, 408);
  }
}

static int qxsrv_post_status_ok(u16 st) {
  return st == 200 || (st >= 400 && st < 600);
}

/* The whole body is there. */
static void qxsrv_post_run(qxsrv* q, qxsrv_conn* c) {
  wired_obuf  out   = obuf_of(qxsrv_post_out(c), QXSRV_POST_OUT);
  const char* ctype = 0;
  u16         st;
  c->post.rq.body = wired_span_of(qxsrv_post_body(c), c->post.len);
  bytes_memcpy(c->post.rq.addr, c->peer.addr, sizeof c->post.rq.addr);
  st = q->on_post(q->on_post_ctx, &c->post.rq, &out, &ctype);
  if (!qxsrv_post_status_ok(st)) {
    qxsrv_post_refuse(c, 500);
    return;
  }
  qxsrv_post_answer(c, st, ctype, &out);
}

/* Bytes past Content-Length are dropped. */
static void qxsrv_post_take(qxsrv_conn* c, wired_span d) {
  usz k = (usz)u64_min(d.n, c->post.len - c->post_n);
  bytes_memcpy(qxsrv_post_body(c) + c->post_n, d.p, k);
  c->post_n += k;
}

void qxsrv_post_app(qxsrv* q, qxsrv_conn* c, wired_span app) {
  qxsrv_post_take(c, app);
  if (c->post_n == c->post.len) {
    qxsrv_post_run(q, c);
  }
}

static int qxsrv_post_origin(const qxsrv* q, qxsrv_conn* c) {
  int ok       = qxsrv_origin_ok(q, c->post.rq.origin, c->post.rq.host);
  c->post_cors = ok && q->cfg->wt_origin_check != 0;
  return ok;
}

static u16 qxsrv_post_size(const qxsrv_conn* c) {
  return c->post.len > H1POST_BODY_MAX ? 413 : H1POST_OK;
}

static u16 qxsrv_post_check(const qxsrv* q, qxsrv_conn* c) {
  if (!qxsrv_path_is(q->post_path, c->post.rq.target)) {
    return 404;
  }
  if (!qxsrv_post_origin(q, c)) {
    return 403;
  }
  return qxsrv_post_size(c);
}

/* RFC 9110 10.1.1: a client that asked first waits for this. */
static void qxsrv_post_continue(qxsrv_conn* c) {
  static u8  line[] = "HTTP/1.1 100 Continue\r\n\r\n";
  wired_obuf o      = {line, sizeof line - 1, sizeof line - 1};
  if (c->phase == QXSRV_POST && c->post.expect) {
    qxsrv_seal(c, &o);
  }
}

/* The body bytes that came with the head are at its tail and in rest. */
static void qxsrv_post_begin(qxsrv* q, qxsrv_conn* c, wired_span rest) {
  c->phase       = QXSRV_POST;
  c->deadline_ms = c->now_ms + H1POST_BODY_TIMEOUT_MS;
  qxsrv_post_take(
      c, wired_span_of(c->head + c->post.head_n, c->head_n - c->post.head_n));
  qxsrv_post_app(q, c, rest);
  qxsrv_post_continue(c);
}

static void qxsrv_post_decide(
    qxsrv* q, qxsrv_conn* c, u16 st, wired_span rest) {
  if (st == H1POST_OK) {
    st = qxsrv_post_check(q, c);
  }
  if (st == H1POST_OK) {
    qxsrv_post_begin(q, c, rest);
    return;
  }
  qxsrv_post_refuse(c, st);
}

void qxsrv_post_head(qxsrv* q, qxsrv_conn* c, wired_span rest) {
  u16 st =
      h1post_head(wired_span_of(c->head, c->head_n), &c->head_scan, &c->post);
  if (st != H1POST_MORE) {
    qxsrv_post_decide(q, c, st, rest);
  }
}
