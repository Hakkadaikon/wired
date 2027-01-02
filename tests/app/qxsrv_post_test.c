#include "app/http1/h1/h1post.h"
#include "app/qxsrv_fixture.h"
#include "common/bytes/text/text.h"

/* HTTP/1.1 POST on the TCP side (RFC 9112): a tlsc client offering
 * http/1.1 posts to qmux_post_path. Every request goes through real TLS
 * records over loopback TCP. */

#define QXPST_T0 1000
#define QXPST_RL "POST /rtc?room=1 HTTP/1.1\r\nHost: a.example\r\n"
#define QXPST_ORIGIN "Origin: https://b.example\r\n"
#define QXPST_ECHO "Access-Control-Allow-Origin: https://b.example\r\n"

static const u8 qxpst_h11[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};

/* What the client read and what the callbacks saw. */
static struct {
  u8     rsp[QXSRV_POST_OUT + 1024];
  usz    rsp_n;
  int    calls;
  u8     body[H1POST_BODY_MAX];
  usz    body_n;
  u8     target[64];
  usz    target_n;
  u8     origin[64];
  usz    origin_n;
  u8     addr[16];
  u16    answer; /* the status on_post returns */
  usz    fill;   /* answer bytes, 0 for "v=0" */
  int    origin_ok;
  int    origin_calls;
  qxsrv* q;
} qxpst;

static u8 qxpst_big[H1POST_BODY_MAX + 4096];

static void qxpst_app(wired_span a) {
  usz n = (usz)u64_min(a.n, sizeof qxpst.rsp - qxpst.rsp_n);
  bytes_memcpy(qxpst.rsp + qxpst.rsp_n, a.p, n);
  qxpst.rsp_n += n;
}

static usz qxpst_keep(u8* b, usz cap, wired_span s) {
  usz n = (usz)u64_min(s.n, cap);
  bytes_memcpy(b, s.p, n);
  return n;
}

static u16 qxpst_post(
    void* ctx, const wired_post_req* rq, wired_obuf* out, const char** ctype) {
  CHECK(ctx == &qxpst);
  qxpst.calls++;
  qxpst.body_n   = qxpst_keep(qxpst.body, sizeof qxpst.body, rq->body);
  qxpst.target_n = qxpst_keep(qxpst.target, sizeof qxpst.target, rq->target);
  qxpst.origin_n = qxpst_keep(qxpst.origin, sizeof qxpst.origin, rq->origin);
  bytes_memcpy(qxpst.addr, rq->addr, sizeof qxpst.addr);
  *ctype = "application/sdp";
  if (qxpst.fill) {
    CHECK(out->cap == qxpst.fill);
    bytes_memset(out->p, 'x', qxpst.fill);
    out->len = qxpst.fill;
  } else {
    wired_obuf_put(out, wired_span_cstr("v=0"));
  }
  return qxpst.answer;
}

static int qxpst_origin(void* ctx, wired_span origin, wired_span auth) {
  (void)ctx, (void)origin, (void)auth;
  qxpst.origin_calls++;
  return qxpst.origin_ok;
}

static void qxpst_end(void) {
  qxsrvt_end();
  qxsrvt_opt.on_post = 0;
}

/* A TCP side with POST on /rtc; WebSocket on /moq only when ws. */
static qxsrv* qxpst_up(int ws) {
  qxsrvt_start(0);
  qxsrvt_stop();
  bytes_memset(&qxpst, 0, sizeof qxpst);
  qxpst.answer               = 200;
  qxpst.origin_ok            = 1;
  qxsrvt_opt.qmux_ws_path    = ws ? "/moq" : 0;
  qxsrvt_opt.qmux_post_path  = "/rtc";
  qxsrvt_opt.on_post         = qxpst_post;
  qxsrvt_opt.on_post_ctx     = &qxpst;
  qxsrvt_cfg.wt_origin_check = qxpst_origin;
  g_srvrun_env.qx            = qxsrv_start(&qxsrvt_cfg, &qxsrvt_opt);
  qxpst.q                    = g_srvrun_env.qx;
  return g_srvrun_env.qx;
}

static int qxpst_tls_open(void) { return qxsrvt_cl.tls.state == TLSC_OPEN; }

/* A client with TLS open over http/1.1. */
static int qxpst_new(qxsrv* q, u64 now) {
  qxsrvt_q           = q;
  qxsrvt_cl_alpn     = wired_span_of(qxpst_h11, sizeof qxpst_h11);
  int ok             = qxsrvt_cl_new(q, now, 1);
  qxsrvt_cl_alpn     = (wired_span){0, 0};
  qxsrvt_cl.app_hook = qxpst_app;
  return ok && qxsrvt_until(q, now, TLSC_RX_CAP, qxpst_tls_open);
}

static void qxpst_send(const char* s) { qxsrvt_cl_seal(wired_span_cstr(s)); }

/* Server closed: our close_notify arrived and the slot is free again. */
static int qxpst_done(void) { return qxsrvt_cl.tlsclosed_at && qxsrvt_cl.eof; }

static int qxpst_wait(u64 now) {
  return qxsrvt_until(qxpst.q, now, TLSC_RX_CAP, qxpst_done);
}

/* One whole exchange; 1 when the server closed cleanly. */
static int qxpst_ask(const char* req) {
  if (!qxpst_new(qxpst.q, QXPST_T0)) {
    return 0;
  }
  qxpst_send(req);
  return qxpst_wait(QXPST_T0);
}

static int qxpst_has(const char* lit) {
  wired_span l = wired_span_cstr(lit);
  int        r = 0;
  for (usz i = 0; i + l.n <= qxpst.rsp_n; i++) {
    r |= bytes_span_eq(wired_span_of(qxpst.rsp + i, l.n), l);
  }
  return r;
}

/* The one response starts with status st and nothing was before it. */
static int qxpst_is(const char* st) {
  wired_span l = wired_span_cstr(st);
  return qxpst.rsp_n >= 9 + l.n &&
         bytes_span_eq(
             wired_span_of(qxpst.rsp, 9), wired_span_cstr("HTTP/1.1 ")) &&
         bytes_span_eq(wired_span_of(qxpst.rsp + 9, l.n), l);
}

static int qxpst_slot_posting(void) {
  return qxsrvt_count(qxpst.q, QXSRV_POST) == 1;
}

static int qxpst_slot_draining(void) {
  return qxsrvt_count(qxpst.q, QXSRV_DRAIN) == 1;
}

/* Steps until pred holds, the client reading rd bytes a round. */
static int qxpst_until(u64 now, usz rd, qxsrvt_pred pred) {
  return qxsrvt_until(qxpst.q, now, rd, pred);
}

static int qxpst_head_2(void) { return qxpst.q->conns[0].head_n == 2; }
static int qxpst_head_50(void) { return qxpst.q->conns[0].head_n > 40; }
static int qxpst_body_4(void) { return qxpst.q->conns[0].post_n == 4; }
static int qxpst_body_5(void) { return qxpst.q->conns[0].post_n == 5; }

static void test_qxsrv_post_answers_and_closes(void) {
  CHECK(qxpst_up(1) != 0);
  CHECK(qxpst_ask(QXPST_RL QXPST_ORIGIN "Content-Length: 5\r\n\r\nhello"));
  CHECK(qxpst.calls == 1 && qxpst.origin_calls == 1);
  CHECK(bytes_span_eq(
      wired_span_of(qxpst.body, qxpst.body_n), wired_span_cstr("hello")));
  CHECK(bytes_span_eq(
      wired_span_of(qxpst.target, qxpst.target_n),
      wired_span_cstr("/rtc?room=1")));
  CHECK(bytes_span_eq(
      wired_span_of(qxpst.origin, qxpst.origin_n),
      wired_span_cstr("https://b.example")));
  CHECK(bytes_span_eq(
      wired_span_of(qxpst.rsp, qxpst.rsp_n),
      wired_span_cstr(
          "HTTP/1.1 200 \r\nConnection: close\r\nContent-Length: 3\r\n"
          "Content-Type: application/sdp\r\n" QXPST_ECHO
          "Vary: Origin\r\n\r\nv=0")));
  /* close_notify before the FIN (RFC 9846 6.1) */
  CHECK(qxsrvt_cl.tlsclosed_at < qxsrvt_cl.eof_at);
  qxpst_end();
}

/* The body in the head's record, in later records, and around the head
 * buffer's end. */
static void test_qxsrv_post_body_split(void) {
  static char h[WSHS_HEAD_MAX];
  CHECK(qxpst_up(1) != 0);
  CHECK(qxpst_new(qxpst.q, QXPST_T0));
  qxpst_send("PO");
  CHECK(qxpst_until(QXPST_T0, TLSC_RX_CAP, qxpst_head_2));
  qxpst_send("ST /rtc HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n\r");
  CHECK(qxpst_until(QXPST_T0, TLSC_RX_CAP, qxpst_head_50));
  qxpst_send("\nab");
  CHECK(qxpst_until(QXPST_T0, TLSC_RX_CAP, qxpst_slot_posting));
  qxpst_send("cde");
  CHECK(qxpst_until(QXPST_T0, TLSC_RX_CAP, qxpst_body_5));
  CHECK(qxpst.calls == 0 && qxpst_slot_posting());
  qxpst_send("f");
  CHECK(qxpst_wait(QXPST_T0) && qxpst.calls == 1);
  CHECK(bytes_span_eq(
      wired_span_of(qxpst.body, qxpst.body_n), wired_span_cstr("abcdef")));
  CHECK(qxpst_is("200"));
  qxpst_end();
  /* the largest body, sent with the head: part of it lands in the head
   * buffer, the rest of that record goes straight to the body */
  CHECK(qxpst_up(1) != 0);
  CHECK(qxpst_new(qxpst.q, QXPST_T0));
  {
    usz n = wired_snprintf(
        h, sizeof h, QXPST_RL "Content-Length: %u\r\n\r\n",
        (u32)H1POST_BODY_MAX);
    bytes_memcpy(qxpst_big, h, n);
    for (usz i = 0; i < H1POST_BODY_MAX; i++) {
      qxpst_big[n + i] = (u8)(i * 31 + (i >> 8));
    }
    qxsrvt_cl_seal(wired_span_of(qxpst_big, n + H1POST_BODY_MAX));
    CHECK(qxpst_wait(QXPST_T0) && qxpst.calls == 1);
    CHECK(qxpst.body_n == H1POST_BODY_MAX);
    CHECK(bytes_span_eq(
        wired_span_of(qxpst.body, H1POST_BODY_MAX),
        wired_span_of(qxpst_big + n, H1POST_BODY_MAX)));
  }
  qxpst_end();
}

/* The handler learns the client's address, as the socket names it. */
static void test_qxsrv_post_peer_addr(void) {
  static const u8 lo[16] = {[10] = 0xff, 0xff, 127, 0, 0, 1};
  CHECK(qxpst_up(1) != 0);
  CHECK(qxpst_ask(QXPST_RL "Content-Length: 1\r\n\r\nx"));
  CHECK(bytes_span_eq(wired_span_of(qxpst.addr, 16), wired_span_of(lo, 16)));
  qxpst_end();
}

/* RFC 9112 9.3: bytes behind the body are not a second request. */
static void test_qxsrv_post_no_second_request(void) {
  CHECK(qxpst_up(1) != 0);
  CHECK(qxpst_ask(
      QXPST_RL "Content-Length: 2\r\n\r\nab" QXPST_RL
               "Content-Length: 2\r\n\r\ncd"));
  CHECK(qxpst.calls == 1 && qxpst.body_n == 2);
  CHECK(qxpst_has("200") && !qxpst_has("v=0HTTP"));
  qxpst_end();
}

/* One request, one error status, no handler call. */
static void qxpst_refused(const char* req, const char* st, int echo) {
  CHECK(qxpst_up(1) != 0);
  CHECK(qxpst_ask(req));
  CHECK(qxpst_is(st) && qxpst.calls == 0);
  CHECK(qxpst_has(QXPST_ECHO) == echo);
  CHECK(qxpst_has("Connection: close\r\n"));
  qxpst_end();
}

static void test_qxsrv_post_refusals(void) {
  qxpst_refused(QXPST_RL QXPST_ORIGIN "\r\n", "411", 0);
  qxpst_refused(
      QXPST_RL QXPST_ORIGIN "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
      "411", 0);
  qxpst_refused(
      QXPST_RL QXPST_ORIGIN
      "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello",
      "400", 0);
  qxpst_refused(
      QXPST_RL "Content-Length: 5\r\nContent-Length: 5\r\n\r\nhello", "400", 0);
  qxpst_refused(
      "POST /moq HTTP/1.1\r\nHost: a\r\n" QXPST_ORIGIN
      "Content-Length: 1\r\n\r\nx",
      "404", 0);
  /* past the Origin check: the page may read why (413) */
  qxpst_refused(
      QXPST_RL QXPST_ORIGIN "Content-Length: 65537\r\n\r\n", "413", 1);
}

/* The Origin is echoed only after wt_origin_check accepted it. */
static void test_qxsrv_post_origin(void) {
  CHECK(qxpst_up(1) != 0);
  qxpst.origin_ok = 0;
  CHECK(qxpst_ask(QXPST_RL QXPST_ORIGIN "Content-Length: 1\r\n\r\nx"));
  CHECK(qxpst_is("403") && !qxpst_has("Access-Control") && qxpst.calls == 0);
  qxpst_end();
  /* "null" does not normalize: refused without asking */
  CHECK(qxpst_up(1) != 0);
  CHECK(qxpst_ask(QXPST_RL "Origin: null\r\nContent-Length: 1\r\n\r\nx"));
  CHECK(qxpst_is("403") && qxpst.origin_calls == 0);
  qxpst_end();
  /* no check registered: served, never echoed */
  CHECK(qxpst_up(1) != 0);
  qxsrvt_cfg.wt_origin_check = 0;
  CHECK(qxpst_ask(QXPST_RL QXPST_ORIGIN "Content-Length: 1\r\n\r\nx"));
  CHECK(qxpst_is("200") && !qxpst_has("Access-Control") && qxpst.calls == 1);
  qxpst_end();
  /* no Origin (not a browser): the check decides, nothing to echo */
  CHECK(qxpst_up(1) != 0);
  CHECK(qxpst_ask(QXPST_RL "Content-Length: 1\r\n\r\nx"));
  CHECK(qxpst_is("200") && !qxpst_has("Access-Control"));
  CHECK(qxpst.origin_calls == 1);
  qxpst_end();
}

/* A client that stops in its body: 408 at the deadline, not before. */
static void test_qxsrv_post_slow_body_408(void) {
  u64 end = QXPST_T0 + H1POST_BODY_TIMEOUT_MS;
  CHECK(qxpst_up(1) != 0);
  CHECK(qxpst_new(qxpst.q, QXPST_T0));
  qxpst_send(QXPST_RL QXPST_ORIGIN "Content-Length: 5\r\n\r\nhel");
  CHECK(qxpst_until(QXPST_T0, TLSC_RX_CAP, qxpst_slot_posting));
  CHECK(qxsrv_next_deadline_ms(qxpst.q) == end);
  /* a trickled byte does not move the deadline */
  qxpst_send("l");
  CHECK(qxpst_until(end - 1, TLSC_RX_CAP, qxpst_body_4));
  CHECK(qxpst.rsp_n == 0 && qxpst_slot_posting());
  CHECK(qxpst_wait(end));
  CHECK(qxpst_is("408") && qxpst_has(QXPST_ECHO) && qxpst.calls == 0);
  CHECK(qxsrvt_count(qxpst.q, QXSRV_POST) == 0);
  qxpst_end();
}

/* The first client while a second one uses qxsrvt_cl; put back at the same
 * address, so the views inside stay right. */
static qxsrvt_client qxpst_first;

static int qxpst_stage_clean(const qxsrv_conn* c) {
  u8 acc = 0;
  for (usz i = 0; i < sizeof c->stage; i++) {
    acc |= c->stage[i];
  }
  return acc == 0;
}

static void qxpst_hang_up(void) {
  tcpc_close(qxsrvt_cl.fd);
  qxsrvt_cl.fd = -1;
}

static int qxpst_free_0(void) { return qxpst.q->conns[0].phase == QXSRV_FREE; }
static int qxpst_free_1(void) { return qxpst.q->conns[1].phase == QXSRV_FREE; }

/* A client that stalls in its body blocks nobody: a second POST is answered
 * meanwhile, and the first then completes with its own body. Each body stays
 * in its slot, wiped for the next connection. */
static void test_qxsrv_post_two_at_once(void) {
  qxsrv* q = qxpst_up(1);
  CHECK(q != 0);
  CHECK(qxpst_new(q, QXPST_T0));
  qxpst_send(QXPST_RL "Content-Length: 8\r\n\r\nAAAA");
  CHECK(qxpst_until(QXPST_T0, TLSC_RX_CAP, qxpst_slot_posting));
  qxpst_first = qxsrvt_cl;
  CHECK(qxpst_ask(QXPST_RL "Content-Length: 6\r\n\r\nbbbbbb"));
  CHECK(qxpst_is("200") && qxpst.calls == 1);
  CHECK(bytes_span_eq(
      wired_span_of(qxpst.body, qxpst.body_n), wired_span_cstr("bbbbbb")));
  qxpst_hang_up();
  CHECK(qxpst_until(QXPST_T0, 0, qxpst_free_1));
  CHECK(qxpst_stage_clean(&q->conns[1]));
  CHECK(qxpst_slot_posting() && q->conns[0].post_n == 4);
  qxsrvt_cl   = qxpst_first;
  qxpst.rsp_n = 0;
  qxpst_send("CCCC");
  CHECK(qxpst_wait(QXPST_T0));
  CHECK(qxpst_is("200") && qxpst.calls == 2);
  CHECK(bytes_span_eq(
      wired_span_of(qxpst.body, qxpst.body_n), wired_span_cstr("AAAACCCC")));
  qxpst_hang_up();
  CHECK(qxpst_until(QXPST_T0, 0, qxpst_free_0));
  CHECK(qxpst_stage_clean(&q->conns[0]));
  qxpst_end();
}

static int qxpst_got_100(void) { return qxpst.rsp_n >= 25; }

/* RFC 9110 10.1.1: 100 once the head passed the checks, not before a
 * refusal. */
static void test_qxsrv_post_expect_continue(void) {
  CHECK(qxpst_up(1) != 0);
  CHECK(qxpst_new(qxpst.q, QXPST_T0));
  qxpst_send(QXPST_RL "Expect: 100-continue\r\nContent-Length: 2\r\n\r\n");
  CHECK(qxpst_until(QXPST_T0, TLSC_RX_CAP, qxpst_got_100));
  CHECK(bytes_span_eq(
      wired_span_of(qxpst.rsp, qxpst.rsp_n),
      wired_span_cstr("HTTP/1.1 100 Continue\r\n\r\n")));
  qxpst.rsp_n = 0;
  qxpst_send("ab");
  CHECK(qxpst_wait(QXPST_T0) && qxpst_is("200") && qxpst.body_n == 2);
  qxpst_end();
  qxpst_refused(
      QXPST_RL QXPST_ORIGIN
      "Expect: 100-continue\r\nContent-Length: 99999\r\n\r\n",
      "413", 1);
}

/* The handler's statuses, the whole answer buffer, and a wrong status. */
static void test_qxsrv_post_handler_answers(void) {
  CHECK(qxpst_up(1) != 0);
  qxpst.answer = 429;
  CHECK(qxpst_ask(QXPST_RL "Content-Length: 0\r\n\r\n"));
  CHECK(qxpst_is("429") && qxpst_has("\r\n\r\nv=0") && qxpst.body_n == 0);
  qxpst_end();
  CHECK(qxpst_up(1) != 0);
  qxpst.answer = 302;
  CHECK(qxpst_ask(QXPST_RL "Content-Length: 0\r\n\r\n"));
  CHECK(qxpst_is("500") && !qxpst_has("v=0"));
  qxpst_end();
  CHECK(qxpst_up(1) != 0);
  qxpst.fill = QXSRV_POST_OUT;
  CHECK(qxpst_ask(QXPST_RL "Content-Length: 0\r\n\r\n"));
  CHECK(qxpst_has("Content-Length: 16384\r\n"));
  CHECK(qxpst.rsp_n > QXSRV_POST_OUT && qxpst.rsp[qxpst.rsp_n - 1] == 'x');
  CHECK(qxpst.rsp[qxpst.rsp_n - QXSRV_POST_OUT] == 'x');
  CHECK(qxpst.rsp[qxpst.rsp_n - QXSRV_POST_OUT - 1] == '\n');
  qxpst_end();
}

/* RFC 9110 15: the handler answers with 200, or an error of 400 to 599. */
static void test_qxsrv_post_handler_status_limits(void) {
  static const struct {
    u16         st;
    const char* want;
  } t[] = {{199, "500"}, {200, "200"}, {201, "500"}, {399, "500"},
           {400, "400"}, {599, "599"}, {600, "500"}};
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    CHECK(qxpst_up(1) != 0);
    qxpst.answer = t[i].st;
    CHECK(qxpst_ask(QXPST_RL "Content-Length: 0\r\n\r\n"));
    CHECK(qxpst.calls == 1 && qxpst_is(t[i].want));
    CHECK(qxpst_has("v=0") == !wired_cstr_eq(t[i].want, "500"));
    qxpst_end();
  }
}

/* A refused client still sending a body: the slot reads and drops it, so
 * no reset discards the answer (RFC 9112 9.6); the drain is bounded. */
static void test_qxsrv_post_413_lingers(void) {
  CHECK(qxpst_up(1) != 0);
  CHECK(qxpst_new(qxpst.q, QXPST_T0));
  qxpst_send(QXPST_RL QXPST_ORIGIN "Content-Length: 69632\r\n\r\n");
  qxsrvt_cl_seal(wired_span_of(qxpst_big, sizeof qxpst_big));
  CHECK(qxpst_until(QXPST_T0, 0, qxpst_slot_draining));
  CHECK(qxpst_wait(QXPST_T0));
  CHECK(qxpst_is("413"));
  qxpst_end();
  /* a client that never closes */
  CHECK(qxpst_up(1) != 0);
  CHECK(qxpst_new(qxpst.q, QXPST_T0));
  qxpst_send(QXPST_RL "Content-Length: 1\r\n\r\nx");
  CHECK(qxpst_until(QXPST_T0, 0, qxpst_slot_draining));
  qxsrvt_rounds(qxpst.q, QXPST_T0 + QXSRV_DRAIN_MS, 0, 2);
  CHECK(qxsrvt_count(qxpst.q, QXSRV_FREE) == QXSRV_MAX_CONNS);
  qxpst_end();
}

/* SIGTERM drops a POST still reading its body. */
static void test_qxsrv_post_shutdown(void) {
  CHECK(qxpst_up(1) != 0);
  CHECK(qxpst_new(qxpst.q, QXPST_T0));
  qxpst_send(QXPST_RL "Content-Length: 5\r\n\r\nhe");
  CHECK(qxpst_until(QXPST_T0, TLSC_RX_CAP, qxpst_slot_posting));
  qxsrv_shutdown(qxpst.q, QXPST_T0);
  CHECK(qxsrv_drained(qxpst.q) && qxpst.calls == 0);
  qxpst_end();
}

static int qxpst_alpns_are(const qxsrv* q, const char* want) {
  return bytes_span_eq(wired_span_cstr(q->tls.alpns), wired_span_cstr(want));
}

/* POST without WebSocket: http/1.1 is served, an upgrade is a 404. */
static void test_qxsrv_post_without_ws(void) {
  CHECK(qxpst_up(0) != 0);
  CHECK(qxpst_alpns_are(qxpst.q, "moqt-22qx http/1.1"));
  CHECK(qxpst_ask(QXPST_RL "Content-Length: 1\r\n\r\nx"));
  CHECK(qxpst_is("200") && qxpst.calls == 1);
  tcpc_close(qxsrvt_cl.fd);
  qxpst.rsp_n = 0;
  CHECK(qxpst_ask(
      "GET /moq HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n"
      "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")); /* gitleaks:allow
                                                                */
  CHECK(qxpst_is("404"));
  qxpst_end();
}

/* A path without a handler serves no POST: the WebSocket reader answers as
 * before, and without WebSocket http/1.1 is not even offered. */
static void test_qxsrv_post_off(void) {
  CHECK(qxpst_up(1) != 0);
  qxsrvt_stop();
  qxsrvt_opt.on_post = 0;
  qxpst.q = g_srvrun_env.qx = qxsrv_start(&qxsrvt_cfg, &qxsrvt_opt);
  CHECK(qxpst.q != 0 && qxpst.q->post_path == 0);
  CHECK(qxpst_ask(QXPST_RL "Content-Length: 1\r\n\r\nx"));
  CHECK(bytes_span_eq(
      wired_span_of(qxpst.rsp, qxpst.rsp_n),
      wired_span_cstr(
          "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n"
          "Content-Length: 0\r\n\r\n")));
  qxsrvt_stop();
  qxsrvt_opt.qmux_ws_path = 0;
  qxpst.q = g_srvrun_env.qx = qxsrv_start(&qxsrvt_cfg, &qxsrvt_opt);
  CHECK(qxpst.q && qxpst_alpns_are(qxpst.q, "moqt-22qx"));
  CHECK(qxpst.q && qxpst.q->tls.alpn_absent == 0);
  qxpst_end();
}

void test_qxsrv_post(void) {
  test_qxsrv_post_answers_and_closes();
  test_qxsrv_post_body_split();
  test_qxsrv_post_peer_addr();
  test_qxsrv_post_no_second_request();
  test_qxsrv_post_refusals();
  test_qxsrv_post_origin();
  test_qxsrv_post_slow_body_408();
  test_qxsrv_post_two_at_once();
  test_qxsrv_post_expect_continue();
  test_qxsrv_post_handler_answers();
  test_qxsrv_post_handler_status_limits();
  test_qxsrv_post_413_lingers();
  test_qxsrv_post_shutdown();
  test_qxsrv_post_without_ws();
  test_qxsrv_post_off();
}
