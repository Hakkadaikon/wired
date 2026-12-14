#include "app/http1/ws/wshs.h"

#include "common/bytes/text/text.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* RFC 6455 1.3 sample nonce and two malformed variants (test vectors, not
 * secrets). */
#define WST_KEY "dGhlIHNhbXBsZSBub25jZQ=="        /* gitleaks:allow */
#define WST_KEY_SHORT "dGhlIHNhbXBsZSBub25j"      /* gitleaks:allow */
#define WST_KEY_BADPAD "dGhlIHNhbXBsZSBub25jZR==" /* gitleaks:allow */

/* RFC 6455 4.2: the server's reading of the opening handshake, the
 * QMux subprotocol pick (draft-lcurley-qmux-websocket-01 3.1) and the
 * 101 / error responses. Heads are built from wst_lines with one line
 * replaced or dropped and one extra line appended. */

static u8 wst_buf[WSHS_HEAD_MAX + 64];

static const char* const wst_lines[] = {
    "GET /moq HTTP/1.1",
    "Host: example.com",
    "Upgrade: WebSocket",
    "Connection: keep-alive, Upgrade",
    ("Sec-WebSocket-Key: " WST_KEY),
    "Origin: https://example.com",
    "Sec-WebSocket-Protocol: qmux-02.moqt-23, qmux-02.moqt-22",
    "Sec-WebSocket-Protocol: qmux-00",
    "Sec-WebSocket-Protocol: qmux-01.moqt-22",
    "Sec-WebSocket-Version: 13",
};
#define WST_NLINES (sizeof(wst_lines) / sizeof(wst_lines[0]))

static usz wst_put(usz at, const char* s) {
  usz n = wired_cstr_len(s);
  bytes_memcpy(wst_buf + at, s, n);
  return at + n;
}

static usz wst_line(usz at, const char* s) {
  return s ? wst_put(wst_put(at, s), "\r\n") : at;
}

/* The base head with line i replaced by alt (NULL drops it; i out of
 * range keeps every line) and extra appended n times (NULL: none). */
static wired_span wst_build(usz i, const char* alt, const char* extra, usz n) {
  usz at = 0;
  for (usz k = 0; k < WST_NLINES; k++) {
    at = wst_line(at, k == i ? alt : wst_lines[k]);
  }
  for (usz k = 0; k < n; k++) {
    at = wst_line(at, extra);
  }
  at = wst_put(at, "\r\n");
  return wired_span_of(wst_buf, at);
}

/* One whole-head parse from a fresh scan hint. */
static wshs_verdict wst_parse(wired_span h, wshs_req* r) {
  usz scan = 0;
  return wshs_parse(h, &scan, r);
}

static int wst_eq(wired_span s, const char* lit) {
  return bytes_span_eq(s, wired_span_cstr(lit));
}

static wshs_verdict wst_v(usz i, const char* alt, const char* extra) {
  wshs_req r;
  return wst_parse(wst_build(i, alt, extra, 1), &r);
}

static void test_wshs_accept_rfc6455_example(void) {
  u8 out[28];
  CHECK(wshs_accept_key(wired_span_cstr("dGhlIHNhbXBsZSBub25jZQ=="), out));
  CHECK(wst_eq(wired_span_of(out, 28), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
}

static void test_wshs_parse_valid(void) {
  wshs_req r;
  CHECK(wst_parse(wst_build(WST_NLINES, 0, 0, 0), &r) == WSHS_OK);
  CHECK(wst_eq(r.target, "/moq"));
  CHECK(wst_eq(r.host, "example.com"));
  CHECK(wst_eq(r.origin, "https://example.com"));
  CHECK(wst_eq(r.key, WST_KEY));
  /* only qmux-02 offers are kept: qmux-00 / qmux-01.* never match */
  CHECK(r.nprotos == 2);
  CHECK(wst_eq(r.protos[0], "qmux-02.moqt-23"));
  CHECK(wst_eq(r.protos[1], "qmux-02.moqt-22"));
  CHECK(r.ext.n == 0);
  CHECK(wst_v(WST_NLINES, 0, "Sec-WebSocket-Extensions: a; b=1, c") == WSHS_OK);
}

static void test_wshs_need_more_until_crlfcrlf(void) {
  wshs_req   r;
  wired_span h = wst_build(WST_NLINES, 0, 0, 0);
  for (usz n = 0; n < h.n; n++) {
    CHECK(wst_parse(wired_span_of(h.p, n), &r) == WSHS_NEED_MORE);
  }
  CHECK(wst_parse(h, &r) == WSHS_OK);
}

static void test_wshs_rejects(void) {
  CHECK(wst_v(1, 0, 0) == WSHS_400);
  CHECK(wst_v(2, 0, 0) == WSHS_400);
  CHECK(wst_v(3, "Connection: keep-alive", 0) == WSHS_400);
  CHECK(wst_v(0, "POST /moq HTTP/1.1", 0) == WSHS_400);
  CHECK(wst_v(0, "GET /moq HTTP/1.0", 0) == WSHS_400);
  CHECK(wst_v(4, "Sec-WebSocket-Key: " WST_KEY_SHORT, 0) == WSHS_400);
  CHECK(wst_v(4, "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ!=", 0) == WSHS_400);
  CHECK(wst_v(WST_NLINES, 0, "Sec-WebSocket-Key: " WST_KEY) == WSHS_400);
  CHECK(wst_v(WST_NLINES, 0, "Sec-WebSocket-Version: 13") == WSHS_400);
  CHECK(wst_v(WST_NLINES, 0, "Sec-WebSocket-Extensions: ;x") == WSHS_400);
  CHECK(wst_v(WST_NLINES, 0, "Sec-WebSocket-Extensions: a; =1") == WSHS_400);
  CHECK(wst_v(WST_NLINES, 0, " folded") == WSHS_400);
  CHECK(wst_v(9, "Sec-WebSocket-Version: 8", 0) == WSHS_426);
  /* RFC 6455 4.2.1 item 1: origin-form, or an absolute http/https URI */
  CHECK(wst_v(0, "GET * HTTP/1.1", 0) == WSHS_400);
  CHECK(wst_v(0, "GET example.com:443 HTTP/1.1", 0) == WSHS_400);
  CHECK(wst_v(0, "GET ftp://example.com/moq HTTP/1.1", 0) == WSHS_400);
  CHECK(wst_v(0, "GET https://example.com HTTP/1.1", 0) == WSHS_400);
}

static void test_wshs_absolute_form_target(void) {
  wshs_req r;
  CHECK(
      wst_parse(
          wst_build(0, "GET HTTPS://example.com/moq?x=1 HTTP/1.1", 0, 0), &r) ==
      WSHS_OK);
  CHECK(wst_eq(r.target, "/moq?x=1"));
}

/* RFC 9110 5.1: field names are case-insensitive. */
static void wst_name_case(wired_span h, int upper) {
  u8* p    = (u8*)h.p;
  int name = 0;
  for (usz i = 0; i < h.n; i++) {
    name = p[i] == ':' ? 0 : name;
    if (name) {
      u8 up = (p[i] >= 'a' && p[i] <= 'z') ? (u8)(p[i] - 32) : p[i];
      p[i]  = upper ? up : ascii_lower(p[i]);
    }
    name = p[i] == '\n' ? 1 : name;
  }
}

static void test_wshs_name_case_and_empty_elements(void) {
  wshs_req   r;
  wired_span h = wst_build(WST_NLINES, 0, 0, 0);
  wst_name_case(h, 0);
  CHECK(wst_parse(h, &r) == WSHS_OK && r.nprotos == 2);
  h = wst_build(WST_NLINES, 0, 0, 0);
  wst_name_case(h, 1);
  CHECK(wst_parse(h, &r) == WSHS_OK && r.nprotos == 2);
  CHECK(wst_v(3, "Connection: , upgrade,", 0) == WSHS_OK);
  CHECK(wst_v(6, "Sec-WebSocket-Protocol: a,,b", 0) == WSHS_OK);
  CHECK(
      wst_parse(
          wst_build(6, "Sec-WebSocket-Protocol: qmux-02.x,,qmux-02.y", 0, 0),
          &r) == WSHS_OK);
  CHECK(r.nprotos == 2 && wst_eq(r.protos[1], "qmux-02.y"));
}

/* Unrelated offers before a supported one must not push it out. */
static void test_wshs_many_unrelated_offers(void) {
  wshs_req   r;
  wired_span tok, alpn, a = wired_span_cstr("moqt-22");
  wired_span h = wst_build(
      6, "Sec-WebSocket-Protocol: chat", "Sec-WebSocket-Protocol: chat", 19);
  usz at = h.n - 2;
  at     = wst_put(at, "Sec-WebSocket-Protocol: qmux-02.moqt-22\r\n\r\n");
  CHECK(wst_parse(wired_span_of(wst_buf, at), &r) == WSHS_OK);
  CHECK(wshs_pick(&r, &a, 1, &tok, &alpn) == 1);
  CHECK(wst_eq(tok, "qmux-02.moqt-22"));
}

/* More qmux-02 offers than WSHS_PROTO_MAX: rejected, not truncated. */
static void test_wshs_too_many_qmux_offers(void) {
  CHECK(
      wst_v(
          WST_NLINES, 0,
          "Sec-WebSocket-Protocol: qmux-02.a, qmux-02.b, "
          "qmux-02.c, qmux-02.d, qmux-02.e, qmux-02.f, "
          "qmux-02.g, qmux-02.h, qmux-02.i, qmux-02.j, "
          "qmux-02.k, qmux-02.l, qmux-02.m, qmux-02.n, "
          "qmux-02.o") == WSHS_400);
}

/* Fed one byte at a time with the scan hint, the verdict matches. */
static void test_wshs_resume_hint_bytewise(void) {
  wshs_req   r;
  wired_span h    = wst_build(WST_NLINES, 0, 0, 0);
  usz        scan = 0;
  for (usz n = 1; n < h.n; n++) {
    CHECK(wshs_parse(wired_span_of(h.p, n), &scan, &r) == WSHS_NEED_MORE);
    CHECK(scan + 3 >= n && scan <= n);
  }
  CHECK(wshs_parse(h, &scan, &r) == WSHS_OK);
  CHECK(wst_eq(r.key, WST_KEY));
}

static void test_wshs_rejects_limits(void) {
  wshs_req r;
  /* the base head has WST_NLINES - 1 field lines: fill to the cap, then
   * one over */
  wired_span h =
      wst_build(WST_NLINES, 0, "X-F: 1", WSHS_FIELDS_MAX - (WST_NLINES - 1));
  CHECK(wst_parse(h, &r) == WSHS_OK);
  h = wst_build(WST_NLINES, 0, "X-F: 1", WSHS_FIELDS_MAX - (WST_NLINES - 2));
  CHECK(wst_parse(h, &r) == WSHS_431);
  /* pad one field so the head is exactly WSHS_HEAD_MAX, then one more */
  h       = wst_build(WST_NLINES, 0, 0, 0);
  usz pad = WSHS_HEAD_MAX - (h.n + 7);
  usz at  = h.n - 2;
  at      = wst_put(at, "X-P: ");
  bytes_memset(wst_buf + at, 'a', pad);
  at = wst_put(at + pad, "\r\n\r\n");
  CHECK(at == WSHS_HEAD_MAX);
  CHECK(wst_parse(wired_span_of(wst_buf, at), &r) == WSHS_OK);
  at = wst_put(at - 4, "a\r\n\r\n");
  CHECK(wst_parse(wired_span_of(wst_buf, at), &r) == WSHS_431);
}

static void test_wshs_key_nonzero_pad_bits_400(void) {
  CHECK(wst_v(4, "Sec-WebSocket-Key: " WST_KEY_BADPAD, 0) == WSHS_400);
}

static int wst_pick(
    const char* alpn0,
    const char* alpn1,
    usz         n,
    wired_span* tok,
    wired_span* alpn) {
  wshs_req   r;
  wired_span a[2] = {wired_span_cstr(alpn0), wired_span_cstr(alpn1)};
  CHECK(wst_parse(wst_build(WST_NLINES, 0, 0, 0), &r) == WSHS_OK);
  return wshs_pick(&r, a, n, tok, alpn);
}

static void test_wshs_pick_token(void) {
  wired_span tok, alpn;
  CHECK(wst_pick("moqt-22", "", 1, &tok, &alpn) == 1);
  CHECK(wst_eq(tok, "qmux-02.moqt-22") && wst_eq(alpn, "moqt-22"));
  CHECK(wst_pick("moqt-22", "moqt-23", 2, &tok, &alpn) == 1);
  CHECK(wst_eq(tok, "qmux-02.moqt-23") && wst_eq(alpn, "moqt-23"));
  CHECK(wst_pick("moqt-19", "", 1, &tok, &alpn) == 0);
  wshs_req   r;
  wired_span a[2] = {wired_span_cstr("moqt-22"), wired_span_cstr("moqt-19")};
  CHECK(
      wst_parse(wst_build(6, "Sec-WebSocket-Protocol: qmux-00", 0, 0), &r) ==
      WSHS_OK);
  CHECK(wshs_pick(&r, a, 2, &tok, &alpn) == 0);
  CHECK(
      wst_parse(wst_build(6, "Sec-WebSocket-Protocol: qmux-02", 0, 0), &r) ==
      WSHS_OK);
  CHECK(wshs_pick(&r, a, 1, &tok, &alpn) == 1);
  CHECK(wst_eq(tok, "qmux-02") && wst_eq(alpn, "moqt-22"));
  CHECK(wshs_pick(&r, a, 2, &tok, &alpn) == 0);
}

static int wst_norm(const char* in, const char* want) {
  u8         b[64];
  wired_obuf o = obuf_of(b, sizeof(b));
  if (!wshs_origin_norm(wired_span_cstr(in), &o)) {
    return want == 0;
  }
  return want && wst_eq(wired_span_of(b, o.len), want);
}

static void test_wshs_origin_norm(void) {
  CHECK(wst_norm("HTTPS://Example.COM:443", "https://example.com"));
  CHECK(wst_norm("http://a:8080", "http://a:8080"));
  CHECK(wst_norm("http://A:80", "http://a"));
  CHECK(wst_norm("https://a:80", "https://a:80"));
  CHECK(wst_norm("http://[::1]", "http://[::1]"));
  CHECK(wst_norm("null", 0));
  CHECK(wst_norm("https://a:", 0));
  CHECK(wst_norm("https://a/x", 0));
  CHECK(wst_norm("https://a/", 0));
  CHECK(wst_norm("https://a:4x3", 0));
  CHECK(wst_norm("http://[::1]:", 0));
  CHECK(wst_norm("", 0));
}

static void test_wshs_101_single_protocol_no_extensions(void) {
  u8         b[256];
  wired_obuf o = obuf_of(b, sizeof(b));
  usz        n = wshs_put_101(
      &o, (const u8*)"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
      wired_span_cstr("qmux-02.moqt-22"));
  CHECK(n == o.len);
  CHECK(wst_eq(
      wired_span_of(b, o.len),
      "HTTP/1.1 101 Switching Protocols\r\n"
      "Upgrade: websocket\r\n"
      "Connection: Upgrade\r\n"
      "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
      "Sec-WebSocket-Protocol: qmux-02.moqt-22\r\n\r\n"));
  o = obuf_of(b, n - 1);
  CHECK(
      wshs_put_101(
          &o, (const u8*)"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
          wired_span_cstr("qmux-02.moqt-22")) == 0);
  CHECK(o.len == 0);
}

static void test_wshs_status(void) {
  u8         b[256];
  wired_obuf o = obuf_of(b, sizeof(b));
  CHECK(wshs_put_status(&o, WSHS_NEED_MORE) == 0);
  CHECK(wshs_put_status(&o, WSHS_OK) == 0);
  usz n = wshs_put_status(&o, WSHS_426);
  CHECK(wst_eq(
      wired_span_of(b, n),
      "HTTP/1.1 426 Upgrade Required\r\n"
      "Upgrade: websocket\r\n"
      "Connection: Upgrade, close\r\n"
      "Sec-WebSocket-Version: 13\r\n"
      "Content-Length: 0\r\n\r\n"));
  o = obuf_of(b, sizeof(b));
  n = wshs_put_status(&o, WSHS_431);
  CHECK(wst_eq(wired_span_of(b, 13), "HTTP/1.1 431 "));
  o = obuf_of(b, sizeof(b));
  CHECK(wshs_put_status(&o, WSHS_408) > 0);
  CHECK(wst_eq(wired_span_of(b, 13), "HTTP/1.1 408 "));
}

void test_wshs(void) {
  test_wshs_accept_rfc6455_example();
  test_wshs_parse_valid();
  test_wshs_need_more_until_crlfcrlf();
  test_wshs_rejects();
  test_wshs_absolute_form_target();
  test_wshs_name_case_and_empty_elements();
  test_wshs_many_unrelated_offers();
  test_wshs_too_many_qmux_offers();
  test_wshs_resume_hint_bytewise();
  test_wshs_rejects_limits();
  test_wshs_key_nonzero_pad_bits_400();
  test_wshs_pick_token();
  test_wshs_origin_norm();
  test_wshs_101_single_protocol_no_extensions();
  test_wshs_status();
}
