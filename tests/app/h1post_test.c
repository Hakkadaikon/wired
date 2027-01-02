#include "app/http1/h1/h1post.h"

#include "app/http1/ws/wshs.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* RFC 9112: the head of a POST whose body Content-Length frames, every
 * framing a second parser could read differently refused, and the answer's
 * head. */

#define H1PT_REQ "POST /rtc?room=1 HTTP/1.1\r\nHost: a.example\r\n"
#define H1PT_CL "Content-Length: 5\r\n"

static u8 h1pt_buf[WSHS_HEAD_MAX + 64];

/* h1post_head over a + b from a fresh scan hint. */
static u16 h1pt_head(const char* a, const char* b, h1post* h) {
  usz scan = 0;
  usz n = wired_cstr_len(a), m = wired_cstr_len(b);
  bytes_memcpy(h1pt_buf, a, n);
  bytes_memcpy(h1pt_buf + n, b, m);
  return h1post_head(wired_span_of(h1pt_buf, n + m), &scan, h);
}

/* The verdict on H1PT_REQ plus fields and the empty line. */
static u16 h1pt_fields(const char* fields) {
  static char b[WSHS_HEAD_MAX];
  h1post      h;
  usz         n = wired_cstr_len(fields);
  bytes_memcpy(b, fields, n);
  bytes_memcpy(b + n, "\r\n", 3);
  return h1pt_head(H1PT_REQ, b, &h);
}

static int h1pt_is(wired_span s, const char* lit) {
  return bytes_span_eq(s, wired_span_cstr(lit));
}

/* RFC 9112 2.1, 6.3: the fields and where the body starts, body bytes in
 * the same buffer. */
static void test_h1post_splits_head_and_body(void) {
  h1post h;
  CHECK(
      h1pt_head(
          H1PT_REQ "Origin: https://b.example\r\n" H1PT_CL "\r\n", "hello",
          &h) == H1POST_OK);
  CHECK(h1pt_is(h.rq.target, "/rtc?room=1"));
  CHECK(h1pt_is(h.rq.host, "a.example"));
  CHECK(h1pt_is(h.rq.origin, "https://b.example"));
  CHECK(h.len == 5 && h.expect == 0);
  CHECK(h1pt_is(wired_span_of(h1pt_buf + h.head_n, 5), "hello"));
}

static void test_h1post_absent_origin_is_empty(void) {
  h1post h;
  CHECK(h1pt_head(H1PT_REQ H1PT_CL "\r\n", "", &h) == H1POST_OK);
  CHECK(h.rq.origin.n == 0);
}

/* Any split of the head gives the same result. */
static void test_h1post_byte_by_byte(void) {
  static const char s[] = H1PT_REQ H1PT_CL "\r\n";
  h1post            h;
  usz               scan = 0;
  for (usz n = 0; n < sizeof s - 1; n++) {
    CHECK(
        h1post_head(wired_span_of((const u8*)s, n), &scan, &h) == H1POST_MORE);
  }
  CHECK(
      h1post_head(wired_span_of((const u8*)s, sizeof s - 1), &scan, &h) ==
      H1POST_OK);
  CHECK(h.len == 5 && h.head_n == sizeof s - 1);
}

/* RFC 9110 8.6: Content-Length = 1*DIGIT, and the 32 KiB cap. */
static void test_h1post_content_length_values(void) {
  static const struct {
    const char* v;
    u16         want;
    usz         len;
  } t[] = {
      {"0", H1POST_OK, 0},
      {"007", H1POST_OK, 7},
      {"65536", H1POST_OK, H1POST_BODY_MAX},
      {"65537", H1POST_OK, H1POST_BODY_MAX + 1},
      {"18446744073709551621", H1POST_OK, H1POST_BODY_MAX + 1}, /* 2^64+5 */
      {"99999999999999999999999999999999", H1POST_OK, H1POST_BODY_MAX + 1},
      {"", 400, 0},
      {"+5", 400, 0},
      {"-5", 400, 0},
      {"0x5", 400, 0},
      {"5 5", 400, 0},
      {"5, 5", 400, 0},
      {"5,6", 400, 0},
      {"5;", 400, 0},
      {"5.0", 400, 0},
  };
  for (usz i = 0; i < sizeof t / sizeof t[0]; i++) {
    h1post     h;
    u8         b[128];
    wired_obuf o = obuf_of(b, sizeof b);
    u16        r;
    wired_obuf_put(&o, wired_span_cstr("Content-Length: "));
    wired_obuf_put(&o, wired_span_cstr(t[i].v));
    wired_obuf_put(&o, wired_span_of((const u8*)"\r\n\r\n", 5));
    r = h1pt_head(H1PT_REQ, (const char*)b, &h);
    CHECK(r == t[i].want);
    CHECK(r != H1POST_OK || h.len == t[i].len);
  }
}

/* RFC 9112 6.3: every framing two parsers could disagree on. */
static void test_h1post_smuggling_refused(void) {
  CHECK(h1pt_fields(H1PT_CL "Content-Length: 6\r\n") == 400);
  CHECK(h1pt_fields(H1PT_CL H1PT_CL) == 400);
  CHECK(h1pt_fields(H1PT_CL "content-LENGTH: 5\r\n") == 400);
  CHECK(h1pt_fields(H1PT_CL "Transfer-Encoding: chunked\r\n") == 400);
  CHECK(h1pt_fields("Transfer-Encoding: chunked\r\n" H1PT_CL) == 400);
  CHECK(h1pt_fields(H1PT_CL "Transfer-Encoding: identity\r\n") == 400);
  CHECK(h1pt_fields(H1PT_CL "Transfer-Encoding:\r\n") == 400);
  /* whitespace before the colon (5.1) */
  CHECK(h1pt_fields("Content-Length : 5\r\n") == 400);
  CHECK(h1pt_fields(H1PT_CL "Transfer-Encoding : chunked\r\n") == 400);
  /* obs-fold (5.2) */
  CHECK(h1pt_fields("Content-Length:\r\n 5\r\n") == 400);
  CHECK(h1pt_fields(H1PT_CL "X: a\r\n\tb\r\n") == 400);
  /* bare LF and bare CR (2.2), NUL is in test_h1post_nul_refused */
  CHECK(h1pt_fields("Content-Length: 5\nX: a\r\n") == 400);
  CHECK(h1pt_fields("Content-Length: 5\n") == H1POST_MORE); /* no CRLFCRLF */
  CHECK(h1pt_fields("X: a\nContent-Length: 5\r\n") == 400);
  CHECK(h1pt_fields("X: a\rContent-Length: 9\r\n" H1PT_CL) == 400);
}

static void test_h1post_nul_refused(void) {
  static const char s[] = H1PT_REQ H1PT_CL "X: a\0b\r\n\r\n";
  h1post            h;
  usz               scan = 0;
  CHECK(
      h1post_head(wired_span_of((const u8*)s, sizeof s - 1), &scan, &h) == 400);
}

/* RFC 9110 15.5.12: a body without a length, chunked included. */
static void test_h1post_length_required(void) {
  CHECK(h1pt_fields("") == 411);
  CHECK(h1pt_fields("Transfer-Encoding: chunked\r\n") == 411);
}

/* RFC 9112 3: request line and Host. */
static void test_h1post_bad_request_line_or_host(void) {
  static const char* const rl[] = {
      "GET /rtc HTTP/1.1",  "post /rtc HTTP/1.1", "POST  /rtc HTTP/1.1",
      "POST /rtc HTTP/1.0", "POST /rtc HTTP/2.0", "POST /rtc",
      "POST * HTTP/1.1",    "POST rtc HTTP/1.1",  "POST /r c HTTP/1.1",
  };
  h1post h;
  for (usz i = 0; i < sizeof rl / sizeof rl[0]; i++) {
    CHECK(h1pt_head(rl[i], "\r\nHost: a\r\n" H1PT_CL "\r\n", &h) == 400);
  }
  CHECK(h1pt_head("POST /rtc HTTP/1.1\r\n", H1PT_CL "\r\n", &h) == 400);
  CHECK(h1pt_fields("Host: b.example\r\n" H1PT_CL) == 400);
  CHECK(
      h1pt_fields("Origin: https://a\r\nOrigin: https://b\r\n" H1PT_CL) == 400);
}

/* RFC 9110 10.1.1 */
static void test_h1post_expect_continue(void) {
  h1post h;
  CHECK(
      h1pt_head(H1PT_REQ H1PT_CL, "Expect: 100-Continue\r\n\r\n", &h) ==
      H1POST_OK);
  CHECK(h.expect == 1);
  CHECK(h1pt_head(H1PT_REQ H1PT_CL, "Expect: other\r\n\r\n", &h) == H1POST_OK);
  CHECK(h.expect == 0);
}

/* RFC 6585 5: WSHS_HEAD_MAX bytes and WSHS_FIELDS_MAX field lines. */
static void test_h1post_head_caps(void) {
  static char b[WSHS_HEAD_MAX];
  h1post      h;
  usz         scan = 0;
  usz         n    = 0;
  for (usz i = 0; i < WSHS_FIELDS_MAX - 2; i++, n += 6) {
    bytes_memcpy(b + n, "X: a\r\n", 6);
  }
  bytes_memcpy(b + n, H1PT_CL, sizeof H1PT_CL);
  CHECK(h1pt_fields(b) == H1POST_OK);
  bytes_memcpy(b + n, "X: a\r\n" H1PT_CL, sizeof H1PT_CL + 6);
  CHECK(h1pt_fields(b) == 431);
  bytes_memset(h1pt_buf, 'a', sizeof h1pt_buf);
  bytes_memcpy(h1pt_buf, "POST /", 6);
  CHECK(
      h1post_head(wired_span_of(h1pt_buf, WSHS_HEAD_MAX - 1), &scan, &h) ==
      H1POST_MORE);
  CHECK(h1post_head(wired_span_of(h1pt_buf, WSHS_HEAD_MAX), &scan, &h) == 431);
}

static int h1pt_put(
    const char* want, u16 st, const char* ctype, const char* origin, usz n) {
  u8         b[512];
  wired_obuf o = obuf_of(b, sizeof b);
  usz        k = h1post_put(&o, st, ctype, wired_span_cstr(origin), n);
  return k == o.len && h1pt_is(wired_span_of(b, o.len), want);
}

/* RFC 9112 4, 9.6; Fetch 3.2.3 (Access-Control-Allow-Origin). */
static void test_h1post_answer_head(void) {
  u8         b[H1POST_ANSWER_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  CHECK(h1pt_put(
      "HTTP/1.1 200 \r\nConnection: close\r\nContent-Length: 42\r\n"
      "Content-Type: application/sdp\r\n"
      "Access-Control-Allow-Origin: https://a.example\r\nVary: Origin\r\n\r\n",
      200, "application/sdp", "https://a.example", 42));
  CHECK(h1pt_put(
      "HTTP/1.1 503 \r\nConnection: close\r\nContent-Length: 0\r\n\r\n", 503, 0,
      "", 0));
  /* H1POST_ANSWER_MAX is enough for everything of fixed size */
  CHECK(h1post_put(&o, 503, "", wired_span_cstr("x"), H1POST_BODY_MAX) != 0);
  o = obuf_of(b, 20);
  CHECK(h1post_put(&o, 200, 0, wired_span_cstr(""), 0) == 0 && o.len == 0);
}

void test_h1post(void) {
  test_h1post_splits_head_and_body();
  test_h1post_absent_origin_is_empty();
  test_h1post_byte_by_byte();
  test_h1post_content_length_values();
  test_h1post_smuggling_refused();
  test_h1post_nul_refused();
  test_h1post_length_required();
  test_h1post_bad_request_line_or_host();
  test_h1post_expect_continue();
  test_h1post_head_caps();
  test_h1post_answer_head();
}
