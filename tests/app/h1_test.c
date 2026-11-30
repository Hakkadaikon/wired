#include "app/http1/h1/h1req.h"
#include "app/http1/h1/h1resp.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "test.h"

/* HTTP/1.1 GET request and response parser (RFC 9112). Every response
 * runs twice, in one take and one byte per take; h1t_run checks the two
 * agree (result, status, body) and returns the one-shot result. */

static h1resp h1t_r;
static h1resp h1t_r2;
static u8     h1t_body[64];
static u8     h1t_body2[64];
/* the header-cap vectors: one block a byte either side of the cap */
static u8 h1t_big[H1RESP_HDR_MAX + 64];

/* eof: -1 none, 0 the stream ended without close_notify, 1 with it */
static int h1t_end(h1resp* r, int res, int eof) {
  return eof < 0 ? res : h1resp_eof(r, eof);
}

static int h1t_bytewise(wired_span m, usz cap, int eof) {
  int res = H1RESP_MORE;
  h1resp_init(&h1t_r2, wired_mspan_of(h1t_body2, cap));
  for (usz i = 0; i < m.n; i++) {
    res = h1resp_take(&h1t_r2, wired_span_of(m.p + i, 1));
  }
  return h1t_end(&h1t_r2, res, eof);
}

static int h1t_runs(wired_span m, usz cap, int eof) {
  int res;
  int res2 = h1t_bytewise(m, cap, eof);
  h1resp_init(&h1t_r, wired_mspan_of(h1t_body, cap));
  res = h1t_end(&h1t_r, h1resp_take(&h1t_r, m), eof);
  CHECK(res == res2);
  CHECK(h1t_r.status == h1t_r2.status);
  CHECK(h1t_r.len == h1t_r2.len);
  CHECK(ct_diffn(h1t_body, h1t_body2, h1t_r.len) == 0);
  return res;
}

static int h1t_run(const char* m, usz cap, int eof) {
  return h1t_runs(wired_span_of((const u8*)m, wired_cstr_len(m)), cap, eof);
}

static int h1t_body_is(const char* want) {
  usz n = wired_cstr_len(want);
  return h1t_r.len == n && ct_diffn(h1t_body, (const u8*)want, n) == 0;
}

static void test_h1req_bytes(void) {
  static const char want[] =
      "GET /.well-known/nostr.json?name=bob HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "User-Agent: wired\r\n"
      "Accept: application/json\r\n"
      "Connection: close\r\n"
      "\r\n";
  u8         out[sizeof(want)];
  wired_span host = wired_span_of((const u8*)"example.com", 11);
  wired_span path =
      wired_span_of((const u8*)"/.well-known/nostr.json?name=bob", 32);
  usz n = h1req_build_get(wired_mspan_of(out, sizeof(out) - 1), host, path);
  CHECK(n == sizeof(want) - 1);
  CHECK(ct_diffn(out, (const u8*)want, n) == 0);
  /* one byte short of the exact fit */
  CHECK(h1req_build_get(wired_mspan_of(out, n - 1), host, path) == 0);
}

static usz h1t_req(const char* host, const char* path) {
  static u8 out[256];
  return h1req_build_get(
      wired_mspan_of(out, sizeof(out)),
      wired_span_of((const u8*)host, wired_cstr_len(host)),
      wired_span_of((const u8*)path, wired_cstr_len(path)));
}

static void test_h1req_rejects(void) {
  /* only 0x21..0x7e may reach the request: CR/LF would start a second
   * request, SP would end the request-target early */
  CHECK(h1t_req("a.example", "/x?name=b\r\nGET /evil HTTP/1.1") == 0);
  CHECK(h1t_req("a.example", "/x?name=b b") == 0);
  CHECK(h1t_req("a.example\r\nX: y", "/x") == 0);
  CHECK(h1t_req("a.example", "/x\x7f") == 0);
  CHECK(h1t_req("a.example", "/x\x80") == 0);
  CHECK(h1t_req("", "/x") == 0);
  CHECK(h1t_req("a.example", "x") == 0);
  CHECK(h1t_req("a.example", "") == 0);
  /* the edges of the range pass */
  CHECK(h1t_req("a.example", "/!~") != 0);
}

static void test_h1resp_cl(void) {
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 64, -1) ==
      H1RESP_DONE);
  CHECK(h1t_r.status == 200 && h1t_body_is("hello"));
  /* field names are case-insensitive, OWS around the value is dropped */
  CHECK(
      h1t_run(
          "HTTP/1.1 404 Not Found\r\ncontent-LENGTH:\t 3 \r\n\r\nabc", 64,
          -1) == H1RESP_DONE);
  CHECK(h1t_r.status == 404 && h1t_body_is("abc"));
  /* zero-length body completes at the empty line */
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 64, -1) ==
      H1RESP_DONE);
  /* incomplete body, then bytes past the end are ignored */
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", 64, -1) ==
      H1RESP_MORE);
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA", 64, -1) ==
      H1RESP_DONE);
  CHECK(h1t_body_is("ok"));
  /* RFC 9112 6.3 rule 1: 204 and 304 have no body whatever the fields */
  CHECK(
      h1t_run("HTTP/1.1 204 No Content\r\nContent-Length: 9\r\n\r\n", 64, -1) ==
      H1RESP_DONE);
  CHECK(h1t_run("HTTP/1.1 304 Not Modified\r\n\r\n", 64, -1) == H1RESP_DONE);
  CHECK(h1t_r.len == 0);
  /* rule 1 comes before rule 3: TE + CL on a 204/304 is still bodiless */
  CHECK(
      h1t_run(
          "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n"
          "Content-Length: 2\r\n\r\n",
          64, -1) == H1RESP_DONE);
  CHECK(
      h1t_run(
          "HTTP/1.1 304 Not Modified\r\nContent-Length: 2\r\n"
          "Transfer-Encoding: chunked\r\n\r\n",
          64, -1) == H1RESP_DONE);
  /* not digits / overflow */
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\n", 64, -1) ==
      H1RESP_ERR);
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n", 64, -1) ==
      H1RESP_ERR);
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: 5x\r\n\r\n", 64, -1) ==
      H1RESP_ERR);
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n"
          "\r\n",
          64, -1) == H1RESP_ERR);
  /* incomplete Content-Length body at a clean close fails (RFC 9112 8) */
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", 64, 1) ==
      H1RESP_ERR);
}

static void test_h1resp_chunked(void) {
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "5\r\nhello\r\nB\r\n world, hi!\r\n0\r\n\r\n",
          64, -1) == H1RESP_DONE);
  CHECK(h1t_body_is("hello world, hi!"));
  /* transfer-coding names are case-insensitive (RFC 9112 7) */
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n"
          "2\r\nab\r\n0\r\n\r\n",
          64, -1) == H1RESP_DONE);
  /* the last-chunk's empty line is still missing */
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "2\r\nab\r\n0\r\n",
          64, -1) == H1RESP_MORE);
  /* data not followed by CRLF, no digits, junk after the digits */
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "2\r\nabc\r\n0\r\n\r\n",
          64, -1) == H1RESP_ERR);
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "\r\nab\r\n",
          64, -1) == H1RESP_ERR);
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "2x\r\nab\r\n",
          64, -1) == H1RESP_ERR);
  /* a close before the last chunk fails even with close_notify */
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "2\r\nab\r\n",
          64, 1) == H1RESP_ERR);
}

/* A chunked body whose last-chunk carries one trailer field; the bytes
 * counted toward the cap (header block + trailer lines) total n:
 * 47 + 3 + filler + 2 + 2, the "0\r\n" line not counted. */
static int h1t_trailer(usz n) {
  static const char hd[] =
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
      "\r\n0\r\nT: ";
  usz fill = n - 54;
  bytes_memcpy(h1t_big, hd, sizeof(hd) - 1);
  bytes_memset(h1t_big + 53, 'v', fill);
  bytes_memcpy(h1t_big + 53 + fill, "\r\n\r\n", 4);
  return h1t_runs(wired_span_of(h1t_big, 57 + fill), 64, -1);
}

/* A one-byte chunk whose chunk-size line ("1;" + extension + CRLF) is
 * n bytes long, then the last-chunk. */
static int h1t_ext_line(usz n) {
  static const char hd[] =
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;";
  usz h = sizeof(hd) - 1;
  bytes_memcpy(h1t_big, hd, h);
  bytes_memset(h1t_big + h, 'e', n - 4);
  bytes_memcpy(h1t_big + h + n - 4, "\r\nx\r\n0\r\n\r\n", 10);
  return h1t_runs(wired_span_of(h1t_big, h + n - 4 + 10), 64, -1);
}

static void test_h1resp_chunk_ext_trailers(void) {
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "5;a=b\r\nhello\r\n1 ; x=\"y\"\r\n!\r\n0;z\r\n"
          "X-Trailer: 1\r\nY: 2\r\n\r\n",
          64, -1) == H1RESP_DONE);
  CHECK(h1t_body_is("hello!"));
  /* trailers count toward the header block cap */
  CHECK(h1t_trailer(H1RESP_HDR_MAX) == H1RESP_DONE);
  CHECK(h1t_trailer(H1RESP_HDR_MAX + 1) == H1RESP_ERR);
  /* chunk-size lines have their own small cap: tiny chunks with long
   * extensions cannot make the reader eat the header cap per byte */
  CHECK(h1t_ext_line(H1RESP_CHUNK_LINE_MAX) == H1RESP_DONE);
  CHECK(h1t_ext_line(H1RESP_CHUNK_LINE_MAX + 1) == H1RESP_ERR);
}

static void test_h1resp_chunk_size_overflow(void) {
  /* 2^64 = 0x1_0000_0000_0000_0000: 17 hex digits */
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "10000000000000000\r\n",
          64, -1) == H1RESP_ERR);
  /* the value counts, not the digits: leading zeros are fine */
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "00000000000000000002\r\nab\r\n0\r\n\r\n",
          64, -1) == H1RESP_DONE);
  /* 2^64 - 1 parses, then the body cap stops it */
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "ffffffffffffffff\r\nab",
          64, -1) == H1RESP_MORE);
}

static void test_h1resp_1xx_skipped(void) {
  CHECK(
      h1t_run(
          "HTTP/1.1 100 Continue\r\n\r\n"
          "HTTP/1.1 103 Early Hints\r\nLink: </s.css>\r\n"
          "Content-Length: 7\r\n\r\n"
          "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
          64, -1) == H1RESP_DONE);
  CHECK(h1t_r.status == 200 && h1t_body_is("ok"));
  CHECK(h1t_run("HTTP/1.1 100 Continue\r\n\r\n", 64, -1) == H1RESP_MORE);
  /* 199 is still interim */
  CHECK(
      h1t_run("HTTP/1.1 199 X\r\nContent-Length: 0\r\n\r\n", 64, -1) ==
      H1RESP_MORE);
}

static void test_h1resp_cl_and_te_rejected(void) {
  /* RFC 9112 6.3 rule 3: both present -> the server's framing is suspect */
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
          "Transfer-Encoding: chunked\r\n\r\n",
          64, -1) == H1RESP_ERR);
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
          "Content-Length: 2\r\n\r\n",
          64, -1) == H1RESP_ERR);
}

static void test_h1resp_dup_cl_conflict(void) {
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
          "Content-Length: 3\r\n\r\n",
          64, -1) == H1RESP_ERR);
  /* identical duplicates are one value (RFC 9112 6.3 rule 5) */
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
          "Content-Length: 2\r\n\r\nok",
          64, -1) == H1RESP_DONE);
  /* the same rule inside one field's list (RFC 9110 5.6.1) */
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: 2 ,2\r\n\r\nok", 64, -1) ==
      H1RESP_DONE);
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: 2, 3\r\n\r\nok", 64, -1) ==
      H1RESP_ERR);
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: 2,\r\n\r\nok", 64, -1) ==
      H1RESP_ERR);
}

static void test_h1resp_te_gzip_rejected(void) {
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", 64, -1) ==
      H1RESP_ERR);
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 64,
          -1) == H1RESP_ERR);
  /* two fields combine into "chunked, chunked" (RFC 9110 5.3) */
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
          "Transfer-Encoding: chunked\r\n\r\n",
          64, -1) == H1RESP_ERR);
}

static void test_h1resp_body_at_cap(void) {
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 5, -1) ==
      H1RESP_DONE);
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n",
          5, -1) == H1RESP_DONE);
  CHECK(h1t_run("HTTP/1.1 200 OK\r\n\r\nhello", 5, 1) == H1RESP_DONE);
  CHECK(h1t_body_is("hello"));
}

static void test_h1resp_body_over_cap(void) {
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 4, -1) ==
      H1RESP_ERR);
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n",
          4, -1) == H1RESP_ERR);
  CHECK(h1t_run("HTTP/1.1 200 OK\r\n\r\nhello", 4, 1) == H1RESP_ERR);
}

/* Header blocks of exactly n bytes: pre (whole 1xx responses), then a
 * status line, Content-Length: 0, one filler field, the empty line
 * (17 + 19 + 3 + filler + 2 + 2). */
static int h1t_block(const char* pre, usz n) {
  static const char hd[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: ";
  usz               p    = wired_cstr_len(pre);
  usz               fill = n - p - 43;
  bytes_memcpy(h1t_big, pre, p);
  bytes_memcpy(h1t_big + p, hd, sizeof(hd) - 1);
  bytes_memset(h1t_big + p + 39, 'v', fill);
  bytes_memcpy(h1t_big + p + 39 + fill, "\r\n\r\n", 4);
  return h1t_runs(wired_span_of(h1t_big, n), 64, -1);
}

static void test_h1resp_header_block_cap(void) {
  CHECK(h1t_block("", H1RESP_HDR_MAX) == H1RESP_DONE);
  CHECK(h1t_block("", H1RESP_HDR_MAX + 1) == H1RESP_ERR);
  /* interim responses count too: a 1xx flood cannot run on forever */
  CHECK(
      h1t_block("HTTP/1.1 100 X\r\nA: b\r\n\r\n", H1RESP_HDR_MAX) ==
      H1RESP_DONE);
  CHECK(
      h1t_block("HTTP/1.1 100 X\r\nA: b\r\n\r\n", H1RESP_HDR_MAX + 1) ==
      H1RESP_ERR);
}

/* Every vector above whole, one byte per take (h1t_runs) and cut in two
 * at each offset: the result never depends on the split. */
static const char* const h1t_corpus[] = {
    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    "5;a=b\r\nhello\r\n1 ; x=\"y\"\r\n!\r\n0;z\r\nX-T: 1\r\n\r\n",
    "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
    "\r\nok",
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n",
    "HTTP/1.1 200 OK\r\n\r\nhello",
    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA",
};

static void h1t_cut_all(const char* m) {
  usz        n = wired_cstr_len(m);
  wired_span w = wired_span_of((const u8*)m, n);
  h1resp_init(&h1t_r, wired_mspan_of(h1t_body, 64));
  (void)h1resp_take(&h1t_r, w);
  for (usz k = 0; k <= n; k++) {
    h1resp_init(&h1t_r2, wired_mspan_of(h1t_body2, 64));
    (void)h1resp_take(&h1t_r2, wired_span_of(w.p, k));
    (void)h1resp_take(&h1t_r2, wired_span_of(w.p + k, n - k));
    CHECK(h1t_r2.st == h1t_r.st && h1t_r2.len == h1t_r.len);
    CHECK(h1t_r2.status == h1t_r.status);
    CHECK(ct_diffn(h1t_body, h1t_body2, h1t_r.len) == 0);
  }
}

static void test_h1resp_split_every_byte(void) {
  for (usz i = 0; i < sizeof(h1t_corpus) / sizeof(h1t_corpus[0]); i++) {
    (void)h1t_run(h1t_corpus[i], 64, 1);
    h1t_cut_all(h1t_corpus[i]);
  }
}

static void test_h1resp_close_delimited_needs_close_notify(void) {
  CHECK(h1t_run("HTTP/1.1 200 OK\r\n\r\nhello", 64, -1) == H1RESP_MORE);
  CHECK(h1t_run("HTTP/1.1 200 OK\r\n\r\nhello", 64, 0) == H1RESP_ERR);
  CHECK(h1t_run("HTTP/1.1 200 OK\r\n\r\nhello", 64, 1) == H1RESP_DONE);
  CHECK(h1t_body_is("hello"));
  /* a close inside the header block is never a response */
  CHECK(h1t_run("HTTP/1.1 200 OK\r\n", 64, 1) == H1RESP_ERR);
  /* a complete Content-Length body survives an unclean close */
  CHECK(
      h1t_run("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx", 64, 0) ==
      H1RESP_DONE);
}

static void test_h1resp_bad_status_line(void) {
  static const char* const bad[] = {
      "HTTP/2 200 OK\r\n\r\n",
      "http/1.1 200 OK\r\n\r\n", /* HTTP-name is case-sensitive */
      "HTTP/1.1 20 OK\r\n\r\n",
      "HTTP/1.1 2000 OK\r\n\r\n",
      "HTTP/1.1 099 X\r\n\r\n",
      "HTTP/1.1 600 X\r\n\r\n",
      "HTTP/1.1 200 OK\n\r\n", /* bare LF */
      "HTTP/1.x 200 OK\r\n\r\n",
      "HTTP/1.1 200 OK\r\nNoColon\r\n\r\n",
      "HTTP/1.1 200 OK\r\nX : 1\r\n\r\n", /* RFC 9112 5.1 */
      "HTTP/1.1 200 OK\r\n: 1\r\n\r\n",
      "HTTP/1.1 200 OK\r\nX: 1\r\n fold: ed\r\n\r\n", /* obs-fold, 5.2 */
      "HTTP/2.0 200 OK\r\n\r\n",
      "HTTP/1.1 200\tOK\r\n\r\n",
      /* field names are tokens (RFC 9110 5.1) */
      "HTTP/1.1 200 OK\r\nTransfer-Encoding\x0b: chunked\r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent Length: 5\r\n\r\n",
      "HTTP/1.1 200 OK\r\nX\x80: 1\r\n\r\n",
      "HTTP/1.1 200 OK\r\nX(: 1\r\n\r\n",
      /* RFC 9112 6.1: Transfer-Encoding in HTTP/1.0 is faulty framing */
      "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
  };
  for (usz i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    CHECK(h1t_run(bad[i], 64, 1) == H1RESP_ERR);
  }
  /* HTTP/1.0 and an empty reason phrase are fine */
  CHECK(
      h1t_run("HTTP/1.0 599 \r\nContent-Length: 0\r\n\r\n", 64, -1) ==
      H1RESP_DONE);
  CHECK(h1t_r.status == 599);
  /* no reason phrase and no SP before it, as curl and Go accept */
  CHECK(
      h1t_run("HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n", 64, -1) ==
      H1RESP_DONE);
  /* every tchar is a name octet */
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\n!#$%&'*+-.^_`|~09azAZ: 1\r\nContent-Length: 0"
          "\r\n\r\n",
          64, -1) == H1RESP_DONE);
  CHECK(
      h1t_run(
          "HTTP/1.1 100 \r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0"
          "\r\n\r\n",
          64, -1) == H1RESP_DONE);
}

static void test_h1resp_peer_captures(void) {
  /* Captured 2026-11-30 from two independent servers answering this
   * module's own request (test_h1req_bytes' bytes): Node 24.21 node:http
   * (res.write + res.end -> chunked) and Python 3.13 http.server
   * (HTTP/1.0, Content-Length). Re-run after User-Agent was added: same
   * bytes but Date / Last-Modified. Commands: tasks/i341-h1/README.md. */
  CHECK(
      h1t_run(
          "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
          "Date: Mon, 30 Nov 2026 16:10:50 GMT\r\nConnection: close\r\n"
          "Transfer-Encoding: chunked\r\n\r\n"
          "9\r\n{\"names\":\r\ne\r\n{\"bob\":\"b0b\"}}\r\n0\r\n\r\n",
          64, 0) == H1RESP_DONE);
  CHECK(h1t_r.status == 200 && h1t_body_is("{\"names\":{\"bob\":\"b0b\"}}"));
  CHECK(
      h1t_run(
          "HTTP/1.0 200 OK\r\nServer: SimpleHTTP/0.6 Python/3.13.15\r\n"
          "Date: Mon, 30 Nov 2026 16:10:57 GMT\r\n"
          "Content-type: application/json\r\nContent-Length: 23\r\n"
          "Last-Modified: Mon, 30 Nov 2026 16:10:56 GMT\r\n\r\n"
          "{\"names\":{\"bob\":\"b0b\"}}",
          64, 0) == H1RESP_DONE);
  CHECK(h1t_r.status == 200 && h1t_body_is("{\"names\":{\"bob\":\"b0b\"}}"));
}

void test_h1(void) {
  test_h1req_bytes();
  test_h1req_rejects();
  test_h1resp_cl();
  test_h1resp_chunked();
  test_h1resp_chunk_ext_trailers();
  test_h1resp_chunk_size_overflow();
  test_h1resp_1xx_skipped();
  test_h1resp_cl_and_te_rejected();
  test_h1resp_dup_cl_conflict();
  test_h1resp_te_gzip_rejected();
  test_h1resp_body_at_cap();
  test_h1resp_body_over_cap();
  test_h1resp_header_block_cap();
  test_h1resp_split_every_byte();
  test_h1resp_close_delimited_needs_close_notify();
  test_h1resp_bad_status_line();
  test_h1resp_peer_captures();
}
