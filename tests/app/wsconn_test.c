#include "app/http1/ws/wsconn.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* The WebSocket message, close and ping engine (RFC 6455 5.4, 5.5, 7)
 * against hand-built client frames, masked with a fixed key unless a test
 * says otherwise. */

static wsconn wsct_w;
static u8     wsct_in[4096];
static usz    wsct_n;
static u8     wsct_out[WSCONN_OUT_MAX];
static u8     wsct_msg[64];
static usz    wsct_msg_n;
static int    wsct_msgs;

static const u8 wsct_key[4] = {0x37, 0xfa, 0x21, 0x3d};

static int wsct_on_msg(void* ctx, wired_span m) {
  (void)ctx;
  wsct_msgs++;
  wsct_msg_n = (usz)u64_min(m.n, sizeof wsct_msg);
  bytes_memcpy(wsct_msg, m.p, wsct_msg_n);
  return 1;
}

static void wsct_reset(u64 max_msg) {
  wsconn_init(&wsct_w, max_msg);
  wsct_n     = 0;
  wsct_msg_n = 0;
  wsct_msgs  = 0;
}

/* Append a client frame (b0 = FIN|opcode) with a payload under 126
 * bytes, masked when masked. */
static void wsct_frame_m(u8 b0, const char* p, usz n, int masked) {
  wsct_in[wsct_n++] = b0;
  wsct_in[wsct_n++] = (u8)((masked ? 0x80 : 0) | n);
  if (masked) {
    bytes_memcpy(wsct_in + wsct_n, wsct_key, 4);
    wsct_n += 4;
  }
  bytes_memcpy(wsct_in + wsct_n, p, n);
  if (masked) {
    wsfr_unmask(wsct_in + wsct_n, n, wsct_key, 0);
  }
  wsct_n += n;
}

static void wsct_frame(u8 b0, const char* p, usz n) {
  wsct_frame_m(b0, p, n, 1);
}

/* A Close frame with code and reason r (n bytes). */
static void wsct_close(u16 code, const char* r, usz n) {
  char b[64];
  be_put_be16((u8*)b, code);
  bytes_memcpy(b + 2, r, n);
  wsct_frame(0x88, b, n + 2);
}

/* Feed what is queued in one call; out is reset first. */
static int wsct_feed_at(wired_obuf* o, u64 now) {
  int r;
  *o = obuf_of(wsct_out, sizeof wsct_out);
  r  = wsconn_feed(
      &wsct_w, wired_span_of(wsct_in, wsct_n), o, wsct_on_msg, 0, now);
  wsct_n = 0;
  return r;
}

static int wsct_feed(wired_obuf* o) { return wsct_feed_at(o, 0); }

static int wsct_out_is(const wired_obuf* o, const u8* want, usz n) {
  return bytes_span_eq(wired_span_of(o->p, o->len), wired_span_of(want, n));
}

/* The Close frame for code, as the server writes it. */
static int wsct_closed_with(const wired_obuf* o, u16 code) {
  u8 c[4] = {0x88, 2, (u8)(code >> 8), (u8)code};
  return wsct_out_is(o, c, 4);
}

static void test_wsconn_fragmented_binary_with_ping_between(void) {
  static const u8 pong[] = {0x8a, 2, 'p', 'q'};
  wired_obuf      o;
  usz             all;
  wsct_reset(QXREC_MAX);
  wsct_frame(0x02, "ab", 2);
  wsct_frame(0x89, "pq", 2);
  wsct_frame(0x80, "cd", 2);
  CHECK(wsct_feed(&o) == 1);
  CHECK(wsct_msgs == 1 && wsct_msg_n == 4);
  CHECK(bytes_span_eq(
      wired_span_of(wsct_msg, 4), wired_span_of((const u8*)"abcd", 4)));
  CHECK(wsct_out_is(&o, pong, sizeof pong));
  /* the same frames one byte per call */
  wsct_reset(QXREC_MAX);
  wsct_frame(0x02, "ab", 2);
  wsct_frame(0x89, "pq", 2);
  wsct_frame(0x80, "cd", 2);
  all = wsct_n;
  for (usz i = 0; i < all; i++) {
    o = obuf_of(wsct_out, sizeof wsct_out);
    CHECK(
        wsconn_feed(
            &wsct_w, wired_span_of(wsct_in + i, 1), &o, wsct_on_msg, 0, 0) ==
        1);
  }
  CHECK(wsct_msgs == 1 && wsct_msg_n == 4);
}

/* RFC 6455 5.5.3: one Pong, for the most recent Ping. */
static void test_wsconn_pong_latest(void) {
  static const u8 pong[] = {0x8a, 1, '2'};
  wired_obuf      o;
  wsct_reset(QXREC_MAX);
  wsct_frame(0x89, "1", 1);
  wsct_frame(0x89, "2", 1);
  wsct_frame(0x8a, "x", 1); /* an unsolicited Pong is ignored */
  CHECK(wsct_feed(&o) == 1);
  CHECK(wsct_out_is(&o, pong, sizeof pong));
}

static void test_wsconn_empty_message(void) {
  wired_obuf o;
  wsct_reset(QXREC_MAX);
  wsct_frame(0x82, "", 0);
  CHECK(wsct_feed(&o) == 1);
  CHECK(wsct_msgs == 1 && wsct_msg_n == 0 && o.len == 0);
}

static void test_wsconn_text_closes_1003(void) {
  wired_obuf o;
  wsct_reset(QXREC_MAX);
  wsct_frame(0x81, "hi", 2);
  wsct_frame(0x82, "ab", 2);
  CHECK(wsct_feed(&o) == 0);
  CHECK(wsct_w.fail == 1003 && wsct_msgs == 0);
  CHECK(wsct_closed_with(&o, 1003));
}

static void test_wsconn_unmasked_client_frame_closes(void) {
  wired_obuf o;
  wsct_reset(QXREC_MAX);
  wsct_frame_m(0x82, "ab", 2, 0);
  CHECK(wsct_feed(&o) == 0);
  CHECK(wsct_w.fail == 1002 && wsct_msgs == 0);
  CHECK(wsct_closed_with(&o, 1002));
}

static void test_wsconn_close_echo(void) {
  static const u8 empty[] = {0x88, 0};
  wired_obuf      o;
  wsct_reset(QXREC_MAX);
  wsct_close(1000, "bye", 3);
  wsct_frame(0x82, "ab", 2); /* after the Close: not processed */
  CHECK(wsct_feed(&o) == 0);
  CHECK(wsct_w.fail == 0 && wsct_w.closed && wsct_msgs == 0);
  CHECK(wsct_closed_with(&o, 1000));
  wsct_frame(0x82, "ab", 2);
  CHECK(wsct_feed(&o) == 0 && o.len == 0 && wsct_msgs == 0);
  wsct_reset(QXREC_MAX);
  wsct_frame(0x88, "", 0);
  CHECK(wsct_feed(&o) == 0);
  CHECK(wsct_out_is(&o, empty, sizeof empty));
  CHECK(wsconn_close(&wsct_w, 1000, &o) == 0);
}

static void test_wsconn_close_1byte_1002(void) {
  wired_obuf o;
  wsct_reset(QXREC_MAX);
  wsct_frame(0x88, "\x03", 1);
  CHECK(wsct_feed(&o) == 0);
  CHECK(wsct_w.fail == 1002 && wsct_closed_with(&o, 1002));
}

static void test_wsconn_close_code_1005_1002(void) {
  static const u16 bad[] = {1005, 1006, 1015, 999, 5000};
  for (usz i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    wired_obuf o;
    wsct_reset(QXREC_MAX);
    wsct_close(bad[i], "", 0);
    CHECK(wsct_feed(&o) == 0);
    CHECK(wsct_w.fail == 1002 && wsct_closed_with(&o, 1002));
  }
}

static void test_wsconn_close_reason_bad_utf8_1007(void) {
  wired_obuf o;
  wsct_reset(QXREC_MAX);
  wsct_close(1000, "\xc3\x28", 2);
  CHECK(wsct_feed(&o) == 0);
  CHECK(wsct_w.fail == 1007 && wsct_closed_with(&o, 1007));
  wsct_reset(QXREC_MAX);
  wsct_close(4000, "\xc3\xa9", 2); /* valid UTF-8 */
  CHECK(wsct_feed(&o) == 0);
  CHECK(wsct_w.fail == 0 && wsct_closed_with(&o, 4000));
}

/* WSCONN_PING_PER_10S Pings in 10 s keep it open; one more is 1008. */
static void test_wsconn_ping_flood_1008(void) {
  wired_obuf o;
  int        open = 1;
  wsct_reset(QXREC_MAX);
  for (int i = 0; i < WSCONN_PING_PER_10S; i++) {
    wsct_frame(0x89, "p", 1);
    open &= wsct_feed_at(&o, 1000 + (u64)i * 90);
  }
  CHECK(open == 1);
  wsct_frame(0x89, "p", 1);
  CHECK(wsct_feed_at(&o, 1000 + 9999) == 0);
  CHECK(wsct_w.fail == 1008 && wsct_closed_with(&o, 1008));
  /* the same 100, then the next one in a new window */
  wsct_reset(QXREC_MAX);
  for (int i = 0; i < WSCONN_PING_PER_10S; i++) {
    wsct_frame(0x89, "p", 1);
    open &= wsct_feed_at(&o, 1000);
  }
  wsct_frame(0x89, "p", 1);
  CHECK(open == 1 && wsct_feed_at(&o, 11000) == 1);
}

static void test_wsconn_oversize_msg_1009(void) {
  wired_obuf o;
  wsct_reset(16);
  wsct_frame(0x82, "0123456789abcdef", 16);
  CHECK(wsct_feed(&o) == 1 && wsct_msgs == 1);
  wsct_frame(0x82, "0123456789abcdefg", 17);
  CHECK(wsct_feed(&o) == 0);
  CHECK(wsct_w.fail == 1009 && wsct_closed_with(&o, 1009));
  wsct_reset(16);
  wsct_frame(0x02, "0123456789", 10);
  wsct_frame(0x89, "0123456789abcdefghij", 20); /* control: own cap */
  wsct_frame(0x80, "0123456", 7);
  CHECK(wsct_feed(&o) == 0);
  CHECK(wsct_w.fail == 1009 && wsct_msgs == 0);
}

static void test_wsconn_new_data_before_fin_bad(void) {
  wired_obuf o;
  wsct_reset(QXREC_MAX);
  wsct_frame(0x02, "a", 1);
  wsct_frame(0x82, "b", 1);
  CHECK(wsct_feed(&o) == 0);
  CHECK(wsct_w.fail == 1002 && wsct_msgs == 0);
  CHECK(wsct_closed_with(&o, 1002));
}

static void test_wsconn_continuation_without_start_bad(void) {
  wired_obuf o;
  wsct_reset(QXREC_MAX);
  wsct_frame(0x80, "a", 1);
  CHECK(wsct_feed(&o) == 0);
  CHECK(wsct_w.fail == 1002 && wsct_closed_with(&o, 1002));
}

static void test_wsconn_bad_header_1002(void) {
  wired_obuf o;
  wsct_reset(QXREC_MAX);
  wsct_frame(0xc2, "a", 1); /* RSV1 */
  CHECK(wsct_feed(&o) == 0);
  CHECK(wsct_w.fail == 1002 && wsct_closed_with(&o, 1002));
}

static void test_wsconn_local_close(void) {
  wired_obuf o = obuf_of(wsct_out, sizeof wsct_out);
  wsct_reset(QXREC_MAX);
  CHECK(wsconn_close(&wsct_w, 1001, &o) == 4);
  CHECK(wsct_closed_with(&o, 1001));
  wsct_frame(0x82, "a", 1);
  CHECK(wsct_feed(&o) == 0 && wsct_msgs == 0);
}

/* RFC 6455 7.1.1/5.5.1: after our Close, input is still read for the
 * peer's Close: data is dropped, a Ping is not answered and the peer's
 * Close is not echoed. */
static void test_wsconn_reads_until_peer_close(void) {
  wired_obuf o = obuf_of(wsct_out, sizeof wsct_out);
  wsct_reset(QXREC_MAX);
  CHECK(wsconn_close(&wsct_w, 1000, &o) == 4);
  wsct_frame(0x82, "a", 1);
  wsct_frame(0x89, "p", 1);
  CHECK(wsct_feed(&o) == 0 && o.len == 0 && wsct_msgs == 0);
  CHECK(wsct_w.peer == 0);
  wsct_close(1000, "", 0);
  CHECK(wsct_feed(&o) == 0 && o.len == 0);
  CHECK(wsct_w.peer == 1 && wsct_w.fail == 0);
}

/* Feed what is queued with out offering cap bytes. */
static int wsct_feed_cap(wired_obuf* o, usz cap) {
  int r;
  *o = obuf_of(wsct_out, cap);
  r  = wsconn_feed(
      &wsct_w, wired_span_of(wsct_in, wsct_n), o, wsct_on_msg, 0, 0);
  wsct_n = 0;
  return r;
}

/* RFC 6455 5.5.1: no frame after our Close, so a Pong still due when we
 * close is dropped. */
static void test_wsconn_no_pong_after_close(void) {
  wired_obuf o;
  wsct_reset(QXREC_MAX);
  wsct_frame(0x89, "abcd", 4);
  CHECK(wsct_feed_cap(&o, 0) == 1);
  o = obuf_of(wsct_out, sizeof wsct_out);
  CHECK(wsconn_close(&wsct_w, 1000, &o) == 4);
  CHECK(wsct_feed(&o) == 0 && o.len == 0);
}

/* The echo Close waits for a Pong that did not fit, so the Pong is never
 * written after it. */
static void test_wsconn_close_waits_for_pong(void) {
  static const u8 want[] = {0x8a, 4, 'a', 'b', 'c', 'd', 0x88, 2, 0x03, 0xe8};
  wired_obuf      o;
  wsct_reset(QXREC_MAX);
  wsct_frame(0x89, "abcd", 4);
  wsct_close(1000, "", 0);
  CHECK(wsct_feed_cap(&o, 4) == 0 && o.len == 0);
  CHECK(wsct_feed(&o) == 0 && wsct_out_is(&o, want, sizeof want));
}

void test_wsconn(void) {
  test_wsconn_fragmented_binary_with_ping_between();
  test_wsconn_pong_latest();
  test_wsconn_empty_message();
  test_wsconn_text_closes_1003();
  test_wsconn_unmasked_client_frame_closes();
  test_wsconn_close_echo();
  test_wsconn_close_1byte_1002();
  test_wsconn_close_code_1005_1002();
  test_wsconn_close_reason_bad_utf8_1007();
  test_wsconn_ping_flood_1008();
  test_wsconn_oversize_msg_1009();
  test_wsconn_new_data_before_fin_bad();
  test_wsconn_continuation_without_start_bad();
  test_wsconn_bad_header_1002();
  test_wsconn_local_close();
  test_wsconn_reads_until_peer_close();
  test_wsconn_no_pong_after_close();
  test_wsconn_close_waits_for_pong();
}
