/* libFuzzer harness for the WebSocket opening-handshake reader (RFC 6455
 * 4.2.1): the input is a request head fed to wshs_parse whole, from a heap
 * block of its exact size so ASan sees any over-read. On WSHS_OK every
 * view must lie inside the input, the key must give a 28-byte accept, and
 * the pick, Origin normalization and 101 must stay inside their buffers;
 * a verdict must not change when more bytes follow a complete head, and
 * a byte-at-a-time feed with the resume hint must reach the same verdict,
 * else abort. Hosted build only -- mirrors tests/run.c's unity-include style,
 * but this file itself may use the standard library since it lives
 * outside src/. Seeds: fuzz/corpus/fuzz_wshead/. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "app/http1/ws/wshs.c"
#include "app/http1/ws/wshs_field.c"
#include "app/http1/ws/wshs_list.c"
#include "app/http1/ws/wshs_origin.c"
#include "app/http1/ws/wshs_pick.c"
#include "app/http1/ws/wshs_resp.c"
#include "common/bytes/text/text.c"
#include "crypto/pki/encoding/pem/pem.c"
#include "crypto/pki/encoding/pem/pem_emit.c"
#include "crypto/symmetric/hash/hash/sha1.c"

static int fz_inside(wired_span v, const u8* p, size_t n) {
  return v.n == 0 || (v.p >= p && v.p + v.n <= p + n);
}

static void fz_check_views(const wshs_req* r, const u8* p, size_t n) {
  const wired_span one[5] = {r->target, r->host, r->origin, r->key, r->ext};
  for (size_t i = 0; i < 5; i++) {
    if (!fz_inside(one[i], p, n)) {
      abort();
    }
  }
  for (size_t i = 0; i < r->nprotos; i++) {
    if (r->nprotos > WSHS_PROTO_MAX || !fz_inside(r->protos[i], p, n)) {
      abort();
    }
  }
}

static void fz_use(const wshs_req* r) {
  static const wired_span alpns[2] = {
      {(const u8*)"moqt-22", 7}, {(const u8*)"moqt-23", 7}};
  u8         acc[28], b[512];
  wired_span tok = {0, 0}, alpn = {0, 0};
  wired_obuf o = obuf_of(b, sizeof b);
  if (!wshs_accept_key(r->key, acc)) {
    abort();
  }
  if (wshs_pick(r, alpns, 2, &tok, &alpn) && tok.n == 0) {
    abort();
  }
  if (wshs_origin_norm(r->origin, &o) && o.len > r->origin.n) {
    abort();
  }
  o = obuf_of(b, sizeof b);
  (void)wshs_put_101(&o, acc, tok);
}

/* Fed one byte at a time with the resume hint, the first verdict that is
 * not WSHS_NEED_MORE must be the whole-input verdict v. */
static void fz_bytewise(const u8* p, size_t size, wshs_verdict v) {
  wshs_req     r;
  usz          scan = 0;
  wshs_verdict w    = WSHS_NEED_MORE;
  for (size_t n = 1; n <= size && w == WSHS_NEED_MORE; n++) {
    w = wshs_parse(wired_span_of(p, n), &scan, &r);
  }
  if (w != v) {
    abort();
  }
}

/* One byte more after a complete head must not change the verdict; the
 * copy sits in its own block of size + 1. */
static void fz_more(const uint8_t* data, size_t size, wshs_verdict v) {
  u8*      q    = malloc(size + 1);
  usz      scan = 0;
  wshs_req r;
  if (!q) {
    return;
  }
  memcpy(q, data, size);
  q[size] = 'x';
  if (wshs_parse(wired_span_of(q, size + 1), &scan, &r) != v) {
    abort();
  }
  free(q);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  u8*          p    = malloc(size ? size : 1);
  usz          scan = 0;
  wshs_req     r;
  wshs_verdict v;
  if (!p) {
    return 0;
  }
  memcpy(p, data, size);
  /* exactly size bytes, so ASan sees a 1-byte over-read */
  v = wshs_parse(wired_span_of(p, size), &scan, &r);
  if (v == WSHS_OK) {
    fz_check_views(&r, p, size);
    fz_use(&r);
  }
  fz_bytewise(p, size, v);
  if (v != WSHS_NEED_MORE) {
    fz_more(data, size, v);
  }
  free(p);
  return 0;
}
