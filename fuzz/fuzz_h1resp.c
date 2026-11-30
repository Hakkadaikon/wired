/* libFuzzer harness for the HTTP/1.1 response parser: the input after its
 * first byte is a response stream, parsed once whole and once cut into
 * pieces of 1..7 bytes whose lengths come from the first byte (a
 * xorshift walk); the first byte mod 3 also picks the end: none, a close
 * with close_notify, or one without. The two runs must agree (result,
 * status, body), and a final result must not move when more bytes come,
 * else abort. The stream sits in a heap block of its exact size so ASan
 * sees any over-read; the body cap is 64 bytes so the cap path is
 * reached. Hosted build only -- mirrors tests/run.c's unity-include style,
 * but this file itself may use the standard library since it lives
 * outside src/. Seeds: fuzz/corpus/fuzz_h1resp/. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "app/http1/h1/h1resp.c"
#include "app/http1/h1/h1resp_chunk.c"
#include "app/http1/h1/h1resp_field.c"
#include "app/http1/h1/h1resp_head.c"
#include "common/bytes/util/ct.h"

/* A final result (DONE or ERR) must not move when more bytes come. */
static int fz_moved(int res, const u8* p, size_t n);

static h1resp fz_a;
static h1resp fz_b;
static u8     fz_body_a[64];
static u8     fz_body_b[64];

/* eof: 0 none, 1 the stream ends with close_notify, 2 without it */
static int fz_run(h1resp* r, const u8* p, size_t n, u8 seed, int eof) {
  u32    x   = seed | 1u;
  size_t off = 0;
  int    res = h1resp_take(r, wired_span_of(p, 0));
  while (off < n) {
    size_t k = seed ? 1 + (x % 7) : n - off; /* seed 0: one piece */
    if (k > n - off) {
      k = n - off;
    }
    res = h1resp_take(r, wired_span_of(p + off, k));
    off += k;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
  }
  return eof ? h1resp_eof(r, eof == 1) : res;
}

static int fz_moved(int res, const u8* p, size_t n) {
  u16    st  = fz_a.status;
  size_t len = fz_a.len;
  if (res == H1RESP_MORE) {
    return 0;
  }
  return h1resp_take(&fz_a, wired_span_of(p, n)) != res || fz_a.status != st ||
         fz_a.len != len;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  int    ra;
  int    rb;
  size_t n;
  u8*    in;
  if (size == 0) {
    return 0;
  }
  n  = size - 1;
  in = malloc(n); /* exact size; NULL with n == 0 is never read */
  if (in == NULL && n != 0) {
    return 0;
  }
  bytes_memcpy(in, data + 1, n);
  h1resp_init(&fz_a, wired_mspan_of(fz_body_a, sizeof(fz_body_a)));
  h1resp_init(&fz_b, wired_mspan_of(fz_body_b, sizeof(fz_body_b)));
  ra = fz_run(&fz_a, in, n, 0, data[0] % 3);
  rb = fz_run(&fz_b, in, n, (u8)(data[0] | 2), data[0] % 3);
  if (ra != rb || fz_a.status != fz_b.status || fz_a.len != fz_b.len ||
      ct_diffn(fz_body_a, fz_body_b, fz_a.len) != 0 || fz_moved(ra, in, n)) {
    abort();
  }
  free(in);
  return 0;
}
