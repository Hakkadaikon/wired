#include "app/http1/h1/h1resp_impl.h"

/* Chunked transfer coding (RFC 9112 7.1) and the shared number reader. */

static int h1resp_dig_at(wired_span s, usz i, int (*dig)(u8));
static int h1resp_shift(u64* v, u64 d, u64 base);
static int h1resp_ext_sep(u8 c);
static int h1resp_size_ok(wired_span l, usz n);

static int h1resp_dig_at(wired_span s, usz i, int (*dig)(u8)) {
  return i < s.n && dig(s.p[i]) >= 0;
}

/* *v = *v * base + d; 0 (and *v left alone) when that passes 2^64-1. */
static int h1resp_shift(u64* v, u64 d, u64 base) {
  if (*v > ((u64)-1 - d) / base) {
    return 0;
  }
  *v = *v * base + d;
  return 1;
}

usz h1resp_num(wired_span s, u64 base, int (*dig)(u8), u64* out) {
  usz i = 0;
  *out  = 0;
  while (h1resp_dig_at(s, i, dig)) {
    if (!h1resp_shift(out, (u64)dig(s.p[i]), base)) {
      return 0;
    }
    i++;
  }
  return i;
}

/* RFC 9112 7.1.1: chunk-ext = *( BWS ";" BWS name [ BWS "=" BWS val ] ).
 * Extensions are skipped unread; the line buffer caps their length. */
static int h1resp_ext_sep(u8 c) { return c == ';' || h1resp_ws(c); }

static int h1resp_size_ok(wired_span l, usz n) {
  return n > 0 && (n == l.n || h1resp_ext_sep(l.p[n]));
}

/* RFC 9112 7.1: chunk-size is 1*HEXDIG; 0 is the last-chunk. */
u8 h1resp_on_chunk_size(h1resp* r, wired_span l) {
  usz n = h1resp_num(l, 16, ascii_hex, &r->left);
  if (!h1resp_size_ok(l, n)) {
    return H1RESP_ST_ERR;
  }
  return r->left == 0 ? H1RESP_ST_TRAILER : H1RESP_ST_CHUNK_DATA;
}

u8 h1resp_on_chunk_crlf(h1resp* r, wired_span l) {
  (void)r;
  return l.n == 0 ? H1RESP_ST_CHUNK_SIZE : H1RESP_ST_ERR;
}

/* RFC 9112 7.1.2: trailer fields are skipped (they may not change the
 * framing); the empty line ends the message. */
u8 h1resp_on_trailer(h1resp* r, wired_span l) {
  (void)r;
  return l.n == 0 ? H1RESP_ST_DONE : H1RESP_ST_TRAILER;
}
