#include "tls/handshake/core/tls/alpn.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/handshake/core/tls/alpn_match.h"

/* A single protocol name fits one byte and leaves room for the 3-byte head. */
static int alpn_fits(usz proto_len, usz cap) {
  if (proto_len == 0 || proto_len > 0xFF) {
    return 0;
  }
  return 3 + proto_len <= cap;
}

/* RFC 7301 3.1: list length(2) + name length(1) + proto. */
usz tls_alpn_encode(wired_obuf* out, wired_span proto) {
  usz off = 3;
  if (!alpn_fits(proto.n, out->cap)) {
    return 0;
  }
  be_put_be16(out->p, (u16)(1 + proto.n));
  out->p[2] = (u8)proto.n;
  bytes_put(
      wired_mspan_of(out->p, out->cap), &off,
      wired_span_of(proto.p, proto.n)); /* room checked above */
  out->len = off;
  return off;
}

/* A pre-prefixed body fits the outer 2-byte length and the list cap. */
static int alpn_list_fits(usz body_n, usz cap) {
  if (body_n == 0 || body_n > TLS_ALPN_LIST_MAX) {
    return 0;
  }
  return 2 + body_n <= cap;
}

/* RFC 7301 3.1: list length(2) + the caller's already-prefixed body. */
usz tls_alpn_encode_list(wired_obuf* out, wired_span body) {
  usz off = 2;
  if (!alpn_list_fits(body.n, out->cap)) {
    return 0;
  }
  be_put_be16(out->p, (u16)body.n);
  bytes_put(wired_mspan_of(out->p, out->cap), &off, body); /* room checked */
  out->len = off;
  return off;
}

/* One entry at m[p] (end bounds the list): non-empty and fits (RFC 7301
 * 3.1: ProtocolName<1..2^8-1>). */
static int tls_alpn_entry_fits(const u8* m, usz p, usz end) {
  usz n = m[p];
  return n != 0 && p + 1 + n <= end;
}

int tls_alpn_list_ok(const u8* m, usz p, usz end) {
  while (p < end) {
    if (!tls_alpn_entry_fits(m, p, end)) {
      return 0;
    }
    p += 1 + (usz)m[p];
  }
  return 1;
}

int tls_alpn_member(const u8* m, usz p, usz end, wired_span want) {
  while (p < end) {
    if (tls_alpn_equal(wired_span_of(m + p + 1, m[p]), want)) {
      return 1;
    }
    p += 1 + (usz)m[p];
  }
  return 0;
}
