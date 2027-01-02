#ifndef TLS_DTLS_DTLS_PUT_H
#define TLS_DTLS_DTLS_PUT_H

#include "common/bytes/span/span.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* 24-bit big-endian fields, and appending to a handshake message under
 * construction. An append that does not fit is left out; the builders'
 * buffers are sized for their fixed content and the certificate's length
 * is checked before the first one (dtls_cert_fits). */

static inline u32 dtls_get24(const u8* p) {
  return (u32)p[0] << 16 | (u32)p[1] << 8 | p[2];
}

static inline void dtls_set24(u8* p, u32 v) {
  p[0] = (u8)(v >> 16);
  be_put_be16(p + 1, (u16)v);
}

static inline void dtls_put(wired_obuf* o, const u8* p, usz n) {
  bytes_put(wired_mspan_of(o->p, o->cap), &o->len, wired_span_of(p, n));
}

static inline void dtls_put8(wired_obuf* o, u8 v) { dtls_put(o, &v, 1); }

static inline void dtls_put16(wired_obuf* o, u16 v) {
  u8 b[2];
  be_put_be16(b, v);
  dtls_put(o, b, 2);
}

static inline void dtls_put24(wired_obuf* o, u32 v) {
  u8 b[3];
  dtls_set24(b, v);
  dtls_put(o, b, 3);
}

#endif
