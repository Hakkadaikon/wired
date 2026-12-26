#ifndef TRANSPORT_PACKET_FRAME_FRAME_MPFR_IMPL_H
#define TRANSPORT_PACKET_FRAME_FRAME_MPFR_IMPL_H

/* Internal to the mpfr*.c pieces of this directory: the type and Path
 * Identifier in front of a frame that extends one of RFC 9000. */

#include "common/bytes/span/span.h"
#include "common/bytes/varint/varint.h"
#include "transport/packet/frame/frame/mpfr.h"

/* Write type and path_id. Returns the bytes written, 0 without room. */
static inline usz mpfr_head_put(u8* out, usz cap, u64 type, u64 path_id) {
  wired_mspan o   = wired_mspan_of(out, cap);
  usz         off = 0;
  int         ok  = varint_put(o, &off, type);
  ok &= varint_put(o, &off, path_id);
  return ok ? off : 0;
}

/* Read type and *path_id. Returns the bytes read, 0 when truncated or of
 * another type. */
static inline usz mpfr_head_take(const u8* p, usz n, u64 type, u64* path_id) {
  wired_span in  = wired_span_of(p, n);
  usz        off = 0;
  u64        got = 0;
  int        ok  = varint_take(in, &off, &got);
  ok &= varint_take(in, &off, path_id);
  return ok && got == type ? off : 0;
}

#endif
