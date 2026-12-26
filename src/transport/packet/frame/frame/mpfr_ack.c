#include "transport/packet/frame/frame/ack_impl.h"
#include "transport/packet/frame/frame/mpfr_impl.h"

/* RFC 10069 4.1: PATH_ACK is a type, a Path Identifier and the rest of an ACK
 * frame. ack_encode puts its own type byte on the head's last byte, which is
 * then put back. */
usz mpfr_ack_encode(u8* out, usz cap, u64 path_id, const ack_frame* f) {
  u64 type = MPFR_PATH_ACK + (f->has_ecn != 0);
  usz head = mpfr_head_put(out, cap, type, path_id);
  usz n;
  u8  last;
  if (!head) {
    return 0;
  }
  last          = out[head - 1];
  n             = ack_encode(out + head - 1, cap - head + 1, f);
  out[head - 1] = last;
  return n ? head - 1 + n : 0;
}

usz mpfr_ack_decode(const u8* p, usz n, u64* path_id, ack_frame* f) {
  usz head   = mpfr_head_take(p, n, MPFR_PATH_ACK, path_id);
  f->has_ecn = !head;
  if (!head) {
    head = mpfr_head_take(p, n, MPFR_PATH_ACK_ECN, path_id);
  }
  return head ? ack_take_body(wired_span_of(p, n), head, f) : 0;
}
