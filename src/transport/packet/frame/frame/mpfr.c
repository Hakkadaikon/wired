#include "transport/packet/frame/frame/mpfr.h"

#include "transport/packet/frame/frame/mpfr_impl.h"
#include "transport/packet/frame/frame/ncid_check.h"

/* RFC 10069 4.2-4.7: varints after the type, by type - MPFR_PATH_ABANDON; 0
 * for PATH_NEW_CONNECTION_ID, which has its own codec. */
static const u8 MPFR_PAIR_VALUES[] = {2, 2, 2, 0, 2, 1, 1, 2};

/* 0 when type is not an mpfr_pair. */
static usz mpfr_pair_values(u64 type) {
  u64 i = type - MPFR_PATH_ABANDON;
  return i < sizeof MPFR_PAIR_VALUES ? MPFR_PAIR_VALUES[i] : 0;
}

usz mpfr_pair_encode(u8* out, usz cap, const mpfr_pair* f) {
  wired_mspan o   = wired_mspan_of(out, cap);
  usz         off = 0;
  usz         n   = mpfr_pair_values(f->type);
  int         ok  = n != 0;
  ok &= varint_put(o, &off, f->type);
  for (usz i = 0; i < n; i++) {
    ok &= varint_put(o, &off, f->v[i]);
  }
  return ok ? off : 0;
}

usz mpfr_pair_decode(const u8* p, usz n, mpfr_pair* f) {
  wired_span in  = wired_span_of(p, n);
  usz        off = 0;
  *f             = (mpfr_pair){0};
  int ok         = varint_take(in, &off, &f->type);
  usz values     = mpfr_pair_values(f->type);
  ok &= values != 0;
  for (usz i = 0; i < values; i++) {
    ok &= varint_take(in, &off, &f->v[i]);
  }
  return ok ? off : 0;
}

static int mpfr_ncid_ok(const ncid_frame* f) {
  return ncid_check(f->seq, f->retire_prior_to, f->cid_len);
}

/* RFC 10069 4.4: after the Path Identifier the frame is NEW_CONNECTION_ID's
 * body. ncid_encode puts its own type byte on the head's last byte, which is
 * then put back. */
static usz mpfr_ncid_body(u8* out, usz cap, usz head, const ncid_frame* f) {
  u8  last      = out[head - 1];
  usz n         = ncid_encode(out + head - 1, cap - head + 1, f);
  out[head - 1] = last;
  return n ? head - 1 + n : 0;
}

usz mpfr_ncid_encode(u8* out, usz cap, u64 path_id, const ncid_frame* f) {
  usz head = mpfr_head_put(out, cap, MPFR_PATH_NEW_CONNECTION_ID, path_id);
  if (!head || !mpfr_ncid_ok(f)) {
    return 0;
  }
  return mpfr_ncid_body(out, cap, head, f);
}

static int mpfr_ncid_read(usz body, const ncid_frame* f) {
  return body && mpfr_ncid_ok(f);
}

/* ncid_decode skips the byte in front of the Sequence Number unread. RFC 9000
 * 19.15: Retire Prior To above the Sequence Number is a malformed frame. */
usz mpfr_ncid_decode(const u8* p, usz n, u64* path_id, ncid_frame* f) {
  usz head = mpfr_head_take(p, n, MPFR_PATH_NEW_CONNECTION_ID, path_id);
  usz body;
  if (!head) {
    return 0;
  }
  body = ncid_decode(p + head - 1, n - head + 1, f);
  return mpfr_ncid_read(body, f) ? head - 1 + body : 0;
}
