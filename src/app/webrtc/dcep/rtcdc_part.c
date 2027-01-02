#include "app/webrtc/dcep/rtcdc_impl.h"
#include "common/bytes/util/bytes.h"

/* Messages that come in pieces (sctp_io.on_part): data channels know whole
 * ones only (RFC 8831 6.6). */

static int rtcdc_part_is(const rtcdc_part* p, u16 sid) {
  return p->used && p->sid == sid;
}

static rtcdc_part* rtcdc_part_find(rtcdc* d, u16 sid) {
  for (usz i = 0; i < RTCDC_PARTS; i++) {
    if (rtcdc_part_is(&d->part[i], sid)) {
      return &d->part[i];
    }
  }
  return 0;
}

static rtcdc_part* rtcdc_part_new(rtcdc* d, u16 sid) {
  for (usz i = 0; i < RTCDC_PARTS; i++) {
    if (!d->part[i].used) {
      d->part[i].used = 1;
      d->part[i].sid  = sid;
      d->part[i].n    = 0;
      return &d->part[i];
    }
  }
  return 0;
}

/* The first piece takes a buffer; without one the channel ends, and the
 * later pieces find none. */
static rtcdc_part* rtcdc_part_begin(rtcdc_call* c, u16 sid) {
  rtcdc_part* p = rtcdc_part_new(c->d, sid);
  if (!p) {
    rtcdc_shut(c, sid);
  }
  return p;
}

static rtcdc_part* rtcdc_part_of(rtcdc_call* c, u16 sid, u32 off) {
  return off ? rtcdc_part_find(c->d, sid) : rtcdc_part_begin(c, sid);
}

static void rtcdc_part_add(rtcdc_part* p, wired_span piece) {
  bytes_memcpy(p->b + p->n, piece.p, piece.n);
  p->n += (u32)piece.n;
}

/* SCTP keeps the whole within SCTP_MSG_MAX. */
static void rtcdc_part_end(rtcdc_call* c, rtcdc_part* p, u32 ppid, int state) {
  if (state == SCTP_PART_END) {
    rtcdc_take(c, p->sid, ppid, wired_span_of(p->b, p->n));
  }
  if (state != SCTP_PART_MORE) {
    p->used = 0;
  }
}

void rtcdc_sctp_part(
    void* ctx, u16 sid, u32 ppid, u32 off, wired_span piece, int state) {
  rtcdc_call* c = ctx;
  rtcdc_part* p = rtcdc_part_of(c, sid, off);
  if (p) {
    rtcdc_part_add(p, piece);
    rtcdc_part_end(c, p, ppid, state);
  }
}

void rtcdc_part_reset(rtcdc* d) {
  for (usz i = 0; i < RTCDC_PARTS; i++) {
    d->part[i].used = 0;
  }
}
