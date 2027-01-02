#include "app/webrtc/srtp/srtp_impl.h"
#include "common/bytes/util/num.h"

/* Streams by SSRC, the packet index estimate and the replay lists (RFC 3711
 * 3.2.3, 3.3.1, 3.3.2). */

static const srtp_win srtp_win_empty;

srtp_stream* srtp_find(srtp* s, u32 ssrc) {
  for (usz i = 0; i < s->n; i++) {
    if (s->streams[i].ssrc == ssrc) {
      return &s->streams[i];
    }
  }
  return 0;
}

int srtp_has_room(const srtp* s, const srtp_stream* st) {
  return st || s->n < SRTP_SSRC_MAX;
}

srtp_stream* srtp_store(srtp* s, srtp_stream* st, u32 ssrc) {
  if (!st) {
    st       = &s->streams[s->n++];
    st->ssrc = ssrc;
  }
  return st;
}

/* RFC 3711 Appendix A: the index of seq closest to top. Outside [0, 2^48)
 * there is none: before ROC 0 nothing was sent, and past the last ROC the
 * key is used up (9.2). */
static u64 srtp_estimate(const srtp_win* w, u16 seq) {
  i64 d   = (i64)seq - (i64)(w->top & 0xffff);
  i64 v   = (i64)(w->top >> 16) + (d < -32768) - (d > 32768);
  u64 idx = (u64)v << 16 | seq;
  return idx > SRTP_IDX_MAX ? SRTP_IDX_NONE : idx;
}

u64 srtp_index(const srtp_win* w, u16 seq) {
  return w->live ? srtp_estimate(w, seq) : seq;
}

static int srtp_win_has(const srtp_win* w, u64 idx) {
  return (int)(w->bits[idx % SRTP_WINDOW / 64] >> (idx % 64) & 1);
}

int srtp_win_ahead(const srtp_win* w, u64 idx) {
  return !w->live || idx > w->top;
}

static int srtp_win_gap(const srtp_win* w, u64 idx) {
  return w->top - idx < SRTP_WINDOW && !srtp_win_has(w, idx);
}

int srtp_win_fresh(const srtp_win* w, u64 idx) {
  return srtp_win_ahead(w, idx) || srtp_win_gap(w, idx);
}

/* Move top to idx: the bits of the indices passed over become 0. */
static void srtp_win_move(srtp_win* w, u64 idx) {
  u64 end = u64_min(idx, w->top + 1 + SRTP_WINDOW);
  for (u64 i = w->top + 1; i < end; i++) {
    w->bits[i % SRTP_WINDOW / 64] &= ~(1ull << (i % 64));
  }
  w->top  = idx;
  w->live = 1;
}

void srtp_win_add(srtp_win* w, u64 idx) {
  if (srtp_win_ahead(w, idx)) {
    srtp_win_move(w, idx);
  }
  w->bits[idx % SRTP_WINDOW / 64] |= 1ull << (idx % 64);
}

const srtp_win* srtp_win_rtp(const srtp_stream* st) {
  return st ? &st->rtp : &srtp_win_empty;
}

const srtp_win* srtp_win_rtcp(const srtp_stream* st) {
  return st ? &st->rtcp : &srtp_win_empty;
}
