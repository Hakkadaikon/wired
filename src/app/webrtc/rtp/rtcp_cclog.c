#include "app/webrtc/rtp/rtcp_ccfb.h"
#include "app/webrtc/rtp/rtp.h"
#include "common/bytes/util/num.h"

/* When the packets of a stream came. */

void rtcp_cc_init(rtcp_cc_log* l, u32 ssrc) {
  *l      = (rtcp_cc_log){0};
  l->ssrc = ssrc;
}

static rtcp_cc_ent* rtcp_cc_at(rtcp_cc_log* l, u16 seq) {
  return &l->ent[seq % RTCP_CC_LOG];
}

static int rtcp_cc_has(const rtcp_cc_ent* e, u16 seq) {
  return e->used && e->seq == seq;
}

/* A first copy is stored; a repeated one may only add a CE mark. */
static void rtcp_cc_store(rtcp_cc_ent* e, u64 now_ms, u16 seq, u8 ecn) {
  if (!rtcp_cc_has(e, seq)) {
    *e = (rtcp_cc_ent){now_ms, seq, ecn, 1, 0};
  }
  if (ecn == 3) {
    e->ecn = 3;
  }
}

/* The next report covers seq too. */
static void rtcp_cc_widen(rtcp_cc_log* l, u16 seq) {
  if (rtp_seq_diff(seq, l->hi) > 0) {
    l->hi = seq;
  }
  if (rtp_seq_diff(seq, l->lo) < 0) {
    l->lo = seq;
  }
  l->fresh = 1;
}

/* Older than the log reaches: its entry may belong to a newer packet. */
static int rtcp_cc_old(const rtcp_cc_log* l, u16 seq) {
  return rtp_seq_diff(l->hi, seq) >= RTCP_CC_LOG;
}

void rtcp_cc_on_rtp(rtcp_cc_log* l, u64 now_ms, u16 seq, u8 ecn) {
  if (!l->live) {
    l->live = 1;
    l->lo   = seq;
    l->hi   = seq;
  }
  if (!rtcp_cc_old(l, seq)) {
    rtcp_cc_store(rtcp_cc_at(l, seq), now_ms, seq, ecn);
    rtcp_cc_widen(l, seq);
  }
}

const rtcp_cc_ent* rtcp_cc_find(const rtcp_cc_log* l, u16 seq) {
  const rtcp_cc_ent* e = &l->ent[seq % RTCP_CC_LOG];
  return rtcp_cc_has(e, seq) ? e : 0;
}

rtcp_cc_ent* rtcp_cc_untold(rtcp_cc_log* l, u16 seq) {
  rtcp_cc_ent* e = &l->ent[seq % RTCP_CC_LOG];
  return rtcp_cc_has(e, seq) && !e->told ? e : 0;
}

usz rtcp_cc_count(const rtcp_cc_log* l) {
  usz n = (usz)(u16)(l->hi - l->lo) + 1;
  return l->fresh ? (usz)u64_min(n, RTCP_CC_LOG) : 0;
}
