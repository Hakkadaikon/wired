#include "app/webrtc/rtp/rtpnack.h"

#include "app/webrtc/rtp/rtp.h"
#include "common/bytes/util/num.h"

void rtpnack_init(rtpnack* k) { *k = (rtpnack){0}; }

/* Remove seq from the list, keeping its order. */
static void rtpnack_remove(rtpnack* k, u16 seq) {
  usz w = 0;
  for (usz i = 0; i < k->n; i++) {
    k->ent[w] = k->ent[i];
    w += k->ent[i].seq != seq;
  }
  k->n = w;
}

/* hi moves forward to seq; the numbers between are missing. */
static int rtpnack_advance(rtpnack* k, u64 now_ms, u16 seq) {
  usz skipped = (u16)(seq - k->hi - 1);
  u16 first   = (u16)(k->hi + 1);
  k->hi       = seq;
  if (skipped > RTPNACK_MAX - k->n) {
    k->n = 0;
    return 0;
  }
  for (usz i = 0; i < skipped; i++) {
    k->ent[k->n++] =
        (rtpnack_ent){now_ms + RTPNACK_REORDER_MS, (u16)(first + i), 0};
  }
  return 1;
}

static void rtpnack_first(rtpnack* k, u16 seq) {
  k->live = 1;
  k->hi   = seq;
}

int rtpnack_on_rtp(rtpnack* k, u64 now_ms, u16 seq) {
  if (!k->live) {
    rtpnack_first(k, seq);
  }
  if (rtp_seq_diff(seq, k->hi) > 0) {
    return rtpnack_advance(k, now_ms, seq);
  }
  rtpnack_remove(k, seq);
  return 1;
}

/* e is due: count a request and set the time of the next one. */
static int rtpnack_ask(rtpnack_ent* e, u64 now_ms, u64 wait) {
  if (e->next_ms > now_ms) {
    return 0;
  }
  e->next_ms = now_ms + wait;
  e->tries++;
  return 1;
}

static int rtpnack_done(const rtpnack_ent* e, u64 now_ms) {
  return e->tries >= RTPNACK_TRIES && e->next_ms <= now_ms;
}

/* Give up what was asked for often enough and is due again. */
static void rtpnack_expire(rtpnack* k, u64 now_ms) {
  usz w = 0;
  for (usz i = 0; i < k->n; i++) {
    k->ent[w] = k->ent[i];
    w += !rtpnack_done(&k->ent[i], now_ms);
  }
  k->n = w;
}

usz rtpnack_due(rtpnack* k, u64 now_ms, u32 rtt_ms, u16* seq, usz cap) {
  u64 wait = u64_max(rtt_ms, RTPNACK_RETRY_MIN_MS);
  usz n    = 0;
  rtpnack_expire(k, now_ms);
  for (usz i = 0; n < cap && i < k->n; i++) {
    seq[n] = k->ent[i].seq;
    n += (usz)rtpnack_ask(&k->ent[i], now_ms, wait);
  }
  return n;
}
