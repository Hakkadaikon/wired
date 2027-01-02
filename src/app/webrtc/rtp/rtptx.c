#include "app/webrtc/rtp/rtptx.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"
#include "common/platform/rng/rng.h"

/* Seconds from 1900 to 1970 (RFC 3550 4: NTP time). */
#define RTCP_NTP_UNIX 2208988800ull

int rtptx_init(rtptx* tx, u32 ssrc, u32 clock) {
  u8 r[6];
  *tx = (rtptx){0};
  if (!rng_bytes(r, sizeof r)) {
    return 0;
  }
  tx->ssrc    = ssrc;
  tx->clock   = clock;
  tx->seq     = be_get_be16(r) & 0x7fff;
  tx->ts_off  = be_get_be32(r + 2);
  tx->reports = 2;
  return 1;
}

void rtptx_next(rtptx* tx, u64 now_ms, u32 media_ts, rtp_hdr* h) {
  h->seq      = tx->seq++;
  h->ts       = media_ts + tx->ts_off;
  h->ssrc     = tx->ssrc;
  tx->last_ts = h->ts;
  tx->last_ms = now_ms;
  tx->reports = 0;
  tx->packets++;
  tx->octets += (u32)h->payload.n;
}

int rtptx_sr(rtptx* tx, u64 now_ms, u64 ntp, rtcp_sr* sr) {
  if (tx->reports >= 2) {
    return 0;
  }
  tx->reports++;
  sr->ssrc    = tx->ssrc;
  sr->ntp     = ntp;
  sr->rtp_ts  = tx->last_ts + (u32)((now_ms - tx->last_ms) * tx->clock / 1000);
  sr->packets = tx->packets;
  sr->octets  = tx->octets;
  return 1;
}

int rtptx_on_rb(rtptx* tx, u64 ntp, const rtcp_rb* rb) {
  i32 rtt      = (i32)((u32)(ntp >> 16) - rb->lsr - rb->dlsr);
  tx->fraction = rb->fraction;
  tx->lost     = rb->lost;
  if (!rb->lsr || rtt < 0) {
    return 0;
  }
  tx->rtt_ms = (u32)((u64)(u32)rtt * 1000 >> 16);
  return 1;
}

u64 rtcp_ntp(u64 unix_ms) {
  return (unix_ms / 1000 + RTCP_NTP_UNIX) << 32 |
         ((unix_ms % 1000) << 32) / 1000;
}

void rtptx_hist_init(rtptx_hist* h, rtptx_slot* slots, usz n) {
  h->slots  = slots;
  h->n      = n;
  h->credit = 0;
  for (usz i = 0; i < n; i++) {
    slots[i].state = RTPTX_FREE;
  }
}

int rtptx_hist_hold(rtptx_hist* h, u16 seq, wired_span pkt, usz pay) {
  rtptx_slot* s = &h->slots[seq % h->n];
  s->state      = RTPTX_FREE;
  if (pkt.n > sizeof s->data) {
    return 0;
  }
  s->seq     = seq;
  s->pay     = (u16)pay;
  s->state   = RTPTX_WAITS;
  s->resends = 0;
  s->len     = (u16)pkt.n;
  bytes_memcpy(s->data, pkt.p, pkt.n);
  return 1;
}

static int rtptx_slot_has(const rtptx_slot* s, u16 seq, u8 state) {
  return s->state == state && s->seq == seq;
}

rtptx_slot* rtptx_hist_take(rtptx_hist* h, u16 seq) {
  rtptx_slot* s = &h->slots[seq % h->n];
  if (!rtptx_slot_has(s, seq, RTPTX_WAITS)) {
    return 0;
  }
  s->state = RTPTX_FREE;
  return s;
}

void rtptx_hist_sealed(rtptx_hist* h, rtptx_slot* s, u64 now_ms, usz len) {
  s->state   = RTPTX_SEALED;
  s->sent_ms = now_ms;
  s->len     = (u16)len;
  h->credit  = (usz)u64_min(h->credit + len, RTPTX_CREDIT_MAX);
}

/* Long enough since the packet last went out for a NACK to mean that. */
static int rtptx_slot_due(const rtptx_slot* s, u64 now_ms, u32 rtt_ms) {
  return now_ms - s->sent_ms >= u64_max(rtt_ms, RTPTX_RESEND_MIN_MS);
}

static int rtptx_slot_allowed(const rtptx_hist* h, const rtptx_slot* s) {
  return s->resends < RTPTX_RESENDS && s->len <= h->credit;
}

static int rtptx_slot_may(
    const rtptx_hist* h, const rtptx_slot* s, u64 now_ms, u32 rtt_ms) {
  return rtptx_slot_due(s, now_ms, rtt_ms) && rtptx_slot_allowed(h, s);
}

wired_span rtptx_hist_get(rtptx_hist* h, u64 now_ms, u32 rtt_ms, u16 seq) {
  rtptx_slot* s = &h->slots[seq % h->n];
  if (!rtptx_slot_has(s, seq, RTPTX_SEALED) ||
      !rtptx_slot_may(h, s, now_ms, rtt_ms)) {
    return wired_span_of(0, 0);
  }
  s->sent_ms = now_ms;
  s->resends++;
  h->credit -= s->len;
  return wired_span_of(s->data, s->len);
}
