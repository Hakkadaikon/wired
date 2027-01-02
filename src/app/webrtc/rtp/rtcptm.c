#include "app/webrtc/rtp/rtcptm.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/num.h"
#include "common/platform/rng/rng.h"

/* RFC 3550 6.3.1: the fixed minimum, for timeouts only (6.2). */
#define RTCPTM_TMIN_MS 5000

/* avg_rtcp_size * n / bw, in ms. */
static u64 rtcptm_nc(const rtcptm* t, u32 n, u64 bw) {
  return bw ? (u64)t->avg16 * n * 1000 / 16 / bw : RTCPTM_NEVER;
}

/* n * C of 6.3.1 step 1 as RFC 3556 2 has it, for a sender or a receiver:
 * senders have a share of their own as long as they are no more than it. */
static u64 rtcptm_calc(const rtcptm* t, int sender) {
  u64 both = (u64)t->tx_bw + t->rx_bw;
  if (t->senders * both > (u64)t->members * t->tx_bw) {
    return rtcptm_nc(t, t->members, both);
  }
  return sender ? rtcptm_nc(t, t->senders, t->tx_bw)
                : rtcptm_nc(t, t->members - t->senders, t->rx_bw);
}

/* ms times a random factor from 0.5 to 1.5. Without random octets the
 * factor is 0.5 and the timer still works. */
static u64 rtcptm_dither(u64 ms) {
  u8 r[2] = {0, 0};
  rng_bytes(r, sizeof r);
  return ms * (0x8000u + be_get_be16(r)) >> 16;
}

/* T: 6.3.1 steps 3-5, with Tmin = 0. */
static u64 rtcptm_draw(const rtcptm* t) {
  return rtcptm_dither(rtcptm_calc(t, t->we_sent)) * 100000 / 121828;
}

void rtcptm_share(rtcptm* t, u32 tx, u32 rx) {
  if (t->tx_bw == tx && t->rx_bw == rx) {
    return;
  }
  t->tx_bw = tx;
  t->rx_bw = rx;
  t->tn    = u64_min(t->tn, t->tp + rtcptm_draw(t));
}

void rtcptm_init(rtcptm* t, u64 now_ms, u32 bw, u32 rr_ms, usz size) {
  *t = (rtcptm){0};
  rtcptm_share(t, (u32)u64_max(bw / 4, 1), (u32)u64_max(bw - bw / 4, 1));
  t->rr_ms       = rr_ms;
  t->avg16       = 16 * (u32)(size + RTCPTM_IP_UDP);
  t->members     = 1;
  t->pmembers    = 1;
  t->allow_early = 1;
  t->tp          = now_ms;
  t->tn          = now_ms + rtcptm_draw(t);
}

/* Reverse reconsideration (6.3.4): tn and tp move towards now by the share
 * of members that is left. */
static void rtcptm_shrink(rtcptm* t, u64 now_ms) {
  i64 ahead = (i64)(t->tn - now_ms); /* tp, too, may lie ahead (4585 3.5.2) */
  i64 since = (i64)(t->tp - now_ms);
  t->tn     = now_ms + (u64)(ahead * t->members / t->pmembers);
  t->tp     = now_ms + (u64)(since * t->members / t->pmembers);
}

void rtcptm_members(
    rtcptm* t, u64 now_ms, u32 members, u32 senders, int we_sent) {
  t->members = members;
  t->senders = senders;
  t->we_sent = we_sent != 0;
  if (members < t->pmembers) {
    rtcptm_shrink(t, now_ms);
    t->pmembers = members;
  }
}

void rtcptm_count(rtcptm* t, usz size) {
  t->avg16 += (u32)(size + RTCPTM_IP_UDP) - t->avg16 / 16;
}

/* tn has come; with the interval drawn again it still has (6.3.6). If not,
 * tn moves. */
static int rtcptm_expired(rtcptm* t, u64 now_ms) {
  if (now_ms < t->tn) {
    return 0;
  }
  t->tn = t->tp + rtcptm_draw(t);
  return t->tn <= now_ms;
}

/* RFC 4585 3.5.3: a regular packet is due, or T_rr_interval holds it. */
static int rtcptm_regular(const rtcptm* t, u64 now_ms) {
  return !t->sent_rr || t->last + rtcptm_dither(t->rr_ms) <= now_ms;
}

static int rtcptm_choose(rtcptm* t, u64 now_ms, int waiting) {
  if (!rtcptm_regular(t, now_ms)) {
    return waiting ? RTCPTM_FEEDBACK : RTCPTM_NONE;
  }
  t->sent_rr = 1;
  t->last    = now_ms;
  return RTCPTM_REGULAR;
}

int rtcptm_tick(rtcptm* t, u64 now_ms, int waiting) {
  if (!rtcptm_expired(t, now_ms)) {
    return RTCPTM_NONE;
  }
  t->tp          = now_ms;
  t->tn          = now_ms + rtcptm_draw(t);
  t->pmembers    = t->members;
  t->allow_early = 1;
  return rtcptm_choose(t, now_ms, waiting);
}

/* RFC 4585 3.5.2 step 4a: early feedback is spent, the regular packet may
 * still be in time. */
static int rtcptm_held(const rtcptm* t, u64 now_ms, u32 max_delay_ms) {
  return t->tn - now_ms < max_delay_ms ? RTCPTM_WAIT : RTCPTM_DROP;
}

/* Early feedback borrows from the next regular packet: where there is none,
 * there is nothing to borrow (RFC 3556 2). */
static int rtcptm_may_early(const rtcptm* t) {
  return t->allow_early && rtcptm_interval(t) < RTCPTM_NEVER;
}

int rtcptm_early(rtcptm* t, u64 now_ms, u32 max_delay_ms) {
  u64 tn = t->tn;
  if (now_ms >= tn) {
    return RTCPTM_WAIT; /* step 3a */
  }
  if (!rtcptm_may_early(t)) {
    return rtcptm_held(t, now_ms, max_delay_ms);
  }
  t->allow_early = 0; /* step 6: the next regular packet is skipped */
  t->tn          = tn + (tn - t->tp);
  t->tp          = tn;
  return RTCPTM_SEND;
}

/* A receiver that may not send RTCP is heard by its RTP, or not at all. */
u64 rtcptm_timeout(const rtcptm* t) {
  u64 td = rtcptm_calc(t, 0);
  return 5 * u64_max(td < RTCPTM_NEVER ? td : 0, RTCPTM_TMIN_MS);
}

u64 rtcptm_interval(const rtcptm* t) { return rtcptm_calc(t, t->we_sent); }
