#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* What may go out now, in 1/1000 bit, and how much feedback is read. */

/* What may go out at once after a pause is a round trip's worth (RFC 5348
 * 4.6), 40 ms at most, but never less than what is due between two ticks: "the
 * TFRC sender must be allowed to send short bursts" where the timer is coarse
 * (8.3). On a busy host that is longer than the 20 ms the ticks are meant to
 * have; what is not sent then would be lost for good. */
#define RTCPEER_CC_TICK_MS 20
#define RTCPEER_CC_TICK_MAX_MS 100
#define RTCPEER_CC_BURST_MS 40
/* Audio runs up a debt of this much at most; video pays for it. */
#define RTCPEER_CC_DEBT_MS 1000

/* 1 bit/s for 1 ms is 1/1000 bit, the unit of tokens. */
static i64 rtcpeer_cc_burst(const rtcpeer* p) {
  u64 rtt = u64_min(p->cc.rate.rtt_ms, RTCPEER_CC_BURST_MS);
  u64 due = u64_max(p->cc.gran_ms, RTCPEER_CC_TICK_MS);
  return (i64)rtcpeer_cc_bps(p) * (i64)u64_max(rtt, due);
}

void rtcpeer_cc_ticked(rtcpeer* p) {
  u64 gap       = p->r->now_ms - p->cc.tick_ms;
  u32 less      = p->cc.gran_ms - p->cc.gran_ms / 16;
  p->cc.tick_ms = p->r->now_ms;
  p->cc.gran_ms = (u32)u64_min(u64_max(gap, less), RTCPEER_CC_TICK_MAX_MS);
}

/* A burst is a round trip's worth at most, also after a pause or a cut. */
void rtcpeer_cc_fill(rtcpeer* p) {
  i64 ms       = (i64)u64_min(p->r->now_ms - p->cc.tok_ms, RTCPEER_CC_DEBT_MS);
  i64 cap      = rtcpeer_cc_burst(p);
  i64 sum      = p->cc.tokens + (i64)rtcpeer_cc_bps(p) * ms;
  p->cc.tokens = sum > cap ? cap : sum;
  p->cc.tok_ms = p->r->now_ms;
}

void rtcpeer_cc_start(rtcpeer* p) {
  p->cc.tokens = rtcpeer_cc_burst(p);
  p->cc.tok_ms = p->r->now_ms;
}

void rtcpeer_cc_pay(rtcpeer* p, usz octets) {
  i64 low = -(i64)rtcpeer_cc_bps(p) * RTCPEER_CC_DEBT_MS;
  p->cc.tokens -= (i64)octets * 8000;
  p->cc.tokens = p->cc.tokens < low ? low : p->cc.tokens;
}

int rtcpeer_cc_may_read(const rtcpeer* p, rtcpeer_cc_read* r, u32 n, u32 most) {
  if (p->r->now_ms - r->from >= RTCPEER_CC_READ_MS) {
    *r = (rtcpeer_cc_read){p->r->now_ms, 0};
  }
  if (r->n >= most) {
    return 0;
  }
  r->n += n;
  return 1;
}
