#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* The bandwidth of RTCP (RFC 3550 6.2, RFC 3556). */

/* What media and RTCP of a peer take together, in bit/s: a few streams of
 * video each way. */
#define RTCPEER_CC_SESSION 4000000
/* More is not taken from an offer: a quarter of it. */
#define RTCPEER_CC_RTCP_MAX (RTCPEER_CC_SESSION / 4)
/* Least time between two full reports. Less tells nobody anything new and
 * costs the peer 200 kbit/s, 5 % of the session. */
#define RTCPEER_CC_RR_MS 1000
/* No trr-int above this is used: the circuit breaker would see too little
 * (RFC 8083 4.1, 4.3). */
#define RTCPEER_CC_RR_MAX_MS 4000

/* ---- one section ---- */

typedef struct {
  u32 tx, rx; /* bit/s of senders and receivers */
} rtcpeer_cc_bw;

static u32 rtcpeer_cc_or(u32 v, u32 other) {
  return v == RTCSDP_BW_NONE ? other : v;
}

/* RFC 3556 2: with one of b=RS and b=RR the other is the rest of the total;
 * without both the senders have a quarter, or what is configured. */
static rtcpeer_cc_bw rtcpeer_cc_bw_of(const rtcpeer_line* l, u32 all, u32 pct) {
  u32 tx = all / 100 * pct;
  if (l->rr_bps != RTCSDP_BW_NONE) {
    tx = all - (u32)u64_min(l->rr_bps, all);
  }
  tx = rtcpeer_cc_or(l->rs_bps, tx);
  return (rtcpeer_cc_bw){
      tx, rtcpeer_cc_or(l->rr_bps, all - (u32)u64_min(tx, all))};
}

/* ---- all sections ---- */

static u32 rtcpeer_cc_pct(u8 v, u32 other) { return v ? v : other; }

static u32 rtcpeer_cc_rtp_n(const rtcpeer* p) {
  u32 n = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    n += (u32)rtcpeer_is_media(&p->g.line[i]);
  }
  return n;
}

/* The values of bundled sections add up (RFC 9143 7.1.2, RFC 8859 5.2). */
static void rtcpeer_cc_bw_sum(const rtcpeer* p, u64* tx, u64* rx) {
  const wired_rtc_cfg* c = &p->r->cfg;
  u32 all = RTCPEER_CC_SESSION / 100 * rtcpeer_cc_pct(c->rtcp_pct, 5) /
            (u32)u64_max(rtcpeer_cc_rtp_n(p), 1);
  *tx = *rx = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    if (rtcpeer_is_media(&p->g.line[i])) {
      rtcpeer_cc_bw b = rtcpeer_cc_bw_of(
          &p->g.line[i], all, rtcpeer_cc_pct(c->rtcp_tx_pct, 25));
      *tx += b.tx;
      *rx += b.rx;
    }
  }
}

/* Octets per second; a little is never nothing, which means no RTCP. */
static u32 rtcpeer_cc_octets(u64 bps) {
  return (u32)((u64_min(bps, RTCPEER_CC_RTCP_MAX) + 7) / 8);
}

/* ---- trr-int ---- */

/* One compound packet reports for all sections: the longest time holds. */
static u32 rtcpeer_cc_trr(const rtcpeer* p) {
  u32 ms = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    ms = (u32)u64_max(ms, p->g.line[i].trr_ms);
  }
  return ms ? (u32)u64_min(ms, RTCPEER_CC_RR_MAX_MS) : RTCPEER_CC_RR_MS;
}

/* ---- the timer ---- */

void rtcpeer_rtcp_lines(rtcpeer* p) {
  u64 tx, rx;
  rtcpeer_cc_bw_sum(p, &tx, &rx);
  rtcptm_share(&p->g.tm, rtcpeer_cc_octets(tx), rtcpeer_cc_octets(rx));
  p->g.tm.rr_ms = rtcpeer_cc_trr(p);
}

void rtcpeer_rtcp_up(rtcpeer* p) {
  u64 tx, rx;
  rtcpeer_cc_bw_sum(p, &tx, &rx);
  rtcptm_init(
      &p->g.tm, p->r->now_ms, rtcpeer_cc_octets(tx + rx), rtcpeer_cc_trr(p),
      WIRED_RTC_MTU);
  rtcpeer_rtcp_lines(p);
}
