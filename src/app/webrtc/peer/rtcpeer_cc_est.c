#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* What the browser says about the path, in the form that was agreed: a
 * report on every packet, or its own estimate. */

/* Time between two looks for packets that stay missing: one that was only
 * overtaken is reported as received by then. */
#define RTCPEER_CC_SWEEP_MS 50

/* ---- what is missing ---- */

static u32 rtcpeer_cc_sweep_all(rtcpeer* p) {
  u32 lost = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    lost += rcsent_sweep(&p->cc.tx[i].log);
  }
  for (usz i = 0; i < RTCPEER_CC_TCC_LOGS; i++) {
    lost += rcsent_sweep(&p->cc.tcc[i]);
  }
  return lost;
}

static void rtcpeer_cc_sweep(rtcpeer* p) {
  if (p->r->now_ms >= p->cc.sweep_ms + RTCPEER_CC_SWEEP_MS) {
    rcnada_lost(&p->cc.rate.nada, rtcpeer_cc_sweep_all(p));
    p->cc.sweep_ms = p->r->now_ms;
  }
}

/* ---- the end of a report ---- */

/* Packets sent in the running interval near the rate, or frames left out. */
static int rtcpeer_cc_limited(const rtcpeer* p) {
  u64 ms     = u64_max(p->r->now_ms - p->cc.iv_ms, 100);
  u64 octets = (u64)p->cc.sum[0].octets + p->cc.sum[1].octets;
  return p->cc.tight ||
         octets * 8000 / ms * 4 >= (u64)rcrate_bps(&p->cc.rate) * 3;
}

/* A report without a packet that was sent is none. */
void rtcpeer_cc_reported(rtcpeer* p) {
  rtcpeer_cc_sweep(p);
  if (p->cc.rate.nada.packets) {
    rcrate_feedback(&p->cc.rate, p->r->now_ms, rtcpeer_cc_limited(p));
  }
}

/* ---- what is not reported ---- */

static int rtcpeer_cc_covered(const rtcpeer_line* l) {
  return l->tcc_ext || (l->fb & RTCSDP_FB_CCFB);
}

void rtcpeer_cc_expect(rtcpeer* p, usz m, u32 octets) {
  if (!rtcpeer_cc_covered(&p->g.line[m])) {
    rcnada_other(&p->cc.rate.nada, octets);
  }
  if (rtcpeer_cc_kind(p, m) == RTCPEER_CC_VIDEO) {
    rcrate_sent(&p->cc.rate, p->r->now_ms);
  }
}

/* ---- by type ---- */

int rtcpeer_cc_agreed(const rtcpeer* p, u8 fb) {
  u8 all = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    all |= p->g.line[i].fb;
  }
  return (all & fb) != 0;
}

static void rtcpeer_cc_remb(rtcpeer* p, u64 bps) {
  rcrate_remb(&p->cc.rate, (u32)u64_min(bps, 0xffffffff), p->cc.arrived_bps);
}

static void rtcpeer_cc_on_remb(rtcpeer* p, const rtcp_pkt* k) {
  u64 bps;
  if (rtcp_get_remb(k, &bps) && rtcpeer_cc_agreed(p, RTCSDP_FB_REMB)) {
    rtcpeer_cc_remb(p, bps);
  }
}

void rtcpeer_cc_on_rtcp(rtcpeer* p, const rtcp_pkt* k) {
  rtcpeer_cc_on_ccfb(p, k);
  rtcpeer_cc_on_tcc(p, k);
  rtcpeer_cc_on_remb(p, k);
}
