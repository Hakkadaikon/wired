#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/be.h"

/* Transport-wide numbers (draft-holmer-rmcat-transport-wide-cc-extensions-01):
 * on what is sent, and the browser's reports on them. */

/* ---- sending ---- */

/* The element in the one-byte form of RFC 8285 4.2. A resent packet keeps its
 * number, like all of it. */
usz rtcpeer_cc_tcc_put(rtcpeer* p, usz m, u8* b) {
  u16 seq = p->cc.tcc_seq;
  if (!p->g.line[m].tcc_ext) {
    return 0;
  }
  b[0] = (u8)(p->g.line[m].tcc_ext << 4 | 1);
  be_put_be16(b + 1, seq);
  p->cc.tcc_seq = (u16)(seq + 1);
  return 3;
}

static int rtcpeer_cc_tcc_has(const rtp_hdr* h, u8 ext, wired_span* v) {
  return ext && rtp_ext_find(h, ext, v);
}

int rtcpeer_cc_tcc_of(const rtp_hdr* h, u8 ext, u16* seq) {
  wired_span v;
  if (!rtcpeer_cc_tcc_has(h, ext, &v) || v.n != 2) {
    return 0;
  }
  *seq = be_get_be16(v.p);
  return 1;
}

static rcsent* rtcpeer_cc_tcc_log(rtcpeer* p, u16 seq) {
  return &p->cc.tcc[seq / RCSENT_LOG % RTCPEER_CC_TCC_LOGS];
}

/* The header is not encrypted (RFC 3711 3.1): it tells the number. */
void rtcpeer_cc_tcc_sent(rtcpeer* p, usz m, wired_span pkt) {
  rtp_hdr h;
  u16     seq;
  if (rtp_parse(pkt, &h) && rtcpeer_cc_tcc_of(&h, p->g.line[m].tcc_ext, &seq)) {
    rcsent_put(
        rtcpeer_cc_tcc_log(p, seq), p->r->now_ms, seq, pkt.n + RTCPTM_IP_UDP);
  }
}

/* ---- reports ---- */

static void rtcpeer_cc_tcc_one(rtcpeer* p, const rtcp_tcc_pkt* k) {
  rcsent_ent*     e = rtcpeer_cc_open(rtcpeer_cc_tcc_log(p, k->seq), k->seq);
  rtcpeer_cc_when w = {k->when, k->at * 1024 / ((i64)1000 * RTCP_TCC_PER_MS)};
  if (!e) {
    return;
  }
  if (k->got) {
    rtcpeer_cc_arrived(p, e, &w);
  } else {
    rtcpeer_cc_missed(e);
  }
}

static void rtcpeer_cc_tcc_all(rtcpeer* p, rtcp_tcc_rd* r) {
  rtcp_tcc_pkt k;
  while (rtcp_tcc_next(r, &k)) {
    rtcpeer_cc_tcc_one(p, &k);
  }
  rtcpeer_cc_reported(p);
}

static int rtcpeer_cc_tcc_open(rtcpeer* p, const rtcp_pkt* k, rtcp_tcc_rd* r) {
  return rtcp_tcc_open(k, r) && rtcpeer_cc_may_report(p, r->left);
}

void rtcpeer_cc_on_tcc(rtcpeer* p, const rtcp_pkt* k) {
  rtcp_tcc_rd r;
  if (rtcpeer_cc_agreed(p, RTCSDP_FB_TCC) && rtcpeer_cc_tcc_open(p, k, &r)) {
    rtcpeer_cc_tcc_all(p, &r);
  }
}
