#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* Who takes part in the RTP session, and who sends (RFC 3550 6.3.5). The
 * browser counts as one member, like this side: each reports for all of its
 * sources at once. */

/* ---- heard ---- */

void rtcpeer_heard_from(rtcpeer* p, u32 ssrc) {
  rtcpeer_rx* x  = rtcpeer_rx_ssrc(p, ssrc);
  p->g.member_ms = p->r->now_ms;
  if (x) {
    x->alive_ms = p->r->now_ms;
  }
}

/* ---- members ---- */

/* RFC 3550 6.3.5: a silent source is forgotten, but for the section its
 * SSRC belongs to. The next packet starts it over. */
static void rtcpeer_expire(rtcpeer* p, u64 timeout) {
  for (usz i = 0; i < RTCPEER_IN; i++) {
    rtcpeer_rx* x = &p->g.rx[i];
    x->live &= p->r->now_ms < x->alive_ms + timeout;
  }
}

/* ---- senders ---- */

/* t lies within the last two report intervals; those are never shorter than
 * T_rr_interval (RFC 4585 3.4). */
static int rtcpeer_lately(const rtcpeer* p, u64 t) {
  const rtcptm* tm = &p->g.tm;
  return p->r->now_ms < t + 2 * u64_max(rtcptm_interval(tm), tm->rr_ms);
}

static int rtcpeer_tx_lately(const rtcpeer* p, const rtptx* t) {
  return t->packets && rtcpeer_lately(p, t->last_ms);
}

/* RFC 3550 6.3.8 */
static int rtcpeer_we_sent(const rtcpeer* p) {
  int we = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    we |= rtcpeer_tx_lately(p, &p->g.tx[i].rtp);
  }
  return we;
}

static u32 rtcpeer_they_sent(const rtcpeer* p) {
  u32 n = 0;
  for (usz i = 0; i < RTCPEER_IN; i++) {
    const rtcpeer_rx* x = &p->g.rx[i];
    n += (u32)(x->live && rtcpeer_lately(p, x->heard_ms));
  }
  return n;
}

void rtcpeer_members(rtcpeer* p) {
  u64 timeout = rtcptm_timeout(&p->g.tm);
  int we      = rtcpeer_we_sent(p);
  u32 they;
  rtcpeer_expire(p, timeout);
  they = rtcpeer_they_sent(p);
  rtcptm_members(
      &p->g.tm, p->r->now_ms, 1 + (p->r->now_ms < p->g.member_ms + timeout),
      they + (u32)we, we);
}
