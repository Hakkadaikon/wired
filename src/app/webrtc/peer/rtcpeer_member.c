#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* Who takes part in the RTP session, and who sends (RFC 3550 6.3.5). The
 * browser counts as one member, like this side: each reports for all of its
 * sources at once. */

/* ---- heard ---- */

void rtcpeer_heard_from(rtcpeer* p, u32 ssrc) {
  rtcpeer_rx* x  = rtcpeer_rx_ssrc(p, ssrc);
  p->g.member_ms = p->r->now_ms;
  p->g.left      = 0;
  if (x) {
    x->alive_ms = p->r->now_ms;
  }
}

/* ---- members ---- */

/* How long late packets of a source that said BYE are waited for (RFC 3550
 * 6.2.1); the browser gives no more than half of it as a round trip. */
#define RTCPEER_BYE_MS 2000

int rtcpeer_is_member(const rtcpeer_rx* x) { return x->live && !x->bye_ms; }

static int rtcpeer_any_member(const rtcpeer* p) {
  int any = 0;
  for (usz i = 0; i < RTCPEER_IN; i++) {
    any |= rtcpeer_is_member(&p->g.rx[i]);
  }
  return any;
}

/* RFC 3550 6.3.4: the source is no member and no sender any more. The
 * browser is none either when nothing else of it is left. */
void rtcpeer_said_bye(rtcpeer* p, u32 ssrc) {
  rtcpeer_rx* x = rtcpeer_rx_ssrc(p, ssrc);
  if (x) {
    x->bye_ms = p->r->now_ms;
  }
  p->g.left = !rtcpeer_any_member(p);
}

/* What came since then was not late: Chrome goes on with the same SSRC after
 * a BYE, and the source has joined again (RFC 3550 6.2.1). */
static void rtcpeer_bye_over(rtcpeer* p, rtcpeer_rx* x) {
  if (x->bye_ms && p->r->now_ms >= x->bye_ms + RTCPEER_BYE_MS) {
    x->live &= x->heard_ms >= x->bye_ms + RTCPEER_BYE_MS / 2;
    x->bye_ms = 0;
  }
}

/* RFC 3550 6.3.5: a silent source is forgotten, but for the section its
 * SSRC belongs to. The next packet starts it over. */
static void rtcpeer_expire(rtcpeer* p, u64 timeout) {
  for (usz i = 0; i < RTCPEER_IN; i++) {
    rtcpeer_rx* x = &p->g.rx[i];
    x->live &= p->r->now_ms < x->alive_ms + timeout;
    rtcpeer_bye_over(p, x);
  }
}

/* ---- senders ---- */

/* t lies within the last two report intervals; those are never shorter than
 * T_rr_interval (RFC 4585 3.4). */
#define RTCPEER_LATELY_MS 5000 /* with no RTCP there is no interval */

static int rtcpeer_lately(const rtcpeer* p, u64 t) {
  const rtcptm* tm = &p->g.tm;
  u64           iv = u64_min(rtcptm_interval(tm), RTCPEER_LATELY_MS);
  return p->r->now_ms < t + 2 * u64_max(iv, tm->rr_ms);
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
    n += (u32)(rtcpeer_is_member(x) && rtcpeer_lately(p, x->heard_ms));
  }
  return n;
}

static u32 rtcpeer_they_are(const rtcpeer* p, u64 timeout) {
  return !p->g.left && p->r->now_ms < p->g.member_ms + timeout;
}

void rtcpeer_members(rtcpeer* p) {
  u64 timeout = rtcptm_timeout(&p->g.tm);
  int we      = rtcpeer_we_sent(p);
  u32 they;
  rtcpeer_expire(p, timeout);
  they = rtcpeer_they_sent(p);
  rtcptm_members(
      &p->g.tm, p->r->now_ms, 1 + rtcpeer_they_are(p, timeout), they + (u32)we,
      we);
}
