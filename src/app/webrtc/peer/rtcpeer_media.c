#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"
#include "common/platform/rng/rng.h"

/* The streams the peer sends. */

static u32 rtcpeer_clock_of(u8 kind) {
  return kind == RTCSDP_AUDIO ? 48000 : 90000;
}

/* ---- sending ---- */

static int rtcpeer_line_has(const rtcpeer_line* l, u32 ssrc) {
  return u32_in(ssrc, l->ssrc, l->ssrc_n);
}

/* By a stream of the browser. */
static int rtcpeer_rx_has(const rtcpeer* p, u32 ssrc) {
  int has = 0;
  for (usz i = 0; i < RTCPEER_IN; i++) {
    has |= p->g.rx[i].known && p->g.rx[i].rtp.ssrc == ssrc;
  }
  return has;
}

static int rtcpeer_offered(const rtcpeer* p, u32 ssrc) {
  int has = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    has |= rtcpeer_line_has(&p->g.line[i], ssrc);
  }
  return has;
}

/* By the browser. */
static int rtcpeer_theirs(const rtcpeer* p, u32 ssrc) {
  return rtcpeer_rx_has(p, ssrc) || rtcpeer_offered(p, ssrc);
}

int rtcpeer_ssrc_used(const rtcpeer* p, u32 ssrc) {
  return !ssrc || u32_in(ssrc, p->g.issued, p->g.issued_n) ||
         rtcpeer_theirs(p, ssrc);
}

static int rtcpeer_issue(rtcpeer* p, u32 ssrc) {
  if (rtcpeer_ssrc_used(p, ssrc) || p->g.issued_n == SRTP_SSRC_MAX) {
    return 0;
  }
  p->g.issued[p->g.issued_n++] = ssrc;
  return 1;
}

/* RFC 3550 8.1: random, and none the browser or we use already. The offer
 * names at most 128 of 2^32, so a second draw is a rare event and an eighth
 * means that the generator is stuck. */
int rtcpeer_draw_ssrc(rtcpeer* p, u32* out) {
  *out = 0; /* counts as used, and stays when there are no random octets */
  for (int i = 0; i < 8; i++) {
    if (rtcpeer_ssrc_used(p, *out)) {
      (void)rng_bytes((u8*)out, sizeof *out);
    }
  }
  return rtcpeer_issue(p, *out);
}

int rtcpeer_tx_init(rtcpeer* p, usz i) {
  u32 ssrc;
  return rtcpeer_draw_ssrc(p, &ssrc) &&
         rtptx_init(&p->g.tx[i].rtp, ssrc, rtcpeer_clock_of(p->g.line[i].kind));
}

/* "the same SSRC SHOULD be used" after a re-offer (RFC 9429 5.11), also by a
 * section that paused, unless the browser took it meanwhile. */
static int rtcpeer_tx_goes_on(const rtcpeer* p, usz i) {
  const rtptx* t = &p->g.tx[i].rtp;
  return t->clock == rtcpeer_clock_of(p->g.line[i].kind) &&
         !rtcpeer_theirs(p, t->ssrc);
}

static int rtcpeer_tx_ready(rtcpeer* p, usz i) {
  rtptx_hist hist = p->g.tx[i].hist;
  if (!rtcpeer_sends(&p->g.line[i]) || rtcpeer_tx_goes_on(p, i)) {
    return 1;
  }
  p->g.tx[i] = (rtcpeer_tx){.hist = hist};
  return rtcpeer_tx_init(p, i);
}

int rtcpeer_tx_all(rtcpeer* p) {
  int ok = 1;
  for (usz i = 0; i < p->g.line_n; i++) {
    ok &= rtcpeer_tx_ready(p, i);
  }
  return ok;
}

/* ---- packets kept for NACKs ---- */

static int rtcpeer_keeps(const rtcpeer_line* l) {
  return l->kind == RTCSDP_VIDEO && rtcpeer_sends(l) &&
         (l->fb & RTCSDP_FB_NACK);
}

/* Equal powers of two for the n sections that keep packets. */
static usz rtcpeer_hist_share(usz n) {
  usz share = RTCPEER_HIST_MAX;
  while (share * n > RTCPEER_HIST) {
    share /= 2;
  }
  return share;
}

static usz rtcpeer_keepers(const rtcpeer* p) {
  usz n = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    n += (usz)rtcpeer_keeps(&p->g.line[i]);
  }
  return n;
}

/* The queue is that of the stream that sends now. */
static int rtcpeer_hist_own(const rtcpeer* p, usz i) {
  return p->cc.tx[i].ssrc == p->g.tx[i].rtp.ssrc;
}

/* What waits there goes with the memory. */
static void rtcpeer_hist_renew(rtcpeer* p, usz i, rtptx_slot* slots, usz n) {
  if (rtcpeer_hist_own(p, i)) {
    rtcpeer_cc_shed_one(p, i);
  }
  rtptx_hist_init(&p->g.tx[i].hist, slots, n);
}

/* Where nothing changes the packets stay. */
static void rtcpeer_hist_place(rtcpeer* p, usz i, rtptx_slot* slots, usz n) {
  const rtptx_hist* h = &p->g.tx[i].hist;
  if ((h->slots != slots || h->n != n) | !rtcpeer_hist_own(p, i)) {
    rtcpeer_hist_renew(p, i, slots, n);
  }
}

void rtcpeer_hist_split(rtcpeer* p) {
  usz share = rtcpeer_hist_share(rtcpeer_keepers(p)), at = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    usz n = rtcpeer_keeps(&p->g.line[i]) ? share : 0;
    rtcpeer_hist_place(p, i, &p->st.hist[at], n);
    at += n;
  }
}
