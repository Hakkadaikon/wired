#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"
#include "common/platform/rng/rng.h"

/* The streams of a new peer. */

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

int rtcpeer_ssrc_used(const rtcpeer* p, u32 ssrc) {
  int used = rtcpeer_rx_has(p, ssrc);
  used |= (ssrc == 0) | (ssrc == p->g.rr_ssrc);
  for (usz i = 0; i < p->g.line_n; i++) {
    used |= p->g.tx[i].rtp.ssrc == ssrc;
    used |= rtcpeer_line_has(&p->g.line[i], ssrc);
  }
  return used;
}

/* RFC 3550 8.1: random, and none the browser or we use already. The offer
 * names at most 128 of 2^32, so a second draw is a rare event and an eighth
 * means that the generator is stuck. */
int rtcpeer_draw_ssrc(const rtcpeer* p, u32* out) {
  *out = 0; /* counts as used, and stays when there are no random octets */
  for (int i = 0; i < 8; i++) {
    if (rtcpeer_ssrc_used(p, *out)) {
      (void)rng_bytes((u8*)out, sizeof *out);
    }
  }
  return !rtcpeer_ssrc_used(p, *out);
}

int rtcpeer_tx_init(rtcpeer* p, usz i) {
  u32 ssrc;
  if (!rtcpeer_sends(&p->g.line[i])) {
    return 1;
  }
  return rtcpeer_draw_ssrc(p, &ssrc) &&
         rtptx_init(&p->g.tx[i].rtp, ssrc, rtcpeer_clock_of(p->g.line[i].kind));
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

static void rtcpeer_hist_split(rtcpeer* p) {
  usz share = rtcpeer_hist_share(rtcpeer_keepers(p)), at = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    if (rtcpeer_keeps(&p->g.line[i])) {
      rtptx_hist_init(&p->g.tx[i].hist, &p->st.hist[at], share);
      at += share;
    }
  }
}

/* ---- receiving ---- */

/* Audio has the first ones. */
static rtcpeer_rx* rtcpeer_rx_free(rtcpeer* p, u8 kind) {
  usz i = (usz)(kind != RTCSDP_AUDIO) * RTCPEER_AUDIO_IN;
  while (i < RTCPEER_IN - 1 && p->g.rx[i].used) {
    i++; /* rtcpeer_lines left no more sections than there are */
  }
  return &p->g.rx[i];
}

static void rtcpeer_rx_take(rtcpeer* p, usz i) {
  rtcpeer_rx* x;
  if (rtcpeer_receives(&p->g.line[i])) {
    x       = rtcpeer_rx_free(p, p->g.line[i].kind);
    x->used = 1;
    x->line = (u8)i;
  }
}

/* Streams a browser with this offer may hold in one direction of SRTP stay
 * within SRTP_SSRC_MAX: one per section, and its replacements. */
int rtcpeer_media_init(rtcpeer* p) {
  u32 ssrc;
  int ok       = rtcpeer_draw_ssrc(p, &ssrc);
  p->g.rr_ssrc = ssrc;
  for (usz i = 0; i < p->g.line_n; i++) {
    ok &= rtcpeer_tx_init(p, i);
    rtcpeer_rx_take(p, i);
  }
  rtcpeer_hist_split(p);
  return ok;
}
