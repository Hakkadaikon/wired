/* webrtc_interop: voice, pictures and messages go back to their sender. */

#include "app/webrtc/rtp/vp8pl.h"
#include "common/platform/clock/mono.h"
#include "webrtc_interop/rtciop.h"

wired_rtc     rtciop_rtc;
rtciop_counts rtciop_n;

static void rtciop_up(void* ctx, usz peer) {
  (void)ctx;
  (void)peer;
  rtciop_n.up++;
}

static void rtciop_gone(void* ctx, usz peer) {
  (void)ctx;
  (void)peer;
  rtciop_n.gone++;
}

static void rtciop_rtp(void* ctx, usz peer, usz m, const rtp_hdr* h) {
  (void)ctx;
  rtciop_n.rtp++;
  rtciop_n.unsent += (u64)!wired_rtc_send_rtp(
      &rtciop_rtc, peer, m, h->ts, h->marker, h->payload);
}

/* One packet of the frame; 0 at its end. */
static usz rtciop_piece(usz peer, usz m, wired_span vp8, usz* off, u32 ts) {
  u8         b[WIRED_RTC_PAYLOAD_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  usz        n = vp8pl_split(vp8, off, sizeof b, (u16)rtciop_n.frames, &o);
  if (n) {
    rtciop_n.unsent += (u64)!wired_rtc_send_rtp(
        &rtciop_rtc, peer, m, ts, *off == vp8.n, wired_span_of(o.p, o.len));
  }
  return n;
}

/* The VP8 clock runs at 90 kHz (RFC 7741 4.1). */
static void rtciop_frame(void* ctx, usz peer, usz m, wired_span vp8, int key) {
  u32 ts  = (u32)(clock_mono_ms() * 90);
  usz off = 0;
  (void)ctx;
  rtciop_n.frames++;
  rtciop_n.keys += (u64)(key != 0);
  while (rtciop_piece(peer, m, vp8, &off, ts)) {
  }
}

/* The echo is what the browser itself sends, so it has to make the key
 * frame it asks for. */
static void rtciop_keyreq(void* ctx, usz peer, usz m) {
  (void)ctx;
  rtciop_n.keyreqs++;
  wired_rtc_ask_key(&rtciop_rtc, peer, m);
}

static void rtciop_msg(void* ctx, usz peer, int text, wired_span msg) {
  (void)ctx;
  rtciop_n.msgs++;
  rtciop_n.unsent += (u64)!wired_rtc_send_msg(&rtciop_rtc, peer, text, msg);
}

wired_rtc_cb rtciop_echo(void) {
  return (wired_rtc_cb){
      .on_up     = rtciop_up,
      .on_gone   = rtciop_gone,
      .on_rtp    = rtciop_rtp,
      .on_frame  = rtciop_frame,
      .on_keyreq = rtciop_keyreq,
      .on_msg    = rtciop_msg};
}
