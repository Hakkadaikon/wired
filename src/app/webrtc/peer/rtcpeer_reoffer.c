#include "app/webrtc/peer/rtcpeer_impl.h"

/* Another offer of a peer that exists: it is taken whole or not at all. What
 * the answer says is decided first and can be undone; streams and the
 * association follow when no callback runs. */

static int rtcpeer_sends_on(const rtcpeer_line* was, const rtcpeer_line* l) {
  return (rtcpeer_sends(was) & rtcpeer_sends(l)) && rtcpeer_same_mid(was, l);
}

/* A section that sends under a new name, or again after a pause, tells the
 * browser which one it is (RFC 9143 15.2). One that pauses needs no key
 * frame. */
static void rtcpeer_name_again(rtcpeer* p, const rtcpeer_gen* was) {
  for (usz i = 0; i < p->g.line_n; i++) {
    int on = rtcpeer_sends_on(&was->line[i], &p->g.line[i]);
    p->g.tx[i].named &= (u8)on;
    p->g.tx[i].key_due &= (u8)on;
  }
}

/* RFC 3264 8, RFC 9429 5.3.2: a new description has a new version. */
static int rtcpeer_turn_to(rtcpeer* p, const rtcsdp_offer* o) {
  p->g.sess_ver += o->sess_ver != p->g.offer_ver;
  rtcpeer_take_offer(p, o);
  return rtcpeer_tx_all(p) && icelite_set_remote(&p->g.ice, o->ufrag, o->pwd);
}

static void rtcpeer_follow(rtcpeer* p, const rtcpeer_gen* was) {
  rtcpeer_name_again(p, was);
  rtcpeer_cc_limit_follow(p, was->line);
  p->g.chan_ok &= rtcpeer_data_stays(p);
  p->g.due = 1;
}

/* An offer that cannot be answered did not happen. */
static int rtcpeer_change(rtcpeer* p, const rtcsdp_offer* o, wired_obuf* out) {
  rtcpeer_gen was;
  int         ok;
  bytes_memcpy(&was, &p->g, sizeof was);
  ok = rtcpeer_turn_to(p, o) && rtcpeer_answer(p, o, out);
  if (ok) {
    rtcpeer_follow(p, &was);
  } else {
    bytes_memcpy(&p->g, &was, sizeof was);
  }
  bytes_wipe(&was, sizeof was);
  return ok;
}

static int rtcpeer_renew(rtcpeer* p, wired_span offer, wired_obuf* answer) {
  rtcsdp_offer o;
  rtcpeer_line line[RTCSDP_MEDIA_MAX];
  if (!rtcsdp_parse_offer(offer, &o)) {
    return 0;
  }
  rtcpeer_lines(p, &o, line);
  return rtcpeer_follows(p, &o, line) && rtcpeer_change(p, &o, answer);
}

int wired_rtc_reoffer(
    wired_rtc* r, u64 now_ms, usz peer, wired_span offer, wired_obuf* answer) {
  rtcpeer* p;
  int      ok;
  rtcpeer_sweep(r, now_ms);
  p = rtcpeer_of(r, peer);
  if (!p) {
    return 0;
  }
  ok = rtcpeer_begin(p) && rtcpeer_renew(p, offer, answer);
  rtcpeer_end(p);
  return ok;
}

void rtcpeer_settle(rtcpeer* p) {
  p->g.due = 0;
  rtcpeer_hist_split(p);
  rtcpeer_rx_settle(p);
  rtcpeer_rtcp_lines(p);
  rtcpeer_data_settle(p);
}
