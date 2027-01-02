#include "app/webrtc/peer/rtcpeer_impl.h"

/* What wired_rtc_init() takes. */

static int rtcpeer_addrs_ok(const wired_rtc_cfg* c) {
  int ok = c->addr_n - 1 < 2;
  for (usz i = 0; ok && i < c->addr_n; i++) {
    ok = icelite_host_ok(&c->addr[i], c->loopback);
  }
  return ok;
}

static int rtcpeer_prios_ok(const wired_rtc_cfg* c) {
  return (c->audio_prio < WIRED_RTC_PRIOS) & (c->video_prio < WIRED_RTC_PRIOS) &
         (c->data_prio < WIRED_RTC_PRIOS);
}

static int rtcpeer_says_ok(const wired_rtc_cfg* c) {
  return (c->rtcp_pct <= 100) & (c->rtcp_tx_pct <= 100) &
         (c->software.n <= ICELITE_SOFTWARE_MAX);
}

static int rtcpeer_opts_ok(const wired_rtc_cfg* c) {
  return rtcpeer_prios_ok(c) && rtcpeer_says_ok(c);
}

int rtcpeer_cfg_ok(const wired_rtc_cfg* c, usz n) {
  int sizes = (c->cert.n - 1 < DTLS_CERT_MAX) & (n - 1 < WIRED_RTC_PEERS_MAX);
  return sizes && rtcpeer_addrs_ok(c) && rtcpeer_opts_ok(c);
}
