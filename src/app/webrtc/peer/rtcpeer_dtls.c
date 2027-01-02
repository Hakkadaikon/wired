#include "app/webrtc/peer/rtcpeer_impl.h"

/* The DTLS association: its first address is the one ICE selected, and its
 * end is the peer's. */

/* RTCP bandwidth in octets per second: 5% (RFC 3550 6.2) of the 4 Mbit/s a
 * browser sends and receives here. */
#define RTCPEER_RTCP_BW 25000
/* Least time between two full reports (T_rr_interval, RFC 4585 3.4). */
#define RTCPEER_RR_MS 1000

static void rtcpeer_dtls_out(void* ctx, wired_span dg) {
  rtcpeer_emit(ctx, dg);
}

/* ---- coming up ---- */

static int rtcpeer_has_media(const rtcpeer* p) {
  u8 dir = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    dir |= p->g.line[i].dir;
  }
  return dir != 0;
}

/* RFC 5764 4.2, 5.1.2: a peer with media and without an SRTP profile cannot
 * go on, since media never goes out in the clear. */
static int rtcpeer_keys(rtcpeer* p) {
  dtls_srtp k;
  int       ok;
  if (!dtls_srtp_keys(&p->g.dtls, &k)) {
    return !rtcpeer_has_media(p);
  }
  ok = srtp_init(&p->g.in, k.profile, k.client_key, k.client_salt) &&
       srtp_init(&p->g.out, k.profile, k.server_key, k.server_salt);
  bytes_wipe(&k, sizeof k);
  return ok;
}

static void rtcpeer_up(rtcpeer* p) {
  const wired_rtc_cb* cb = &p->r->cfg.cb;
  p->g.up                = 1;
  p->g.member_ms         = p->r->now_ms;
  rtcptm_init(
      &p->g.tm, p->r->now_ms, RTCPEER_RTCP_BW, RTCPEER_RR_MS, WIRED_RTC_MTU);
  icelite_alive(&p->g.ice, p->r->now_ms);
  rtcpeer_data_up(p);
  cb->on_up(cb->ctx, rtcpeer_id(p));
}

static int rtcpeer_coming(const rtcpeer* p) {
  return !p->g.up && !p->g.ending && dtls_state(&p->g.dtls) == DTLS_UP;
}

static void rtcpeer_look_up(rtcpeer* p) {
  if (!rtcpeer_coming(p)) {
    return;
  }
  if (rtcpeer_keys(p)) {
    rtcpeer_up(p);
  } else {
    p->r->counts.handshakes++;
    p->g.ending = 1;
  }
}

/* The Finished and the first SCTP packet may share a datagram. */
static void rtcpeer_dtls_in(void* ctx, wired_span app) {
  rtcpeer* p = ctx;
  rtcpeer_look_up(p);
  if (!p->g.ending) {
    rtcpeer_data_in(p, app);
  }
}

static dtls_io rtcpeer_io(rtcpeer* p) {
  return (dtls_io){p, rtcpeer_dtls_out, rtcpeer_dtls_in};
}

void rtcpeer_dtls_init(rtcpeer* p) {
  const wired_rtc_cfg* c = &p->r->cfg;
  /* ICE has proven the address before the first ClientHello is answered */
  const dtls_cfg cfg = {
      .priv        = c->priv,
      .cert        = c->cert,
      .peer_fp     = p->g.peer_fp,
      .skip_cookie = 1};
  dtls_init(&p->g.dtls, &cfg);
}

/* ---- the end ---- */

static int rtcpeer_dtls_over(const rtcpeer* p) {
  return dtls_state(&p->g.dtls) >= DTLS_CLOSED;
}

/* Up, the browser's close_notify or a fatal error ends the peer. Before, a
 * failure only costs the handshake: what led to it need not have come from
 * the browser, and its setup time goes on. */
static void rtcpeer_dtls_look(rtcpeer* p) {
  rtcpeer_look_up(p);
  if (!rtcpeer_dtls_over(p)) {
    return;
  }
  if (p->g.up) {
    p->g.ending = 1;
  } else {
    p->r->counts.handshakes += (u64)rtcpeer_arm(p);
    p->g.hello_any = 0;
  }
}

/* ---- records ---- */

/* The replay windows move for authentic new records only. */
typedef struct {
  dtlsrec_win win[2];
} rtcpeer_wins;

static rtcpeer_wins rtcpeer_wins_of(const rtcpeer* p) {
  const dtlsrec* rec = &p->g.dtls.rec;
  return (rtcpeer_wins){{rec->rx[0].win, rec->rx[1].win}};
}

static int rtcpeer_win_eq(const dtlsrec_win* a, const dtlsrec_win* b) {
  return a->top == b->top && a->bits == b->bits;
}

static int rtcpeer_wins_eq(const rtcpeer_wins* a, const rtcpeer_wins* b) {
  return rtcpeer_win_eq(&a->win[0], &b->win[0]) &&
         rtcpeer_win_eq(&a->win[1], &b->win[1]);
}

static int rtcpeer_dtls_feed(rtcpeer* p, wired_mspan dg) {
  const dtls_io io  = rtcpeer_io(p);
  rtcpeer_wins  was = rtcpeer_wins_of(p), now;
  int           up  = p->g.up;
  dtls_on_dgram(&p->g.dtls, p->r->now_ms, dg, &io);
  now = rtcpeer_wins_of(p);
  rtcpeer_dtls_look(p);
  return up && !rtcpeer_wins_eq(&was, &now);
}

int rtcpeer_on_dtls(rtcpeer* p, wired_mspan dg) {
  return rtcpeer_dtls_welcome(p, wired_span_of(dg.p, dg.n)) &&
         rtcpeer_dtls_feed(p, dg);
}

void rtcpeer_dtls_tick(rtcpeer* p) {
  const dtls_io io = rtcpeer_io(p);
  dtls_tick(&p->g.dtls, p->r->now_ms, &io);
  rtcpeer_dtls_look(p);
}

void rtcpeer_dtls_send(rtcpeer* p, wired_span app) {
  const dtls_io io = rtcpeer_io(p);
  (void)dtls_send(&p->g.dtls, app, &io);
}

/* Before the browser is known there is nobody to tell. */
void rtcpeer_dtls_bye(rtcpeer* p) {
  const dtls_io io = rtcpeer_io(p);
  if (dtls_state(&p->g.dtls) == DTLS_UP) {
    dtls_close(&p->g.dtls, &io);
  }
}
