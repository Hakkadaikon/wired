#include "app/webrtc/peer/rtcpeer_impl.h"

/* The data channel: one SCTP association in DTLS. Messages go to the
 * channel the browser opened first; what it sends on any is delivered. */

/* 1500 octets less IPv6 (40), UDP (8) and DTLS. IPv4 would leave room for 20
 * more, but the browser may change the family on the way. */
#define RTCPEER_SCTP_PKT (1500 - 40 - 8 - DTLSREC_OVERHEAD)

_Static_assert(
    RTCPEER_SCTP_PKT <= DTLS_APP_MAX && RTCPEER_SCTP_PKT <= SCTP_PKT_MAX &&
        DTLS_DGRAM_MAX == WIRED_RTC_SEND_MAX,
    "a probe fits its datagram");

static void rtcpeer_data_out(void* ctx, wired_span pkt) {
  rtcpeer_dtls_send(ctx, pkt);
}

static void rtcpeer_data_on_up(void* ctx) { (void)ctx; }

/* The association is over, and the peer with it, unless an offer wants that:
 * browsers start no second one on their own, and Chrome tells its page only
 * when DTLS closes too. A restart is no end, on_up follows. */
static void rtcpeer_data_on_down(void* ctx, int why) {
  rtcpeer* p   = ctx;
  p->g.chan_ok = 0;
  p->g.ending |= (why != SCTP_DOWN_RESTART) & (why != SCTP_DOWN_LOCAL);
}

static void rtcpeer_data_on_open(
    void* ctx, u16 sid, wired_span label, wired_span protocol) {
  rtcpeer* p = ctx;
  (void)label;
  (void)protocol;
  if (!p->g.chan_ok) {
    p->g.chan_ok = 1;
    p->g.chan    = sid;
  }
}

static void rtcpeer_data_on_msg(void* ctx, u16 sid, int text, wired_span msg) {
  rtcpeer*            p  = ctx;
  const wired_rtc_cb* cb = &p->r->cfg.cb;
  (void)sid;
  if (!p->g.ending) {
    cb->on_msg(cb->ctx, rtcpeer_id(p), text, msg);
  }
}

static void rtcpeer_data_on_close(void* ctx, u16 sid) {
  rtcpeer* p = ctx;
  p->g.chan_ok &= sid != p->g.chan;
}

static rtcdc_io rtcpeer_data_io(rtcpeer* p) {
  return (rtcdc_io){
      .ctx      = p,
      .send     = rtcpeer_data_out,
      .on_up    = rtcpeer_data_on_up,
      .on_down  = rtcpeer_data_on_down,
      .on_open  = rtcpeer_data_on_open,
      .on_msg   = rtcpeer_data_on_msg,
      .on_close = rtcpeer_data_on_close,
  };
}

void rtcpeer_data_up(rtcpeer* p) {
  const rtcdc_io io = rtcpeer_data_io(p);
  if (p->g.has_data) {
    rtcdc_connect(&p->dc, p->r->now_ms, &io);
  }
}

static int rtcpeer_data_runs(const rtcpeer* p) {
  return p->g.up && p->g.has_data;
}

void rtcpeer_data_in(rtcpeer* p, wired_span pkt) {
  const rtcdc_io io = rtcpeer_data_io(p);
  if (rtcpeer_data_runs(p)) {
    rtcdc_on_packet(&p->dc, p->r->now_ms, pkt, &io);
  }
}

void rtcpeer_data_tick(rtcpeer* p) {
  const rtcdc_io io = rtcpeer_data_io(p);
  if (rtcpeer_data_runs(p)) {
    rtcdc_tick(&p->dc, p->r->now_ms, &io);
  }
}

void rtcpeer_data_moved(rtcpeer* p) {
  if (p->g.has_data) {
    sctp_path_changed(&p->dc.s);
  }
}

/* RFC 8831 6.2: the browser's channels close at once. */
void rtcpeer_data_bye(rtcpeer* p) {
  const rtcdc_io io = rtcpeer_data_io(p);
  if (rtcpeer_data_runs(p)) {
    rtcdc_abort(&p->dc, p->r->now_ms, &io);
  }
}

/* ---- what offers want ---- */

int rtcpeer_data_stays(const rtcpeer* p) {
  return p->g.has_data && p->g.sctp_port == p->g.want_port;
}

/* RFC 8841 10.3: another port asks for another association, and gets
 * another one of ours. The same port keeps both (10.5). */
void rtcpeer_data_want(rtcpeer* p, u16 port) {
  p->g.want_port = port;
  if (port && !rtcpeer_data_stays(p)) {
    p->g.our_port =
        (u16)(RTCPEER_SCTP_PORT + (p->g.our_port == RTCPEER_SCTP_PORT));
  }
}

/* RFC 8841 9.3, 10.5: closed, while the DTLS connection stays. */
static void rtcpeer_data_drop(rtcpeer* p) {
  rtcpeer_data_bye(p);
  p->g.has_data = 0;
  p->g.chan_ok  = 0;
}

/* 0 = SCTP_MTU, without probes: one that may arrive in fragments says nothing
 * about the path (RFC 8899 3). */
static u16 rtcpeer_data_pkt(const rtcpeer* p) {
  return p->r->cfg.no_df ? 0 : RTCPEER_SCTP_PKT;
}

/* Without random numbers for its keys the peer cannot go on. */
static void rtcpeer_data_start(rtcpeer* p) {
  const sctp_cfg cfg = {
      .local_port  = p->g.our_port,
      .remote_port = p->g.want_port,
      .max_msg     = p->g.max_msg,
      .zero_csum   = 1,
      .max_pkt     = rtcpeer_data_pkt(p),
      .interleave  = 1};
  p->g.sctp_port = p->g.want_port;
  p->g.has_data  = 1;
  p->g.ending |= !rtcdc_init(&p->dc, &cfg, 0);
  if (p->g.up && !p->g.ending) {
    rtcpeer_data_up(p);
  }
}

static void rtcpeer_data_replace(rtcpeer* p) {
  rtcpeer_data_drop(p);
  if (p->g.want_port) {
    rtcpeer_data_start(p);
  }
}

void rtcpeer_data_settle(rtcpeer* p) {
  if (rtcpeer_data_stays(p)) {
    sctp_set_max_msg(&p->dc.s, p->g.max_msg);
  } else {
    rtcpeer_data_replace(p);
  }
}

/* ---- messages ---- */

static int rtcpeer_data_send(rtcpeer* p, int text, wired_span msg) {
  const rtcdc_io io = rtcpeer_data_io(p);
  return p->g.chan_ok &&
         rtcdc_send(&p->dc, p->r->now_ms, p->g.chan, text, msg, &io);
}

int wired_rtc_send_msg(wired_rtc* r, usz peer, int text, wired_span msg) {
  rtcpeer* p = rtcpeer_of(r, peer);
  int      ok;
  if (!p) {
    return 0;
  }
  ok = rtcpeer_begin(p) && rtcpeer_data_send(p, text, msg);
  rtcpeer_end(p);
  return ok;
}
