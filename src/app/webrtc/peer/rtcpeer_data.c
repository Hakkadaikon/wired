#include "app/webrtc/peer/rtcpeer_impl.h"

/* The data channel: one SCTP association in DTLS. Messages go to the
 * channel the browser opened first; what it sends on any is delivered. */

static void rtcpeer_data_out(void* ctx, wired_span pkt) {
  rtcpeer_dtls_send(ctx, pkt);
}

static void rtcpeer_data_on_up(void* ctx) { (void)ctx; }

/* The association is over, and the peer with it: browsers start no second one
 * on a connection, and Chrome tells its page only when DTLS closes too. A
 * restart is no end, on_up follows. */
static void rtcpeer_data_on_down(void* ctx, int why) {
  rtcpeer* p   = ctx;
  p->g.chan_ok = 0;
  p->g.ending |= why != SCTP_DOWN_RESTART;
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

int rtcpeer_data_init(rtcpeer* p) {
  const sctp_cfg cfg = {
      .local_port  = RTCPEER_SCTP_PORT,
      .remote_port = p->g.sctp_port,
      .max_msg     = p->g.max_msg,
      .zero_csum   = 1};
  return !p->g.has_data || rtcdc_init(&p->dc, &cfg, 0);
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
