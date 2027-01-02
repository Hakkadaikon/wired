#include "app/webrtc/dcep/rtcdc.h"

#include "app/webrtc/dcep/rtcdc_impl.h"

int rtcdc_init(rtcdc* d, const sctp_cfg* cfg, int dtls_client) {
  d->odd = !dtls_client;
  for (usz i = 0; i < RTCDC_MAX; i++) {
    d->ch[i].st = RTCDC_FREE;
  }
  rtcdc_part_reset(d);
  return sctp_init(&d->s, cfg);
}

void rtcdc_connect(rtcdc* d, u64 now_ms, const rtcdc_io* io) {
  rtcdc_call c;
  rtcdc_begin(&c, d, now_ms, io);
  sctp_connect(&d->s, now_ms, &c.sio);
}

void rtcdc_on_packet(rtcdc* d, u64 now_ms, wired_span pkt, const rtcdc_io* io) {
  rtcdc_call c;
  rtcdc_begin(&c, d, now_ms, io);
  sctp_on_packet(&d->s, now_ms, pkt, &c.sio);
  rtcdc_sweep(&c);
}

void rtcdc_tick(rtcdc* d, u64 now_ms, const rtcdc_io* io) {
  rtcdc_call c;
  rtcdc_begin(&c, d, now_ms, io);
  sctp_tick(&d->s, now_ms, &c.sio);
  rtcdc_sweep(&c);
}

/* RFC 8832 6: the lowest stream of our parity nothing uses; 65535 is not
 * a stream. */
static int rtcdc_taken(rtcdc* d, u16 sid) {
  return rtcdc_find(d, sid) || sctp_resetting(&d->s, sid);
}

static u16 rtcdc_pick_sid(rtcdc* d) {
  u16 sid = (u16)d->odd;
  while (sid < 65534 && rtcdc_taken(d, sid)) {
    sid = (u16)(sid + 2);
  }
  return sid;
}

static int rtcdc_open_sent(
    rtcdc_call*      c,
    u16              sid,
    const rtcdc_opt* opt,
    wired_span       label,
    wired_span       protocol) {
  return label.n <= RTCDC_NAME_MAX && protocol.n <= RTCDC_NAME_MAX &&
         rtcdc_send_open(c, sid, opt, label, protocol);
}

int rtcdc_open(
    rtcdc*           d,
    u64              now_ms,
    const rtcdc_opt* opt,
    wired_span       label,
    wired_span       protocol,
    const rtcdc_io*  io) {
  rtcdc_call  c;
  u16         sid = rtcdc_pick_sid(d);
  rtcdc_chan* ch  = rtcdc_new(d, sid, RTCDC_OPENING, opt);
  if (!ch) {
    return -1;
  }
  rtcdc_begin(&c, d, now_ms, io);
  if (!rtcdc_open_sent(&c, sid, opt, label, protocol)) {
    ch->st = RTCDC_FREE;
    return -1;
  }
  return sid;
}

static int rtcdc_sends(const rtcdc_chan* ch) {
  return ch && ch->st != RTCDC_CLOSING;
}

/* RFC 8831 6.6: by [text][empty]. */
static u32 rtcdc_ppid(int text, int empty) {
  static const u32 ppid[2][2] = {
      {RTCDC_PPID_BIN, RTCDC_PPID_BIN_EMPTY},
      {RTCDC_PPID_TEXT, RTCDC_PPID_TEXT_EMPTY},
  };
  return ppid[text != 0][empty];
}

/* SCTP has no empty messages: one zero byte stands for it. */
static wired_span rtcdc_body(wired_span msg) {
  static const u8 zero[1] = {0};
  return msg.n ? msg : wired_span_of(zero, 1);
}

int rtcdc_send(
    rtcdc*          d,
    u64             now_ms,
    u16             sid,
    int             text,
    wired_span      msg,
    const rtcdc_io* io) {
  rtcdc_call        c;
  const rtcdc_chan* ch = rtcdc_find(d, sid);
  sctp_sendopt      o  = {.sid = sid, .ppid = rtcdc_ppid(text, msg.n == 0)};
  if (!rtcdc_sends(ch)) {
    return 0;
  }
  o.unordered = ch->opt.unordered & ch->heard; /* RFC 8832 6 */
  o.pr_kind   = ch->opt.pr_kind;
  o.pr_value  = ch->opt.pr_value;
  o.weight    = ch->opt.priority;
  rtcdc_begin(&c, d, now_ms, io);
  return sctp_send(&d->s, now_ms, &o, rtcdc_body(msg), &c.sio);
}

void rtcdc_close(rtcdc* d, u64 now_ms, u16 sid, const rtcdc_io* io) {
  rtcdc_call c;
  if (rtcdc_sends(rtcdc_find(d, sid))) {
    rtcdc_begin(&c, d, now_ms, io);
    rtcdc_shut(&c, sid);
  }
}

void rtcdc_abort(rtcdc* d, u64 now_ms, const rtcdc_io* io) {
  rtcdc_call c;
  rtcdc_begin(&c, d, now_ms, io);
  sctp_abort(&d->s, now_ms, &c.sio);
}
