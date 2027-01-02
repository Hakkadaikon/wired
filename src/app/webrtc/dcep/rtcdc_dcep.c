#include "app/webrtc/dcep/rtcdc_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"

/* DCEP messages: RFC 8832 5, 6. */

#define RTCDC_T_ACK 2
#define RTCDC_T_OPEN 3
#define RTCDC_OPEN_HDR 12
#define RTCDC_UNORDERED 0x80
#define RTCDC_PRIORITY 256 /* "normal", RFC 8831 6.4 */

int rtcdc_send_dcep(rtcdc_call* c, u16 sid, u16 weight, wired_span msg) {
  const sctp_sendopt o = {
      .sid = sid, .ppid = RTCDC_PPID_DCEP, .weight = weight};
  return sctp_send(&c->d->s, c->now, &o, msg, &c->sio);
}

static u16 rtcdc_priority(const rtcdc_opt* opt) {
  return opt->priority ? opt->priority : RTCDC_PRIORITY;
}

int rtcdc_send_open(
    rtcdc_call*      c,
    u16              sid,
    const rtcdc_opt* opt,
    wired_span       label,
    wired_span       protocol) {
  u8  b[RTCDC_OPEN_HDR + 2 * RTCDC_NAME_MAX];
  usz n = RTCDC_OPEN_HDR + label.n;
  b[0]  = RTCDC_T_OPEN;
  b[1]  = (u8)((opt->unordered ? RTCDC_UNORDERED : 0) | opt->pr_kind);
  be_put_be16(b + 2, rtcdc_priority(opt));
  be_put_be32(b + 4, opt->pr_kind ? opt->pr_value : 0);
  be_put_be16(b + 8, (u16)label.n);
  be_put_be16(b + 10, (u16)protocol.n);
  bytes_memcpy(b + RTCDC_OPEN_HDR, label.p, label.n);
  bytes_memcpy(b + n, protocol.p, protocol.n);
  return rtcdc_send_dcep(
      c, sid, rtcdc_priority(opt), wired_span_of(b, n + protocol.n));
}

void rtcdc_send_ack(rtcdc_call* c, rtcdc_chan* ch) {
  static const u8 ack[1] = {RTCDC_T_ACK};
  ch->ack_due =
      !rtcdc_send_dcep(c, ch->sid, ch->opt.priority, wired_span_of(ack, 1));
}

/* A DATA_CHANNEL_OPEN taken apart. */
typedef struct {
  rtcdc_opt  opt;
  wired_span label, protocol;
} rtcdc_ask;

/* The names fill the rest of the message exactly, each within our cap. */
static int rtcdc_names_ok(usz rest, usz label, usz protocol) {
  return label + protocol == rest && label <= RTCDC_NAME_MAX &&
         protocol <= RTCDC_NAME_MAX;
}

/* 8.2.2: 0, 1, 2 with or without the unordered bit, as SCTP_PR_*. */
static int rtcdc_open_ok(wired_span m) {
  return m.n >= RTCDC_OPEN_HDR && (m.p[1] & 0x7f) <= SCTP_PR_TTL &&
         rtcdc_names_ok(
             m.n - RTCDC_OPEN_HDR, be_get_be16(m.p + 8), be_get_be16(m.p + 10));
}

/* m passed rtcdc_open_ok. */
static void rtcdc_read_open(wired_span m, rtcdc_ask* a) {
  usz at           = RTCDC_OPEN_HDR + be_get_be16(m.p + 8);
  a->opt.unordered = m.p[1] >> 7;
  a->opt.pr_kind   = m.p[1] & 0x7f;
  a->opt.priority  = (u16)u64_max(be_get_be16(m.p + 2), 1); /* never 0 */
  a->opt.pr_value  = be_get_be32(m.p + 4);
  a->label         = bytes_sub(m, RTCDC_OPEN_HDR, at);
  a->protocol      = bytes_sub(m, at, m.n);
}

/* A stream without a channel, of the parity that is the peer's. Our side may
 * still be resetting: should the peer not have seen that reset yet, it ends
 * the new channel. */
static int rtcdc_sid_ok(rtcdc* d, u16 sid) {
  return (sid & 1) != d->odd && !rtcdc_find(d, sid);
}

static int rtcdc_is_over(const rtcdc_chan* ch) {
  return ch && ch->st == RTCDC_CLOSING && ch->in_done;
}

/* RFC 8831 6.7: the peer uses a stream again once both sides are reset. So
 * it has our reset, even if its answer is lost or still to come, and the old
 * channel is over. */
static void rtcdc_retire(rtcdc_call* c, u16 sid) {
  rtcdc_chan* ch = rtcdc_find(c->d, sid);
  if (rtcdc_is_over(ch)) {
    rtcdc_free(c, ch);
  }
}

static void rtcdc_opened(rtcdc_call* c, u16 sid, wired_span m) {
  rtcdc_ask   a;
  rtcdc_chan* ch;
  rtcdc_read_open(m, &a);
  ch = rtcdc_new(c->d, sid, RTCDC_OPEN, &a.opt);
  if (!ch) {
    rtcdc_shut(c, sid);
    return;
  }
  ch->heard = 1;
  rtcdc_send_ack(c, ch);
  c->io->on_open(c->io->ctx, sid, a.label, a.protocol);
}

static void rtcdc_ask_in(rtcdc_call* c, u16 sid, wired_span m) {
  sctp_reset_anew(&c->d->s, sid);
  if (rtcdc_open_ok(m)) {
    rtcdc_opened(c, sid, m);
  } else {
    rtcdc_shut(c, sid);
  }
}

static void rtcdc_take_open(rtcdc_call* c, u16 sid, wired_span m) {
  rtcdc_retire(c, sid);
  if (rtcdc_sid_ok(c->d, sid)) {
    rtcdc_ask_in(c, sid, m);
  } else {
    rtcdc_shut(c, sid);
  }
}

void rtcdc_heard(rtcdc_call* c, rtcdc_chan* ch) {
  ch->heard = 1;
  if (ch->st == RTCDC_OPENING) {
    ch->st = RTCDC_OPEN;
    c->io->on_open(
        c->io->ctx, ch->sid, wired_span_of(0, 0), wired_span_of(0, 0));
  }
}

static void rtcdc_take_ack(rtcdc_call* c, u16 sid) {
  rtcdc_chan* ch = rtcdc_find(c->d, sid);
  if (ch) {
    rtcdc_heard(c, ch);
  } else {
    rtcdc_shut(c, sid);
  }
}

void rtcdc_on_dcep(rtcdc_call* c, u16 sid, wired_span msg) {
  if (msg.p[0] == RTCDC_T_OPEN) {
    rtcdc_take_open(c, sid, msg);
  } else if (msg.p[0] == RTCDC_T_ACK) {
    rtcdc_take_ack(c, sid);
  } else {
    rtcdc_shut(c, sid);
  }
}
