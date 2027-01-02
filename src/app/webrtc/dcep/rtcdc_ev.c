#include "app/webrtc/dcep/rtcdc_impl.h"
#include "common/bytes/util/num.h"

/* What the association reports. */

static int rtcdc_is_empty(u32 ppid) {
  return ppid == RTCDC_PPID_TEXT_EMPTY || ppid == RTCDC_PPID_BIN_EMPTY;
}

static int rtcdc_is_text(u32 ppid) {
  return ppid == RTCDC_PPID_TEXT || ppid == RTCDC_PPID_TEXT_EMPTY;
}

static void rtcdc_give(
    rtcdc_call* c, const rtcdc_chan* ch, u32 ppid, wired_span m) {
  m.n = rtcdc_is_empty(ppid) ? 0 : m.n;
  if (ch->st == RTCDC_OPEN) {
    c->io->on_msg(c->io->ctx, ch->sid, rtcdc_is_text(ppid), m);
  }
}

static void rtcdc_take_msg(rtcdc_call* c, u16 sid, u32 ppid, wired_span m) {
  rtcdc_chan* ch = rtcdc_find(c->d, sid);
  if (!ch) {
    rtcdc_shut(c, sid);
    return;
  }
  rtcdc_heard(c, ch);
  rtcdc_give(c, ch, ppid, m);
}

void rtcdc_take(rtcdc_call* c, u16 sid, u32 ppid, wired_span msg) {
  static const u32 user[] = {
      RTCDC_PPID_TEXT,
      RTCDC_PPID_BIN,
      RTCDC_PPID_TEXT_EMPTY,
      RTCDC_PPID_BIN_EMPTY,
  };
  if (ppid == RTCDC_PPID_DCEP) {
    rtcdc_on_dcep(c, sid, msg);
  } else if (u32_in(ppid, user, sizeof user / sizeof user[0])) {
    rtcdc_take_msg(c, sid, ppid, msg);
  } else {
    rtcdc_shut(c, sid);
  }
}

static void rtcdc_sctp_msg(void* ctx, u16 sid, u32 ppid, wired_span msg) {
  rtcdc_take(ctx, sid, ppid, msg);
}

/* Our side of a channel ends at the peer's wish; the channel does when its
 * own side is reset too. */
static void rtcdc_sctp_ask(void* ctx, u16 sid) {
  rtcdc_call* c  = ctx;
  rtcdc_chan* ch = rtcdc_find(c->d, sid);
  if (ch) {
    ch->st = RTCDC_CLOSING;
  }
}

static void rtcdc_sctp_reset(void* ctx, u16 sid) {
  rtcdc_call* c  = ctx;
  rtcdc_chan* ch = rtcdc_find(c->d, sid);
  if (!ch) {
    return;
  }
  ch->in_done = 1;
  if (ch->st != RTCDC_CLOSING) {
    rtcdc_shut(c, sid);
  }
}

static void rtcdc_sctp_send(void* ctx, wired_span pkt) {
  rtcdc_call* c = ctx;
  c->io->send(c->io->ctx, pkt);
}

static void rtcdc_sctp_up(void* ctx) {
  rtcdc_call* c = ctx;
  c->io->on_up(c->io->ctx);
}

/* RFC 8831 6.2: every channel ends with the association. */
static void rtcdc_sctp_down(void* ctx, int why) {
  rtcdc_call* c = ctx;
  rtcdc_part_reset(c->d);
  for (usz i = 0; i < RTCDC_MAX; i++) {
    if (c->d->ch[i].st != RTCDC_FREE) {
      rtcdc_free(c, &c->d->ch[i]);
    }
  }
  c->io->on_down(c->io->ctx, why);
}

void rtcdc_begin(rtcdc_call* c, rtcdc* d, u64 now_ms, const rtcdc_io* io) {
  const sctp_io sio = {
      .ctx          = c,
      .send         = rtcdc_sctp_send,
      .on_msg       = rtcdc_sctp_msg,
      .on_reset     = rtcdc_sctp_reset,
      .on_up        = rtcdc_sctp_up,
      .on_down      = rtcdc_sctp_down,
      .on_part      = rtcdc_sctp_part,
      .on_reset_ask = rtcdc_sctp_ask,
  };
  c->d   = d;
  c->io  = io;
  c->now = now_ms;
  c->sio = sio;
}
