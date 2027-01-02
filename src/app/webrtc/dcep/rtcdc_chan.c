#include "app/webrtc/dcep/rtcdc_impl.h"

/* The channel table: opening, closing, and what is left to do. */

static int rtcdc_is(const rtcdc_chan* ch, u16 sid) {
  return ch->st != RTCDC_FREE && ch->sid == sid;
}

rtcdc_chan* rtcdc_find(rtcdc* d, u16 sid) {
  for (usz i = 0; i < RTCDC_MAX; i++) {
    if (rtcdc_is(&d->ch[i], sid)) {
      return &d->ch[i];
    }
  }
  return 0;
}

rtcdc_chan* rtcdc_new(rtcdc* d, u16 sid, int st, const rtcdc_opt* opt) {
  const rtcdc_chan fresh = {.sid = sid, .st = (u8)st, .opt = *opt};
  for (usz i = 0; i < RTCDC_MAX; i++) {
    if (d->ch[i].st == RTCDC_FREE) {
      d->ch[i] = fresh;
      return &d->ch[i];
    }
  }
  return 0;
}

void rtcdc_free(rtcdc_call* c, rtcdc_chan* ch) {
  ch->st = RTCDC_FREE;
  c->io->on_close(c->io->ctx, ch->sid);
}

/* When the reset cannot be sent, the channel still ends on our side. */
void rtcdc_shut(rtcdc_call* c, u16 sid) {
  rtcdc_chan* ch = rtcdc_find(c->d, sid);
  int         ok = sctp_reset_out(&c->d->s, c->now, sid, &c->sio);
  if (!ch) {
    return;
  }
  ch->st = RTCDC_CLOSING;
  ch->in_done |= !ok;
}

/* Our side is reset as well before the channel counts as closed
 * (RFC 8831 6.7). */
static int rtcdc_ended(rtcdc* d, const rtcdc_chan* ch) {
  return ch->in_done && !sctp_resetting(&d->s, ch->sid);
}

static void rtcdc_sweep_one(rtcdc_call* c, rtcdc_chan* ch) {
  if (rtcdc_ended(c->d, ch)) {
    rtcdc_free(c, ch);
  } else if (ch->ack_due) {
    rtcdc_send_ack(c, ch);
  }
}

void rtcdc_sweep(rtcdc_call* c) {
  for (usz i = 0; i < RTCDC_MAX; i++) {
    if (c->d->ch[i].st != RTCDC_FREE) {
      rtcdc_sweep_one(c, &c->d->ch[i]);
    }
  }
}
