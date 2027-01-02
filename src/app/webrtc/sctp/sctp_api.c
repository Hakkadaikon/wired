#include "app/webrtc/sctp/sctp_impl.h"

/* What the application calls on a live association. */

void sctp_set_max_msg(sctp* s, u32 max_msg) { s->cfg.max_msg = max_msg; }

static int sctp_start(sctp* s) {
  u32 tag, tsn;
  if (!sctp_rand32(&tag) || !sctp_rand32(&tsn)) {
    return 0;
  }
  sctp_tcb_ours(s, tag, tsn);
  return sctp_rand_ties(s);
}

void sctp_connect(sctp* s, u64 now_ms, const sctp_io* io) {
  sctp_call c;
  sctp_begin(&c, s, now_ms, io);
  if (s->state == SCTP_CLOSED && sctp_start(s)) {
    s->state = SCTP_COOKIE_WAIT;
    sctp_send_init(&c);
  }
  sctp_end(&c);
}

static int sctp_size_ok(const sctp* s, usz n) {
  u32 max = s->cfg.max_msg ? s->cfg.max_msg : SCTP_MSG_MAX;
  return n > 0 && n <= u64_min(max, SCTP_MSG_MAX);
}

/* Not while every stream waits to be reset: a stream used for the first time
 * would miss it. */
static int sctp_takes(const sctp* s, u16 sid) {
  return s->state == SCTP_ESTABLISHED && sid < s->out_streams &&
         s->ask != SCTP_ASK_ALL;
}

static int sctp_may_send(const sctp* s, const sctp_sendopt* o, usz n) {
  return sctp_takes(s, o->sid) && sctp_size_ok(s, n);
}

int sctp_send(
    sctp*               s,
    u64                 now_ms,
    const sctp_sendopt* o,
    wired_span          msg,
    const sctp_io*      io) {
  sctp_call c;
  int       ok;
  sctp_begin(&c, s, now_ms, io);
  ok = sctp_may_send(s, o, msg.n) && sctp_tx_push(&c, o, msg);
  sctp_end(&c);
  return ok;
}

static int sctp_may_reset(const sctp* s, u16 sid) {
  return s->state == SCTP_ESTABLISHED && s->peer_rst && sid < s->out_streams;
}

void sctp_reset_anew(sctp* s, u16 sid) {
  sctp_stream* t = sctp_stream_find(s, sid);
  if (t && (t->fl & SCTP_ST_RST_SENT)) {
    t->fl |= SCTP_ST_AGAIN;
  }
}

/* One request in flight does for all who ask, unless it was for an earlier
 * use of the stream. */
static int sctp_reset_counts(const sctp_stream* t) {
  return (t->fl & (SCTP_ST_RST_SENT | SCTP_ST_AGAIN)) != SCTP_ST_RST_SENT;
}

static int sctp_want_reset(sctp* s, u16 sid) {
  sctp_stream* t = sctp_stream_get(s, sid);
  if (t && sctp_reset_counts(t)) {
    t->fl |= SCTP_ST_RST_WANT;
  }
  return t != 0;
}

int sctp_reset_out(sctp* s, u64 now_ms, u16 sid, const sctp_io* io) {
  sctp_call c;
  int       ok;
  sctp_begin(&c, s, now_ms, io);
  ok = sctp_may_reset(s, sid) && sctp_want_reset(s, sid);
  sctp_end(&c);
  return ok;
}

static void sctp_down_ask(sctp_call* c) {
  if (c->s->state == SCTP_ESTABLISHED) {
    c->s->state = SCTP_SHUT_PENDING;
  } else if (sctp_in(c->s, SCTP_IN_SETUP)) {
    sctp_die(c, SCTP_DOWN_LOCAL);
  }
}

void sctp_shutdown(sctp* s, u64 now_ms, const sctp_io* io) {
  sctp_call c;
  sctp_begin(&c, s, now_ms, io);
  sctp_down_ask(&c);
  sctp_end(&c);
}

void sctp_abort(sctp* s, u64 now_ms, const sctp_io* io) {
  sctp_call c;
  sctp_begin(&c, s, now_ms, io);
  s->aborting = s->state != SCTP_CLOSED;
  sctp_end(&c);
}
