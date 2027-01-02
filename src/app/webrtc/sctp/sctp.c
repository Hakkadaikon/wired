#include "app/webrtc/sctp/sctp.h"

#include "app/webrtc/sctp/sctp_impl.h"
#include "common/platform/rng/rng.h"

int sctp_init(sctp* s, const sctp_cfg* cfg) {
  const sctp_peer none = {0};
  s->cfg               = *cfg;
  s->state             = SCTP_CLOSED;
  s->busy              = 0;
  s->aborting          = 0;
  s->accept0           = 0;
  s->key_at            = 0;
  s->cookie_len        = 0;
  s->tie[0]            = 0;
  s->tie[1]            = 0;
  sctp_tcb_ours(s, 0, 0);
  sctp_tcb_peer(s, &none);
  return rng_bytes(s->key, sizeof s->key);
}

int sctp_state(const sctp* s) { return s->state; }

void sctp_die(sctp_call* c, int why) {
  sctp_drop(c);
  c->s->state = SCTP_CLOSED;
  c->data     = 0;
  sctp_tcb_ours(c->s, 0, 0);
  sctp_rxq_reset(c->s); /* nothing is delivered after on_down */
  c->s->sack = SCTP_SACK_NONE;
  c->io->on_down(c->io->ctx, why);
}

void sctp_fail(sctp_call* c, u32 cause, wired_span info, int why) {
  sctp_drop(c);
  if (c->s->peer_tag) {
    sctp_add_error(c, cause | SCTP_E_ON_ABORT, info);
    sctp_flush(c);
  }
  sctp_die(c, why);
}

void sctp_begin(sctp_call* c, sctp* s, u64 now, const sctp_io* io) {
  c->s     = s;
  c->io    = io;
  c->now   = now;
  c->outer = !s->busy;
  c->data  = 0;
  c->acked = 0;
  s->busy  = 1;
  sctp_drop(c);
}

/* 6.2: say so when the window opened by a quarter. */
static void sctp_window_update(sctp* s) {
  u32 w = sctp_rx_window(s);
  if (w > s->rx_adv && w - s->rx_adv >= SCTP_RWND / 4) {
    s->sack = SCTP_SACK_NOW;
  }
}

static void sctp_finish_up(sctp_call* c) {
  if (c->data) {
    sctp_sack_due(c);
  }
  if (sctp_in(c->s, SCTP_IN_TAKES)) {
    sctp_window_update(c->s);
  }
  sctp_rst_step(c);
  sctp_down_step(c);
  sctp_output(c);
}

static void sctp_finish_abort(sctp_call* c) {
  if (c->s->aborting) {
    sctp_fail(c, SCTP_E_USER, wired_span_of(0, 0), SCTP_DOWN_LOCAL);
    c->s->aborting = 0;
  }
}

static void sctp_finish(sctp_call* c) {
  sctp_finish_abort(c);
  if (sctp_in(c->s, SCTP_IN_ANY_UP)) {
    sctp_finish_up(c);
    sctp_finish_abort(c); /* asked for in a callback of the line above */
  }
  sctp_flush(c);
}

/* What callbacks queued leaves with the call they came from. */
void sctp_end(sctp_call* c) {
  if (c->outer) {
    sctp_finish(c);
    c->s->busy = 0;
  }
}

void sctp_on_packet(sctp* s, u64 now_ms, wired_span pkt, const sctp_io* io) {
  sctp_call c;
  sctp_begin(&c, s, now_ms, io);
  sctp_receive(&c, pkt);
  sctp_part_relieve(&c);
  sctp_rxq_check_age(&c);
  sctp_end(&c);
}

static void sctp_tsack(sctp_call* c) { c->s->sack = SCTP_SACK_NOW; }

static void sctp_expire(sctp_call* c, usz i) {
  static void (*const fn[SCTP_TIMERS])(sctp_call*) = {
      [SCTP_T1] = sctp_t1,         [SCTP_T2] = sctp_t2,
      [SCTP_T3] = sctp_t3,         [SCTP_TRST] = sctp_trst,
      [SCTP_TSACK] = sctp_tsack,   [SCTP_THB] = sctp_thb,
      [SCTP_THBACK] = sctp_thback, [SCTP_TPMTU] = sctp_tpmtu,
  };
  u64 at = c->s->tm[i];
  if (at && at <= c->now) {
    c->s->tm[i] = 0;
    fn[i](c);
  }
}

void sctp_tick(sctp* s, u64 now_ms, const sctp_io* io) {
  sctp_call c;
  sctp_begin(&c, s, now_ms, io);
  for (usz i = 0; i < SCTP_TIMERS; i++) {
    sctp_expire(&c, i);
  }
  sctp_end(&c);
}
