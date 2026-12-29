#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/bytes/util/bits.h"

/* RFC 9002 A.9 on a poll tick: the time-threshold mode of the loss-detection
 * timer (srvrun_pto_probe.c has the PTO). */

static int srvrun_sess_on(int in_use, const wired_sendsess* s, int slot) {
  return in_use && s->inflight_n && wired_sendsess_on_slot(s, slot);
}

static int srvrun_resps_on(const srvrun_conn* c, int slot) {
  usz i = (usz)c->wtx.resp_idle * SRVRUN_RESP_SLOTS; /* idle: none to look at */
  while (i < SRVRUN_RESP_SLOTS &&
         !srvrun_sess_on(c->resp[i].in_use, &c->resp[i].sess, slot)) {
    i++;
  }
  return i < SRVRUN_RESP_SLOTS;
}

static int srvrun_wtsends_on(const srvrun_conn* c, int slot) {
  u64 b = srvrun_wtsend_maybe(c);
  while (b && !srvrun_sess_on(
                  c->wtsend[bits_ctz64(b)].in_use,
                  &c->wtsend[bits_ctz64(b)].sess, slot)) {
    b &= b - 1;
  }
  return b != 0;
}

/* 1 while stream data or a FIN sent on path slot is not acknowledged. The send
 * logs know every slice; the sent-packet record only its first SENTMETA_CAP
 * packets. */
int srvrun_slices_on(const srvrun_conn* c, int slot) {
  return srvrun_resps_on(c, slot) || srvrun_wtsends_on(c, slot);
}

/* 1 while the loss timer is armed and has come due at now_ms. */
int srvrun_loss_timer_due(const srvrun_conn* c, int slot, u64 now_ms) {
  return c->pth[slot].loss_time_us &&
         now_ms * 1000 >= c->pth[slot].loss_time_us;
}

/* Rounded up: a wake before loss_time_us would find nothing due. */
u64 srvrun_loss_at_ms(const srvrun_conn* c, int slot) {
  return (c->pth[slot].loss_time_us + 999) / 1000;
}

/* 1 if the loss timer of path slot fired and its loss pass has run. */
static int srvrun_loss_timer_path(
    const srvrun_step_ctx* ctx, srvrun_conn* c, int slot) {
  if (!c->up || !srvrun_loss_timer_due(c, slot, ctx->now_ms)) {
    return 0;
  }
  srvrun_loss_pass(ctx->cfg, c, slot, ctx->now_ms, c->pth[slot].largest_acked);
  return 1;
}

/* RFC 9002 A.9 OnLossDetectionTimeout, time-threshold mode: a path's timer
 * fired, so run its loss pass (requeue, window, timer re-arm) without an
 * ACK, then let the pump resend what it requeued. */
void srvrun_loss_timer_slot(const srvrun_step_ctx* ctx, int slot) {
  srvrun_conn* c     = &ctx->st->conns[slot];
  int          fired = 0;
  c->l.now_ms        = ctx->now_ms;
  for (int p = srvrun_pth_next(c, 0); p < c->mp.n;
       p     = srvrun_pth_next(c, p + 1)) {
    fired |= srvrun_loss_timer_path(ctx, c, p);
  }
  if (fired) {
    srvrun_pump_sess(ctx, slot);
  }
}
