#include "app/http3/server/srvrun/srvrun_impl.h"

/* RFC 9002 A.9 on a poll tick: the time-threshold mode of the loss-detection
 * timer (srvrun_pto_probe.c has the PTO). */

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
