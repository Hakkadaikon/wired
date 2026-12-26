#include "common/bytes/util/num.h"
#include "transport/recovery/congestion/cc/cc.h"
#include "transport/recovery/congestion/cc/cubic.h"

static int cc_loss_ignored(const cc* c, u64 sent_time);

/* RFC 9002 B.8: collapse to kMinimumWindow and clear the recovery period
 * (congestion_recovery_start_time = 0). BBR sizes cwnd from its own model
 * (bbr_set_cwnd), so it is left alone. */
void cc_on_persistent(cc* c) {
  if (c->algo == CC_ALGO_BBR) {
    return;
  }
  c->cwnd           = CC_MIN_WINDOW;
  c->k_ms           = CC_NO_CURVE; /* RFC 9438 4.8: a new one after this */
  c->in_recovery    = 0;
  c->recovery_start = 0;
}

/* W_max - cwnd_epoch in thousandths of a segment; 0 when the minimum window
 * is above W_max. */
static u64 cc_epoch_gap(const cc* c) {
  u64 w_max = c->w_max_seg * c->mss;
  return w_max > c->w_est ? (w_max - c->w_est) * 1000 / c->mss : 0;
}

/* RFC 9438 4.6/4.7: remember W_max (fast convergence), re-anchor the cubic
 * epoch at this loss, shrink by beta_cubic (0.7). */
static u64 loss_window_cubic(cc* c, u64 now) {
  u64 w_seg     = c->cwnd / c->mss;
  c->w_max_seg  = cubic_wmax_fastconv(w_seg, c->w_max_seg);
  c->epoch_ms   = now;
  c->limited_ms = now; /* limited time before the loss is not this epoch's */
  c->cwnd_prior = c->cwnd;
  c->w_est      = u64_max(c->cwnd * 7 / 10, CC_MIN_WINDOW); /* cwnd_epoch */
  c->k_ms       = cubic_k_ms(cc_epoch_gap(c));
  c->grow_rem   = 0;
  return c->w_est;
}

static u64 loss_window(cc* c, u64 now) {
  if (c->algo == CC_ALGO_CUBIC) {
    return loss_window_cubic(c, now);
  }
  return u64_max(c->cwnd / 2, CC_MIN_WINDOW);
}

/* No period: recovery_start 0 and not in recovery (B.8). */
int cc_in_period(const cc* c, u64 sent_time) {
  return (c->in_recovery | (c->recovery_start != 0)) &&
         sent_time <= c->recovery_start;
}

/* BBR keeps no recovery period and sizes cwnd from its own model
 * (bbr_set_cwnd), as cc_on_persistent; Reno/Cubic once per period. */
static int cc_loss_ignored(const cc* c, u64 sent_time) {
  return c->algo == CC_ALGO_BBR || cc_in_period(c, sent_time);
}

/* RFC 9002 B.6 OnCongestionEvent: once per period, decided by the send
 * time alone -- a packet sent after the period began starts a new one even
 * before an ACK has ended the old (in_recovery still set). */
void cc_on_loss(cc* c, u64 sent_time, u64 now) {
  if (cc_loss_ignored(c, sent_time)) {
    return; /* once/window */
  }
  c->ssthresh       = loss_window(c, now);
  c->cwnd           = c->ssthresh;
  c->in_recovery    = 1;
  c->recovery_start = now;
}
