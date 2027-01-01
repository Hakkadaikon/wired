#include "transport/recovery/congestion/bbr3/bbr3_impl.h"

/* The response to loss, draft-ietf-ccwg-bbr-07 5.3.1.3, 5.5.10, 5.6.4.4. */

#define BBR3_LOSS_THRESH 2u    /* LossThresh (2.8), in percent */
#define BBR3_STARTUP_LOSSES 6u /* StartupFullLossCnt (2.13) */

/* BBR.Beta (2.8) times v, which is not BBR3_INF. */
static u64 bbr3_beta(u64 v) { return v * 70 / 100; }

/* SaveStateUponLoss (5.5.11.1). bbr3_save_cwnd reads in_recovery. */
static void bbr3_begin_recovery(bbr3* b, u64 now_us) {
  bbr3_save_cwnd(b);
  b->undo_cwnd               = b->prior_cwnd;
  b->undo_state              = BBR3_NO_STATE;
  b->undo_bw_shortterm       = b->bw_shortterm;
  b->undo_inflight_shortterm = b->inflight_shortterm;
  b->undo_inflight_longterm  = b->inflight_longterm;
  b->recovery_us             = now_us;
  b->in_recovery             = 1;
  b->episode_ce              = 0;
  b->undo_saved              = 1;
  b->loss_episode++;
}

void bbr3_note_loss(bbr3* b, const drate* d, u64 now_us) {
  if (!b->in_recovery) {
    bbr3_begin_recovery(b, now_us);
  }
  if (!b->is_loss_in_round) {
    b->loss_round_delivered = d->delivered;
  }
  b->is_loss_in_round = 1;
  b->loss_events_in_round++;
}

int bbr3_too_high(const drate_sample* rs) {
  return rs->lost * 100 > rs->tx_inflight * BBR3_LOSS_THRESH;
}

u64 bbr3_target_inflight(const bbr3* b) {
  return u64_min(bbr3_bdp_multiple(b, b->bw, 100), b->cwnd);
}

int bbr3_handle_too_high(bbr3* b, const drate_sample* rs) {
  b->prev_probe_too_high = 1;
  b->check_probe_loss    = 0; /* react once per probe */
  if (!rs->app_limited) {
    b->inflight_longterm =
        u64_max(rs->tx_inflight, bbr3_beta(bbr3_target_inflight(b)));
  }
  if (b->state != BBR3_PROBE_UP) {
    return 0;
  }
  b->undo_state = BBR3_PROBE_UP;
  return 1;
}

/* InflightAtLoss (5.5.10.2): the bytes in flight at which the loss passed
 * the threshold, somewhere inside the lost packet of size bytes. No part of
 * the packet counts if the losses before it had passed it already. */
static u64 bbr3_inflight_at_loss(const drate_sample* rs, u64 size) {
  u64 prev    = rs->tx_inflight - size;
  u64 allowed = prev * BBR3_LOSS_THRESH;
  u64 before  = u64_min((rs->lost - size) * 100, allowed);
  return prev + (allowed - before) / (100 - BBR3_LOSS_THRESH);
}

/* The packet's own sample. 1 if PROBE_UP has to end. */
static int bbr3_probe_lost(
    bbr3* b, const drate* d, u64 bytes, const drate_snap* p) {
  drate_sample rs = {
      .tx_inflight = p->tx_inflight & ~1u,
      .app_limited = (int)(p->tx_inflight & 1),
      .lost        = (u32)((u32)d->lost - p->lost)};
  if (!bbr3_too_high(&rs)) {
    return 0;
  }
  rs.tx_inflight = bbr3_inflight_at_loss(&rs, bytes);
  return bbr3_handle_too_high(b, &rs);
}

/* HandleLostPacket after NoteLoss; p may be 0. */
static int bbr3_probe_ends(
    bbr3* b, const drate* d, u64 bytes, const drate_snap* p) {
  return p && b->check_probe_loss && bbr3_probe_lost(b, d, bytes, p);
}

/* PROBE_UP ends here and not at the next ACK, so that the step's next lost
 * packet meets PROBE_DOWN. */
void bbr3_on_lost(
    bbr3*             b,
    const drate*      d,
    u64               bytes,
    const drate_snap* p,
    const bbr3_now*   n) {
  bbr3_note_loss(b, d, n->now_us);
  if (bbr3_probe_ends(b, d, bytes, p)) {
    bbr3_start_down(b, d, n->now_us);
  }
}

void bbr3_update_latest(bbr3* b, const drate* d, const drate_sample* rs) {
  b->bw_latest        = u64_max(b->bw_latest, rs->rate);
  b->inflight_latest  = u64_max(b->inflight_latest, rs->delivered);
  b->loss_round_start = (u8)bbr3_sent_since(rs, b->loss_round_delivered);
  if (b->loss_round_start) {
    b->loss_round_delivered = d->delivered;
  }
}

void bbr3_advance_latest(bbr3* b, const drate_sample* rs) {
  if (b->loss_round_start) {
    b->bw_latest            = rs->rate;
    b->inflight_latest      = rs->delivered;
    b->loss_events_in_round = 0;
  }
}

void bbr3_reset_signals(bbr3* b) {
  b->is_loss_in_round     = 0;
  b->loss_events_in_round = 0;
  b->bw_latest            = 0;
  b->inflight_latest      = 0;
}

/* IsProbingBW (5.3.3.9). */
static int bbr3_probing_bw(const bbr3* b) {
  return b->state == BBR3_STARTUP || b->state == BBR3_PROBE_REFILL ||
         b->state == BBR3_PROBE_UP;
}

static u64 bbr3_or(u64 bound, u64 initial) {
  return bound == BBR3_INF ? initial : bound;
}

/* InitLowerBounds and LossLowerBounds (5.5.10.3). */
static void bbr3_lower_bounds(bbr3* b) {
  u64 bw                = bbr3_or(b->bw_shortterm, b->max_bw);
  u64 inflight          = bbr3_or(b->inflight_shortterm, b->cwnd);
  b->bw_shortterm       = u64_max(b->bw_latest, bbr3_beta(bw));
  b->inflight_shortterm = u64_max(b->inflight_latest, bbr3_beta(inflight));
}

static int bbr3_slows_down(const bbr3* b) {
  return b->is_loss_in_round && !bbr3_probing_bw(b);
}

void bbr3_adapt_bounds(bbr3* b) {
  if (!b->loss_round_start) {
    return;
  }
  if (bbr3_slows_down(b)) {
    bbr3_lower_bounds(b);
  }
  b->is_loss_in_round = 0;
}

void bbr3_reset_shortterm(bbr3* b) {
  b->bw_shortterm       = BBR3_INF;
  b->inflight_shortterm = BBR3_INF;
}

/* 1 at the end of a loss round spent in recovery before the pipe was full. */
static int bbr3_startup_round_ends(const bbr3* b) {
  return !b->full_bw_reached && b->loss_round_start && b->in_recovery;
}

static int bbr3_startup_lossy(const bbr3* b, const drate_sample* rs) {
  return b->loss_events_in_round >= BBR3_STARTUP_LOSSES && bbr3_too_high(rs);
}

void bbr3_check_startup_loss(bbr3* b, const drate_sample* rs) {
  if (bbr3_startup_round_ends(b) && bbr3_startup_lossy(b, rs)) {
    b->undo_state      = BBR3_STARTUP;
    b->full_bw_reached = 1;
    b->full_bw_now     = 1; /* appendix A.2 */
    b->inflight_longterm =
        u64_max(bbr3_bdp_multiple(b, b->bw, 100), b->inflight_latest);
  }
}

void bbr3_end_recovery(bbr3* b, const drate_sample* rs) {
  if (b->in_recovery && rs->last_sent_us > b->recovery_us) {
    b->in_recovery = 0;
    bbr3_restore_cwnd(b);
  }
}
