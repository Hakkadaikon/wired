#include "transport/recovery/congestion/bbr3/bbr3_impl.h"

/* Undo of a spurious loss response, persistent congestion and CE marks,
 * draft-ietf-ccwg-bbr-07 3.7, 5.5.11.2, 5.6.4.4. */

/* The first half of HandleSpuriousLossDetection: cwnd, loss round, full pipe
 * estimator, and bounds at least as high as before the episode. */
static void bbr3_undo_model(bbr3* b) {
  b->in_recovery = 0;
  b->prior_cwnd  = u64_max(b->prior_cwnd, b->undo_cwnd);
  bbr3_restore_cwnd(b);
  b->is_loss_in_round     = 0;
  b->loss_events_in_round = 0;
  bbr3_reset_full_bw(b, 0);
  b->bw_shortterm = u64_max(b->bw_shortterm, b->undo_bw_shortterm);
  b->inflight_shortterm =
      u64_max(b->inflight_shortterm, b->undo_inflight_shortterm);
  b->inflight_longterm =
      u64_max(b->inflight_longterm, b->undo_inflight_longterm);
}

/* Back to STARTUP. PROBE_RTT goes there by itself when it ends. */
static void bbr3_undo_startup_exit(bbr3* b) {
  b->full_bw_reached = 0;
  if (b->state != BBR3_PROBE_RTT) {
    b->state = BBR3_STARTUP;
  }
}

/* The probe starts over, unless a later one has come as far already. */
static void bbr3_undo_probe_exit(bbr3* b, const drate* d) {
  if (b->state < BBR3_PROBE_UP) {
    bbr3_start_refill(b, d);
  }
}

/* The second half: back to the phase that the loss ended. */
static void bbr3_undo_exit(bbr3* b, const drate* d) {
  if (b->undo_state == BBR3_STARTUP) {
    bbr3_undo_startup_exit(b);
  } else if (b->undo_state == BBR3_PROBE_UP) {
    bbr3_undo_probe_exit(b, d);
  }
  b->undo_state = BBR3_NO_STATE;
}

void bbr3_on_spurious(bbr3* b, const drate* d) {
  if (b->undo_saved && !b->episode_ce) {
    b->undo_saved = 0;
    bbr3_undo_model(b);
    bbr3_undo_exit(b, d);
  }
}

/* A later loss begins its own episode (RFC 9002 B.8). prior_cwnd falls too, or
 * the end of PROBE_RTT would bring the old cwnd back. The outage must not end
 * STARTUP: neither by its losses (5.3.1.3) nor by a plateau, which every round
 * would look like against the rate from before it (5.3.1.2). */
void bbr3_on_persistent(bbr3* b) {
  b->cwnd                 = u64_min(b->cwnd, bbr3_min_pipe(b));
  b->prior_cwnd           = b->cwnd;
  b->in_recovery          = 0;
  b->loss_events_in_round = 0;
  bbr3_reset_full_bw(b, 0);
}

/* The note comes first: it clears episode_ce and undo_state when it begins an
 * episode. */
void bbr3_on_ce(
    bbr3* b, const drate* d, const drate_sample* rs, const bbr3_now* n) {
  bbr3_note_loss(b, d, n->now_us);
  b->episode_ce = 1;
  if (b->check_probe_loss && bbr3_handle_too_high(b, rs)) {
    bbr3_start_down(b, d, n->now_us);
  }
}

u32 bbr3_loss_episode(const bbr3* b) { return b->loss_episode; }
