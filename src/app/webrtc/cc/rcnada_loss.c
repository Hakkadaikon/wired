#include "app/webrtc/cc/rcnada_impl.h"
#include "common/bytes/util/num.h"

/* What NADA knows about loss: the ratio (RFC 8698 5.1.2) and how far the
 * loss events are apart (RFC 8698 4.2, RFC 5348 5.4). */

/* ---- intervals ---- */

static void rcnada_gap_new(rcnada* c, u64 now_ms) {
  for (usz i = RCTFRC_IVS; i > 0; i--) {
    c->gap[i] = c->gap[i - 1];
  }
  c->gap[0]   = 0;
  c->event_ms = now_ms;
  c->gaps     = (u8)u64_min(c->gaps + 1u, RCTFRC_IVS);
}

static void rcnada_gap(rcnada* c, u64 now_ms, u32 rtt_ms) {
  c->gap[0] = (u32)u64_min((u64)c->gap[0] + c->packets, 1u << 30);
  if (c->lost && now_ms >= c->event_ms + rtt_ms) {
    rcnada_gap_new(c, now_ms);
  }
}

/* RFC 5348 5.4, over the intervals that ended. The one that still runs is
 * left out: with it the mean grows as fast as the packets are counted, and
 * MULTILOSS times the mean is never reached. */
u64 rcnada_interval(const rcnada* c) {
  u64 sum = 0, w = 0;
  for (usz i = 0; i < c->gaps; i++) {
    sum += (u64)c->gap[i + 1] * rctfrc_weight[i];
    w += rctfrc_weight[i];
  }
  return w ? u64_max(sum / w, 1) : 0;
}

/* ---- a report ---- */

/* RFC 8698 (10), with ALPHA = 0.1. p_inst is the ratio in this report, not in
 * the last LOGWIN (5.1.2): a loss that counts in five reports takes the rate
 * lower than the path needs. */
void rcnada_loss(rcnada* c, u64 now_ms, u32 rtt_ms) {
  u32 p     = (u32)(((u64)c->lost << 16) / u64_max(c->packets, 1));
  c->p_loss = (u32)(((u64)c->p_loss * 9 + p) / 10);
  rcnada_gap(c, now_ms, rtt_ms);
  if (c->lost || rcnada_delay(c) >= RCNADA_QEPS) {
    c->busy_ms = now_ms + 1;
  }
}
