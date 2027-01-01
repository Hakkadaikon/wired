#include "transport/recovery/congestion/bbr3/bbr3_impl.h"

/* When to probe for bandwidth again, draft-ietf-ccwg-bbr-07 5.3.3.8. */

/* xorshift32. It spreads the probes of flows that share a path and is no
 * secret. */
static u32 bbr3_random(bbr3* b) {
  b->rng ^= b->rng << 13;
  b->rng ^= b->rng >> 17;
  b->rng ^= b->rng << 5;
  return b->rng;
}

void bbr3_pick_wait(bbr3* b) {
  b->rounds_since_probe_up = bbr3_random(b) & 1;
  b->bw_probe_wait_us      = 2000000 + bbr3_random(b) % 1000000;
}

/* IsRenoCoexistenceProbeTime (5.3.3.8.3), in packets. At least 2 rounds: the
 * count starts at 0 or 1, so at least one round starts first, also with a
 * BDP of one packet or less. A DOWN that ends before its round does never
 * starts a new cycle for max_bw, which then could not fall. */
static int bbr3_reno_time(const bbr3* b) {
  u64 packets = u64_max(bbr3_target_inflight(b) / b->mss, 2);
  return b->rounds_since_probe_up >= u64_min(packets, 63);
}

int bbr3_time_to_probe(const bbr3* b, u64 now_us) {
  return now_us > b->cycle_us + b->bw_probe_wait_us || bbr3_reno_time(b);
}
