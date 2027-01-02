#include "app/webrtc/cc/rcnada.h"

#include "app/webrtc/cc/rcnada_impl.h"
#include "common/bytes/util/num.h"

/* The smallest delay is forgotten after two of these, for clocks that drift
 * and paths that change (RFC 8698 5.1.1 wants minutes). */
#define RCNADA_BASE_MS 300000
/* A jump of the receiver's clock: no path delays by 20 s. */
#define RCNADA_JUMP ((i64)20 * 1024)

void rcnada_init(rcnada* c, u32 bps, u32 min_bps, u32 max_bps) {
  *c         = (rcnada){0};
  c->min_bps = min_bps;
  c->max_bps = max_bps;
  c->bps     = (u32)u64_max(min_bps, u64_min(bps, max_bps));
}

/* ---- delay ---- */

static i64 rcnada_low(i64 a, i64 b) { return a < b ? a : b; }

static void rcnada_base_new(rcnada* c, u64 now_ms, i64 owd) {
  c->base     = owd;
  c->base_new = owd;
  c->base_ms  = now_ms;
}

static int rcnada_base_bad(const rcnada* c, i64 owd) {
  i64 d = owd - c->base;
  return !c->base_ms | (d > RCNADA_JUMP) | (d < -RCNADA_JUMP);
}

static void rcnada_base(rcnada* c, u64 now_ms, i64 owd) {
  if (rcnada_base_bad(c, owd)) {
    rcnada_base_new(c, now_ms, owd);
  }
  if (now_ms - c->base_ms >= RCNADA_BASE_MS) {
    i64 low = c->base_new;
    rcnada_base_new(c, now_ms, owd);
    c->base = low;
  }
  c->base     = rcnada_low(c->base, owd);
  c->base_new = rcnada_low(c->base_new, owd);
}

void rcnada_again(rcnada* c, u32 octets) {
  c->packets++;
  c->octets += octets;
}

void rcnada_packet(rcnada* c, u64 now_ms, i64 sent, i64 arrived, u32 octets) {
  i64 owd = arrived - sent;
  rcnada_base(c, now_ms, owd);
  c->dq[c->dq_at] = (i32)((owd - c->base) * 1000 / 1024);
  c->dq_at        = (u8)((c->dq_at + 1) % RCNADA_MIN_OF);
  c->dq_n += c->dq_n < RCNADA_MIN_OF;
  rcnada_again(c, octets);
}

void rcnada_other(rcnada* c, u32 octets) { c->other += octets; }

void rcnada_lost(rcnada* c, u32 n) {
  c->packets += n;
  c->lost += n;
}

u32 rcnada_delay(const rcnada* c) {
  i64 low = c->dq_n ? c->dq[0] : 0;
  for (usz i = 1; i < c->dq_n; i++) {
    low = rcnada_low(low, c->dq[i]);
  }
  return (u32)low;
}
