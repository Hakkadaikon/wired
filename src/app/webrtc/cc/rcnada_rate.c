#include "app/webrtc/cc/rcmath.h"
#include "app/webrtc/cc/rcnada_impl.h"
#include "common/bytes/util/num.h"

/* The rate NADA takes from what was measured (RFC 8698 4.2, 4.3). */

/* Table 2 of RFC 8698, in ms. PRIO is 1. */
#define RCNADA_XREF 10
#define RCNADA_TAU 500
#define RCNADA_DELTA 100
#define RCNADA_LOGWIN 500
#define RCNADA_DFILT 120
#define RCNADA_QBOUND 50
#define RCNADA_QTH 50
#define RCNADA_DLOSS 10
#define RCNADA_MULTILOSS 7
#define RCNADA_PLRREF (65536 / 100)
/* RMAX in the offset term: the 3 Mbit/s the RFC names for an unknown media
 * rate. The hard limit is max_bps. */
#define RCNADA_RMAX 3000000
/* at1 is a time plus 1, 0 = never: less than ms ago. */
static int rcnada_within(u64 at1, u64 now_ms, u64 ms) {
  return at1 && now_ms < at1 - 1 + ms;
}

/* ---- receive rate ---- */

/* After a pause in the feedback the time of it does not count, nor what was
 * sent in it. */
static void rcnada_got_put(rcnada* c, u64 now_ms) {
  u32 took          = (u32)u64_min(now_ms - c->last_ms, RCNADA_LOGWIN);
  u32 other         = took < RCNADA_LOGWIN ? c->other : 0;
  c->got[c->got_at] = (rcnada_got){now_ms, c->octets + other, took};
  c->got_at         = (u8)((c->got_at + 1) % RCNADA_REPORTS);
}

static int rcnada_recent(const rcnada_got* g, u64 now_ms) {
  return g->ms && g->ms + RCNADA_LOGWIN > now_ms;
}

/* Bit/s over the reports of the last LOGWIN. */
static u64 rcnada_rate(const rcnada* c, u64 now_ms) {
  u64 octets = 0, ms = 0;
  for (usz i = 0; i < RCNADA_REPORTS; i++) {
    const rcnada_got* g    = &c->got[i];
    u32               mask = 0u - (u32)rcnada_recent(g, now_ms);
    octets += g->octets & mask;
    ms += g->took & mask;
  }
  return octets * 8000 / u64_max(ms, RCNADA_DELTA);
}

/* ---- rate ---- */

/* How far the last loss is past loss_exp = MULTILOSS * loss_int, in Q8 of
 * loss_int: 0 to 256 (RFC 8698 4.2). */
static i64 rcnada_past(const rcnada* c, u64 loss_int) {
  u64 over = c->gap[0] * 256ull / loss_int;
  u64 exp  = (u64)RCNADA_MULTILOSS * 256;
  return (i64)(u64_max(u64_min(over, exp + 256), exp) - exp);
}

/* RFC 8698 (1): a queue that others keep full counts less and less, as long
 * as the last loss is not too many packets ago, and then little by little as
 * it is. ms in Q8. */
static i64 rcnada_warp(const rcnada* c) {
  u64 loss_int = rcnada_interval(c);
  u32 dq       = rcnada_delay(c);
  i64 all      = (i64)dq << 8;
  i64 less;
  u32 x;
  if (dq < RCNADA_QTH || !loss_int) {
    return all;
  }
  x    = (u32)u64_min((u64)(dq - RCNADA_QTH) * 32768 / RCNADA_QTH, 11u << 16);
  less = (i64)((u64)RCNADA_QTH * rcmath_exp_neg(x) >> 8);
  return less + (all - less) * rcnada_past(c, loss_int) / 256;
}

/* RFC 8698 (2): DLOSS times the square of the loss over PLRREF = 1%, capped
 * at a second. */
static i64 rcnada_signal(const rcnada* c) {
  u64 pct = (u64)c->p_loss * 100 >> 8; /* in Q8 */
  u64 pen = RCNADA_DLOSS * (pct * pct >> 8);
  return rcnada_warp(c) + (i64)u64_min(pen, 1000 << 8);
}

/* RFC 8698 (3), (4): no queue and no loss. */
static u64 rcnada_ramp(const rcnada* c, u64 now_ms, u32 rtt_ms) {
  u64 wait = (u64)rtt_ms + RCNADA_DELTA + RCNADA_DFILT;
  u64 more = u64_min(RCNADA_QBOUND * 256ull / wait, 128); /* gamma in Q8 */
  return u64_max(c->bps, rcnada_rate(c, now_ms) * (256 + more) >> 8);
}

/* RFC 8698 (5)-(7), with KAPPA = 0.5 and ETA = 2. The change is at most the
 * half of r_ref. */
static u64 rcnada_drift(const rcnada* c, u64 now_ms, i64 x) {
  i64 r    = c->bps;
  i64 dt   = (i64)u64_min(now_ms - c->last_ms, RCNADA_TAU);
  i64 goal = ((i64)RCNADA_XREF << 8) * RCNADA_RMAX / r;
  i64 tau  = (i64)RCNADA_TAU << 8;
  i64 off  = r * dt / RCNADA_TAU * (x - goal) / (tau * 2);
  i64 diff = r * (x - c->x_prev) / tau;
  i64 down = off + diff;
  i64 half = r / 2;
  down     = down > half ? half : down;
  return (u64)(r - (down < -half ? -half : down));
}

/* A queue drains when a bit less than what gets through is sent: no step goes
 * below 0.85 of it (draft-ietf-rmcat-gcc-02 5.5 has the same factor). RFC
 * 8698 has no such limit; without it a delay that is not a queue, as on a
 * busy host, takes the rate far below what the path just carried. Loss above
 * PLRREF is no such delay: with the limit the rate would rise by more, when
 * the loss fades from x, than it fell before, and the queue never drain. */
static u64 rcnada_floor(const rcnada* c, u64 now_ms, u64 want) {
  u64 share = c->p_loss > RCNADA_PLRREF ? 0 : 85;
  u64 got   = rcnada_rate(c, now_ms) * share / 100;
  return u64_max(want, u64_min(got, c->bps));
}

/* While the application sends less than the rate, a small queue says little
 * about a larger one. */
static u64 rcnada_hold(const rcnada* c, u64 want, int limited) {
  return limited ? want : u64_min(want, c->bps);
}

static void rcnada_set(rcnada* c, u64 bps) {
  c->bps = (u32)u64_max(c->min_bps, u64_min(bps, c->max_bps));
}

void rcnada_report(rcnada* c, u64 now_ms, u32 rtt_ms, int limited) {
  i64 x;
  rcnada_got_put(c, now_ms);
  rcnada_loss(c, now_ms, rtt_ms);
  x = rcnada_signal(c);
  if (c->started) {
    u64 want = rcnada_within(c->busy_ms, now_ms, RCNADA_LOGWIN)
                   ? rcnada_floor(c, now_ms, rcnada_drift(c, now_ms, x))
                   : rcnada_ramp(c, now_ms, rtt_ms);
    rcnada_set(c, rcnada_hold(c, want, limited));
  }
  c->started = 1;
  c->x_prev  = x;
  c->last_ms = now_ms;
  c->packets = c->lost = c->octets = c->other = 0;
}
