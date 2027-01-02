#include "app/webrtc/cc/rcrate.h"

#include "common/bytes/util/num.h"

/* Longest round trip believed. */
#define RCRATE_RTT_MAX 3000
/* Feedback packets that make it regular. */
#define RCRATE_REGULAR 8
/* Feedback is late after four intervals and this long. */
#define RCRATE_LATE_MS 500

/* RFC 8085 3.1.1 */
static u32 rcrate_first(u32 rtt_ms) {
  return (u32)u64_min(RCRATE_FIRST * 8000ull / u64_max(rtt_ms, 10), 4000000);
}

void rcrate_init(rcrate* c) {
  *c        = (rcrate){0};
  c->rtt_ms = RCRATE_RTT_MS;
  rctfrc_init(&c->tfrc, rcrate_first(RCRATE_RTT_MS), RCRATE_MIN, RCRATE_MAX);
  rcnada_init(&c->nada, c->tfrc.bps, RCRATE_MIN, RCRATE_MAX);
}

/* NADA gives way to a TCP flow that keeps the queue full until almost
 * nothing is left, and takes loss that is not congestion for it. What TCP
 * would get under the same loss is fair (RFC 4585 7). */
static u32 rcrate_fair(const rcrate* c) {
  return rctfrc_losing(&c->tfrc) ? c->tfrc.bps : 0;
}

u32 rcrate_bps(const rcrate* c) {
  return c->fed ? (u32)u64_max(c->nada.bps, rcrate_fair(c)) : c->tfrc.bps;
}

void rcrate_most(rcrate* c, u32 bps) {
  u32 most    = bps ? (u32)u64_max(bps, RCRATE_MIN) : (u32)-1;
  c->nada.bps = (u32)u64_min(c->nada.bps, most);
  c->tfrc.bps = (u32)u64_min(c->tfrc.bps, most);
}

/* ---- round trip ---- */

/* The first one raises the start rate, if nothing was lost so far. It does not
 * lower it: over 120 to 720 ms a start at RCRATE_FIRST octets in the first
 * round trip takes so long to grow that a viewer got 33% of the frames in the
 * simulation instead of 58%. The first feedback corrects a rate too high. */
static void rcrate_rtt_first(rcrate* c, u32 ms) {
  c->rtt_known = 1;
  c->rtt_ms    = ms;
  if (!c->tfrc.top_bps) {
    c->tfrc.bps = (u32)u64_max(c->tfrc.bps, rcrate_first(ms));
  }
}

void rcrate_rtt(rcrate* c, u32 ms) {
  ms = (u32)u64_max(1, u64_min(ms, RCRATE_RTT_MAX));
  if (!c->rtt_known) {
    rcrate_rtt_first(c, ms);
  }
  c->rtt_ms = (3 * c->rtt_ms + ms + 3) / 4;
}

/* ---- receiver reports ---- */

void rcrate_interval(rcrate* c, rctfrc_in* in) {
  in->rtt_ms = c->rtt_ms;
  c->heard   = 1;
  rctfrc_step(&c->tfrc, in);
}

/* ---- feedback ---- */

static void rcrate_fed(rcrate* c, u64 now_ms) {
  if (!c->fed) {
    c->nada.bps = c->tfrc.bps;
    c->fed      = 1;
    c->fb_ms    = now_ms;
  }
}

void rcrate_feedback(rcrate* c, u64 now_ms, int limited) {
  rcrate_fed(c, now_ms);
  c->fb_gap_ms = (u32)((7 * (u64)c->fb_gap_ms +
                        u64_min(now_ms - c->fb_ms, RCRATE_LATE_MS)) /
                       8);
  c->fb_ms     = now_ms;
  c->wait_ms   = 0;
  c->fb_n += c->fb_n < RCRATE_REGULAR;
  rcnada_report(&c->nada, now_ms, c->rtt_ms, limited);
}

void rcrate_sent(rcrate* c, u64 now_ms) {
  if (!c->wait_ms) {
    c->wait_ms = now_ms;
    c->heard   = 0;
  }
}

static int rcrate_late(const rcrate* c, u64 now_ms) {
  u64 late = u64_max(4 * (u64)c->fb_gap_ms, RCRATE_LATE_MS);
  return c->wait_ms && now_ms >= c->wait_ms + late;
}

/* Not above what the last feedback allowed. */
static void rcrate_unfed(rcrate* c) {
  c->tfrc.bps = (u32)u64_min(c->tfrc.bps, rcrate_bps(c));
  c->fed      = 0;
  c->fb_n     = 0;
}

static void rcrate_silent(rcrate* c) {
  if (c->heard | (c->fb_n < RCRATE_REGULAR)) {
    rcrate_unfed(c);
  } else {
    c->nada.bps = (u32)u64_max(c->nada.bps / 2, RCRATE_MIN);
  }
}

void rcrate_tick(rcrate* c, u64 now_ms) {
  if (c->fed && rcrate_late(c, now_ms)) {
    c->wait_ms = 0; /* the next packet starts another wait */
    rcrate_silent(c);
  }
}

int rcrate_busy_since(const rcrate* c, u64 ms) {
  return !c->fed || c->nada.busy_ms > ms;
}

/* ---- REMB ---- */

/* It fell by 3% or more, and below what arrives. */
static int rcrate_remb_says(const rcrate* c, u32 remb_bps, u32 arrived_bps) {
  return (u64)remb_bps * 100 < (u64)c->remb_bps * 97 && remb_bps < arrived_bps;
}

/* Never less than half of what arrives: the browser's estimate after an
 * overuse is 0.85 of it. */
void rcrate_remb(rcrate* c, u32 remb_bps, u32 arrived_bps) {
  if (rcrate_remb_says(c, remb_bps, arrived_bps)) {
    u64 to          = u64_max(remb_bps, arrived_bps / 2);
    c->tfrc.bps     = (u32)u64_max(RCRATE_MIN, u64_min(c->tfrc.bps, to));
    c->tfrc.top_bps = arrived_bps;
  }
  c->remb_bps = remb_bps;
}
