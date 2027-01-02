#include "app/webrtc/cc/rctfrc.h"

#include "common/bytes/util/num.h"

void rctfrc_init(rctfrc* c, u32 bps, u32 min_bps, u32 max_bps) {
  *c         = (rctfrc){0};
  c->min_bps = min_bps;
  c->max_bps = max_bps;
  c->bps     = (u32)u64_max(min_bps, u64_min(bps, max_bps));
}

/* ---- loss event rate ---- */

/* RFC 5348 5.4: the weights 1, 1, 1, 1, 0.8, 0.6, 0.4, 0.2, newest first. */
const u8 rctfrc_weight[RCTFRC_IVS] = {5, 5, 5, 5, 4, 3, 2, 1};

u32 rctfrc_loss(const rctfrc* c) {
  u64 events = 0, sent = 0;
  for (usz i = 0; i < RCTFRC_IVS; i++) {
    const rctfrc_iv* v = &c->iv[(c->at + RCTFRC_IVS - 1 - i) % RCTFRC_IVS];
    events += (u64)v->lost * rctfrc_weight[i];
    sent += (u64)v->expected * rctfrc_weight[i];
  }
  return sent ? (u32)((events << 16) / sent) : 0;
}

int rctfrc_losing(const rctfrc* c) {
  u32 lost = 0;
  for (usz i = 0; i < RCTFRC_LOSING; i++) {
    lost |= c->iv[(c->at + RCTFRC_IVS - 1 - i) % RCTFRC_IVS].lost;
  }
  return lost != 0;
}

/* RFC 5348 5.2: losses within one round trip are one event. A report does
 * not say when they were. TCP would have slowed down after the first event,
 * which this side cannot before the report, so what follows it counts once
 * in RCTFRC_TRIPS round trips. */
#define RCTFRC_TRIPS 4
/* Loss intervals the segment size is taken from. */
#define RCTFRC_SIZE_OVER 4

static void rctfrc_note(rctfrc* c, const rctfrc_in* in) {
  u64 trips = in->ms / (RCTFRC_TRIPS * u64_max(in->rtt_ms, 1)) + 1;
  c->iv[c->at] =
      (rctfrc_iv){in->iv.expected, (u32)u64_min(in->iv.lost, trips), in->size};
  c->at = (u8)((c->at + 1) % RCTFRC_IVS);
}

/* ---- segment size ---- */

/* RFC 5348 4.1: the mean "over the last four loss intervals": back to the
 * fourth interval with a loss, or as far as is known. */
static u32 rctfrc_size(const rctfrc* c) {
  u64 octets = 0, packets = 0;
  u32 events = 0;
  for (usz i = 0; i < RCTFRC_IVS && events < RCTFRC_SIZE_OVER; i++) {
    const rctfrc_iv* v = &c->iv[(c->at + RCTFRC_IVS - 1 - i) % RCTFRC_IVS];
    octets += (u64)v->size * v->expected;
    packets += v->expected;
    events += v->lost != 0;
  }
  return (u32)(octets / u64_max(packets, 1));
}

/* ---- rate ---- */

/* Octets that arrived, as a rate. */
static u64 rctfrc_arrived(const rctfrc_in* in) {
  u64 got = in->iv.expected - u64_min(in->iv.lost, in->iv.expected);
  return (u64)in->bps * got / u64_max(in->iv.expected, 1);
}

/* Within a quarter of the rate that was too much. */
static int rctfrc_near(const rctfrc* c) {
  return (u64)c->bps * 4 > (u64)c->top_bps * 3 &&
         (u64)c->bps * 4 < (u64)c->top_bps * 5;
}

static u64 rctfrc_more(const rctfrc* c) {
  u64 r = c->bps;
  if (!c->top_bps) {
    return 2 * r;
  }
  return r + r / (rctfrc_near(c) ? 20 : 4);
}

/* RFC 5348 4.3: at most twice what arrives, and no more at all while the
 * application has nothing more to send. */
static u64 rctfrc_up(const rctfrc* c, const rctfrc_in* in) {
  u64 twice = u64_max(2 * rctfrc_arrived(in), c->bps);
  return in->limited ? u64_min(rctfrc_more(c), twice) : c->bps;
}

/* A tenth of an interval or more lost is a queue that overflows all the
 * time: what arrives is all there is room for. */
static u64 rctfrc_room(const rctfrc_in* in) {
  int full = (u64)in->iv.lost * 10 >= u64_max(in->iv.expected, 1);
  return full ? rctfrc_arrived(in) : (u64)-1;
}

void rctfrc_step(rctfrc* c, const rctfrc_in* in) {
  u64 want;
  rctfrc_note(c, in);
  if (in->iv.lost) {
    c->top_bps = (u32)u64_max(rctfrc_arrived(in), 1);
  }
  want = u64_min(rctfrc_up(c, in), rctfrc_room(in));
  want =
      u64_min(want, rcmath_tcp_bps(rctfrc_size(c), in->rtt_ms, rctfrc_loss(c)));
  c->bps = (u32)u64_max(c->min_bps, u64_min(want, c->max_bps));
}
