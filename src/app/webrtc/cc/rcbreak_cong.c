#include "app/webrtc/cc/rcbreak.h"
#include "common/bytes/util/num.h"

/* The congestion circuit breaker (RFC 8083 4.3). */

typedef struct {
  u64 ms, packets, octets;
  u64 loss, rtt; /* each times its ms */
} rcbreak_sum;

static rcbreak_sum rcbreak_last(const rcbreak* b, usz n) {
  rcbreak_sum s = {0};
  for (usz i = 0; i < n; i++) {
    const rcbreak_iv* v =
        &b->iv[(b->at + RCBREAK_REPORTS - 1 - i) % RCBREAK_REPORTS];
    s.ms += v->ms;
    s.packets += v->packets;
    s.octets += v->octets;
    s.loss += (u64)v->fraction * v->ms;
    s.rtt += (u64)v->rtt_ms * v->ms;
  }
  return s;
}

/* CB_INTERVAL of 4.3 with 3 * Td = 15 s. */
static usz rcbreak_interval(u32 tdr_ms, u32 rtt_ms, u32 gop_ms) {
  u64 tdr  = u64_max(tdr_ms, 1);
  u64 span = u64_max(10 * u64_max(gop_ms, rtt_ms), 3 * tdr);
  u64 n    = (u64_min(span, u64_max(15000, 3 * tdr)) + tdr - 1) / tdr;
  return (usz)u64_min(n, RCBREAK_REPORTS);
}

/* RFC 8083 3: packets that vary in size count with the mean over the last
 * 4 * G frames. */
static u32 rcbreak_size(const rcbreak* b, u32 tdr_ms, u32 gop_ms) {
  u64         tdr = u64_max(tdr_ms, 1);
  rcbreak_sum s =
      rcbreak_last(b, (usz)u64_min((4 * (u64)gop_ms + tdr - 1) / tdr, b->n));
  return (u32)(s.octets / u64_max(s.packets, 1));
}

/* What a TCP connection would send; 2^32 - 1 without loss. The round trip is
 * the mean of the same intervals: the last one alone would measure the whole
 * time by the queue at its end. */
static u32 rcbreak_fair(const rcbreak_sum* s, u32 size) {
  u64 ms = u64_max(s->ms, 1);
  return rcmath_tcp_simple_bps(size, (u32)(s->rtt / ms), (u32)(s->loss / ms));
}

static u64 rcbreak_rate(u64 octets, u64 ms) {
  return octets * 8000 / u64_max(ms, 1);
}

/* More than ten times that, on the whole and in the last interval: the
 * breaker is for congestion that lasts (4.5), and a sender that is below the
 * limit by now has given way. */
static int rcbreak_greedy(
    const rcbreak_sum* s, const rcbreak_iv* iv, u64 fair) {
  u64 wants =
      u64_min(rcbreak_rate(s->octets, s->ms), rcbreak_rate(iv->octets, iv->ms));
  return s->loss && wants > 10 * fair;
}

/* 4.3: at least one packet per max(Tdr, Tr). */
static int rcbreak_enough(const rcbreak_sum* s, usz n) {
  return s->packets >= u64_min(n, s->ms * s->ms / u64_max(s->rtt, 1));
}

/* What is reported during a stop is not what the class does when it runs. */
static void rcbreak_note(rcbreak* b, u64 now_ms, const rcbreak_iv* iv) {
  if (rcbreak_open(b, now_ms)) {
    return;
  }
  b->iv[b->at] = *iv;
  b->at        = (u8)((b->at + 1) % RCBREAK_REPORTS);
  b->n += b->n < RCBREAK_REPORTS;
}

/* Tdr: the mean time between the reports there are. The last one alone may
 * have been late, and a few seconds would count for ten. */
static u32 rcbreak_tdr(const rcbreak* b) {
  return (u32)(rcbreak_last(b, b->n).ms / u64_max(b->n, 1));
}

/* Over the last n intervals, all of them known. */
static int rcbreak_harms(rcbreak* b, const rcbreak_iv* iv, usz n, u32 size) {
  rcbreak_sum s    = rcbreak_last(b, n);
  u64         fair = rcbreak_fair(&s, size);
  b->most_bps      = s.loss ? (u32)u64_min(5 * fair, (u32)-1) : 0;
  return rcbreak_enough(&s, n) && rcbreak_greedy(&s, iv, fair);
}

int rcbreak_report(rcbreak* b, u64 now_ms, const rcbreak_iv* iv, u32 gop_ms) {
  u32 tdr;
  usz n;
  rcbreak_note(b, now_ms, iv);
  tdr         = rcbreak_tdr(b);
  n           = rcbreak_interval(tdr, iv->rtt_ms, gop_ms);
  b->most_bps = 0;
  if (b->n < n || !rcbreak_harms(b, iv, n, rcbreak_size(b, tdr, gop_ms))) {
    return 0;
  }
  rcbreak_trip(
      b, now_ms, (u32)u64_min(rcbreak_last(b, n).ms, RCBREAK_STOP_MAX_MS));
  return 1;
}
