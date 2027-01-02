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

/* CB_INTERVAL of 4.3 with Tdr as measured and 3 * Td = 15 s. */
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

/* More than ten times what a TCP connection would send. The round trip is
 * the mean of the same intervals: the last one alone would measure the whole
 * time by the queue at its end. */
static int rcbreak_greedy(const rcbreak_sum* s, u32 size) {
  u64 ms    = u64_max(s->ms, 1);
  u32 rtt   = (u32)(s->rtt / ms);
  u32 fair  = rcmath_tcp_simple_bps(size, rtt, (u32)(s->loss / ms));
  u64 wants = s->octets * 8000 / ms;
  return s->loss && wants > 10 * (u64)fair;
}

/* 4.3: at least one packet per max(Tdr, Tr). */
static int rcbreak_enough(const rcbreak_sum* s, usz n) {
  return s->packets >= u64_min(n, s->ms * s->ms / u64_max(s->rtt, 1));
}

static int rcbreak_harms(const rcbreak_sum* s, usz n, u32 size) {
  return rcbreak_enough(s, n) && rcbreak_greedy(s, size);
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

int rcbreak_report(rcbreak* b, u64 now_ms, const rcbreak_iv* iv, u32 gop_ms) {
  usz         n = rcbreak_interval(iv->ms, iv->rtt_ms, gop_ms);
  rcbreak_sum s;
  rcbreak_note(b, now_ms, iv);
  s = rcbreak_last(b, n);
  if (b->n < n || !rcbreak_harms(&s, n, rcbreak_size(b, iv->ms, gop_ms))) {
    return 0;
  }
  rcbreak_trip(b, now_ms, (u32)u64_min(s.ms, RCBREAK_STOP_MAX_MS));
  return 1;
}
