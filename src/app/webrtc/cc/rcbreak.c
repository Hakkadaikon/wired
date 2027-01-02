#include "app/webrtc/cc/rcbreak.h"

#include "common/bytes/util/num.h"

/* ---- stopping ---- */

int rcbreak_open(const rcbreak* b, u64 now_ms) { return now_ms < b->quiet_ms; }

/* RFC 8083 4.5: the reaction lasts at least as long as the interval that led
 * to it. One that comes soon after the last one doubles the time. */
static u64 rcbreak_length(const rcbreak* b, u64 now_ms, u32 span_ms) {
  u64 len  = u64_max(span_ms, RCBREAK_STOP_MIN_MS);
  int soon = b->stop_ms && now_ms < b->quiet_ms + 2ull * RCBREAK_STOP_MAX_MS;
  len      = soon ? u64_max(len, 2 * (u64)b->stop_ms) : len;
  return u64_min(len, RCBREAK_STOP_MAX_MS);
}

void rcbreak_trip(rcbreak* b, u64 now_ms, u32 span_ms) {
  b->stop_ms   = (u32)rcbreak_length(b, now_ms, span_ms);
  b->quiet_ms  = now_ms + b->stop_ms;
  b->silent_ms = 0;
  b->n         = 0;
}

/* ---- RTCP timeout ---- */

void rcbreak_sent(rcbreak* b, u64 now_ms) {
  if (!b->silent_ms) {
    b->silent_ms = u64_max(now_ms, 1);
  }
}

void rcbreak_heard(rcbreak* b) { b->silent_ms = 0; }

int rcbreak_tick(rcbreak* b, u64 now_ms) {
  int trips = b->silent_ms && now_ms >= b->silent_ms + RCBREAK_RTCP_MS;
  if (trips) {
    rcbreak_trip(b, now_ms, RCBREAK_RTCP_MS);
  }
  return trips;
}

/* ---- media timeout ---- */

/* ceil(k * max(Tf, Tr, Tdr) / Tdr) with k = 5; Tf is below every Tdr. */
static u32 rcbreak_media_limit(u32 tdr_ms, u32 rtt_ms) {
  u64 tdr = u64_max(tdr_ms, 1);
  return (u32)u64_min((5 * u64_max(rtt_ms, tdr) + tdr - 1) / tdr, 255);
}

/* The first block counts as news: it says that something came. */
static int rcbreak_news(rcbreak_seq* s, u32 max_seq) {
  int news   = !s->known || (i32)(max_seq - s->max_seq) > 0;
  s->known   = 1;
  s->max_seq = news ? max_seq : s->max_seq;
  return news;
}

void rcbreak_cancel(rcbreak_seq* s) { s->stale = s->limit = s->span_ms = 0; }

static u32 rcbreak_stale(rcbreak_seq* s, u32 tdr_ms, u32 limit) {
  u32 span;
  s->limit = (u32)u64_max(s->limit, limit);
  s->span_ms += tdr_ms;
  span = ++s->stale >= s->limit ? s->span_ms : 0;
  if (span) {
    rcbreak_cancel(s);
  }
  return span;
}

u32 rcbreak_block(rcbreak_seq* s, u32 max_seq, u32 tdr_ms, u32 rtt_ms) {
  u32 limit = rcbreak_media_limit(tdr_ms, rtt_ms);
  if (rcbreak_news(s, max_seq)) {
    rcbreak_cancel(s);
    s->limit = limit;
    return 0;
  }
  return rcbreak_stale(s, tdr_ms, limit);
}
