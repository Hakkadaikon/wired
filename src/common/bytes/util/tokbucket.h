#ifndef WIRED_UTIL_TOKBUCKET_H
#define WIRED_UTIL_TOKBUCKET_H

#include "common/bytes/util/num.h"

/**
 * @file
 * A token bucket for a low event rate on a millisecond clock.
 */

/** Zeroed, it starts full on a clock that has run burst / per_s seconds. */
typedef struct {
  u64 ms;    /**< clock of the last call */
  u64 milli; /**< thousandths of a token held at ms */
} tokbucket;

/**
 * Take one token.
 *
 * @param b      the bucket; use the same per_s and burst on every call
 * @param now_ms monotonic clock; one that went back adds nothing
 * @param per_s  tokens added per second
 * @param burst  most tokens held, at least 1
 * @return 1 when one was there, 0 when the event is over the rate
 */
static inline int tokbucket_take(
    tokbucket* b, u64 now_ms, u32 per_s, u32 burst) {
  u64 cap = (u64)burst * 1000;
  u64 dt  = u64_min(u64_max(now_ms, b->ms) - b->ms, cap);
  int ok;
  b->ms    = u64_max(now_ms, b->ms);
  b->milli = u64_min(b->milli + dt * per_s, cap);
  ok       = b->milli >= 1000;
  b->milli -= 1000 * (u64)ok;
  return ok;
}

#endif
