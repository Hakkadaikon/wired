#include "app/webrtc/cc/rcmath.h"

#include "common/bytes/util/num.h"

/* One binary digit at a time: 32 steps. */
u32 rcmath_sqrt(u64 v) {
  u64 root = 0;
  for (u64 bit = 1ull << 31; bit; bit >>= 1) {
    u64 t = root | bit;
    root  = t * t <= v ? t : root;
  }
  return (u32)root;
}

/* e^-1 for each whole unit, then five terms of the series for the rest. */
u32 rcmath_exp_neg(u32 x) {
  u64 f = x & 0xffff, y = RCMATH_ONE;
  for (u32 k = 5; k; k--) {
    y = RCMATH_ONE - (f * y / k >> 16);
  }
  for (u32 n = (u32)u64_min(x >> 16, 12); n; n--) {
    y = y * 24109 >> 16;
  }
  return (u32)y;
}

/* size octets every rtt_ms * d, d in Q16. */
static u32 rcmath_bps(u32 size, u32 rtt_ms, u64 d) {
  u64 den = u64_max(rtt_ms, 1) * u64_max(d, 1);
  u64 num = ((u64)(size & 0xffff) * 8000) << 16;
  return (u32)u64_min(num / den, 0xffffffff);
}

/* sqrt(p * num / den) in Q16. */
static u32 rcmath_root(u32 p, u32 num, u32 den) {
  return rcmath_sqrt(((u64)p * num << 16) / den);
}

/* sqrt(2p/3) + 12 * sqrt(3p/8) * p * (1 + 32 p^2); the 12 is t_RTO = 4 R
 * times the 3 of the equation. */
u32 rcmath_tcp_bps(u32 size, u32 rtt_ms, u32 p) {
  u64 q    = u64_min(p, RCMATH_ONE);
  u64 rare = RCMATH_ONE + (32 * q * q >> 16);
  u64 rto  = 12 * (u64)rcmath_root((u32)q, 3, 8) * q >> 16;
  return rcmath_bps(
      size, rtt_ms, rcmath_root((u32)q, 2, 3) + (rto * rare >> 16));
}

u32 rcmath_tcp_simple_bps(u32 size, u32 rtt_ms, u32 p) {
  return rcmath_bps(size, rtt_ms, rcmath_root(p, 2, 3));
}
