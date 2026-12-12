#include "common/platform/rng/rng.h"

/* Test seam (rng_test_fail_after): calls left before rng_bytes fails, -1 =
 * never. getrandom(2) failing is not triggerable from a test otherwise. */
static int g_rng_fail_after = -1;

void rng_test_fail_after(int n) { g_rng_fail_after = n; }

static int rng_test_ok(void) {
  if (g_rng_fail_after == 0) {
    return 0;
  }
  if (g_rng_fail_after > 0) {
    g_rng_fail_after--;
  }
  return 1;
}

/* getrandom returning <= 0 means no progress: EINTR/EAGAIN or a hard error.
   Either way the caller cannot make progress this round, so treat as failure.
 */
static int rng_no_progress(i64 ret) { return ret <= 0; }

static int rng_fill(u8* buf, usz len) {
  usz done = 0;
  while (done < len) {
    i64 ret = wired_arch_getrandom(buf + done, len - done, 0);
    if (rng_no_progress(ret)) {
      return 0;
    }
    done += (usz)ret;
  }
  return 1;
}

int rng_bytes(u8* buf, usz len) { return rng_test_ok() && rng_fill(buf, len); }
