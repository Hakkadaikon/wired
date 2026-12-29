#include "app/http3/server/srvpoll/srvpoll.h"

/* ponytail: PAUSE has no observable side effect for tests to assert on; its
 * only job is "don't spin the CPU at full tilt while empty". */
i64 wired_srvpoll_spin_step(i64 fd, mmsg_buf* bufs, usz count) {
  i64 r = wired_udp_recvmmsg_nowait(fd, bufs, count);
  if (r <= 0) {
    wired_arch_pause();
  }
  return r;
}

/* ponytail: spin-count-based backoff, not time-based: a clock reading per spin
 * would cost more than the empty spin it is to pace. Counting spins reuses the
 * arch adapter's PAUSE hint already established above (no new syscall,
 * freestanding-safe). */
static void srvpoll_backoff_pause_n(u64 n) {
  for (u64 i = 0; i < n; i++) {
    wired_arch_pause();
  }
}

i64 wired_srvpoll_spin_step_backoff(
    i64 fd, mmsg_buf* bufs, usz count, wired_srvpoll_backoff* bo) {
  i64 r = wired_udp_recvmmsg_nowait(fd, bufs, count);
  if (r > 0) {
    bo->empty_spins = 0;
    return r;
  }
  if (bo->empty_spins < WIRED_SRVPOLL_BACKOFF_MAX) {
    bo->empty_spins++;
  }
  srvpoll_backoff_pause_n(bo->empty_spins);
  return r;
}
