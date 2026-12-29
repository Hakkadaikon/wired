#include "transport/io/socket/poll/wait.h"

void poll_fill_readable(pollfd* p, i64 fd) {
  p->fd      = (i32)fd;
  p->events  = POLLIN;
  p->revents = 0;
}

static i64 poll_result(i64 r, u16 revents) {
  if (r < 0) {
    return r;
  }
  /* r == 0 means timeout: revents is 0, so POLLIN test yields 0. */
  return (revents & POLLIN) ? 1 : 0;
}

i64 poll_wait_readable(i64 fd, u64 timeout_ms) {
  pollfd p;
  poll_fill_readable(&p, fd);
  i64 r = wired_arch_poll(&p, 1, (i32)timeout_ms);
  return poll_result(r, p.revents);
}

/* poll(2) ignores a negative fd; map "none" (<= 0) onto it. */
static i64 poll_fd_or_skip(i64 fd) { return fd > 0 ? fd : -1; }

static u16 poll_revents_any(const pollfd* p, usz n) {
  u16 rev = 0;
  for (usz i = 0; i < n; i++) {
    rev |= p[i].revents;
  }
  return rev;
}

i64 poll_wait_readable_n(const i64* fds, usz n, u64 timeout_us) {
  pollfd p[POLL_WAIT_MAX];
  if (n > POLL_WAIT_MAX) {
    return -22;
  }
  for (usz i = 0; i < n; i++) {
    poll_fill_readable(&p[i], poll_fd_or_skip(fds[i]));
  }
  i64 r = wired_arch_poll_us(p, (i64)n, (i64)timeout_us);
  return poll_result(r, poll_revents_any(p, n));
}
