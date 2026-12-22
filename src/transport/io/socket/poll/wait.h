#ifndef POLL_WAIT_H
#define POLL_WAIT_H

#include "common/platform/sys/syscall.h"

#define POLLIN 0x001  /* POLLIN: data to read */
#define POLLOUT 0x004 /* POLLOUT: writable (a connect finished) */
#define POLLERR 0x008 /* POLLERR: error pending (revents only) */
#define POLLHUP 0x010 /* POLLHUP: hung up (revents only) */

/** struct pollfd as the kernel expects it (events/revents are short). */
typedef struct {
  i32 fd;
  u16 events;
  u16 revents;
} pollfd;

/* Fill a pollfd for read-readiness on fd (fd-independent, for testing). */
void poll_fill_readable(pollfd* p, i64 fd);

/* Wait until fd is readable or timeout_ms elapses (poll syscall).
 * Returns 1 if readable, 0 on timeout, negative errno on error. */
i64 poll_wait_readable(i64 fd, u64 timeout_ms);

/* Most fds poll_wait_readable_n waits on at once (a server's primary,
 * preferred-address and aux listeners). */
#define POLL_WAIT_MAX 3

/* Wait until any of fds[0..n) is readable or timeout_ms elapses (one poll
 * syscall over all of them; an fd <= 0 is skipped). Returns 1 if at least
 * one is readable, 0 on timeout, negative errno on error, -22 (EINVAL)
 * when n > POLL_WAIT_MAX. */
i64 poll_wait_readable_n(const i64* fds, usz n, u64 timeout_ms);

#endif
