#ifndef POLL_WAIT_H
#define POLL_WAIT_H

#include "common/platform/sys/syscall.h"

#define POLLIN 0x001  /* POLLIN: data to read */
#define POLLOUT 0x004 /* POLLOUT: writable (a connect finished) */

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

/* Wait until either fd is readable or timeout_ms elapses (one poll syscall
 * over both). Returns 1 if at least one is readable, 0 on timeout,
 * negative errno on error. */
i64 poll_wait_readable2(i64 fd, i64 fd2, u64 timeout_ms);

#endif
