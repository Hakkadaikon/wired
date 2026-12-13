#ifndef TRANSPORT_IO_SOCKET_TCP_TCPL_H
#define TRANSPORT_IO_SOCKET_TCP_TCPL_H

/* Non-blocking TCP listener (Linux): open binds+listens, accept is one
 * non-blocking attempt, shutdown_wr sends a FIN without closing the fd. */

#include "transport/io/socket/io/udp.h"

/* listen(2) backlog: pending-connection queue depth. */
#define TCPL_BACKLOG 128
/* shutdown(2) how value SHUT_WR (Linux): stop sending, keep reading. */
#define TCPL_SHUT_WR 1

/* Open a non-blocking SOCK_STREAM listener (sa/family as tcpc_open takes
 * them): socket, SO_REUSEADDR, bind, listen(TCPL_BACKLOG). AF_INET6 on a
 * host without IPv6 falls back to AF_INET (sa's v4-mapped address). No
 * SO_REUSEPORT -- a second process binding the same port must fail.
 * Returns the fd, or a negative errno with nothing left open. */
i64 tcpl_open(const sockaddr* sa, u16 family);

/* One non-blocking accept4 on lfd (NONBLOCK|CLOEXEC); the accepted fd gets
 * TCP_NODELAY. peer receives the connecting address. Returns the fd,
 * -11 (EAGAIN) when none is waiting, or another negative errno. */
i64 tcpl_accept(i64 lfd, sockaddr* peer);

/* shutdown(fd, SHUT_WR): sends a FIN, the read half stays open. 1 ok, 0
 * failed. */
int tcpl_shutdown_wr(i64 fd);

#endif
