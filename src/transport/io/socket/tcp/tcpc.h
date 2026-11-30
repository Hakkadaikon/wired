#ifndef TRANSPORT_IO_SOCKET_TCP_TCPC_H
#define TRANSPORT_IO_SOCKET_TCP_TCPC_H

/* Non-blocking TCP client socket (Linux): open starts the connect, ready
 * polls its outcome, send/recv are one attempt each. No listen/accept. */

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"
#include "transport/io/socket/io/udp.h"

/* socket(2) type SOCK_STREAM (Linux) */
#define TCPC_SOCK_STREAM 1
/* send(2) flag: a reset peer must not raise SIGPIPE */
#define TCPC_MSG_NOSIGNAL 0x4000
/* Linux errno EINPROGRESS (asm-generic/errno.h); EAGAIN is WIRED_EAGAIN */
#define TCPC_EINPROGRESS 115

/* Open a non-blocking SOCK_STREAM socket of family (WIRED_AF_INET or
 * WIRED_AF_INET6) and start connecting it to sa (the v4-mapped or native
 * IPv6 form, udp.h). Returns the fd (connect done or in progress; poll
 * tcpc_ready), or a negative errno with nothing left open. */
i64 tcpc_open(const sockaddr* sa, u16 family);

/* One non-blocking check of the connect: 1 connected, 0 still in
 * progress, -1 failed (SO_ERROR set, e.g. refused). */
int tcpc_ready(i64 fd);

/* One send attempt (MSG_NOSIGNAL): bytes sent, or a negative errno
 * (-WIRED_EAGAIN when the send buffer is full). */
i64 tcpc_send(i64 fd, wired_span b);

/* One receive attempt: bytes read, 0 at EOF, or a negative errno
 * (-WIRED_EAGAIN when nothing is queued). */
i64 tcpc_recv(i64 fd, wired_mspan b);

/* Close fd; a negative fd is ignored. */
void tcpc_close(i64 fd);

#endif
