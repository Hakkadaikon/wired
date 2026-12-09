#include "transport/io/socket/tcp/tcpc.h"

#include "common/arch/sysops.h"
#include "transport/io/socket/poll/wait.h"

/* getsockopt(2) SO_ERROR (Linux uapi asm-generic/socket.h) */
#define TCPC_SO_ERROR 4

static int tcpc_started(i64 rc) { return rc == 0 || rc == -TCPC_EINPROGRESS; }

i64 tcpc_open(const sockaddr* sa, u16 family) {
  sockaddr k;
  u32      klen = udp_kaddr_out(sa, family, &k);
  i64 fd = wired_arch_socket(family, TCPC_SOCK_STREAM | WIRED_SOCK_NONBLOCK, 0);
  i64 rc;
  if (fd < 0) {
    return fd;
  }
  rc = wired_arch_connect(fd, &k, klen);
  if (!tcpc_started(rc)) {
    wired_arch_close(fd);
    return rc;
  }
  return fd;
}

/* RFC 9293 is silent here; Linux connect(2): once the socket is writable
 * the outcome is SO_ERROR (0 = connected). */
int tcpc_ready(i64 fd) {
  pollfd p   = {(i32)fd, POLLOUT, 0};
  i32    err = 0;
  i32    len = sizeof(err);
  i64    rc;
  if (wired_arch_poll(&p, 1, 0) != 1) {
    return 0;
  }
  rc = wired_arch_getsockopt(fd, WIRED_SOL_SOCKET, TCPC_SO_ERROR, &err, &len);
  return (rc | err) == 0 ? 1 : -1;
}

i64 tcpc_send(i64 fd, wired_span b) {
  return wired_arch_sendto(fd, b.p, b.n, TCPC_MSG_NOSIGNAL, 0, 0);
}

i64 tcpc_recv(i64 fd, wired_mspan b) {
  return wired_arch_recvfrom(fd, b.p, b.n, 0, 0, 0);
}

void tcpc_close(i64 fd) {
  if (fd >= 0) {
    wired_arch_close(fd);
  }
}
