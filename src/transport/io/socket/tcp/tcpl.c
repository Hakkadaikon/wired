#include "transport/io/socket/tcp/tcpl.h"

#include "common/arch/sysops.h"

/* SOCK_STREAM socket type (Linux); SOCK_CLOEXEC is O_CLOEXEC reused as a
 * socket-type flag (Linux uapi asm-generic/fcntl.h: 02000000 octal). */
#define TCPL_SOCK_STREAM 1
#define TCPL_SOCK_CLOEXEC 0x80000
/* SO_REUSEADDR setsockopt name (Linux uapi asm-generic/socket.h). */
#define TCPL_SO_REUSEADDR 2
/* IPPROTO_TCP protocol/setsockopt-level number (Linux uapi in.h). */
#define TCPL_IPPROTO_TCP 6
/* TCP_NODELAY setsockopt name (Linux uapi netinet/tcp.h). */
#define TCPL_TCP_NODELAY 1

static i64 tcpl_bind_listen(i64 fd, const sockaddr* sa, u16 family) {
  sockaddr k;
  u32      klen = udp_kaddr_out(sa, family, &k);
  i64      rc   = wired_arch_bind(fd, &k, klen);
  if (rc < 0) {
    return rc;
  }
  return wired_arch_listen(fd, TCPL_BACKLOG);
}

static i64 tcpl_socket_of(u16 family) {
  return wired_arch_socket(
      family, TCPL_SOCK_STREAM | WIRED_SOCK_NONBLOCK | TCPL_SOCK_CLOEXEC, 0);
}

/* A socket of *family; on a host without IPv6 an AF_INET6 request falls
 * back to AF_INET, and *family says so (the bind address layout follows
 * it), as wired_udp_socket does. */
static i64 tcpl_socket(u16* family) {
  i64 fd = tcpl_socket_of(*family);
  if (fd != -WIRED_EAFNOSUPPORT || *family != WIRED_AF_INET6) {
    return fd;
  }
  *family = WIRED_AF_INET;
  return tcpl_socket_of(WIRED_AF_INET);
}

i64 tcpl_open(const sockaddr* sa, u16 family) {
  int val = 1;
  i64 fd  = tcpl_socket(&family);
  i64 rc;
  if (fd < 0) {
    return fd;
  }
  wired_arch_setsockopt(
      fd, WIRED_SOL_SOCKET, TCPL_SO_REUSEADDR, &val, sizeof(val));
  rc = tcpl_bind_listen(fd, sa, family);
  if (rc < 0) {
    wired_arch_close(fd);
    return rc;
  }
  return fd;
}

i64 tcpl_accept(i64 lfd, sockaddr* peer) {
  sockaddr k;
  u32      klen = sizeof(k);
  int      val  = 1;
  i64      afd  = wired_arch_accept4(
      lfd, &k, &klen, WIRED_SOCK_NONBLOCK | TCPL_SOCK_CLOEXEC);
  if (afd < 0) {
    return afd;
  }
  udp_kaddr_in(&k);
  *peer = k;
  wired_arch_setsockopt(
      afd, TCPL_IPPROTO_TCP, TCPL_TCP_NODELAY, &val, sizeof(val));
  return afd;
}

int tcpl_shutdown_wr(i64 fd) {
  return wired_arch_shutdown(fd, TCPL_SHUT_WR) == 0;
}
