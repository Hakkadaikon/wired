#include "transport/io/socket/tcp/tcpc.h"

#include "common/arch/sysops.h"
#include "common/bytes/util/be.h"
#include "test.h"
#include "test_sys.h"
#include "transport/io/socket/io/udp.h"

/* tcpc against a hosted loopback listener: the listening side uses libc
 * listen/accept (tests only; the SDK has no listen/accept wrapper). */

int listen(int fd, int backlog);
int accept(int fd, void* addr, void* addrlen);

static const u8 tcpct_lo4[4] = {127, 0, 0, 1};

/* An IPv4 TCP socket bound to 127.0.0.1:0 (port in *sa), listening when
 * listening is set; -1 when loopback sockets are unavailable. */
static i64 tcpct_bound(sockaddr* sa, u32* klen, int listening) {
  sockaddr k;
  u64      len = sizeof(k);
  i64      fd  = wired_arch_socket(WIRED_AF_INET, TCPC_SOCK_STREAM, 0);
  wired_udp_addr(sa, 0, tcpct_lo4);
  *klen = udp_kaddr_out(sa, WIRED_AF_INET, &k);
  if (fd < 0 || wired_arch_bind(fd, &k, *klen) < 0) {
    return -1;
  }
  syscall3(TEST_SYS_getsockname, fd, (i64)&k, (i64)&len);
  sa->port_be = k.port_be;
  if (listening) {
    listen((int)fd, 1);
  }
  return fd;
}

/* Step tcpc_ready until it decides (connect on loopback is immediate). */
static int tcpct_ready(i64 fd) {
  int r = 0;
  for (int i = 0; i < 100 && r == 0; i++) {
    r = tcpc_ready(fd);
    wired_arch_poll(0, 0, 5);
  }
  return r;
}

static void test_tcpc_loopback_echo(void) {
  sockaddr sa;
  u32      klen;
  u8       buf[8] = {0};
  i64      lfd    = tcpct_bound(&sa, &klen, 1);
  i64      fd, afd;
  if (lfd < 0) {
    return;
  }
  fd = tcpc_open(&sa, WIRED_AF_INET);
  CHECK(fd >= 0);
  CHECK(tcpct_ready(fd) == 1);
  afd = accept((int)lfd, 0, 0);
  CHECK(afd >= 0);
  CHECK(tcpc_send(fd, wired_span_of((const u8*)"ping", 4)) == 4);
  CHECK(wired_arch_read(afd, buf, sizeof(buf)) == 4);
  CHECK(wired_arch_write(afd, "pong", 4) == 4);
  wired_arch_poll(0, 0, 5);
  CHECK(tcpc_recv(fd, wired_mspan_of(buf, sizeof(buf))) == 4);
  CHECK(buf[0] == 'p' && buf[1] == 'o');
  wired_arch_close(afd);
  wired_arch_poll(0, 0, 5);
  CHECK(tcpc_recv(fd, wired_mspan_of(buf, sizeof(buf))) == 0); /* EOF */
  tcpc_close(fd);
  wired_arch_close(lfd);
}

static void test_tcpc_refused(void) {
  sockaddr sa;
  u32      klen;
  i64      fd;
  i64      bfd = tcpct_bound(&sa, &klen, 0); /* bound, not listening */
  if (bfd < 0) {
    return;
  }
  fd = tcpc_open(&sa, WIRED_AF_INET);
  /* loopback may refuse at once (negative errno) or on the ready check */
  CHECK(fd < 0 || tcpct_ready(fd) == -1);
  tcpc_close(fd);
  wired_arch_close(bfd);
}

static void test_tcpc_eagain(void) {
  sockaddr sa;
  u32      klen;
  u8       buf[4];
  i64      lfd = tcpct_bound(&sa, &klen, 1);
  i64      fd, afd;
  if (lfd < 0) {
    return;
  }
  fd = tcpc_open(&sa, WIRED_AF_INET);
  CHECK(tcpct_ready(fd) == 1);
  afd = accept((int)lfd, 0, 0);
  /* nothing sent yet: a non-blocking would-block, not EOF */
  CHECK(tcpc_recv(fd, wired_mspan_of(buf, sizeof(buf))) == -WIRED_EAGAIN);
  tcpc_close(fd);
  wired_arch_close(afd);
  wired_arch_close(lfd);
}

void test_tcpc(void) {
  test_tcpc_loopback_echo();
  test_tcpc_refused();
  test_tcpc_eagain();
}
