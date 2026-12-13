#include "transport/io/socket/tcp/tcpl.h"

#include "common/arch/sysops.h"
#include "test.h"
#include "test_sys.h"
#include "transport/io/socket/poll/wait.h"
#include "transport/io/socket/tcp/tcpc.h"

/* tcpl against a hosted loopback client: tcpc_open/tcpc_ready/tcpc_recv
 * (already-wired SDK client) connect to the fd tcpl_open/tcpl_accept
 * produce. getsockname is the one hosted syscall (tests only), as
 * tcpc_test.c's tcpct_bound already does. */

static const u8 tcplt_lo4[4] = {127, 0, 0, 1};

/* tcpl_open(127.0.0.1:0) and read the kernel-assigned port back into *sa. */
static i64 tcplt_listen(sockaddr* sa) {
  sockaddr k;
  u64      klen = sizeof(k);
  i64      lfd;
  wired_udp_addr(sa, 0, tcplt_lo4);
  lfd = tcpl_open(sa, WIRED_AF_INET);
  if (lfd < 0) {
    return lfd;
  }
  syscall3(TEST_SYS_getsockname, lfd, (i64)&k, (i64)&klen);
  sa->port_be = k.port_be;
  return lfd;
}

/* Step tcpc_ready until it decides (connect on loopback is immediate). */
static int tcplt_ready(i64 fd) {
  int r = 0;
  for (int i = 0; i < 100 && r == 0; i++) {
    r = tcpc_ready(fd);
    wired_arch_poll(0, 0, 5);
  }
  return r;
}

static void test_tcpl_accept_loopback(void) {
  sockaddr sa;
  sockaddr peer;
  u8       buf[8] = {0};
  i64      lfd    = tcplt_listen(&sa);
  i64      cfd, afd;
  if (lfd < 0) {
    return;
  }
  cfd = tcpc_open(&sa, WIRED_AF_INET);
  CHECK(cfd >= 0);
  CHECK(tcplt_ready(cfd) == 1);
  poll_wait_readable(lfd, 1000);
  afd = tcpl_accept(lfd, &peer);
  CHECK(afd > 0);
  CHECK(tcpc_send(cfd, wired_span_of((const u8*)"ping", 4)) == 4);
  poll_wait_readable(afd, 1000);
  CHECK(wired_arch_read(afd, buf, sizeof(buf)) == 4);
  CHECK(buf[0] == 'p' && buf[3] == 'g');
  tcpc_close(cfd);
  wired_arch_close(afd);
  wired_arch_close(lfd);
}

static void test_tcpl_accept_empty_eagain(void) {
  sockaddr sa;
  sockaddr peer;
  i64      lfd = tcplt_listen(&sa);
  if (lfd < 0) {
    return;
  }
  CHECK(tcpl_accept(lfd, &peer) == -11);
  wired_arch_close(lfd);
}

static void test_tcpl_shutdown_wr_sends_fin(void) {
  sockaddr sa;
  sockaddr peer;
  u8       buf[8] = {0};
  i64      lfd    = tcplt_listen(&sa);
  i64      cfd, afd;
  if (lfd < 0) {
    return;
  }
  cfd = tcpc_open(&sa, WIRED_AF_INET);
  CHECK(tcplt_ready(cfd) == 1);
  poll_wait_readable(lfd, 1000);
  afd = tcpl_accept(lfd, &peer);
  CHECK(afd > 0);
  CHECK(tcpl_shutdown_wr(afd) == 1);
  poll_wait_readable(cfd, 1000);
  CHECK(tcpc_recv(cfd, wired_mspan_of(buf, sizeof(buf))) == 0);
  /* client->server direction still delivers after the server's FIN */
  CHECK(tcpc_send(cfd, wired_span_of((const u8*)"ping", 4)) == 4);
  poll_wait_readable(afd, 1000);
  CHECK(wired_arch_read(afd, buf, sizeof(buf)) == 4);
  tcpc_close(cfd);
  wired_arch_close(afd);
  wired_arch_close(lfd);
}

void test_tcpl(void) {
  test_tcpl_accept_loopback();
  test_tcpl_accept_empty_eagain();
  test_tcpl_shutdown_wr_sends_fin();
}
