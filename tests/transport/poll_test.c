#include "test.h"

/* pollfd is built for read-readiness: fd set, events=POLLIN, revents cleared.
 */
static void test_fill_readable(void) {
  pollfd p;
  p.revents = 0xFFFF; /* dirty; fill must clear it */
  poll_fill_readable(&p, 7);
  CHECK(p.fd == 7);
  CHECK(p.events == POLLIN);
  CHECK(p.events == 0x001);
  CHECK(p.revents == 0);
}

/* Kernel-facing pollfd layout: 4-byte fd then two shorts (8 bytes total). */
static void test_pollfd_layout(void) { CHECK(sizeof(pollfd) == 8); }

/* No real socket: F_SETFL on a bad fd must fail with a negative errno. */
static void test_set_nonblock_badfd(void) { CHECK(poll_set_nonblock(-1) < 0); }

/* Three loopback UDP sockets: one poll over all of them reports readable
 * as soon as any (here the third) holds a datagram; nothing queued is a
 * timeout; more fds than POLL_WAIT_MAX is EINVAL. */
static void test_poll_wait_readable_n_any_of_three(void) {
  static const u8 lo[4] = {127, 0, 0, 1};
  u8              b[1]  = {1};
  i64             fds[4], tx = wired_udp_socket();
  sockaddr        a;
  u64             t0;
  for (usz i = 0; i < 3; i++) {
    fds[i] = wired_udp_socket();
    wired_udp_addr(&a, (u16)(4931 + i), lo);
    if (wired_udp_bind(fds[i], &a) < 0) {
      for (usz j = 0; j <= i; j++) {
        wired_udp_close(fds[j]);
      }
      wired_udp_close(tx);
      return; /* benign skip: the port is taken or binding is forbidden */
    }
  }
  fds[3] = fds[0];
  CHECK(poll_wait_readable_n(fds, 3, 0) == 0);
  wired_udp_send(tx, &a, wired_span_of(b, 1));
  CHECK(poll_wait_readable_n(fds, 3, 100000) == 1);
  CHECK(poll_wait_readable_n(fds, 4, 0) == -22);
  t0 = clock_mono_us();
  CHECK(poll_wait_readable_n(fds, 1, 300) == 0); /* us, not ms */
  t0 = clock_mono_us() - t0;
  CHECK(t0 >= 300 && t0 < 200000);
  for (usz i = 0; i < 3; i++) {
    wired_udp_close(fds[i]);
  }
  wired_udp_close(tx);
}

void test_poll(void) {
  test_fill_readable();
  test_pollfd_layout();
  test_set_nonblock_badfd();
  test_poll_wait_readable_n_any_of_three();
}
