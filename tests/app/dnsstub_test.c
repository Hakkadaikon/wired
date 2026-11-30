#include "app/dns/dnsstub/dnsstub.h"

#include "common/arch/sysops.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"
#include "test_sys.h"
#include "transport/io/socket/io/udp.h"

/* Stub resolver: resolv.conf parsing, and the polled query against a
 * loopback UDP responder run by the test itself. */

static int dnss_rc(const char* text, dnsstub_ns* ns) {
  return dnsstub_resolvconf_first_ns(
      wired_span_of((const u8*)text, wired_cstr_len(text)), ns);
}

static void test_dnsstub_resolvconf_v4(void) {
  dnsstub_ns ns = {0};
  CHECK(dnss_rc(
      "# comment\nsearch lan\nnameservers 9.9.9.9\n"
      "nameserver 10.0.0.53\nnameserver 8.8.8.8\n",
      &ns));
  CHECK(ns.family == WIRED_AF_INET && ns.port == DNSSTUB_PORT);
  CHECK(ns.ip[0] == 10 && ns.ip[3] == 53);
}

static void test_dnsstub_resolvconf_v6(void) {
  dnsstub_ns ns = {0};
  CHECK(dnss_rc("nameserver\t 2001:4860:4860::8888  # g", &ns));
  CHECK(ns.family == WIRED_AF_INET6 && ns.port == DNSSTUB_PORT);
  CHECK(ns.ip[0] == 0x20 && ns.ip[1] == 0x01 && ns.ip[15] == 0x88);
}

static void test_dnsstub_resolvconf_rejects(void) {
  dnsstub_ns ns = {0};
  CHECK(!dnss_rc("", &ns));
  CHECK(!dnss_rc("search lan\n# nameserver 1.1.1.1\n", &ns));
  CHECK(!dnss_rc("nameserver\n", &ns));
  /* only the first nameserver line counts */
  CHECK(!dnss_rc("nameserver bogus\nnameserver 1.1.1.1\n", &ns));
  CHECK(!dnss_rc("nameserver fe80::1%eth0\n", &ns));
}

static const u8 dnss_lo4[4] = {127, 0, 0, 1};

/* dnss_answered's result when loopback sockets are unavailable */
#define DNSS_SKIP 99

static int dnss_is(int rc, int want) { return rc == want || rc == DNSS_SKIP; }

/* ns at 127.0.0.1, or ::1 when v6; sa the same address, port 0 */
static void dnss_lo(dnsstub_ns* ns, sockaddr* sa, int v6) {
  static const u8 any[4] = {0};
  *ns = (dnsstub_ns){.family = v6 ? WIRED_AF_INET6 : WIRED_AF_INET};
  bytes_memcpy(ns->ip, dnss_lo4, 4u * (usz)!v6);
  ns->ip[15] |= (u8)v6;
  wired_udp_addr(sa, 0, v6 ? any : dnss_lo4); /* any: :: */
  sa->addr[15] |= (u8)v6;
}

/* bind a responder on loopback (::1 when v6); ns points at it */
static i64 dnss_responder(dnsstub_ns* ns, int v6) {
  sockaddr sa;
  u64      len = sizeof(sa);
  i64      fd  = wired_udp_socket();
  dnss_lo(ns, &sa, v6);
  if (fd < 0) {
    return -1;
  }
  if ((v6 && udp_family != WIRED_AF_INET6) || wired_udp_bind(fd, &sa) < 0) {
    wired_udp_close(fd);
    return -1;
  }
  syscall3(TEST_SYS_getsockname, fd, (i64)&sa, (i64)&len);
  ns->port = be_get_be16((const u8*)&sa.port_be);
  return fd;
}

/* responder + a started A/AAAA query for nip05.test; -1 (skipped or
 * failed) leaves nothing open */
static i64 dnss_begin(dnsstub* s, dnsstub_ns* ns, int v6, u16 qtype, u64 dl) {
  i64 fd = dnss_responder(ns, v6);
  if (fd < 0) {
    printf(
        "dnsstub: %s loopback unavailable, check skipped\n",
        v6 ? "IPv6" : "IPv4");
    return -1;
  }
  if (!dnsstub_start(
          s, ns, wired_span_of((const u8*)"nip05.test", 10), qtype, dl)) {
    CHECK(0); /* the responder's blocking recv would wait forever */
    wired_udp_close(fd);
    return -1;
  }
  return fd;
}

/* receive the pending query into b; its length */
static usz dnss_recv(i64 fd, u8* b, sockaddr* src) {
  i64 n = wired_udp_recvfrom(fd, wired_mspan_of(b, DNSMSG_UDP_MAX), src);
  CHECK(n > DNSMSG_HDR_LEN);
  return n > 0 ? (usz)n : 0;
}

/* reply to query b[0..n) with flags, A 192.0.2.7, the ID xor idx */
static void dnss_send(
    i64 fd, const sockaddr* src, const u8* b, usz n, u16 flags, u8 idx) {
  static const u8 ans[16] = {0xc0, 0x0c, 0, 1, 0,   1, 0, 0,
                             0,    0x3c, 0, 4, 192, 0, 2, 7};
  u8              r[DNSMSG_UDP_MAX];
  bytes_memcpy(r, b, n);
  r[1] ^= idx;
  be_put_be16(r + 2, flags);
  be_put_be16(r + 6, 1);
  bytes_memcpy(r + n, ans, sizeof(ans));
  wired_udp_send(fd, src, wired_span_of(r, n + sizeof(ans)));
}

/* step until a result (now 1, well before the deadline) */
static int dnss_run(dnsstub* s, u8 addr[16]) {
  int rc = DNSSTUB_PENDING;
  for (int i = 0; i < 200 && rc == DNSSTUB_PENDING; i++) {
    wired_arch_poll(0, 0, 5);
    rc = dnsstub_step(s, 1, addr);
  }
  return rc;
}

/* one query answered with flags; the result */
static int dnss_answered(int v6, u16 qtype, u16 flags, u8 addr[16]) {
  dnsstub    s;
  dnsstub_ns ns;
  u8         b[DNSMSG_UDP_MAX];
  sockaddr   src;
  usz        n;
  int        rc;
  i64        fd = dnss_begin(&s, &ns, v6, qtype, 1000);
  if (fd < 0) {
    return DNSS_SKIP;
  }
  n = dnss_recv(fd, b, &src);
  dnss_send(fd, &src, b, n, flags, 0);
  rc = dnss_run(&s, addr);
  CHECK(s.fd == -1);
  wired_udp_close(fd);
  return rc;
}

static void test_dnsstub_loopback(void) {
  u8  addr[16] = {0};
  int rc       = dnss_answered(0, DNSMSG_TYPE_A, 0x8180, addr);
  CHECK(dnss_is(rc, 4));
  CHECK(rc != 4 || (addr[0] == 192 && addr[3] == 7));
}

static void test_dnsstub_loopback_v6(void) {
  u8 addr[16] = {0};
  CHECK(dnss_is(dnss_answered(1, DNSMSG_TYPE_A, 0x8180, addr), 4));
}

static void test_dnsstub_noaddr(void) {
  u8 addr[16];
  /* NXDOMAIN, and NODATA (an A answer to an AAAA query): our query was
   * answered, so NOADDR, not ERR; the socket is closed either way */
  CHECK(dnss_is(dnss_answered(0, DNSMSG_TYPE_A, 0x8183, addr), DNSSTUB_NOADDR));
  CHECK(dnss_is(
      dnss_answered(0, DNSMSG_TYPE_AAAA, 0x8180, addr), DNSSTUB_NOADDR));
}

static void test_dnsstub_spoof_ignored(void) {
  dnsstub    s;
  dnsstub_ns ns;
  u8         b[DNSMSG_UDP_MAX];
  u8         addr[16] = {0};
  sockaddr   src;
  usz        n;
  i64        fd = dnss_begin(&s, &ns, 0, DNSMSG_TYPE_A, 1000);
  if (fd < 0) {
    return;
  }
  n = dnss_recv(fd, b, &src);
  dnss_send(fd, &src, b, n, 0x8183, 1); /* wrong ID: not ours */
  wired_arch_poll(0, 0, 20);
  CHECK(dnsstub_step(&s, 1, addr) == DNSSTUB_PENDING);
  CHECK(s.fd >= 0);
  dnss_send(fd, &src, b, n, 0x8180, 0);
  CHECK(dnss_run(&s, addr) == 4);
  CHECK(addr[0] == 192 && addr[3] == 7);
  wired_udp_close(fd);
}

static void test_dnsstub_timeout(void) {
  dnsstub    s;
  dnsstub_ns ns;
  u8         addr[16];
  i64        fd = dnss_begin(&s, &ns, 0, DNSMSG_TYPE_AAAA, 100);
  if (fd < 0) {
    return;
  }
  CHECK(dnsstub_step(&s, 99, addr) == DNSSTUB_PENDING);
  CHECK(dnsstub_step(&s, 100, addr) == DNSSTUB_ERR);
  CHECK(s.fd == -1);
  /* a host that does not encode, or a qtype other than A/AAAA, never
   * opens a socket */
  CHECK(!dnsstub_start(&s, &ns, wired_span_of((const u8*)"a..b", 4), 1, 9));
  CHECK(s.fd == -1);
  CHECK(!dnsstub_start(&s, &ns, wired_span_of((const u8*)"a.b", 3), 5, 9));
  CHECK(s.fd == -1);
  wired_udp_close(fd);
}

void test_dnsstub(void) {
  test_dnsstub_resolvconf_v4();
  test_dnsstub_resolvconf_v6();
  test_dnsstub_resolvconf_rejects();
  test_dnsstub_loopback();
  test_dnsstub_loopback_v6();
  test_dnsstub_noaddr();
  test_dnsstub_spoof_ignored();
  test_dnsstub_timeout();
}
