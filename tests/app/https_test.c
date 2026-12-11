#include "app/https/client/https.h"

#include "app/http1/h1/h1req.h"
#include "app/https/client/https_impl.h"
#include "common/arch/sysops.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/platform/fio/fio.h"
#include "test.h"
#include "test_sys.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"
#include "tlsc_openssl_golden.h"
#include "transport/io/socket/tcp/tcpc.h"

/* wired_https_*: the request state machine against a loopback DNS
 * responder and TCP listener run by the test itself (hosted libc
 * listen/accept), the end-to-end case replaying the captured OpenSSL
 * s_server flight (tests/tlsc_openssl_golden.h), and the trust bundle
 * loader. */

int listen(int fd, int backlog);
int pipe(int fds[2]);
int dup(int fd);
int dup2(int fd, int fd2);
int fcntl(int fd, int cmd, ...);
int close(int fd);
int shutdown(int fd, int how);

/* fcntl(2) F_GETFD (asm-generic/fcntl.h) */
#define HTTPST_F_GETFD 1
int accept(int fd, void* addr, void* addrlen);

static wired_https_req httpst_r;
static u8              httpst_body[8192];
static const u8        httpst_lo4[4] = {127, 0, 0, 1};

/* RFC 1035 4.1.1 response flags: QR, RD, RA, RCODE 0 */
#define HTTPST_FLAGS 0x8180

static wired_span httpst_s(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

/* A UDP responder on 127.0.0.1:0; ns points at it. -1 if unavailable. */
static i64 httpst_dns(dnsstub_ns* ns) {
  sockaddr sa;
  u64      len = sizeof(sa);
  i64      fd  = wired_udp_socket();
  *ns          = (dnsstub_ns){.family = WIRED_AF_INET};
  bytes_memcpy(ns->ip, httpst_lo4, 4);
  wired_udp_addr(&sa, 0, httpst_lo4);
  if (fd < 0 || wired_udp_bind(fd, &sa) < 0) {
    return -1;
  }
  syscall3(TEST_SYS_getsockname, fd, (i64)&sa, (i64)&len);
  ns->port = be_get_be16((const u8*)&sa.port_be);
  return fd;
}

static wired_https_opt httpst_opt(const dnsstub_ns* ns) {
  wired_https_opt o = {0};
  o.ns              = *ns;
  o.timeout_ms      = 1000;
  o.body            = wired_mspan_of(httpst_body, sizeof(httpst_body));
  return o;
}

/* Answer the pending query with k records of rdlen bytes each (rd). The
 * received qtype is returned. */
static u16 httpst_answer(i64 fd, usz k, const u8* rd, usz rdlen) {
  u8       b[DNSMSG_UDP_MAX];
  sockaddr src;
  i64      n = wired_udp_recvfrom(fd, wired_mspan_of(b, sizeof(b) - 64), &src);
  usz      at;
  u16      qtype;
  CHECK(n > DNSMSG_HDR_LEN);
  at    = n > 0 ? (usz)n : 0;
  qtype = be_get_be16(b + at - 4);
  be_put_be16(b + 2, HTTPST_FLAGS);
  be_put_be16(b + 6, (u16)k);
  for (usz i = 0; i < k; i++, rd += rdlen) {
    static const u8 rr[10] = {0xc0, 0x0c, 0, 0, 0, 1, 0, 0, 0, 0x3c};
    bytes_memcpy(b + at, rr, sizeof(rr));
    be_put_be16(b + at + 2, qtype);
    be_put_be16(b + at + 10, (u16)rdlen);
    bytes_memcpy(b + at + 12, rd, rdlen);
    at += 12 + rdlen;
  }
  wired_udp_send(fd, &src, wired_span_of(b, at));
  return qtype;
}

/* Step at now until the request leaves stage st (or ends). */
static int httpst_past(wired_https_req* r, u8 st, u64 now) {
  int res = r->res;
  for (int i = 0; i < 200 && res == WIRED_HTTPS_PENDING && r->stage == st;
       i++) {
    wired_arch_poll(0, 0, 5);
    res = wired_https_step(r, now);
  }
  return res;
}

static int httpst_closed(i64 fd) { return wired_arch_close(fd) == -9; }

static i64 httpst_listener(u16* port);

static void test_https_refuses_before_io(void) {
  dnsstub_ns      ns = {.family = WIRED_AF_INET, .port = 53};
  wired_https_opt o  = httpst_opt(&ns);
  u8              url[8 + 11 + WIRED_HTTPS_PATH_MAX + 1];
  CHECK(!wired_https_get(&httpst_r, &o, httpst_s("http://example.com/"), 0));
  CHECK(httpst_r.res == WIRED_HTTPS_ERR);
  CHECK(httpst_r.err == WIRED_HTTPS_E_POLICY);
  CHECK(httpst_r.fd == -1 && httpst_r.dns.fd == -1);
  CHECK(wired_https_step(&httpst_r, 0) == WIRED_HTTPS_ERR);
  /* a path one byte over WIRED_HTTPS_PATH_MAX */
  bytes_memcpy(url, "https://example.com", 19);
  bytes_memset(url + 19, '/', WIRED_HTTPS_PATH_MAX + 1);
  CHECK(!wired_https_get(&httpst_r, &o, wired_span_of(url, sizeof(url)), 0));
  CHECK(httpst_r.err == WIRED_HTTPS_E_POLICY && httpst_r.dns.fd == -1);
  CHECK(wired_https_get(&httpst_r, &o, wired_span_of(url, sizeof(url) - 1), 0));
  wired_https_abort(&httpst_r);
}

static void test_https_pin_non_loopback_refused(void) {
  dnsstub_ns      ns     = {.family = WIRED_AF_INET, .port = 53};
  wired_https_opt o      = httpst_opt(&ns);
  static const u8 ten[4] = {10, 0, 0, 1};
  bytes_memcpy(o.pin_ip, ten, 4);
  o.pin_port = 443;
  CHECK(!wired_https_get(&httpst_r, &o, httpst_s("https://a.test/"), 0));
  CHECK(httpst_r.err == WIRED_HTTPS_E_POLICY && httpst_r.dns.fd == -1);
  o.pin_ip[0] = 127;
  CHECK(wired_https_get(&httpst_r, &o, httpst_s("https://a.test/"), 0));
  wired_https_abort(&httpst_r);
}

static void test_https_copies_host_path(void) {
  dnsstub_ns      ns    = {.family = WIRED_AF_INET, .port = 53};
  wired_https_opt o     = httpst_opt(&ns);
  u8              url[] = "https://nip05.test/.well-known/nostr.json?name=b";
  CHECK(wired_https_get(&httpst_r, &o, wired_span_of(url, sizeof(url) - 1), 0));
  bytes_memset(url, 'x', sizeof(url));
  CHECK(bytes_span_eq(
      wired_span_of(httpst_r.host, httpst_r.host_n), httpst_s("nip05.test")));
  CHECK(bytes_span_eq(
      wired_span_of(httpst_r.path, httpst_r.path_n),
      httpst_s("/.well-known/nostr.json?name=b")));
  wired_https_abort(&httpst_r);
}

/* Start a GET of https://nip05.test/ against a fresh responder; -1 when
 * loopback is unavailable (the check is skipped). */
static i64 httpst_begin(wired_https_opt* o, dnsstub_ns* ns) {
  i64 fd = httpst_dns(ns);
  if (fd < 0) {
    printf("SKIP https: loopback UDP unavailable\n");
    return -1;
  }
  *o = httpst_opt(ns);
  return fd;
}

/* One A answer of k addresses; the request's final err (or 0xff). */
static u8 httpst_after_a(wired_https_opt* o, i64 fd, const u8* a, usz k) {
  CHECK(wired_https_get(&httpst_r, o, httpst_s("https://nip05.test/"), 0));
  CHECK(httpst_answer(fd, k, a, 4) == DNSMSG_TYPE_A);
  CHECK(httpst_past(&httpst_r, HTTPS_ST_DNS_A, 1) == WIRED_HTTPS_ERR);
  CHECK(httpst_r.fd == -1 && httpst_r.dns.fd == -1);
  wired_udp_close(fd);
  return httpst_r.err;
}

static void test_https_dns_answer_forbidden(void) {
  static const u8 ten[4] = {10, 0, 0, 1};
  wired_https_opt o;
  dnsstub_ns      ns;
  i64             fd = httpst_begin(&o, &ns);
  if (fd >= 0) {
    CHECK(httpst_after_a(&o, fd, ten, 1) == WIRED_HTTPS_E_POLICY);
  }
}

/* two A records, the first forbidden: no fallback to the second */
static void test_https_first_a_only(void) {
  static const u8 two[8] = {10, 0, 0, 1, 8, 8, 8, 8};
  wired_https_opt o;
  dnsstub_ns      ns;
  i64             fd = httpst_begin(&o, &ns);
  if (fd >= 0) {
    CHECK(httpst_after_a(&o, fd, two, 2) == WIRED_HTTPS_E_POLICY);
  }
}

static void test_https_pin_requires_dns_match(void) {
  static const u8 lo2[4] = {127, 0, 0, 2};
  wired_https_opt o;
  dnsstub_ns      ns;
  i64             fd = httpst_begin(&o, &ns);
  if (fd >= 0) {
    bytes_memcpy(o.pin_ip, httpst_lo4, 4);
    o.pin_port = 9;
    CHECK(httpst_after_a(&o, fd, lo2, 1) == WIRED_HTTPS_E_POLICY);
  }
}

/* D6: an A answer without an address sends the AAAA query; ::1 is then
 * refused by the IPv6 allowlist. */
static void test_https_noaddr_then_aaaa(void) {
  static const u8 lo6[16] = {[15] = 1};
  wired_https_opt o;
  dnsstub_ns      ns;
  i64             fd = httpst_begin(&o, &ns);
  if (fd < 0) {
    return;
  }
  CHECK(wired_https_get(&httpst_r, &o, httpst_s("https://nip05.test/"), 0));
  CHECK(httpst_answer(fd, 0, 0, 4) == DNSMSG_TYPE_A);
  CHECK(httpst_past(&httpst_r, HTTPS_ST_DNS_A, 1) == WIRED_HTTPS_PENDING);
  CHECK(httpst_r.stage == HTTPS_ST_DNS_AAAA);
  CHECK(httpst_answer(fd, 1, lo6, 16) == DNSMSG_TYPE_AAAA);
  CHECK(httpst_past(&httpst_r, HTTPS_ST_DNS_AAAA, 1) == WIRED_HTTPS_ERR);
  CHECK(httpst_r.err == WIRED_HTTPS_E_POLICY && httpst_r.fd == -1);
  wired_udp_close(fd);
}

/* A then AAAA, both without an address: E_DNS, no third query. With a
 * pin, an AAAA answer whose low 32 bits equal pin_ip (::7f00:1) is not
 * the pinned IPv4 address. */
static u8 httpst_after_aaaa(const u8* a6, usz k, int pinned) {
  wired_https_opt o;
  dnsstub_ns      ns;
  i64             fd = httpst_begin(&o, &ns);
  if (fd < 0) {
    return 0xff;
  }
  bytes_memcpy(o.pin_ip, httpst_lo4, 4);
  o.pin_port = (u16)(pinned ? 9 : 0);
  CHECK(wired_https_get(&httpst_r, &o, httpst_s("https://nip05.test/"), 0));
  CHECK(httpst_answer(fd, 0, 0, 4) == DNSMSG_TYPE_A);
  CHECK(httpst_past(&httpst_r, HTTPS_ST_DNS_A, 1) == WIRED_HTTPS_PENDING);
  CHECK(httpst_answer(fd, k, a6, 16) == DNSMSG_TYPE_AAAA);
  CHECK(httpst_past(&httpst_r, HTTPS_ST_DNS_AAAA, 1) == WIRED_HTTPS_ERR);
  CHECK(httpst_r.fd == -1);
  wired_udp_close(fd);
  return httpst_r.err;
}

static void test_https_aaaa_noaddr_fails(void) {
  static const u8 v4tail[16] = {[12] = 127, [15] = 1};
  u8              err        = httpst_after_aaaa(0, 0, 0);
  CHECK(err == WIRED_HTTPS_E_DNS || err == 0xff);
  err = httpst_after_aaaa(v4tail, 1, 1);
  CHECK(err == WIRED_HTTPS_E_POLICY || err == 0xff);
}

/* a resolver error (ICMP port unreachable) is E_DNS at once, not AAAA */
static void test_https_dns_error_no_aaaa(void) {
  wired_https_opt o;
  dnsstub_ns      ns;
  i64             fd = httpst_begin(&o, &ns);
  if (fd < 0) {
    return;
  }
  wired_udp_close(fd); /* nothing listens on ns any more */
  CHECK(wired_https_get(&httpst_r, &o, httpst_s("https://nip05.test/"), 0));
  CHECK(httpst_past(&httpst_r, HTTPS_ST_DNS_A, 1) == WIRED_HTTPS_ERR);
  CHECK(httpst_r.err == WIRED_HTTPS_E_DNS);
}

/* the pinned port refuses: E_CONNECT, and no ClientHello was queued */
static void test_https_connect_refused(void) {
  wired_https_opt o;
  dnsstub_ns      ns;
  u16             port = 0;
  i64             fd   = httpst_begin(&o, &ns);
  i64             lfd  = httpst_listener(&port);
  if (fd < 0 || lfd < 0) {
    printf("SKIP https: loopback TCP unavailable\n");
    wired_udp_close(fd);
    return;
  }
  wired_arch_close(lfd); /* nothing listens on port any more */
  bytes_memcpy(o.pin_ip, httpst_lo4, 4);
  o.pin_port = port;
  CHECK(wired_https_get(&httpst_r, &o, httpst_s("https://nip05.test/"), 0));
  CHECK(httpst_answer(fd, 1, httpst_lo4, 4) == DNSMSG_TYPE_A);
  httpst_past(&httpst_r, HTTPS_ST_DNS_A, 1);
  CHECK(httpst_past(&httpst_r, HTTPS_ST_CONNECT, 1) == WIRED_HTTPS_ERR);
  CHECK(httpst_r.err == WIRED_HTTPS_E_CONNECT && httpst_r.tx_n == 0);
  wired_udp_close(fd);
}

/* production CONNECT -> TLS: tlsc_start (kernel RNG, clock_ymdhms) queues
 * a ClientHello record */
static void test_https_tls_start_queues_hello(void) {
  wired_https_opt o;
  dnsstub_ns      ns;
  u16             port = 0;
  i64             fd   = httpst_begin(&o, &ns);
  i64             lfd  = httpst_listener(&port);
  if (fd < 0 || lfd < 0) {
    printf("SKIP https: loopback TCP unavailable\n");
    wired_udp_close(fd);
    return;
  }
  bytes_memcpy(o.pin_ip, httpst_lo4, 4);
  o.pin_port = port;
  CHECK(wired_https_get(&httpst_r, &o, httpst_s("https://nip05.test/"), 0));
  CHECK(httpst_answer(fd, 1, httpst_lo4, 4) == DNSMSG_TYPE_A);
  httpst_past(&httpst_r, HTTPS_ST_DNS_A, 1);
  CHECK(httpst_past(&httpst_r, HTTPS_ST_CONNECT, 1) == WIRED_HTTPS_PENDING);
  CHECK(httpst_r.stage == HTTPS_ST_TLS && httpst_r.tx_n > TLSREC_HDR);
  CHECK(httpst_r.tx[0] == TLSREC_HANDSHAKE && httpst_r.tx[5] == 1);
  CHECK(be_get_be16(httpst_r.tx + 3) + TLSREC_HDR == httpst_r.tx_n);
  wired_https_abort(&httpst_r);
  wired_arch_close(lfd);
  wired_udp_close(fd);
}

static void test_https_deadline(void) {
  wired_https_opt o;
  dnsstub_ns      ns;
  i64             fd = httpst_begin(&o, &ns);
  i64             qfd;
  if (fd < 0) {
    return;
  }
  CHECK(wired_https_get(&httpst_r, &o, httpst_s("https://nip05.test/"), 100));
  qfd = httpst_r.dns.fd;
  CHECK(wired_https_step(&httpst_r, 1099) == WIRED_HTTPS_PENDING);
  CHECK(wired_https_step(&httpst_r, 1100) == WIRED_HTTPS_ERR);
  CHECK(httpst_r.err == WIRED_HTTPS_E_TIMEOUT && httpst_r.dns.fd == -1);
  CHECK(httpst_closed(qfd));
  wired_udp_close(fd);
}

static void test_https_abort_closes_fd(void) {
  dnsstub_ns      ns = {.family = WIRED_AF_INET, .port = 53};
  wired_https_opt o  = httpst_opt(&ns);
  i64             qfd;
  bytes_memcpy(ns.ip, httpst_lo4, 4);
  o.ns = ns;
  CHECK(wired_https_get(&httpst_r, &o, httpst_s("https://nip05.test/"), 0));
  qfd = httpst_r.dns.fd;
  CHECK(qfd >= 0);
  wired_https_abort(&httpst_r);
  CHECK(httpst_closed(qfd));
  CHECK(httpst_r.res == WIRED_HTTPS_ERR && httpst_r.fd == -1);
  CHECK(httpst_r.host_n == 0 && httpst_r.host[0] == 0);
  CHECK(wired_https_step(&httpst_r, 0) == WIRED_HTTPS_ERR);
}

/* A zeroed request is idle: fd 0 (here a pipe dup'ed onto 0) is not its
 * socket, so neither abort nor step may close it. */
static void test_https_zeroed_is_idle(void) {
  static wired_https_req z;
  int                    p[2];
  int                    saved = dup(0);
  CHECK(pipe(p) == 0);
  dup2(p[0], 0);
  bytes_memset(&z, 0, sizeof(z));
  wired_https_abort(&z);
  CHECK(wired_https_step(&z, 0) == WIRED_HTTPS_ERR);
  CHECK(fcntl(0, HTTPST_F_GETFD) >= 0);
  CHECK(z.stage == HTTPS_ST_IDLE && z.fd == 0);
  if (saved >= 0) {
    dup2(saved, 0);
    close(saved);
  } else {
    close(0);
  }
  close(p[0]);
  close(p[1]);
}

/* wired_https_get on a running request aborts it first (no fd leak) */
static void test_https_get_aborts_live(void) {
  dnsstub_ns      ns = {.family = WIRED_AF_INET, .port = 53};
  wired_https_opt o;
  i64             qfd;
  bytes_memcpy(ns.ip, httpst_lo4, 4);
  o = httpst_opt(&ns);
  CHECK(wired_https_get(&httpst_r, &o, httpst_s("https://nip05.test/"), 0));
  qfd = httpst_r.dns.fd;
  CHECK(!wired_https_get(&httpst_r, &o, httpst_s("http://x.test/"), 0));
  CHECK(httpst_closed(qfd));
}

/* D9: 2xx is DONE (204 with no body), anything else E_STATUS (302 is
 * not followed) */
static int httpst_done(u16 status) {
  static wired_https_req d;
  bytes_memset(&d, 0, sizeof(d));
  d.fd     = -1;
  d.dns.fd = -1;
  h1resp_init(&d.resp, wired_mspan_of(httpst_body, sizeof(httpst_body)));
  d.resp.status = status;
  CHECK(https_done(&d, TLSC_OPEN) == d.res && d.status == status);
  return d.res == WIRED_HTTPS_DONE ? 0 : d.err;
}

static void test_https_done_status(void) {
  CHECK(httpst_done(204) == 0);
  CHECK(httpst_done(200) == 0);
  CHECK(httpst_done(302) == WIRED_HTTPS_E_STATUS);
  CHECK(httpst_done(404) == WIRED_HTTPS_E_STATUS);
}

static void test_https_status_ok(void) {
  CHECK(!https_status_ok(199));
  CHECK(https_status_ok(200));
  CHECK(https_status_ok(299));
  CHECK(!https_status_ok(300));
  CHECK(!https_status_ok(404));
}

/* A TCP listener on 127.0.0.1:0; its port. -1 if unavailable. */
static i64 httpst_listener(u16* port) {
  sockaddr sa, k;
  u64      len = sizeof(k);
  u32      klen;
  i64      fd = wired_arch_socket(WIRED_AF_INET, TCPC_SOCK_STREAM, 0);
  wired_udp_addr(&sa, 0, httpst_lo4);
  klen = udp_kaddr_out(&sa, WIRED_AF_INET, &k);
  if (fd < 0 || wired_arch_bind(fd, &k, klen) < 0) {
    return -1;
  }
  syscall3(TEST_SYS_getsockname, fd, (i64)&k, (i64)&len);
  *port = be_get_be16((const u8*)&k.port_be);
  listen((int)fd, 1);
  return fd;
}

/* Read exactly n bytes from the blocking socket fd; 1 when they equal
 * want (want 0: only read them). */
static int httpst_read(i64 fd, const u8* want, usz n) {
  static u8 b[4096];
  usz       got = 0;
  i64       k   = 1;
  while (got < n && k > 0) {
    k = tcpc_recv(fd, wired_mspan_of(b + got, n - got));
    got += k > 0 ? (usz)k : 0;
  }
  return got == n &&
         (!want || bytes_span_eq(wired_span_of(b, n), wired_span_of(want, n)));
}

static void httpst_write(i64 fd, const u8* b, usz n) {
  CHECK(tcpc_send(fd, wired_span_of(b, n)) == (i64)n);
}

/* the sealed GET for https://nip05.test/: header, request, inner
 * content type, tag (RFC 9846 5.2) */
static usz httpst_get_record_len(void) {
  u8 req[256];
  return TLSREC_HDR +
         h1req_build_get(
             wired_mspan_of(req, sizeof(req)), httpst_s("nip05.test"),
             httpst_s("/")) +
         1 + 16;
}

/* Step until the request sent everything queued (or left stage st). */
static void httpst_flush(u8 st) {
  for (int i = 0;
       i < 200 && httpst_r.stage == st && httpst_r.tx_off != httpst_r.tx_n;
       i++) {
    wired_https_step(&httpst_r, 1);
  }
}

static castore_entry httpst_roots[1];
static castore       httpst_cs;

/* tests/tlsc_openssl_golden.h: the trace's client ran at this time */
#define HTTPST_NOW 20270101000000ull

/* GET https://nip05.test/ pinned to the listener's port, trusting root. */
static int httpst_e2e_get(wired_https_opt* o, u16 port, wired_span root) {
  castore_init(&httpst_cs, httpst_roots, 1);
  CHECK(castore_add(&httpst_cs, root));
  o->trust = &httpst_cs;
  bytes_memcpy(o->pin_ip, httpst_lo4, 4);
  o->pin_port = port;
  return wired_https_get(&httpst_r, o, httpst_s("https://nip05.test/"), 0);
}

/* The CONNECT stage by hand: once connected, start tlsc the way the trace's
 * client did (seed 0..63, HTTPST_NOW) and hand it to https_tls_started. */
static void httpst_seeded_tls(void) {
  u8         seed[64];
  tlsc_cfg   cfg = {httpst_r.trust, httpst_s("nip05.test"), HTTPST_NOW};
  wired_obuf tx  = https_tx_room(&httpst_r);
  int        rc  = 0;
  for (usz i = 0; i < 64; i++) {
    seed[i] = (u8)i;
  }
  for (int i = 0; i < 100 && rc == 0; i++) {
    wired_arch_poll(0, 0, 5);
    rc = tcpc_ready(httpst_r.fd);
  }
  CHECK(rc == 1);
  CHECK(
      https_tls_started(
          &httpst_r, tlsc_start_seeded(&httpst_r.tls, &cfg, seed, &tx), &tx) ==
      WIRED_HTTPS_PENDING);
}

/* DNS, connect and the handshake against the replayed OpenSSL p256
 * flight; the ClientHello must match the trace byte for byte. Returns
 * the accepted socket. */
static i64 httpst_e2e_hs(i64 dfd, i64 lfd) {
  i64 afd;
  CHECK(httpst_answer(dfd, 1, httpst_lo4, 4) == DNSMSG_TYPE_A);
  CHECK(httpst_past(&httpst_r, HTTPS_ST_DNS_A, 1) == WIRED_HTTPS_PENDING);
  CHECK(httpst_r.stage == HTTPS_ST_CONNECT);
  httpst_seeded_tls();
  httpst_flush(HTTPS_ST_TLS);
  afd = accept((int)lfd, 0, 0);
  CHECK(httpst_read(afd, tlsco_ch, sizeof(tlsco_ch)));
  httpst_write(afd, tlsco_p256_srv, sizeof(tlsco_p256_srv));
  httpst_past(&httpst_r, HTTPS_ST_TLS, 1);
  return afd;
}

/* The rest of the trace, its first record (a NewSessionTicket) alone
 * first: an OPEN connection with no response yet must not send the GET
 * again. */
static void httpst_post(i64 afd) {
  usz first = TLSREC_HDR + be_get_be16(tlsco_p256_post + 3);
  httpst_write(afd, tlsco_p256_post, first);
  for (int i = 0; i < 5; i++) {
    wired_arch_poll(0, 0, 5);
    wired_https_step(&httpst_r, 1);
  }
  httpst_write(afd, tlsco_p256_post + first, sizeof(tlsco_p256_post) - first);
}

/* What the server side read between the last httpst_read and the
 * client's FIN. */
static u8  httpst_tail[64];
static usz httpst_tail_n;

/* The request has ended (its socket is closed): read afd to EOF into
 * httpst_tail and close it. */
static void httpst_drain(i64 afd) {
  i64 k         = 1;
  httpst_tail_n = 0;
  CHECK(httpst_r.fd == -1);
  while (k > 0 && httpst_tail_n < sizeof(httpst_tail)) {
    k = tcpc_recv(
        afd,
        wired_mspan_of(
            httpst_tail + httpst_tail_n, sizeof(httpst_tail) - httpst_tail_n));
    httpst_tail_n += k > 0 ? (usz)k : 0;
  }
  /* the peer's FIN arrived after at most the tail: an RST, or a tail
   * that fills the buffer, fails here */
  CHECK(k == 0);
  wired_arch_close(afd);
}

/* httpst_tail is exactly one 24-byte protected record: an alert (2
 * bytes, the inner type and the tag; its content is pinned in
 * tlsc_test.c). */
static int httpst_tail_alert(void) {
  static const u8 hdr[TLSREC_HDR] = {TLSREC_APPDATA, 3, 3, 0, 0x13};
  return httpst_tail_n == 24 && bytes_span_eq(
                                    wired_span_of(httpst_tail, TLSREC_HDR),
                                    wired_span_of(hdr, TLSREC_HDR));
}

/* After the handshake: the client Finished (byte for byte) and the GET,
 * then the rest of the trace, or a FIN with no response when fin. */
static void httpst_e2e_http(i64 afd, int fin) {
  i64 fd = httpst_r.fd;
  httpst_flush(HTTPS_ST_HTTP);
  CHECK(httpst_read(afd, tlsco_p256_cfin, sizeof(tlsco_p256_cfin)));
  CHECK(httpst_read(afd, 0, httpst_get_record_len()));
  if (!fin) {
    httpst_post(afd);
  } else {
    shutdown((int)afd, 1); /* SHUT_WR: the FIN, still readable */
  }
  httpst_past(&httpst_r, HTTPS_ST_HTTP, 1);
  CHECK(httpst_closed(fd));
}

/* One replayed request: trusting root, body cap cap, FIN instead of the
 * response when fin. The final err, or 0xff when loopback is
 * unavailable. */
static u8 httpst_e2e(wired_span root, usz cap, int fin) {
  wired_https_opt o;
  dnsstub_ns      ns;
  u16             port = 0;
  i64             dfd  = httpst_begin(&o, &ns);
  i64             lfd  = httpst_listener(&port);
  i64             afd;
  if (dfd < 0 || lfd < 0) {
    printf("SKIP https: loopback e2e unavailable\n");
    return 0xff;
  }
  o.body.n = cap;
  CHECK(httpst_e2e_get(&o, port, root));
  afd = httpst_e2e_hs(dfd, lfd);
  if (httpst_r.stage == HTTPS_ST_HTTP) {
    httpst_e2e_http(afd, fin);
  }
  httpst_drain(afd);
  wired_arch_close(lfd);
  wired_udp_close(dfd);
  return httpst_r.err;
}

static int httpst_zero(const u8* p, usz n) {
  u8 acc = 0;
  for (usz i = 0; i < n; i++) {
    acc |= p[i];
  }
  return acc == 0;
}

static wired_span httpst_root(void) {
  return wired_span_of(tlsco_root, sizeof(tlsco_root));
}

static void test_https_e2e_openssl_replay(void) {
  if (httpst_e2e(httpst_root(), sizeof(httpst_body), 0) == 0xff) {
    return;
  }
  CHECK(httpst_r.res == WIRED_HTTPS_DONE);
  CHECK(httpst_r.status == 200 && httpst_r.err == WIRED_HTTPS_E_NONE);
  CHECK(httpst_r.body.n > 6 && httpst_r.body.p == httpst_body);
  CHECK(bytes_span_eq(wired_span_of(httpst_body, 6), httpst_s("<HTML>")));
  CHECK(httpst_r.fd == -1);
  /* one ClientHello, one Finished, one GET and the 24-byte answer to
   * OpenSSL's close_notify (RFC 9846 6.1): nothing queued twice */
  CHECK(
      httpst_r.tx_n == sizeof(tlsco_ch) + sizeof(tlsco_p256_cfin) +
                           httpst_get_record_len() + 24);
  /* ...and that answer reached the server before the FIN */
  CHECK(httpst_tail_alert());
  CHECK(httpst_zero((const u8*)&httpst_r.tls, sizeof(httpst_r.tls)));
  /* final: another step changes nothing */
  CHECK(wired_https_step(&httpst_r, 1) == WIRED_HTTPS_DONE);
  CHECK(httpst_r.err == WIRED_HTTPS_E_NONE && httpst_r.status == 200);
}

static void test_https_e2e_body_too_large(void) {
  u8 err = httpst_e2e(httpst_root(), 100, 0);
  CHECK(err == WIRED_HTTPS_E_TOO_LARGE || err == 0xff);
}

static void test_https_e2e_untrusted_root(void) {
  u8 err = httpst_e2e(wired_span_of(tlsco_root2, sizeof(tlsco_root2)), 0, 0);
  CHECK(err == WIRED_HTTPS_E_CERT || err == 0xff);
  CHECK(httpst_r.res == WIRED_HTTPS_ERR && httpst_r.fd == -1);
  /* RFC 9846 6.2: after the ClientHello, the bad_certificate alert and
   * then the FIN */
  CHECK(err == 0xff || httpst_tail_alert());
}

/* RFC 9112 9.8: a FIN without close_notify never completes a response;
 * the client still sends its own (RFC 9846 6.1) */
static void test_https_e2e_fin_without_close_notify(void) {
  u8 err = httpst_e2e(httpst_root(), sizeof(httpst_body), 1);
  CHECK(err == WIRED_HTTPS_E_CONNECT || err == 0xff);
  CHECK(err == 0xff || httpst_tail_alert());
}

/* A replayed handshake with the Finished and the GET read by the server
 * side: the request waits in HTTP. Returns the accepted socket, -1 when
 * loopback is unavailable; *lfd and *dfd are the caller's to close. */
static i64 httpst_e2e_open(i64* lfd, i64* dfd) {
  wired_https_opt o;
  dnsstub_ns      ns;
  u16             port = 0;
  i64             afd;
  *dfd = httpst_begin(&o, &ns);
  *lfd = httpst_listener(&port);
  if (*dfd < 0 || *lfd < 0) {
    printf("SKIP https: loopback e2e unavailable\n");
    return -1;
  }
  CHECK(httpst_e2e_get(&o, port, httpst_root()));
  afd = httpst_e2e_hs(*dfd, *lfd);
  CHECK(httpst_r.stage == HTTPS_ST_HTTP);
  httpst_flush(HTTPS_ST_HTTP);
  CHECK(httpst_read(afd, tlsco_p256_cfin, sizeof(tlsco_p256_cfin)));
  CHECK(httpst_read(afd, 0, httpst_get_record_len()));
  return afd;
}

/* RFC 9846 6.1: wired_https_abort on an open connection sends
 * close_notify before the FIN. */
static void test_https_abort_sends_close_notify(void) {
  i64 lfd, dfd;
  i64 afd = httpst_e2e_open(&lfd, &dfd);
  if (afd < 0) {
    return;
  }
  wired_https_abort(&httpst_r);
  httpst_drain(afd);
  CHECK(httpst_tail_alert());
  wired_arch_close(lfd);
  wired_udp_close(dfd);
}

/* Review Focus 1: tx only grows, so a server that keeps asking for
 * KeyUpdates fills it. With 26 bytes left the 27-byte answer does not
 * fit and the request fails; the 24-byte internal_error alert does and
 * is sent. The KeyUpdate is sealed with a copy of the client's read
 * state (the server's write key and sequence). */
static void test_https_ku_flood_fails(void) {
  static const u8 ku[5] = {24, 0, 0, 1, 1};
  u8              rec[64];
  wired_obuf      rb = {rec, sizeof(rec), 0};
  tlsrec_dir      d, wr;
  u8              type = 0;
  wired_span      c    = {0};
  i64             lfd, dfd;
  i64             afd = httpst_e2e_open(&lfd, &dfd);
  if (afd < 0) {
    return;
  }
  httpst_r.tx_n   = WIRED_HTTPS_TX_CAP - 26; /* earlier answers, all sent */
  httpst_r.tx_off = httpst_r.tx_n;
  d               = httpst_r.tls.rd;
  wr              = httpst_r.tls.wr; /* the alert's key and sequence */
  CHECK(tlsrec_seal(&d, TLSREC_HANDSHAKE, wired_span_of(ku, 5), &rb) != 0);
  httpst_write(afd, rec, rb.len);
  CHECK(httpst_past(&httpst_r, HTTPS_ST_HTTP, 1) == WIRED_HTTPS_ERR);
  CHECK(httpst_r.err == WIRED_HTTPS_E_TLS);
  CHECK(httpst_r.tx_n == WIRED_HTTPS_TX_CAP - 2);
  httpst_drain(afd);
  CHECK(httpst_tail_alert());
  /* internal_error (80), not the bad_record_mac a KeyUpdate the client
   * could not open would draw */
  CHECK(tlsrec_open(&wr, wired_mspan_of(httpst_tail, 24), &type, &c));
  CHECK(type == TLSREC_ALERT && c.n == 2 && c.p[0] == 2 && c.p[1] == 80);
  wired_arch_close(lfd);
  wired_udp_close(dfd);
}

/* Step at now 1 until tlsc records a user_canceled (or 100 tries). */
static void httpst_until_canceled(void) {
  for (int i = 0; i < 100 && !httpst_r.tls.user_canceled; i++) {
    wired_arch_poll(0, 0, 5);
    wired_https_step(&httpst_r, 1);
  }
}

/* RFC 9846 6.1: after a post-handshake user_canceled the client waits for
 * close_notify; a server that then goes silent hits the request deadline.
 * The alert is sealed with a copy of the client's read state, so it is
 * exactly the next record the client expects. */
static void test_https_user_canceled_then_timeout(void) {
  static const u8 uc[2] = {1, 90};
  wired_https_opt o;
  dnsstub_ns      ns;
  u16             port = 0;
  i64             dfd  = httpst_begin(&o, &ns);
  i64             lfd  = httpst_listener(&port);
  i64             afd;
  u8              rec[64];
  wired_obuf      rb = {rec, sizeof(rec), 0};
  tlsrec_dir      d;
  if (dfd < 0 || lfd < 0) {
    printf("SKIP https: loopback e2e unavailable\n");
    return;
  }
  CHECK(httpst_e2e_get(&o, port, httpst_root()));
  afd = httpst_e2e_hs(dfd, lfd);
  CHECK(httpst_r.stage == HTTPS_ST_HTTP);
  httpst_flush(HTTPS_ST_HTTP);
  CHECK(httpst_read(afd, tlsco_p256_cfin, sizeof(tlsco_p256_cfin)));
  CHECK(httpst_read(afd, 0, httpst_get_record_len()));
  d = httpst_r.tls.rd;
  CHECK(tlsrec_seal(&d, TLSREC_ALERT, wired_span_of(uc, 2), &rb) != 0);
  httpst_write(afd, rec, rb.len);
  httpst_until_canceled();
  CHECK(httpst_r.tls.user_canceled && httpst_r.tls.state == TLSC_OPEN);
  CHECK(
      wired_https_step(&httpst_r, httpst_r.deadline_ms - 1) ==
      WIRED_HTTPS_PENDING);
  CHECK(wired_https_step(&httpst_r, httpst_r.deadline_ms) == WIRED_HTTPS_ERR);
  CHECK(httpst_r.err == WIRED_HTTPS_E_TIMEOUT && httpst_r.fd == -1);
  wired_arch_close(afd);
  wired_arch_close(lfd);
  wired_udp_close(dfd);
}

/* ---- trust bundle ---- */

static const char httpst_trust_path[] = "build/https_trust_test.pem";

/* i341-root and i341-root2 (tests/tlsc_openssl_golden.h) as PEM, around
 * a CERTIFICATE block castore_add rejects (valid base64, not a
 * certificate: counted) and a PRIVATE KEY block (ignored, not counted) */
static const char httpst_pem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBjTCCATOgAwIBAgIUIgdTe+4QpvJtEdhAzHRnQbp8AicwCgYIKoZIzj0EAwIw\n"
    "FDESMBAGA1UEAwwJaTM0MS1yb290MB4XDTI2MTEzMDE0MzYxOVoXDTM2MTEyNzE0\n"
    "MzYxOVowFDESMBAGA1UEAwwJaTM0MS1yb290MFkwEwYHKoZIzj0CAQYIKoZIzj0D\n"
    "AQcDQgAEdrUbFP6aGdtBAxYTkAfipypHKZnZW+BcRE6b6xLVLm1OkYg8IOsF6UNz\n"
    "v29e9iPYdoIxruWKRqPGgztCrpLxJKNjMGEwHQYDVR0OBBYEFAwkJ2/Q4dMAOhx3\n"
    "enqpQRlrrLUpMB8GA1UdIwQYMBaAFAwkJ2/Q4dMAOhx3enqpQRlrrLUpMA8GA1Ud\n"
    "EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIHHc\n"
    "wzxRaTGb5DBrI6Bqjb9sdkyCbZ/nEEsYhhHGm9bsAiEA6wdaJx085M2SZMO4pwAs\n"
    "thEIuCswSCawpbl0InBT+4s=\n"
    "-----END CERTIFICATE-----\n"
    "junk between blocks is ignored\n"
    "-----BEGIN PRIVATE KEY-----\n"
    "AAAA\n"
    "-----END PRIVATE KEY-----\n"
    "-----BEGIN CERTIFICATE-----\n"
    "AAAA\n"
    "-----END CERTIFICATE-----\n"
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBjzCCATWgAwIBAgIUKrNcLDqoCLevepWpdSQ+ztJf2ccwCgYIKoZIzj0EAwIw\n"
    "FTETMBEGA1UEAwwKaTM0MS1yb290MjAeFw0yNjExMzAxNDM2MTlaFw0zNjExMjcx\n"
    "NDM2MTlaMBUxEzARBgNVBAMMCmkzNDEtcm9vdDIwWTATBgcqhkjOPQIBBggqhkjO\n"
    "PQMBBwNCAARbDiIbllBB8GTWpY9MuLipVVbzMe5TRDmO/z6rbH84ouONy8dFc9iF\n"
    "sD4mL3DVKV8+71Me2Milz7+HCkwEjvLro2MwYTAdBgNVHQ4EFgQUhX0A7a2H3p81\n"
    "evnRBxcfZ3ezu5EwHwYDVR0jBBgwFoAUhX0A7a2H3p81evnRBxcfZ3ezu5EwDwYD\n"
    "VR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIh\n"
    "AKyCozYF92t+Hf1e1W47hs198+4grSecA1sv/ScvOwtKAiAPhPS7EyZoBvrvTG4x\n"
    "mg167NUvji5C1n/dyqoKv8FhZA==\n"
    "-----END CERTIFICATE-----\n";

static castore_entry httpst_tr_roots[WIRED_HTTPS_TRUST_ROOTS];
static castore       httpst_tr;
static u8            httpst_pem_buf[WIRED_HTTPS_TRUST_PEM_MAX];
static u8            httpst_der_buf[WIRED_HTTPS_TRUST_DER_MAX];

static usz httpst_load(const char* path, usz pem_n, usz der_n, usz* skipped) {
  castore_init(&httpst_tr, httpst_tr_roots, WIRED_HTTPS_TRUST_ROOTS);
  return wired_https_load_trust(
      path, wired_mspan_of(httpst_pem_buf, pem_n),
      wired_mspan_of(httpst_der_buf, der_n), &httpst_tr, skipped);
}

static void httpst_write_pem(const char* text, usz n) {
  syscall3(TEST_SYS_unlinkat, -100, (i64)httpst_trust_path, 0);
  wired_fio_append(httpst_trust_path, wired_span_of((const u8*)text, n));
}

static void test_https_trust_bundle(void) {
  usz skipped = 99;
  httpst_write_pem(httpst_pem, sizeof(httpst_pem) - 1);
  CHECK(
      httpst_load(
          httpst_trust_path, WIRED_HTTPS_TRUST_PEM_MAX,
          WIRED_HTTPS_TRUST_DER_MAX, &skipped) == 2);
  CHECK(skipped == 1);
  CHECK(bytes_span_eq(
      httpst_tr.roots[0], wired_span_of(tlsco_root, sizeof(tlsco_root))));
  CHECK(bytes_span_eq(
      httpst_tr.roots[1], wired_span_of(tlsco_root2, sizeof(tlsco_root2))));
  /* only the rejected block: zero roots is a failure */
  httpst_write_pem(
      "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", 59);
  CHECK(httpst_load(httpst_trust_path, 4096, 3072, &skipped) == 0);
  CHECK(
      httpst_load("build/https_trust_missing.pem", 4096, 3072, &skipped) == 0);
  syscall3(TEST_SYS_unlinkat, -100, (i64)httpst_trust_path, 0);
}

static void test_https_trust_too_big(void) {
  usz n = sizeof(httpst_pem) - 1, skipped;
  httpst_write_pem(httpst_pem, n);
  CHECK(httpst_load(httpst_trust_path, n - 1, n, &skipped) == 0); /* ETOOBIG */
  CHECK(httpst_load(httpst_trust_path, n, n / 4 * 3 - 1, &skipped) == 0);
  CHECK(httpst_load(httpst_trust_path, n, n / 4 * 3, &skipped) == 2);
  syscall3(TEST_SYS_unlinkat, -100, (i64)httpst_trust_path, 0);
}

/* The host bundle, when present: how many roots castore accepts (the
 * plan's Risks row). */
static void test_https_trust_host_bundle(void) {
  static const char path[]  = "/etc/ssl/certs/ca-certificates.crt";
  usz               skipped = 0, n;
  if (wired_fio_read(path, wired_mspan_of(httpst_pem_buf, 1)) == -2) {
    return; /* ENOENT */
  }
  n = httpst_load(
      path, WIRED_HTTPS_TRUST_PEM_MAX, WIRED_HTTPS_TRUST_DER_MAX, &skipped);
  printf(
      "https: host bundle %lu roots accepted, %lu skipped\n", (unsigned long)n,
      (unsigned long)skipped);
  CHECK(n > 0);
}

void test_https(void) {
  test_https_refuses_before_io();
  test_https_pin_non_loopback_refused();
  test_https_copies_host_path();
  test_https_dns_answer_forbidden();
  test_https_first_a_only();
  test_https_pin_requires_dns_match();
  test_https_noaddr_then_aaaa();
  test_https_aaaa_noaddr_fails();
  test_https_dns_error_no_aaaa();
  test_https_connect_refused();
  test_https_tls_start_queues_hello();
  test_https_deadline();
  test_https_abort_closes_fd();
  test_https_zeroed_is_idle();
  test_https_get_aborts_live();
  test_https_done_status();
  test_https_status_ok();
  test_https_e2e_openssl_replay();
  test_https_e2e_body_too_large();
  test_https_e2e_untrusted_root();
  test_https_e2e_fin_without_close_notify();
  test_https_abort_sends_close_notify();
  test_https_ku_flood_fails();
  test_https_user_canceled_then_timeout();
  test_https_trust_bundle();
  test_https_trust_too_big();
  test_https_trust_host_bundle();
}
