#include "app/dns/dnsstub/dnsstub.h"

#include "common/arch/sysops.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/platform/rng/rng.h"
#include "transport/io/socket/io/udp.h"

/* Linux errno EAGAIN (asm-generic/errno-base.h). */
#define DNSSTUB_EAGAIN 11

static u32 dnsstub_kaddr(sockaddr* k, const dnsstub_ns* ns);
static int dnsstub_send(const dnsstub* s, const sockaddr* k, u32 klen);
static int dnsstub_open(dnsstub* s, const dnsstub_ns* ns);
static int dnsstub_wait(dnsstub* s, u64 now_ms);
static int dnsstub_fail(dnsstub* s, int rc);
static int dnsstub_reply(dnsstub* s, wired_span resp, u64 now_ms, u8* addr);

/* ns as the kernel sockaddr_in / sockaddr_in6 for its family. */
static u32 dnsstub_kaddr(sockaddr* k, const dnsstub_ns* ns) {
  sockaddr sa;
  wired_udp_addr(&sa, ns->port, ns->ip);
  /* IPv6: the 16 octets replace the v4-mapped form */
  bytes_memcpy(sa.addr, ns->ip, 16u * (usz)(ns->family == WIRED_AF_INET6));
  return udp_kaddr_out(&sa, ns->family, k);
}

static int dnsstub_send(const dnsstub* s, const sockaddr* k, u32 klen) {
  return wired_arch_connect(s->fd, k, klen) == 0 &&
         wired_arch_sendto(s->fd, s->q, s->qlen, 0, 0, 0) == (i64)s->qlen;
}

/* A fresh connect()ed socket per query: the kernel then drops datagrams
 * from any other source. */
static int dnsstub_open(dnsstub* s, const dnsstub_ns* ns) {
  sockaddr k;
  u32      klen = dnsstub_kaddr(&k, ns);
  int      ok;
  s->fd =
      wired_arch_socket(ns->family, WIRED_SOCK_DGRAM | WIRED_SOCK_NONBLOCK, 0);
  ok = s->fd >= 0 && dnsstub_send(s, &k, klen);
  if (!ok) {
    dnsstub_close(s);
  }
  return ok;
}

int dnsstub_start(
    dnsstub*          s,
    const dnsstub_ns* ns,
    wired_span        host,
    u16               qtype,
    u64               deadline_ms) {
  u8 id[2];
  s->fd          = -1;
  s->deadline_ms = deadline_ms;
  if (!rng_bytes(id, sizeof(id))) {
    return 0;
  }
  s->qlen = dnsmsg_build_query(s->q, be_get_be16(id), host, qtype);
  if (s->qlen == 0) {
    return 0;
  }
  return dnsstub_open(s, ns);
}

static int dnsstub_fail(dnsstub* s, int rc) {
  dnsstub_close(s);
  return rc;
}

/* Nothing for us yet: pending until the deadline (no retransmit). */
static int dnsstub_wait(dnsstub* s, u64 now_ms) {
  if (now_ms < s->deadline_ms) {
    return DNSSTUB_PENDING;
  }
  return dnsstub_fail(s, DNSSTUB_ERR);
}

/* A datagram that is not ours (wrong ID or question: stray or an off-path
 * spoof that only guessed the port) is dropped and the wait goes on; the
 * first one that is ours decides. */
static int dnsstub_reply(dnsstub* s, wired_span resp, u64 now_ms, u8* addr) {
  wired_span q = wired_span_of(s->q, s->qlen);
  usz        got;
  if (!dnsmsg_for_query(resp, q)) {
    return dnsstub_wait(s, now_ms);
  }
  got = dnsmsg_parse_answer(resp, q, addr);
  dnsstub_close(s);
  return got == 0 ? DNSSTUB_NOADDR : (int)got;
}

int dnsstub_step(dnsstub* s, u64 now_ms, u8 addr[16]) {
  u8  buf[DNSMSG_UDP_MAX];
  i64 n = wired_arch_recvfrom(s->fd, buf, sizeof(buf), 0, 0, 0);
  if (n == -DNSSTUB_EAGAIN) {
    return dnsstub_wait(s, now_ms);
  }
  if (n < 0) { /* e.g. ECONNREFUSED from an ICMP unreachable */
    return dnsstub_fail(s, DNSSTUB_ERR);
  }
  return dnsstub_reply(s, wired_span_of(buf, (usz)n), now_ms, addr);
}

void dnsstub_close(dnsstub* s) {
  if (s->fd >= 0) {
    wired_arch_close(s->fd);
  }
  s->fd = -1;
}
