#ifndef APP_DNS_DNSSTUB_DNSSTUB_H
#define APP_DNS_DNSSTUB_DNSSTUB_H

/* Non-blocking UDP stub resolver: one query per fresh connect()ed socket,
 * random TXID, no retransmit (a lost datagram fails at the deadline), no
 * TCP fallback (TC=1 fails). Polled: dnsstub_step never blocks. */

#include "app/dns/dnsmsg/dnsmsg.h"
#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

#define DNSSTUB_PENDING 0
/* no answer in time, or a socket error */
#define DNSSTUB_ERR (-1)
/* our query was answered without a usable address (NXDOMAIN, NODATA, any
 * other RCODE, TC=1, malformed answer): the caller may try the other
 * family (A first, AAAA only if no A) */
#define DNSSTUB_NOADDR (-2)
#define DNSSTUB_PORT 53

/** A name server: ip[0..4) for WIRED_AF_INET, ip[0..16) for WIRED_AF_INET6;
 * port in host order. */
typedef struct {
  u8  ip[16]; /**< address octets */
  u8  family; /**< WIRED_AF_INET or WIRED_AF_INET6 */
  u16 port;   /**< UDP port, host order */
} dnsstub_ns;

/** One in-flight query. */
typedef struct {
  i64 fd;                  /**< connected UDP socket, -1 when closed */
  u64 deadline_ms;         /**< step fails once now_ms reaches it */
  usz qlen;                /**< bytes in q */
  u8  q[DNSMSG_QUERY_MAX]; /**< the query sent, to check the response */
} dnsstub;

/* Open a socket to ns and send the qtype (A or AAAA) query for host.
 * Returns 1 when sent; 0 on failure (nothing left open). s must not hold
 * an in-flight query (its fd would leak): dnsstub_close it first. */
int dnsstub_start(
    dnsstub*          s,
    const dnsstub_ns* ns,
    wired_span        host,
    u16               qtype,
    u64               deadline_ms);

/* One non-blocking receive attempt. Returns 4 or 16 (address in addr),
 * DNSSTUB_PENDING, DNSSTUB_NOADDR or DNSSTUB_ERR. A datagram that is not
 * a response to this query is dropped (still PENDING). The socket is
 * closed on any result other than PENDING. */
int dnsstub_step(dnsstub* s, u64 now_ms, u8 addr[16]);

/* Close the socket if open (abort). */
void dnsstub_close(dnsstub* s);

/* resolv(5): the address of the first `nameserver` line of text (IPv4 or
 * IPv6, no scope), port 53. Returns 1, or 0 when there is no such line or
 * its address does not parse. */
int dnsstub_resolvconf_first_ns(wired_span text, dnsstub_ns* ns);

/** Application-facing name of dnsstub_resolvconf_first_ns: the first
 * `nameserver` line of resolv.conf text (e.g. /etc/resolv.conf read with
 * wired_fio_read) as the wired_https_opt name server, port 53.
 * @param text the resolv.conf text
 * @param ns   receives the name server
 * @return 1, or 0 when there is no such line or its address does not
 *   parse */
static inline int wired_dnsstub_resolvconf_first_ns(
    wired_span text, dnsstub_ns* ns) {
  return dnsstub_resolvconf_first_ns(text, ns);
}

#endif
