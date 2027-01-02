#ifndef COMMON_BYTES_IPTEXT_IPNET_H
#define COMMON_BYTES_IPTEXT_IPNET_H

/* IP prefixes as text (RFC 4632 3.1, RFC 4291 2.3): "10.0.0.0/8", "fd00::/8",
 * or an address alone for that one host. */

#include "common/bytes/iptext/iptext.h"

/** A prefix over addresses in the form sockets report them: IPv6, or IPv4 as
 * ::ffff:a.b.c.d. */
typedef struct {
  /** Network byte order; bits behind the prefix do not count. */
  u8 ip[IPTEXT_V6_LEN];
  /** 0 to 128; an IPv4 /n is n + 96. */
  u8 bits;
} ipnet;

/**
 * Read one prefix.
 *
 * @param s   "address" or "address/length"
 * @param out receives it; only meaningful after 1
 * @return 1, or 0 when s is malformed
 */
int ipnet_parse(wired_span s, ipnet* out);

/**
 * Read a comma-separated list of prefixes.
 *
 * @param s   the list, without spaces
 * @param out receives up to cap prefixes
 * @param cap entries out has
 * @return how many there are, or 0 when s is malformed or has more
 */
usz ipnet_list(wired_span s, ipnet* out, usz cap);

/** 1 when ip (16 octets) is in one of the n prefixes. */
int ipnet_any(const ipnet* nets, usz n, const u8* ip);

#endif
