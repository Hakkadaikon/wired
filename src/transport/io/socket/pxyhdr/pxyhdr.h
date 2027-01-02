#ifndef TRANSPORT_IO_SOCKET_PXYHDR_PXYHDR_H
#define TRANSPORT_IO_SOCKET_PXYHDR_PXYHDR_H

/** @file
 * The PROXY protocol's receiving side, versions 1 and 2 (HAProxy's
 * proxy-protocol.txt, edition of 2026/04/27; section numbers are its own):
 * the header a TCP proxy puts in front of a connection to name the client.
 *
 * Nothing in the header is authenticated. Read it only from proxies that are
 * trusted and only where one is configured to come (section 2: "MUST not try
 * to guess whether the protocol header is present or not"). */

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/** Longest header taken. Section 2: both formats fit in the smallest TCP
 * segment every host supports, 536 octets; a longer one is refused. */
#define PXYHDR_MAX 536

/** pxyhdr_client: not a valid header, end the connection. */
#define PXYHDR_BAD 0
/** pxyhdr_client: valid, but the connection's own addresses are to be used
 * (LOCAL, UNKNOWN, UNSPEC, UDP or a UNIX socket). */
#define PXYHDR_OWN 1
/** pxyhdr_client: valid, and it names the client. */
#define PXYHDR_TCP 2

/** The client as the proxy saw it. */
typedef struct {
  u8  ip[16]; /**< IPv6, or IPv4 as ::ffff:a.b.c.d */
  u16 port;   /**< host byte order */
} pxyhdr_addr;

/**
 * How many more octets to read for the header that begins with b. Reading no
 * more than that leaves what follows the header in the socket.
 *
 * @param b what was read so far, maybe nothing
 * @return octets that are certainly still missing, 0 when the header is
 *         whole, -1 when b does not begin one or it gets too long
 */
i64 pxyhdr_need(wired_span b);

/**
 * Read a whole header.
 *
 * @param b   the octets for which pxyhdr_need() returned 0
 * @param out receives the client's address; only meaningful after PXYHDR_TCP
 * @return PXYHDR_BAD, PXYHDR_OWN or PXYHDR_TCP
 */
int pxyhdr_client(wired_span b, pxyhdr_addr* out);

#endif
