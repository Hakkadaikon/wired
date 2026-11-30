#ifndef APP_HTTPS_SSRF_SSRF_H
#define APP_HTTPS_SSRF_SSRF_H

/* Outbound HTTPS target policy (SSRF): which URLs and which resolved
 * addresses the client may reach. Ported from the moqt_chat nip05d rules
 * (validDomain and forbidden), see tasks/https-client-plan.md D7. */

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"
#include "transport/io/socket/io/udp.h"

/* RFC 1035 2.3.4: the longest host name */
#define SSRF_HOST_MAX 253

/* An ASCII LDH host name: 1..253 octets, at least two labels, each label
 * 1..63 of a-z 0-9 '-' and not starting or ending with '-', the last label
 * not starting with a digit (so no IPv4 literal or 0x7f.1 form passes).
 * Upper case fails: the caller lower-cases (nip05d lower-cased too). No
 * IDNA: a U-label fails, send the A-label. 1 ok. */
int ssrf_host_ok(wired_span host);

/* "https://" host [path]: the host passes ssrf_host_ok (so no port,
 * userinfo or IP literal), the path is every octet 0x21..0x7e except '#'
 * (RFC 9112 3.2 origin-form has no fragment; no SP, CR or LF). On 1, host
 * and path are views into url; a missing path is "/". */
int ssrf_url_ok(wired_span url, wired_span* host, wired_span* path);

/* The address in sa as connect() will see it for family: WIRED_AF_INET
 * reads the v4-mapped octets sa->addr[12..16), WIRED_AF_INET6 all 16.
 * IPv4 refuses 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12,
 * 192.0.0/24, 192.168/16, 198.18/15, 224/4 and 240/4; IPv6 is an
 * allowlist, 2000::/3 minus 2001::/32 (Teredo), 2001:db8::/32 and
 * 2002::/16 (6to4), so mapped, NAT64, ULA and link-local all fail. 1 ok. */
int ssrf_addr_ok(const sockaddr* sa, u16 family);

#endif
