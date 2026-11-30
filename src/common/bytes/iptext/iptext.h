#ifndef COMMON_BYTES_IPTEXT_IPTEXT_H
#define COMMON_BYTES_IPTEXT_IPTEXT_H

/* IP address text -> octets: dotted-decimal IPv4 (RFC 791 3.1 shape) and
 * the RFC 4291 2.2 IPv6 forms. Shared by the X.509 IP reference identity
 * check and the DNS stub's resolv.conf reader. */

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

#define IPTEXT_V4_LEN 4
#define IPTEXT_V6_LEN 16

/* Exactly 4 dot-separated decimal octets 0..255, no leading zero on a
 * multi-digit octet. 1 ok, 0 otherwise (out partly written). */
int iptext_v4_parse(wired_span s, u8 out[IPTEXT_V4_LEN]);

/* RFC 4291 2.2 text (any form, IPv4 tail allowed) -> 16 octets. Brackets
 * are the caller's to strip; a zone ID ("%...") is rejected. 1 ok. */
int iptext_v6_parse(wired_span s, u8 out[IPTEXT_V6_LEN]);

/* 1 if s contains a ':' (an IPv6 literal, as opposed to a name). */
int iptext_v6_shaped(wired_span s);

#endif
