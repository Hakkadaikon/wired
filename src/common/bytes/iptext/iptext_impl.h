#ifndef COMMON_BYTES_IPTEXT_IPTEXT_IMPL_H
#define COMMON_BYTES_IPTEXT_IPTEXT_IMPL_H

/* Internal to the iptext*.c pieces of this directory. */

#include "common/bytes/iptext/iptext.h"
#include "common/bytes/util/bytes.h"

/* A ':'-separated IPv6 piece list into out, *n octets; v4: the last piece
 * may be a dotted IPv4 tail. 1 ok. */
int iptext6_list(wired_span s, u8* out, usz* n, int v4);

#endif
