#ifndef APP_DNS_DNSMSG_DNSMSG_IMPL_H
#define APP_DNS_DNSMSG_DNSMSG_IMPL_H

/* Internal to the dnsmsg*.c pieces of this directory. */

#include "app/dns/dnsmsg/dnsmsg.h"

/* Walk r's ANCOUNT answer RRs from off (just past the echoed question)
 * until the first one of qtype, class IN; copy its RDATA into addr.
 * Returns 4 or 16, or 0 when none or an RR is malformed. */
usz dnsmsg_answers(wired_span r, usz off, u16 qtype, u8 addr[16]);

#endif
