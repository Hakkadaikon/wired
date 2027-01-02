#ifndef TLS_DTLS_DTLSMSG_IMPL_H
#define TLS_DTLS_DTLSMSG_IMPL_H

/* Internal to the dtlsmsg*.c pieces. */

#include "tls/dtls/dtlsmsg.h"

/* Free every slot. */
void dtlsmsg_clear(dtlsmsg* m);
/* Give slot s to f's message and write its unfragmented header; 0 without
 * room. */
int dtlsmsg_open(dtlsmsg* m, dtlsmsg_slot* s, const dtlsmsg_frag* f);
/* f has the type and length of the message in s, and no byte that differs
 * from one held. */
int dtlsmsg_agrees(
    const dtlsmsg* m, const dtlsmsg_slot* s, const dtlsmsg_frag* f);
/* Copy f in; DTLSMSG_KEPT or DTLSMSG_GAP. */
int dtlsmsg_store(dtlsmsg* m, dtlsmsg_slot* s, const dtlsmsg_frag* f);

#endif
