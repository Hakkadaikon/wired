#ifndef SFIELD_SFIELD_DICT_IMPL_H
#define SFIELD_SFIELD_DICT_IMPL_H

#include "app/http3/core/sfield/sfield.h"

/* RFC 8941 cursor primitives shared by sfield_dict.c, sfield_dict_bare.c,
 * and the RFC 9651 list parsing in sfield.c / sfield_bare9651.c. */

/* The byte at the cursor, -1 at the end. */
int sfd_peek(const sfield_iter* it);
/* Consume c if it is at the cursor; 1 iff it was. */
int sfd_eat(sfield_iter* it, int c);
/* Skip every byte at the cursor that is in set. */
void sfd_skip(sfield_iter* it, const char* set);
/* RFC 8941 4.2.3.3: the key at the cursor into *k; 0 if none. */
int sfd_key(sfield_iter* it, wired_span* k);
/* RFC 8941 4.2.3.1: the bare item at the cursor into *v; 0 if invalid. */
int sfd_bare(sfield_iter* it, sfield_item* v);
/* Consume and return the byte at the cursor, -1 at the end. */
int sfd_take(sfield_iter* it);
/* 1 iff c is %x20-7E (RFC 8941 3.3.3). */
int sfd_printable(int c);
/* RFC 8941 4.2.4: an Integer or Decimal at the cursor into *v; 0 if
 * invalid. */
int sfd_number(sfield_iter* it, sfield_item* v);
/* RFC 8941 4.2.3.2: every ";" parameter at the cursor, each value parsed
 * (and ignored) by bare; 0 if one is invalid. */
int sfd_params_with(sfield_iter* it, int (*bare)(sfield_iter*, sfield_item*));
/* RFC 8941 4.2.1: OWS, then the end or "," OWS and a following member; 0
 * otherwise (incl. a trailing comma). */
int sfd_after_member(sfield_iter* it);
/* RFC 9651 4.2.3.1: sfd_bare plus Date ("@") and Display String ("%"). */
int sfd_bare9651(sfield_iter* it, sfield_item* v);

#endif
