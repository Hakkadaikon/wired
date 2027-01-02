#ifndef WEBRTC_ICELITE_IMPL_H
#define WEBRTC_ICELITE_IMPL_H

#include "app/webrtc/ice/icelite.h"

/* Shared by the icelite*.c files only. */

/* One request on its way through the checks. views: dg=caller */
typedef struct {
  wired_span          dg;       /* a Binding request */
  u64                 now;      /* when it came */
  const rtcaddr*      from;     /* and from where */
  const icelite_cred* cred;     /* what authenticated it, 0 = nothing */
  const icelite_seen* seen;     /* its first arrival, 0 = this one */
  int                 nominate; /* USE-CANDIDATE */
} icelite_rq;

/* icelite.c: the credentials a ufrag names, 0 = none. */
const icelite_cred* icelite_cred_of(const icelite* a, wired_span ours);

/* ---- icelite_pair.c ---- */

/* p is set and its address is from. */
int icelite_pair_is(const icelite_pair* p, const rtcaddr* from);

/* RFC 7675 5.1: p is set and was heard within the last 30 s. */
int icelite_pair_live(const icelite_pair* p, u64 now_ms);

/* A live pair at from was heard again; a lapsed one stays lapsed. */
void icelite_hear(icelite_pair* p, u64 now_ms, const rtcaddr* from);

/* RFC 8445 7.3.2, 8.2: the peer nominated p. ICELITE_SELECTED or 0. */
unsigned icelite_nominate(icelite* a, const icelite_pair* p);

/* icelite_reply.c: the reply, a success when code is 0. @return 1 written,
 * 0 = out is too small and empty */
int icelite_reply(const icelite_rq* rq, u16 code, wired_obuf* out);

#endif
