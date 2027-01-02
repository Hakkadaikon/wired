#ifndef WEBRTC_ICELITE_IMPL_H
#define WEBRTC_ICELITE_IMPL_H

#include "app/webrtc/ice/icelite.h"
#include "app/webrtc/stun/stun.h"

/* Shared by the icelite*.c files only. */

/* One request on its way through the checks. views: dg=caller */
typedef struct {
  wired_span          dg;   /* a Binding request */
  u64                 now;  /* when it came */
  const rtcaddr*      from; /* and from where */
  const icelite_cred* cred; /* what authenticated it, 0 = nothing */
  usz                 seen; /* slot of its first arrival, ICELITE_SEEN =
                             * this is it */
  int nominate;             /* USE-CANDIDATE */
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

/* Make p the selected pair. */
void icelite_select(icelite* a, const icelite_pair* p);

/* RFC 8445 7.3.2, 8.2: the peer nominated p. ICELITE_SELECTED or 0. */
unsigned icelite_nominate(icelite* a, const icelite_pair* p);

/* A check without USE-CANDIDATE came from p. */
unsigned icelite_roam(icelite* a, const icelite_pair* p);

/* A check came from `from`. */
void icelite_spoke(icelite* a, u64 now_ms, const rtcaddr* from);

/* ---- icelite_path.c ---- */

/* p is about to become the pending pair: start its path check, unless it is
 * already. @return 0 = no random octets */
int icelite_path_want(icelite* a, const icelite_pair* p);

/* Drop a proposal whose time is over. */
void icelite_path_expire(icelite* a, u64 now_ms);

/* An accepted check of got octets came from `from`, answered with sent. */
void icelite_path_earn(icelite* a, const rtcaddr* from, usz got, usz sent);

/* SOFTWARE, if it is set (RFC 8489 6.1, 6.3.1.1). */
void icelite_say_software(stun_w* w, const icelite* a);

/* icelite_reply.c: the reply, a success when code is 0. @return 1 written,
 * 0 = out is too small and empty */
int icelite_reply(
    const icelite* a, const icelite_rq* rq, u16 code, wired_obuf* out);

#endif
