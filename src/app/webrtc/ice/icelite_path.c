#include "app/webrtc/ice/icelite_impl.h"
#include "app/webrtc/stun/stun.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "common/bytes/util/num.h"
#include "common/platform/rng/rng.h"

/* The round trip to a pending address (icelite.h: more than RFC 8445 asks
 * of a lite agent). */

/* RFC 8445 5.1.2.1: peer-reflexive type preference, the one local
 * preference and component. */
#define ICELITE_PRFLX_PRIO 0x6effffffu

void icelite_path_expire(icelite* a, u64 now_ms) {
  if (now_ms >= a->path.end_ms) {
    a->pend.gen = 0;
  }
}

int icelite_path_want(icelite* a, const icelite_pair* p) {
  if (icelite_pair_is(&a->pend, &p->addr)) {
    return 1;
  }
  a->path.credit  = 0;
  a->path.tries   = 0;
  a->path.next_ms = p->heard_ms;
  a->path.end_ms  = p->heard_ms + ICELITE_PROBE_LIFE_MS;
  return rng_bytes(a->path.txid, sizeof a->path.txid);
}

void icelite_path_earn(icelite* a, const rtcaddr* from, usz got, usz sent) {
  if (icelite_pair_is(&a->pend, from)) {
    a->path.credit += 3 * (u64)got - u64_min(3 * (u64)got, sent);
  }
}

/* RFC 8445 7.1.2, 7.2.2: "<theirs>:<ours>", under their password. */
static void icelite_probe_user(stun_w* w, const icelite* a) {
  u8  v[sizeof a->remote.ufrag + 1 + ICELITE_UFRAG];
  usz n = a->remote.ufrag_n;
  bytes_memcpy(v, a->remote.ufrag, n);
  v[n] = ':';
  bytes_memcpy(v + n + 1, a->cur.ufrag, ICELITE_UFRAG);
  stun_w_attr(w, STUN_USERNAME, wired_span_of(v, n + 1 + ICELITE_UFRAG));
}

static wired_span icelite_their_pwd(const icelite* a) {
  return wired_span_of(a->remote.pwd, a->remote.pwd_n);
}

static int icelite_probe_write(const icelite* a, wired_obuf* out) {
  u8     prio[4];
  stun_w w;
  be_put_be32(prio, ICELITE_PRFLX_PRIO);
  stun_w_open(&w, out, STUN_BINDING_REQUEST, a->path.txid);
  icelite_probe_user(&w, a);
  icelite_say_software(&w, a);
  stun_w_attr(&w, STUN_PRIORITY, wired_span_of(prio, sizeof prio));
  stun_w_attr(&w, STUN_ICE_CONTROLLED, wired_span_of(a->tie, sizeof a->tie));
  stun_w_mac(&w, STUN_MESSAGE_INTEGRITY, icelite_their_pwd(a));
  return stun_w_close(&w);
}

static int icelite_probe_due(const icelite* a, u64 now_ms) {
  return a->path.tries < ICELITE_PROBES && now_ms >= a->path.next_ms;
}

static int icelite_probe_able(const icelite* a) {
  return a->pend.gen && a->remote.ufrag_n;
}

/* Write it and pay for it. */
static int icelite_probe_take(icelite* a, wired_obuf* out) {
  if (!icelite_probe_write(a, out)) {
    return 0;
  }
  if (!u64_sub_ok(a->path.credit, out->len, &a->path.credit)) {
    out->len = 0;
    return 0;
  }
  return 1;
}

static int icelite_probe_go(icelite* a, u64 now_ms, wired_obuf* out) {
  return icelite_probe_able(a) && icelite_probe_due(a, now_ms) &&
         icelite_probe_take(a, out);
}

int icelite_probe(icelite* a, u64 now_ms, rtcaddr* to, wired_obuf* out) {
  out->len = 0;
  icelite_path_expire(a, now_ms);
  if (!icelite_probe_go(a, now_ms, out)) {
    return 0;
  }
  a->path.sent_ms = now_ms;
  a->path.next_ms = now_ms + ((u64)ICELITE_PROBE_MS << a->path.tries++);
  *to             = a->pend.addr;
  return 1;
}

static int icelite_is_answer(wired_span dg) {
  u16 t = stun_ok(dg) ? stun_type(dg) : 0;
  return (t == STUN_BINDING_SUCCESS) + (t == STUN_BINDING_ERROR);
}

static int icelite_asked(const icelite* a, const rtcaddr* from) {
  return icelite_pair_is(&a->pend, from) && a->path.tries;
}

/* RFC 8489 6.3.3, 9.1.4: the answer to the running transaction, without an
 * attribute we would have to understand. */
static int icelite_answer_ok(const icelite* a, wired_span dg) {
  return !ct_diffn(stun_txid(dg), a->path.txid, sizeof a->path.txid) &&
         !stun_has_unknown(dg) && stun_mac_ok(dg, icelite_their_pwd(a));
}

static int icelite_answers(
    const icelite* a, const rtcaddr* from, wired_span dg) {
  return icelite_asked(a, from) && icelite_is_answer(dg) &&
         icelite_answer_ok(a, dg);
}

/* All requests are one transaction, so the answer to a repeated one has no
 * known start. */
static u32 icelite_trip(const icelite* a, u64 now_ms) {
  u64 ms = now_ms - a->path.sent_ms;
  return a->path.tries == 1 ? (u32)u64_max(ms, 1) : 0;
}

static int icelite_passed(icelite* a, u64 now_ms) {
  icelite_pair p = a->pend;
  p.heard_ms     = now_ms;
  a->proven      = 1;
  a->rtt_ms      = icelite_trip(a, now_ms);
  a->pend.gen    = 0;
  icelite_select(a, &p);
  return 1;
}

int icelite_on_answer(
    icelite* a, u64 now_ms, const rtcaddr* from, wired_span dg) {
  icelite_path_expire(a, now_ms);
  if (!icelite_answers(a, from, dg)) {
    return 0;
  }
  if (stun_type(dg) == STUN_BINDING_SUCCESS) {
    return icelite_passed(a, now_ms);
  }
  a->pend.gen = 0;
  return 0;
}
