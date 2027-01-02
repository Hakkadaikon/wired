#include "app/webrtc/ice/icelite_impl.h"
#include "app/webrtc/stun/stun.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"

/* The checks a Binding request passes, and what it then does. */

static int icelite_seen_is(const icelite_seen* s, const u8* txid) {
  return s->used && !ct_diffn(s->txid, txid, sizeof s->txid);
}

static usz icelite_seen_find(const icelite* a, const u8* txid) {
  usz i = 0;
  while (i < ICELITE_SEEN && !icelite_seen_is(&a->seen[i], txid)) {
    i++;
  }
  return i;
}

static void icelite_remember(icelite* a, const icelite_rq* rq) {
  icelite_seen* s = &a->seen[a->seen_at];
  a->seen_at      = (a->seen_at + 1) % ICELITE_SEEN;
  bytes_memcpy(s->txid, stun_txid(rq->dg), sizeof s->txid);
  s->from = *rq->from;
  s->used = 1;
}

static int icelite_signed_by(const icelite_cred* c, wired_span dg) {
  return c && stun_mac_ok(dg, wired_span_of(c->pwd, ICELITE_PWD));
}

/* The credentials dg proves to know, 0 = none (RFC 8489 9.1.3). */
static const icelite_cred* icelite_login(const icelite* a, wired_span dg) {
  wired_span          ours;
  const icelite_cred* c = 0;
  if (stun_peek_ufrag(dg, &ours)) {
    c = icelite_cred_of(a, ours);
  }
  return icelite_signed_by(c, dg) ? c : 0;
}

static int icelite_has_login(wired_span dg) {
  stun_attr user;
  return stun_find(dg, STUN_USERNAME, &user) && stun_mac_type(dg);
}

/* RFC 8489 9.1.3: 400 without both attributes, 401 when they are wrong. */
static u16 icelite_auth(const icelite* a, icelite_rq* rq) {
  if (!icelite_has_login(rq->dg)) {
    return 400;
  }
  rq->cred = icelite_login(a, rq->dg);
  return rq->cred ? 0 : 401;
}

/* RFC 8489 6.3.1, then RFC 8445 7.3.1.1: a lite agent never turns
 * controlling, so a peer that claims to be controlled is in conflict. */
static u16 icelite_usage(const icelite_rq* rq) {
  if (stun_has_unknown(rq->dg)) {
    return 420;
  }
  return stun_has(rq->dg, STUN_ICE_CONTROLLED, 8) ? 487 : 0;
}

static int icelite_replayed(const icelite* a, const icelite_rq* rq) {
  return rq->seen < ICELITE_SEEN &&
         !rtcaddr_eq(&a->seen[rq->seen].from, rq->from);
}

/* RFC 7675 5.1: the selected pair lost consent under these credentials. */
static int icelite_lapsed(const icelite* a, const icelite_rq* rq) {
  return icelite_pair_is(&a->sel, rq->from) && a->sel.gen == rq->cred->gen &&
         !icelite_pair_live(&a->sel, rq->now);
}

/* RFC 8445 7.3.1.5: 400 for a nomination that is not accepted. */
static u16 icelite_objection(const icelite* a, icelite_rq* rq) {
  rq->nominate = stun_has(rq->dg, STUN_USE_CANDIDATE, 0);
  rq->seen     = icelite_seen_find(a, stun_txid(rq->dg));
  if (!rq->nominate) {
    return 0;
  }
  return 400 * (u16)(icelite_replayed(a, rq) | icelite_lapsed(a, rq));
}

/* The error code for a request, 0 = accepted. */
static u16 icelite_judge(const icelite* a, icelite_rq* rq) {
  u16 code = icelite_auth(a, rq);
  if (!code) {
    code = icelite_usage(rq);
  }
  return code ? code : icelite_objection(a, rq);
}

static u32 icelite_prio(wired_span dg) {
  stun_attr a;
  int       ok = stun_find(dg, STUN_PRIORITY, &a) && a.v.n == 4;
  return ok ? be_get_be32(a.v.p) : 0;
}

/* The effect of an accepted request answered with sent octets; a repeated
 * one has had its own. */
static unsigned icelite_accept(icelite* a, const icelite_rq* rq, usz sent) {
  icelite_pair p = {
      *rq->from, rq->now, icelite_prio(rq->dg), rq->cred->gen, !rq->nominate};
  unsigned r;
  if (rq->seen < ICELITE_SEEN) {
    return 0;
  }
  icelite_remember(a, rq);
  icelite_hear(&a->sel, rq->now, rq->from);
  icelite_spoke(a, rq->now, rq->from);
  r = rq->nominate ? icelite_nominate(a, &p) : icelite_roam(a, &p);
  icelite_path_earn(a, rq->from, rq->dg.n, sent);
  return r;
}

static unsigned icelite_on_request(
    icelite* a, icelite_rq* rq, wired_obuf* out) {
  u16      code  = icelite_judge(a, rq);
  unsigned reply = (unsigned)icelite_reply(a, rq, code, out) * ICELITE_REPLY;
  return code ? reply : reply | icelite_accept(a, rq, out->len);
}

unsigned icelite_on_stun(
    icelite*       a,
    u64            now_ms,
    const rtcaddr* from,
    wired_span     dg,
    wired_obuf*    out) {
  icelite_rq rq = {.dg = dg, .now = now_ms, .from = from};
  out->len      = 0;
  icelite_path_expire(a, now_ms);
  return stun_is_request(dg) ? icelite_on_request(a, &rq, out) : 0;
}
