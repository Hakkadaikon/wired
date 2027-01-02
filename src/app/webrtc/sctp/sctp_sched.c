#include "app/webrtc/sctp/sctp_impl.h"

/* Which stream sends next: weighted fair queueing (RFC 8831 6.4, RFC 8260
 * 3.6), by start times. Each chunk moves its stream's virtual time on by
 * length / weight, and the stream that is furthest behind goes first. With
 * DATA a message once begun is finished first, as its TSNs must follow each
 * other (RFC 9260 6.9); its length counts all the same. */

/* A stream that had nothing to send gains nothing by that. */
void sctp_sched_join(sctp* s, sctp_stream* t) {
  if (!t->pend) {
    t->pass = u64_max(t->pass, s->tx_vt);
  }
}

static int sctp_sched_first(const sctp_stream* t, const sctp_stream* best) {
  return t->pend && (!best || t->pass < best->pass);
}

static sctp_stream* sctp_sched_least(sctp* s) {
  sctp_stream* best = 0;
  for (usz i = 0; i < s->nstrm; i++) {
    best = sctp_sched_first(&s->strm[i], best) ? &s->strm[i] : best;
  }
  return best;
}

sctp_stream* sctp_sched_pick(sctp* s) {
  if (s->tx_nxt == s->tx_end) {
    return 0;
  }
  return s->tx_on ? &s->strm[s->tx_on - 1] : sctp_sched_least(s);
}

static int sctp_sched_holds(const sctp* s, u8 fl) {
  return !s->idata && !(fl & SCTP_F_END);
}

void sctp_sched_sent(sctp* s, sctp_stream* t, u8 fl, u32 wire) {
  s->tx_vt = s->tx_on ? s->tx_vt : t->pass;
  t->pass += (u64)wire * SCTP_VT_SCALE / t->weight;
  s->tx_on = sctp_sched_holds(s, fl) ? (u16)(t - s->strm + 1) : 0;
}
