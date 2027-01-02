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

/* The next chunk of t is one of several of a message with a lifetime. */
static int sctp_sched_timed(const sctp* s, const sctp_stream* t) {
  const sctp_txent* e = &s->txq[t->head];
  return t->pend && e->pr == SCTP_PR_TTL &&
         (e->fl & (SCTP_F_BEGIN | SCTP_F_END)) != (SCTP_F_BEGIN | SCTP_F_END);
}

static int sctp_sched_begins(const sctp* s, const sctp_stream* t) {
  return (s->txq[t->head].fl & SCTP_F_BEGIN) != 0;
}

static int sctp_sched_midway(const sctp* s, const sctp_stream* t) {
  return sctp_sched_timed(s, t) && !sctp_sched_begins(s, t);
}

static int sctp_sched_opens(const sctp* s, const sctp_stream* t) {
  return sctp_sched_timed(s, t) && sctp_sched_begins(s, t);
}

/* One whose lifetime is over holds up no other: the rest of it goes when its
 * stream has its turn, which with a small weight may take long. */
static int sctp_sched_bars(const sctp_call* c, const sctp_stream* t) {
  return sctp_sched_midway(c->s, t) && !sctp_tx_expired(c, &c->s->txq[t->head]);
}

/* Some message with a lifetime is half sent. */
static int sctp_sched_busy(const sctp_call* c) {
  const sctp* s = c->s;
  for (usz i = 0; i < s->nstrm; i++) {
    if (sctp_sched_bars(c, &s->strm[i])) {
      return 1;
    }
  }
  return 0;
}

static int sctp_sched_first(const sctp_stream* t, const sctp_stream* best) {
  return t->pend && (!best || t->pass < best->pass);
}

static int sctp_sched_free(const sctp* s, const sctp_stream* t, int busy) {
  return !busy || !sctp_sched_opens(s, t);
}

/* Large messages with a lifetime go one at a time, also with I-DATA. Side by
 * side they would share the rate, and all expire where one after the other
 * some arrive. Reliable ones, and those of one chunk, take their turns. */
static sctp_stream* sctp_sched_least(const sctp_call* c) {
  sctp*        s    = c->s;
  sctp_stream* best = 0;
  int          busy = sctp_sched_busy(c);
  for (usz i = 0; i < s->nstrm; i++) {
    sctp_stream* t = &s->strm[i];
    if (sctp_sched_free(s, t, busy) & sctp_sched_first(t, best)) {
      best = t;
    }
  }
  return best;
}

sctp_stream* sctp_sched_pick(const sctp_call* c) {
  sctp* s = c->s;
  if (s->tx_nxt == s->tx_end) {
    return 0;
  }
  return s->tx_on ? &s->strm[s->tx_on - 1] : sctp_sched_least(c);
}

static int sctp_sched_holds(const sctp* s, u8 fl) {
  return !s->idata && !(fl & SCTP_F_END);
}

void sctp_sched_sent(sctp* s, sctp_stream* t, u8 fl, u32 wire) {
  t->pass  = u64_max(t->pass, s->tx_vt); /* no credit for being held */
  s->tx_vt = s->tx_on ? s->tx_vt : t->pass;
  t->pass += (u64)wire * SCTP_VT_SCALE / t->weight;
  s->tx_on = sctp_sched_holds(s, fl) ? (u16)(t - s->strm + 1) : 0;
}
