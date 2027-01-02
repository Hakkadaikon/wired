#include "app/webrtc/sctp/sctp_impl.h"

/* Messages out of the receive queue: RFC 9260 6.6, 6.9. */

static usz sctp_rxq_size(const sctp* s, usz a, usz b) {
  usz n = 0;
  for (usz i = a; i < b; i++) {
    n += s->rxq[i].len;
  }
  return n;
}

/* Hand the message in [a, b) over; its entries are gone before the
 * callback runs. */
static void sctp_rxq_give(sctp_call* c, usz a, usz b) {
  sctp*      s   = c->s;
  sctp_rxent e   = s->rxq[a];
  usz        off = 0;
  for (usz i = a; i < b; i++) {
    sctp_blk_get(s, &s->rxq[i], s->rx_msg + off);
    off += s->rxq[i].len;
  }
  sctp_rxq_cut(s, a, b);
  c->io->on_msg(c->io->ctx, e.sid, e.ppid, wired_span_of(s->rx_msg, off));
}

static int sctp_ordered_start(const sctp_rxent* e, u16 sid) {
  return e->sid == sid && (e->fl & (SCTP_F_BEGIN | SCTP_F_UNORD)) == 2;
}

/* RFC 6525 5.2.2 E2: data past the reset point waits for the reset. */
static int sctp_deferred(
    const sctp* s, const sctp_stream* t, const sctp_rxent* e) {
  return (t->fl & SCTP_ST_DEFER) && sctp_tsn_lt(s->defer_tsn, e->tsn);
}

/* Entry i starts a whole ordered message of t with an SSN up to ssn. */
static int sctp_rxq_due(const sctp* s, const sctp_stream* t, u16 ssn, usz i) {
  const sctp_rxent* e = &s->rxq[i];
  return sctp_ordered_start(e, t->sid) && sctp_ssn_le(e->ssn, ssn) &&
         !sctp_deferred(s, t, e);
}

/* First whole ordered message of t with an SSN up to ssn. */
static int sctp_rxq_whole(
    const sctp* s, const sctp_stream* t, u16 ssn, usz i, usz* a, usz* b) {
  return sctp_rxq_due(s, t, ssn, i) && sctp_rxq_run(s, i, a, b);
}

static int sctp_rxq_find(
    const sctp* s, const sctp_stream* t, u16 ssn, usz* a, usz* b) {
  for (usz i = 0; i < s->rx_n; i++) {
    if (sctp_rxq_whole(s, t, ssn, i, a, b)) {
      return 1;
    }
  }
  return 0;
}

void sctp_rxq_drain_to(sctp_call* c, u16 sid, u16 ssn) {
  const sctp_stream* t = sctp_stream_find(c->s, sid);
  usz                a, b;
  while (t && sctp_rxq_find(c->s, t, ssn, &a, &b)) {
    sctp_rxq_give(c, a, b);
    t = sctp_stream_find(c->s, sid);
  }
}

static int sctp_rxq_next(const sctp* s, u16 sid, usz* a, usz* b) {
  const sctp_stream* t = sctp_stream_find(s, sid);
  return t && sctp_rxq_find(s, t, t->in, a, b) && s->rxq[*a].ssn == t->in;
}

void sctp_rxq_drain(sctp_call* c, u16 sid) {
  usz a, b;
  while (sctp_rxq_next(c->s, sid, &a, &b)) {
    sctp_stream_find(c->s, sid)->in++;
    sctp_rxq_give(c, a, b);
  }
}

/* RFC 8841 6.1: a message past what we announced is not taken. */
static int sctp_rxq_too_big(sctp_call* c, usz a, usz b) {
  if (sctp_rxq_size(c->s, a, b) <= SCTP_MSG_MAX) {
    return 0;
  }
  sctp_fail(c, SCTP_E_PROTOCOL, wired_span_of(0, 0), SCTP_DOWN_ERROR);
  return 1;
}

static void sctp_rxq_done(sctp_call* c, usz a, usz b) {
  const sctp_rxent* e = &c->s->rxq[a];
  if (e->fl & SCTP_F_UNORD) {
    sctp_rxq_give(c, a, b);
  } else {
    sctp_rxq_drain(c, e->sid);
  }
}

/* tsn was just stored: deliver what it completes. */
void sctp_rxq_deliver(sctp_call* c, u32 tsn) {
  usz a, b;
  int whole = sctp_rxq_run(c->s, sctp_rxq_at(c->s, tsn), &a, &b);
  if (!sctp_rxq_too_big(c, a, b) && whole) {
    sctp_rxq_done(c, a, b);
  }
}
