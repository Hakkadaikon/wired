#include "app/webrtc/sctp/sctp_impl.h"

/* Messages out of the receive queue: RFC 9260 6.6, 6.9. */

int sctp_rxq_too_big(sctp_call* c, usz had, usz a, usz b) {
  if (had + sctp_rxq_size(c->s, a, b) <= SCTP_MSG_MAX) {
    return 0;
  }
  (void)sctp_violation(c);
  return 1;
}

/* Hand the message in [a, b) over; its entries are gone before the
 * callback runs. */
static void sctp_rxq_give(sctp_call* c, usz a, usz b) {
  sctp*      s = c->s;
  sctp_rxent e = s->rxq[a];
  usz        n;
  if (sctp_rxq_too_big(c, 0, a, b)) {
    return;
  }
  n = sctp_rxq_take(s, a, b);
  c->io->on_msg(c->io->ctx, e.sid, e.ppid, wired_span_of(s->rx_msg, n));
}

static int sctp_ordered_start(const sctp_rxent* e, u16 sid) {
  return e->sid == sid && (e->fl & (SCTP_F_BEGIN | SCTP_F_UNORD)) == 2;
}

/* RFC 6525 5.2.2 E2: data past the reset point waits for the reset. */
int sctp_deferred(const sctp* s, const sctp_stream* t, const sctp_rxent* e) {
  return (t->fl & SCTP_ST_DEFER) && sctp_tsn_lt(s->defer_tsn, e->tsn);
}

/* Entry i starts an ordered message of t with a number up to mid. */
static int sctp_rxq_due(const sctp* s, const sctp_stream* t, u32 mid, usz i) {
  const sctp_rxent* e = &s->rxq[i];
  return sctp_ordered_start(e, t->sid) && sctp_mid_cmp(s, e->mid, mid) <= 0 &&
         !sctp_deferred(s, t, e);
}

/* Entry i starts a whole ordered message of t with a number up to mid. */
static int sctp_rxq_whole(const sctp* s, const sctp_stream* t, u32 mid, usz i) {
  usz a, b;
  return sctp_rxq_due(s, t, mid, i) && sctp_rxq_run(s, i, &a, &b);
}

/* Entry i comes before the best one so far, if there is one. */
static int sctp_rxq_sooner(const sctp* s, usz i, usz best) {
  return best == s->rx_n ||
         sctp_mid_cmp(s, s->rxq[i].mid, s->rxq[best].mid) < 0;
}

/* The better of entry i and the best one so far. */
static usz sctp_rxq_pick(
    const sctp* s, const sctp_stream* t, u32 mid, usz i, usz best) {
  return sctp_rxq_sooner(s, i, best) && sctp_rxq_whole(s, t, mid, i) ? i : best;
}

/* The next whole ordered message of t with a number up to mid. */
static int sctp_rxq_find(
    const sctp* s, const sctp_stream* t, u32 mid, usz* a, usz* b) {
  usz best = s->rx_n;
  for (usz i = 0; i < s->rx_n; i++) {
    best = sctp_rxq_pick(s, t, mid, i, best);
  }
  return best < s->rx_n && sctp_rxq_run(s, best, a, b);
}

void sctp_rxq_drain_to(sctp_call* c, u16 sid, u32 mid) {
  const sctp_stream* t = sctp_stream_find(c->s, sid);
  usz                a, b;
  while (t && sctp_rxq_find(c->s, t, mid, &a, &b)) {
    sctp_rxq_give(c, a, b);
    t = sctp_stream_find(c->s, sid);
  }
}

static int sctp_rxq_next(const sctp* s, u16 sid, usz* a, usz* b) {
  const sctp_stream* t = sctp_stream_find(s, sid);
  return t && sctp_rxq_find(s, t, t->in, a, b) &&
         sctp_mid_cmp(s, s->rxq[*a].mid, t->in) == 0;
}

void sctp_rxq_drain(sctp_call* c, u16 sid) {
  usz a, b;
  while (sctp_rxq_next(c->s, sid, &a, &b)) {
    sctp_stream_find(c->s, sid)->in++;
    sctp_rxq_give(c, a, b);
  }
}

static void sctp_rxq_done(sctp_call* c, usz a, usz b) {
  const sctp_rxent* e = &c->s->rxq[a];
  if (e->fl & SCTP_F_UNORD) {
    sctp_rxq_give(c, a, b);
  } else {
    sctp_rxq_drain(c, e->sid);
  }
}

/* Entry i was just stored. */
static void sctp_rxq_arrived(sctp_call* c, usz i) {
  usz a, b;
  int whole = sctp_rxq_run(c->s, i, &a, &b);
  if (!sctp_rxq_too_big(c, 0, a, b) && whole) {
    sctp_rxq_done(c, a, b);
  }
}

/* e was just stored: deliver what it completes, or adds to the pieces of a
 * message handed over in part. */
void sctp_rxq_deliver(sctp_call* c, const sctp_rxent* e) {
  usz i;
  sctp_part_more(c, e->sid);
  i = sctp_rxq_at(c->s, e);
  if (sctp_rxq_is(c->s, i, e)) {
    sctp_rxq_arrived(c, i);
  }
}
