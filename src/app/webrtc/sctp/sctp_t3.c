#include "app/webrtc/sctp/sctp_impl.h"

/* T3-rtx: RFC 9260 6.3.2, 6.3.3. */

static int sctp_outstanding(const sctp* s) { return s->flight + s->nrtx > 0; }

static int sctp_t3_needed(const sctp* s) {
  return s->tx_una != s->tx_end || sctp_tsn_lt(s->tx_cum, s->tx_adv);
}

/* The timer starts over, or its deadline is from before a measurement made
 * the RTO shorter: nothing in flight was sent later than now. */
static int sctp_t3_starts(const sctp_call* c) {
  const sctp* s = c->s;
  return s->t3_again | !s->tm[SCTP_T3] | (s->tm[SCTP_T3] > c->now + s->rto);
}

/* 6.3.2: T3 runs while anything is unacknowledged; it also times the zero
 * window probe and FORWARD TSN. */
void sctp_t3_update(sctp_call* c) {
  sctp* s = c->s;
  if (!sctp_t3_needed(s)) {
    s->tm[SCTP_T3] = 0;
  } else if (sctp_t3_starts(c)) {
    sctp_arm(c, SCTP_T3, s->rto);
  }
  s->t3_again = 0;
}

static void sctp_t3_mark(sctp* s, sctp_txent* e) {
  if (e->st == SCTP_TX_FLIGHT) {
    sctp_tx_mark_rtx(s, e);
    e->fast = 0;
  }
}

static void sctp_t3_loss(sctp_call* c) {
  sctp* s = c->s;
  for (u32 i = s->tx_una; i != s->tx_nxt; i++) {
    sctp_t3_mark(s, sctp_tx_at(s, i));
  }
  sctp_cc_timeout(s);
}

/* Nothing in flight: the peer's window is shut (6.1: probe it, errors do
 * not count) or a FORWARD TSN got no answer. */
static void sctp_t3_idle(sctp_call* c) {
  sctp* s    = c->s;
  s->fwd_due = sctp_tsn_lt(s->tx_cum, s->tx_adv);
  s->probe   = !s->fwd_due;
}

static int sctp_t3_waits(const sctp* s) {
  return sctp_outstanding(s) || sctp_tsn_lt(s->tx_cum, s->tx_adv);
}

static void sctp_t3_again(sctp_call* c) {
  sctp_backoff(c->s);
  if (sctp_outstanding(c->s)) {
    sctp_t3_loss(c);
  } else {
    sctp_t3_idle(c);
  }
}

void sctp_t3(sctp_call* c) {
  if (!sctp_t3_waits(c->s) || !sctp_strike(c, SCTP_MAX_RETRANS)) {
    sctp_t3_again(c);
  }
}
