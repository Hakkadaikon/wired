#include "app/webrtc/sctp/sctp_impl.h"

/* Messages given up by the sender: RFC 3758 3.5, RFC 7496. */

/* RFC 7496 3.1: the next transmission would be one retransmission too
 * many; RFC 3758 4.1: the lifetime is over. */
int sctp_tx_expired(const sctp_call* c, const sctp_txent* e) {
  if (e->pr == SCTP_PR_RTX) {
    return e->nsent > e->limit;
  }
  return e->pr == SCTP_PR_TTL && c->now >= e->expire;
}

static u32 sctp_msg_start(sctp* s, u32 i) {
  while (i != s->tx_una && !(sctp_tx_at(s, i)->fl & SCTP_F_BEGIN)) {
    i--;
  }
  return i;
}

/* The message has gone out in part, and this chunk would be next: as it
 * takes a TSN, FORWARD TSN reaches past the chunks the peer already has,
 * which it would otherwise hold for ever. */
static int sctp_cut_short(const sctp_txent* e, int next) {
  return next && !(e->fl & SCTP_F_BEGIN);
}

/* Never sent: no TSN. It borrows the last one, which keeps the queue
 * ordered by TSN. */
static void sctp_tx_drop_unsent(sctp* s, sctp_txent* e) {
  e->tsn = s->tx_tsn - 1;
  if (e->fl & SCTP_F_END) {
    sctp_stream_find(s, e->sid)->pend--;
  }
  sctp_tx_state(s, e, SCTP_TX_DEAD);
}

static void sctp_tx_drop_one(sctp* s, sctp_txent* e, int next) {
  if (e->st != SCTP_TX_QUEUED) {
    sctp_tx_state(s, e, SCTP_TX_ABANDONED);
  } else if (sctp_cut_short(e, next)) {
    sctp_tx_number(s, e);
    sctp_tx_state(s, e, SCTP_TX_ABANDONED);
  } else {
    sctp_tx_drop_unsent(s, e);
  }
}

/* RFC 3758 3.5 A3: the whole message around chunk i. */
void sctp_tx_abandon(sctp* s, u32 i) {
  sctp_txent* e;
  const u32   nxt = s->tx_nxt;
  i               = sctp_msg_start(s, i);
  do {
    e = sctp_tx_at(s, i);
    sctp_tx_drop_one(s, e, i++ == nxt);
  } while (!(e->fl & SCTP_F_END));
}

/* Abandon what was just marked for retransmission and may not be. */
static void sctp_sweep_one(sctp_call* c, u32 i) {
  const sctp_txent* e = sctp_tx_at(c->s, i);
  if (e->st == SCTP_TX_RTX && sctp_tx_expired(c, e)) {
    sctp_tx_abandon(c->s, i);
  }
}

void sctp_tx_sweep(sctp_call* c) {
  sctp* s = c->s;
  for (u32 i = s->tx_una; s->nrtx && i != s->tx_nxt; i++) {
    sctp_sweep_one(c, i);
  }
}
