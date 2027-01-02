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

/* ---- what was never sent ---- */

static u8 sctp_queue_fl(const sctp* s, const sctp_stream* t) {
  return s->txq[t->head].fl;
}

/* Forget the queue of t up to the end of a message. */
static void sctp_queue_cut(sctp* s, sctp_stream* t) {
  while (!(sctp_queue_fl(s, t) & SCTP_F_END)) {
    sctp_tx_forget(s, t);
  }
  sctp_tx_forget(s, t);
}

/* The message has gone out in part. One more chunk takes a TSN, as its last:
 * FORWARD TSN then reaches past the chunks the peer already has, which it
 * would otherwise hold for ever. */
static void sctp_cut_short(sctp* s, sctp_stream* t) {
  u8          fl = sctp_queue_fl(s, t);
  sctp_txent* e  = sctp_tx_number(s, t);
  e->fl |= SCTP_F_END;
  sctp_tx_state(s, e, SCTP_TX_ABANDONED);
  s->tx_on = 0;
  if (!(fl & SCTP_F_END)) {
    sctp_queue_cut(s, t);
  }
}

/* ---- what was sent ---- */

/* A stream sends its messages one after the other. So from the B to the E
 * around a chunk, all that is of its stream is of its message. */

/* Chunk i is the one of e's message that carries the flag fl. */
static int sctp_msg_edge(sctp* s, u32 i, const sctp_txent* e, u8 fl) {
  const sctp_txent* f = sctp_tx_at(s, i);
  return (f->fl & fl) && f->sid == e->sid;
}

static u32 sctp_msg_start(sctp* s, u32 i, const sctp_txent* e) {
  while (i != s->tx_una && !sctp_msg_edge(s, i, e, SCTP_F_BEGIN)) {
    i--;
  }
  return i;
}

/* One past its last chunk, or tx_nxt when that was not sent. */
static u32 sctp_msg_end(sctp* s, u32 i, const sctp_txent* e) {
  while (i != s->tx_nxt) {
    if (sctp_msg_edge(s, i++, e, SCTP_F_END)) {
      return i;
    }
  }
  return i;
}

static void sctp_abandon_sent(sctp* s, u32 from, u32 to, const sctp_txent* of) {
  for (u32 i = from; i != to; i++) {
    sctp_txent* e = sctp_tx_at(s, i);
    if (e->sid == of->sid) {
      sctp_tx_state(s, e, SCTP_TX_ABANDONED);
    }
  }
}

/* RFC 3758 3.5 A3: the whole message around chunk i. */
void sctp_tx_abandon(sctp* s, u32 i) {
  const sctp_txent* e  = sctp_tx_at(s, i);
  u32               to = sctp_msg_end(s, i, e);
  sctp_abandon_sent(s, sctp_msg_start(s, i, e), to, e);
  if (!sctp_msg_edge(s, to - 1, e, SCTP_F_END)) {
    sctp_cut_short(s, sctp_stream_find(s, e->sid));
  }
}

void sctp_tx_abandon_new(sctp* s, sctp_stream* t) {
  if (sctp_queue_fl(s, t) & SCTP_F_BEGIN) {
    sctp_queue_cut(s, t);
  } else {
    sctp_cut_short(s, t);
    sctp_tx_abandon(s, s->tx_nxt - 1);
  }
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
