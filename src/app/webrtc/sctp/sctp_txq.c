#include "app/webrtc/sctp/sctp_impl.h"

/* The send store. A chunk waits in the queue of its stream until it is
 * sent. Only then it gets its TSN (and its message a number), so a message
 * that expires before leaves no trace (RFC 3758 4.1 TR3), and it joins
 * those sent, tx_una .. tx_nxt, which are in the order of their TSNs. */

sctp_chain sctp_tx_chain(sctp* s) {
  return (sctp_chain){
      s->tx_blk[0], s->tx_next, &s->tx_free, &s->tx_nfree, SCTP_TX_BLOCK};
}

void sctp_tx_reset(sctp* s) {
  const sctp_chain h = sctp_tx_chain(s);
  sctp_chain_init(&h, SCTP_TX_BLOCKS);
  for (usz i = 0; i < SCTP_TX_CHUNKS; i++) {
    s->txq[i].next = (u16)(i + 1);
  }
  s->tx_una  = 0;
  s->tx_nxt  = 0;
  s->tx_end  = 0;
  s->tx_held = 0;
  s->tx_slot = 0;
  s->tx_on   = 0;
  s->tx_vt   = 0;
}

void sctp_tx_get(const sctp* s, const sctp_txent* e, u8* out) {
  const sctp_chain h = sctp_tx_chain((sctp*)s);
  sctp_chain_get(&h, e->blk, e->len, out);
}

/* SSN or MID. Ordered and unordered messages count apart, and DATA has no
 * number for the latter (RFC 9260 3.3.1, RFC 8260 2.1). */
static int sctp_unnumbered(const sctp* s, u8 fl) {
  return (fl & SCTP_F_UNORD) && !s->idata;
}

static u32 sctp_take_mid(const sctp* s, sctp_stream* t, u8 fl) {
  u32* next = fl & SCTP_F_UNORD ? &t->uout : &t->out;
  if (sctp_unnumbered(s, fl)) {
    return 0;
  }
  *next += (fl & SCTP_F_BEGIN) / SCTP_F_BEGIN;
  return *next - 1;
}

static u16 sctp_tx_unlink(sctp* s, sctp_stream* t) {
  u16 at  = t->head;
  t->head = s->txq[at].next;
  t->pend--;
  return at;
}

sctp_txent* sctp_tx_number(sctp* s, sctp_stream* t) {
  u16         at                          = sctp_tx_unlink(s, t);
  sctp_txent* e                           = &s->txq[at];
  e->mid                                  = sctp_take_mid(s, t, e->fl);
  e->tsn                                  = s->tx_tsn++;
  s->tx_ord[s->tx_nxt++ % SCTP_TX_CHUNKS] = at;
  return e;
}

void sctp_tx_release(sctp* s, u16 at) {
  const sctp_chain h = sctp_tx_chain(s);
  sctp_chain_free(&h, s->txq[at].blk, s->txq[at].len);
  s->tx_held -= s->txq[at].len;
  s->txq[at].next = s->tx_slot;
  s->tx_slot      = at;
}

void sctp_tx_forget(sctp* s, sctp_stream* t) {
  sctp_tx_release(s, sctp_tx_unlink(s, t));
  s->tx_end--;
}
