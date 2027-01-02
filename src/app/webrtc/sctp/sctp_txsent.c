#include "app/webrtc/sctp/sctp_impl.h"

/* The chunks that were sent, tx_una .. tx_nxt, until they are acknowledged
 * cumulatively. */

/* Change a chunk's state; flight and nrtx follow. */
void sctp_tx_state(sctp* s, sctp_txent* e, u8 st) {
  if (e->st == SCTP_TX_FLIGHT) {
    s->flight -= sctp_wire(s, e);
  }
  s->nrtx -= e->st == SCTP_TX_RTX;
  s->nrtx += st == SCTP_TX_RTX;
  e->st = st;
  if (st == SCTP_TX_FLIGHT) {
    s->flight += sctp_wire(s, e);
  }
}

static void sctp_tx_pop(sctp* s) {
  sctp_tx_state(s, sctp_tx_at(s, s->tx_una), SCTP_TX_ACKED);
  sctp_tx_release(s, s->tx_ord[s->tx_una % SCTP_TX_CHUNKS]);
  s->tx_una++;
}

/* Free chunks up to TSN cum. */
void sctp_tx_free_to(sctp* s, u32 cum) {
  while (sctp_sent_to(s, s->tx_una, cum)) {
    sctp_tx_pop(s);
  }
}

/* 6.3.3, 7.2.4. */
void sctp_tx_mark_rtx(sctp* s, sctp_txent* e) {
  sctp_tx_state(s, e, SCTP_TX_RTX);
  s->pm_hit |= e->big;
  e->miss = 0;
  e->big  = 0;
}
