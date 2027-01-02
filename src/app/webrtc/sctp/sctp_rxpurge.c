#include "app/webrtc/sctp/sctp_impl.h"

/* Held chunks that will never complete: RFC 3758 3.6, RFC 6525 5.2.2. */

/* The run [a, b) can still become whole: it starts at B and already goes
 * past tsn, the last abandoned TSN. */
static int sctp_run_alive(const sctp* s, usz a, usz b, u32 tsn) {
  return (s->rxq[a].fl & SCTP_F_BEGIN) && sctp_tsn_lt(tsn, s->rxq[b - 1].tsn);
}

/* RFC 3758 3.6: drop partial messages that miss a TSN up to tsn. */
static int sctp_rxq_upto(const sctp* s, usz i, u32 tsn) {
  return i < s->rx_n && sctp_tsn_le(s->rxq[i].tsn, tsn);
}

/* The run at i, unless it goes; returns where to go on. */
static usz sctp_purge_run(sctp* s, usz i, u32 tsn) {
  usz a, b;
  if (sctp_rxq_run(s, i, &a, &b) || sctp_run_alive(s, a, b, tsn)) {
    return b;
  }
  sctp_rxq_cut(s, a, b);
  return a;
}

void sctp_rxq_purge(sctp* s, u32 tsn) {
  usz i = 0;
  while (sctp_rxq_upto(s, i, tsn)) {
    i = sctp_purge_run(s, i, tsn);
  }
}

/* A whole message whose turn never came, held since half the TSN space the
 * comparisons can tell apart (1.6). Past that the queue would no longer be
 * in order, and the order is what bounds a message. */
static int sctp_rxq_stale(const sctp* s) {
  return s->rx_n && sctp_tsn_le(s->rxq[0].tsn, s->rx_cum - SCTP_RX_AGE);
}

void sctp_rxq_check_age(sctp_call* c) {
  if (c->data && sctp_rxq_stale(c->s)) {
    sctp_fail(c, SCTP_E_PROTOCOL, wired_span_of(0, 0), SCTP_DOWN_ERROR);
  }
}

/* Leftovers of a stream being reset: SSNs the peer skipped. */
void sctp_rxq_purge_stream(sctp* s, u16 sid, u32 tsn) {
  usz i = 0;
  while (sctp_rxq_upto(s, i, tsn)) {
    if (s->rxq[i].sid == sid) {
      sctp_rxq_cut(s, i, i + 1);
    } else {
      i++;
    }
  }
}
