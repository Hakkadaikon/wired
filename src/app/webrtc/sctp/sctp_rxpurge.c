#include "app/webrtc/sctp/sctp_impl.h"

/* Held chunks that will never complete: RFC 3758 3.6, RFC 6525 5.2.2,
 * RFC 8260 2.3.1. */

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

/* DATA only: the queue is in the order of TSNs. */
void sctp_rxq_purge(sctp* s, u32 tsn) {
  usz i = 0;
  while (sctp_rxq_upto(s, i, tsn)) {
    i = sctp_purge_run(s, i, tsn);
  }
}

static int sctp_lane_upto(
    const sctp* s, const sctp_rxent* e, const sctp_rxent* k) {
  return e->sid == k->sid && ((e->fl ^ k->fl) & SCTP_F_UNORD) == 0 &&
         sctp_mid_cmp(s, e->mid, k->mid) <= 0;
}

/* Entries from i on that go. */
static usz sctp_lane_span(const sctp* s, usz i, const sctp_rxent* k) {
  while (i < s->rx_n && sctp_lane_upto(s, &s->rxq[i], k)) {
    i++;
  }
  return i;
}

void sctp_rxq_purge_mid(sctp* s, u16 sid, u8 un, u32 mid) {
  const sctp_rxent k = {.sid = sid, .fl = un, .mid = mid};
  for (usz a = 0; a < s->rx_n; a++) { /* two spans at most: MIDs wrap */
    usz b = sctp_lane_span(s, a, &k);
    if (b > a) {
      sctp_rxq_cut(s, a, b);
    }
  }
}

/* A whole message whose turn never came, held since half the TSN space the
 * comparisons can tell apart (1.6). Past that TSNs could no longer be
 * compared: the order of the queue, which bounds a message, and what gives
 * way when it is full depend on that. */
static int sctp_rxq_stale(const sctp* s) {
  usz i = 0;
  while (i < s->rx_n && sctp_tsn_lt(s->rx_cum - SCTP_RX_AGE, s->rxq[i].tsn)) {
    i++;
  }
  return i < s->rx_n;
}

void sctp_rxq_check_age(sctp_call* c) {
  if (c->data && sctp_rxq_stale(c->s)) {
    sctp_fail(c, SCTP_E_PROTOCOL, wired_span_of(0, 0), SCTP_DOWN_ERROR);
  }
}

/* Leftovers of a stream being reset: messages the peer skipped. */
static int sctp_left_over(const sctp* s, usz i, u16 sid, u32 tsn) {
  return s->rxq[i].sid == sid && sctp_rxq_upto(s, i, tsn);
}

void sctp_rxq_purge_stream(sctp* s, u16 sid, u32 tsn) {
  usz i = 0;
  while (i < s->rx_n) {
    if (sctp_left_over(s, i, sid, tsn)) {
      sctp_rxq_cut(s, i, i + 1);
    } else {
      i++;
    }
  }
}
