#include "app/webrtc/sctp/sctp_impl.h"

/* Partial delivery (RFC 9260 6.9), when: the receive store is full and no
 * message in it is complete. Then the longest one begun goes up in pieces,
 * so that the window opens again. */

/* [a, b) is a message begun whose first chunks can no longer be evicted. */
static int sctp_part_begun(const sctp* s, usz a, usz b) {
  return (s->rxq[a].fl & SCTP_F_BEGIN) && !(s->rxq[b - 1].fl & SCTP_F_END) &&
         sctp_tsn_le(s->rxq[a].tsn, s->rx_cum);
}

/* Nothing of its stream goes in front of it. */
static int sctp_part_turn(
    const sctp* s, const sctp_stream* t, const sctp_rxent* e) {
  return (e->fl & SCTP_F_UNORD) ||
         (sctp_mid_cmp(s, e->mid, t->in) == 0 && !sctp_deferred(s, t, e));
}

/* A stream gives one message in pieces at a time. */
static int sctp_part_free(sctp* s, usz a) {
  const sctp_stream* t = sctp_stream_get(s, s->rxq[a].sid);
  return t && !sctp_parted(t) && sctp_part_turn(s, t, &s->rxq[a]);
}

/* Runs, and the bytes of the longest one so far that may go up. */
typedef struct {
  usz a, b, n;
} sctp_partrun;

static usz sctp_part_len(const sctp* s, usz a, usz b) {
  return sctp_part_begun(s, a, b) ? sctp_rxq_size(s, a, b) : 0;
}

static void sctp_part_better(sctp* s, sctp_partrun* best, usz a, usz b) {
  usz n = sctp_part_len(s, a, b);
  if (n > best->n && sctp_part_free(s, a)) {
    *best = (sctp_partrun){a, b, n};
  }
}

static sctp_partrun sctp_part_best(sctp* s) {
  sctp_partrun best = {0, 0, 0};
  usz          a, b = 0;
  while (b < s->rx_n) {
    (void)sctp_rxq_run(s, b, &a, &b);
    sctp_part_better(s, &best, a, b);
  }
  return best;
}

static void sctp_part_note(sctp_stream* t, const sctp_rxent* e) {
  t->fl |= SCTP_ST_PART;
  t->part_mid  = e->mid;
  t->part_ppid = e->ppid;
  t->part_un   = e->fl & SCTP_F_UNORD;
  t->part_n    = 0;
}

static int sctp_part_any(sctp_call* c) {
  const sctp_partrun r = sctp_part_best(c->s);
  const sctp_rxent*  e = &c->s->rxq[r.a];
  sctp_stream*       t = r.n ? sctp_stream_get(c->s, e->sid) : 0;
  if (!t) {
    return 0;
  }
  sctp_part_note(t, e);
  sctp_part_take(c, t, r.a, r.b);
  return 1;
}

static int sctp_rx_full(const sctp_call* c) {
  return c->data && sctp_in(c->s, SCTP_IN_TAKES) && !sctp_rx_window(c->s);
}

void sctp_part_relieve(sctp_call* c) {
  while (sctp_rx_full(c) && sctp_part_any(c)) {
  }
}
