#include "app/webrtc/sctp/sctp_impl.h"

/* Partial delivery (RFC 9260 6.9), when: the receive store is full and no
 * message in it is complete. Then the longest one begun goes up in pieces,
 * so that the window opens again. */

/* [a, b) is a message begun whose first chunks can no longer be evicted. */
static int sctp_part_begun(const sctp* s, usz a, usz b) {
  return (s->rxq[a].fl & SCTP_F_BEGIN) && !(s->rxq[b - 1].fl & SCTP_F_END) &&
         sctp_tsn_le(s->rxq[a].tsn, s->rx_cum);
}

/* Runs, and the bytes of the longest one so far. */
typedef struct {
  usz a, b, n;
} sctp_partrun;

static void sctp_part_better(const sctp* s, sctp_partrun* best, usz a, usz b) {
  usz n = sctp_part_begun(s, a, b) ? sctp_rxq_size(s, a, b) : 0;
  if (n > best->n) {
    *best = (sctp_partrun){a, b, n};
  }
}

static sctp_partrun sctp_part_best(const sctp* s) {
  sctp_partrun best = {0, 0, 0};
  usz          a, b = 0;
  while (b < s->rx_n) {
    (void)sctp_rxq_run(s, b, &a, &b);
    sctp_part_better(s, &best, a, b);
  }
  return best;
}

/* Nothing of its stream goes in front of it. */
static int sctp_part_turn(
    const sctp* s, const sctp_stream* t, const sctp_rxent* e) {
  return (e->fl & SCTP_F_UNORD) ||
         (sctp_mid_cmp(s, e->mid, t->in) == 0 && !sctp_deferred(s, t, e));
}

/* A stream gives one message in pieces at a time. */
static int sctp_part_free(const sctp* s, const sctp_stream* t, usz a) {
  return t && !sctp_parted(t) && sctp_part_turn(s, t, &s->rxq[a]);
}

static void sctp_part_note(sctp_stream* t, const sctp_rxent* e) {
  t->fl |= SCTP_ST_PART;
  t->part_mid  = e->mid;
  t->part_ppid = e->ppid;
  t->part_un   = e->fl & SCTP_F_UNORD;
  t->part_n    = 0;
}

static int sctp_part_start(sctp_call* c, usz a, usz b) {
  sctp_stream* t = sctp_stream_get(c->s, c->s->rxq[a].sid);
  if (!sctp_part_free(c->s, t, a)) {
    return 0;
  }
  sctp_part_note(t, &c->s->rxq[a]);
  sctp_part_take(c, t, a, b);
  return 1;
}

static int sctp_part_any(sctp_call* c) {
  const sctp_partrun r = sctp_part_best(c->s);
  return r.n && sctp_part_start(c, r.a, r.b);
}

static int sctp_rx_full(const sctp_call* c) {
  return c->data && sctp_in(c->s, SCTP_IN_TAKES) && !sctp_rx_window(c->s);
}

void sctp_part_relieve(sctp_call* c) {
  while (sctp_rx_full(c) && sctp_part_any(c)) {
  }
}
